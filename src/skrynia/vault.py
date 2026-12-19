"""Vault file format .skr v1 and the vault session.

Layout (little-endian):
  header : magic SKRN | version u16 | flags u16 | vault_id 16 | kdf_id u8 |
           m_kib u32 | t u32 | p u32 | salt 32 | aead_id u8 |
           wrapped_vmk 72 | [rec_salt 32 | wrapped_vmk_rec 72] | header_mac 32
  body     : "SKB2" | u32 len | nonce|ciphertext|tag
             (encrypted with K_body = HKDF(VMK, "body"), AAD = vault_id | header_mac | "body";
              plaintext is padded to a power of two, at least 8 KiB, and holds:)
  inner    : manifest : u32 len | nonce|ciphertext|tag   (CBOR, encrypted with K_man)
             records  : u32 count | repeat( u32 len | item_id 16 | collection_id 16 |
                        version u32 | wrapped_ik 72 | u32 len | nonce|ciphertext|tag )

Everything after the header is one AEAD blob, so the file shows no record count, item ids,
versions or sizes, and every save rewrites all of it with a fresh nonce. Files written before
this change keep "inner" in the clear after the header (legacy body); they still open and are
converted on the next save.

Key tree: factors -> KEK -> VMK -> CK (collection) -> IK (item) -> item data.
"""
from __future__ import annotations

import base64
import os
import shutil
import struct
import time
import uuid
from dataclasses import dataclass, field

import cbor2

from . import crypto as C
from .crypto import AuthError, KdfParams

MAGIC = b"SKRN"
FORMAT_VERSION = 1
FLAG_KEYFILE = 1
FLAG_RECOVERY = 2
KDF_ARGON2ID = 1
AEAD_XCHACHA = 1
MIN_PAD = 256
BODY_MAGIC = b"SKB2"
BODY_MIN_PAD = 8192

ITEM_TYPES = ("login", "card", "secret", "note")
HIDDEN_FIELDS = {
    "login": ("password", "totp_secret"),
    "card": ("number", "cvv", "pin"),
    "secret": ("value", "codes"),
    "note": (),
}


class VaultError(Exception):
    pass


class WrongCredentials(VaultError):
    pass


class CorruptVault(VaultError):
    pass


class RollbackDetected(VaultError):
    pass


def _pad(data: bytes, min_size: int = MIN_PAD) -> bytes:
    body = struct.pack("<I", len(data)) + data
    size = min_size
    while size < len(body):
        size *= 2
    return body + b"\x00" * (size - len(body))


def _unpad(buf: bytes) -> bytes:
    (n,) = struct.unpack("<I", buf[:4])
    if n > len(buf) - 4:
        raise CorruptVault("bad padding")
    return buf[4:4 + n]


def new_recovery_code() -> str:
    raw = base64.b32encode(C.random_bytes(20)).decode()  # 160 bits -> 32 chars
    return "-".join(raw[i:i + 4] for i in range(0, 32, 4))


@dataclass
class Header:
    flags: int
    vault_id: bytes
    params: KdfParams
    salt: bytes
    wrapped_vmk: bytes
    rec_salt: bytes | None
    wrapped_vmk_rec: bytes | None
    mac: bytes
    raw: bytes  # all bytes before the MAC

    def pack_prefix(self) -> bytes:
        out = MAGIC + struct.pack("<HH", FORMAT_VERSION, self.flags) + self.vault_id
        out += struct.pack("<BIII", KDF_ARGON2ID, self.params.m_kib, self.params.t, self.params.p)
        out += self.salt + struct.pack("<B", AEAD_XCHACHA)
        return out


def _wrap_aad_vmk(prefix: bytes) -> bytes:
    return prefix


def build_header(flags, vault_id, params, salt, kek, vmk, rec=None) -> tuple[bytes, bytes]:
    """Returns (header_bytes_with_mac, k_hdr)."""
    h = Header(flags, vault_id, params, salt, b"", None, None, b"", b"")
    prefix = h.pack_prefix()
    wrapped = C.wrap_key(kek, bytes(vmk), prefix)
    body = prefix + wrapped
    if rec is not None:
        rec_salt, kek_rec = rec
        pre2 = body + rec_salt
        body = pre2 + C.wrap_key(kek_rec, bytes(vmk), pre2)
    k_hdr = C.hkdf(bytes(vmk), None, "header")
    return body + C.mac(k_hdr, body), k_hdr


def parse_header(data: bytes) -> tuple[Header, int]:
    if len(data) < 4 or data[:4] != MAGIC:
        raise CorruptVault("not a .skr file")
    try:
        version, flags = struct.unpack_from("<HH", data, 4)
        if version != FORMAT_VERSION:
            raise CorruptVault(f"unsupported format version {version}")
        vault_id = data[8:24]
        kdf_id, m, t, p = struct.unpack_from("<BIII", data, 24)
        if kdf_id != KDF_ARGON2ID:
            raise CorruptVault("unknown KDF")
        salt = data[37:69]
        (aead_id,) = struct.unpack_from("<B", data, 69)
        if aead_id != AEAD_XCHACHA:
            raise CorruptVault("unknown AEAD")
        pos = 70
        wrapped = data[pos:pos + C.WRAPPED_LEN]
        pos += C.WRAPPED_LEN
        rec_salt = wrapped_rec = None
        if flags & FLAG_RECOVERY:
            rec_salt = data[pos:pos + 32]
            pos += 32
            wrapped_rec = data[pos:pos + C.WRAPPED_LEN]
            pos += C.WRAPPED_LEN
        mac = data[pos:pos + 32]
        if len(mac) != 32 or len(wrapped) != C.WRAPPED_LEN:
            raise CorruptVault("truncated header")
    except struct.error as e:
        raise CorruptVault("truncated header") from e
    h = Header(flags, vault_id, KdfParams(m, t, p), salt, wrapped, rec_salt, wrapped_rec, mac, data[:pos])
    return h, pos + 32


@dataclass
class _Record:
    item_id: bytes
    collection_id: bytes
    version: int
    wrapped_ik: bytes
    blob: bytes

    def pack(self) -> bytes:
        return (self.item_id + self.collection_id + struct.pack("<I", self.version)
                + self.wrapped_ik + struct.pack("<I", len(self.blob)) + self.blob)

    @staticmethod
    def unpack(b: bytes) -> "_Record":
        item_id, coll = b[:16], b[16:32]
        (version,) = struct.unpack_from("<I", b, 32)
        wrapped = b[36:36 + C.WRAPPED_LEN]
        (n,) = struct.unpack_from("<I", b, 36 + C.WRAPPED_LEN)
        blob = b[40 + C.WRAPPED_LEN:40 + C.WRAPPED_LEN + n]
        if len(blob) != n:
            raise CorruptVault("truncated record")
        return _Record(item_id, coll, version, wrapped, blob)


def _now() -> int:
    return int(time.time())


class Vault:
    """An unlocked vault. Use Vault.create / Vault.open / Vault.open_recovery."""

    def __init__(self, path: str, header: Header, vmk: bytearray, manifest: dict,
                 records: dict[bytes, _Record], allow_weak: bool, header_mac: bytes):
        self.path = path
        self._header = header
        self._vmk = vmk
        self._manifest = manifest
        self._records = records
        self._allow_weak = allow_weak
        self._header_mac = header_mac
        self.dirty = False
        self.legacy_body = False  # True if opened from a file without the sealed body

    # ---------- construction ----------
    @classmethod
    def create(cls, path: str, password: str, keyfile: bytes, *, params: KdfParams | None = None,
               recovery: bool = True, allow_weak: bool = False) -> tuple["Vault", str | None]:
        if os.path.exists(path):
            raise VaultError("file already exists")
        if len(password) < 12:
            raise VaultError("master password must be at least 12 characters")
        params = params or KdfParams()
        params.check(allow_weak)
        vault_id = C.random_bytes(16)
        salt = C.random_bytes(32)
        vmk = bytearray(C.random_bytes(32))
        kek = C.derive_kek(password, keyfile, salt, vault_id, params)
        code = rec = None
        flags = FLAG_KEYFILE
        if recovery:
            code = new_recovery_code()
            rec_salt = C.random_bytes(32)
            rec = (rec_salt, C.derive_kek_recovery(code, rec_salt, params))
            flags |= FLAG_RECOVERY
        hdr_bytes, _ = build_header(flags, vault_id, params, salt, kek, vmk, rec)
        header, _ = parse_header(hdr_bytes)
        v = cls(path, header, vmk, {"revision": 0, "collections": [], "items": [], "tombstones": []},
                {}, allow_weak, header.mac)
        v.add_collection("Личное")
        v.save()
        return v, code

    @classmethod
    def _load(cls, path: str, allow_weak: bool, unwrap_fn, min_revision: int | None) -> "Vault":
        with open(path, "rb") as f:
            data = f.read()
        header, pos = parse_header(data)
        try:
            header.params.check(allow_weak)
        except ValueError as e:
            raise CorruptVault(f"unsafe KDF parameters in header: {e}") from None
        vmk = bytearray(unwrap_fn(header))
        k_hdr = C.hkdf(bytes(vmk), None, "header")
        if not C.mac_verify(k_hdr, header.raw, header.mac):
            raise CorruptVault("header was modified or damaged")
        manifest, records, legacy = cls._read_body(data, pos, header, vmk)
        if min_revision is not None and manifest["revision"] < min_revision:
            raise RollbackDetected(
                f"file revision {manifest['revision']} is older than last seen {min_revision}")
        v = cls(path, header, vmk, manifest, records, allow_weak, header.mac)
        v.legacy_body = legacy
        return v

    @classmethod
    def open(cls, path, password, keyfile, *, allow_weak=False, min_revision=None) -> "Vault":
        def unwrap(h: Header) -> bytes:
            kek = C.derive_kek(password, keyfile, h.salt, h.vault_id, h.params)
            try:
                return C.unwrap_key(kek, h.wrapped_vmk, h.raw[:70])
            except AuthError:
                raise WrongCredentials("wrong password or keyfile") from None
        return cls._load(path, allow_weak, unwrap, min_revision)

    @classmethod
    def open_recovery(cls, path, code, *, allow_weak=False, min_revision=None) -> "Vault":
        def unwrap(h: Header) -> bytes:
            if not h.rec_salt:
                raise VaultError("this vault has no recovery code")
            kek = C.derive_kek_recovery(code, h.rec_salt, h.params)
            aad = h.raw[:70 + C.WRAPPED_LEN + 32]
            try:
                return C.unwrap_key(kek, h.wrapped_vmk_rec, aad)
            except AuthError:
                raise WrongCredentials("wrong recovery code") from None
        return cls._load(path, allow_weak, unwrap, min_revision)

    @staticmethod
    def _read_body(data, pos, header, vmk):
        legacy = data[pos:pos + 4] != BODY_MAGIC
        if not legacy:
            k_body = C.hkdf(bytes(vmk), None, "body")
            try:
                (n,) = struct.unpack_from("<I", data, pos + 4)
            except struct.error as e:
                raise CorruptVault("file is truncated or malformed") from e
            blob = data[pos + 8:pos + 8 + n]
            if len(blob) != n:
                raise CorruptVault("truncated body")
            if pos + 8 + n != len(data):
                raise CorruptVault("unexpected trailing data")
            try:
                data = _unpad(C.aead_decrypt(k_body, blob, header.vault_id + header.mac + b"body"))
            except AuthError:
                raise CorruptVault("file body was modified or damaged") from None
            except struct.error as e:
                raise CorruptVault("file is truncated or malformed") from e
            pos = 0
        vid = header.vault_id
        k_man = C.hkdf(bytes(vmk), None, "manifest")
        try:
            (n,) = struct.unpack_from("<I", data, pos)
            blob = data[pos + 4:pos + 4 + n]
            if len(blob) != n:
                raise CorruptVault("truncated manifest")
            pos += 4 + n
            plain = C.aead_decrypt(k_man, blob, vid + header.mac + b"manifest")
            manifest = cbor2.loads(_unpad(plain))
            (count,) = struct.unpack_from("<I", data, pos)
            pos += 4
            records: dict[bytes, _Record] = {}
            for _ in range(count):
                (rn,) = struct.unpack_from("<I", data, pos)
                raw = data[pos + 4:pos + 4 + rn]
                if len(raw) != rn:
                    raise CorruptVault("truncated record")
                pos += 4 + rn
                rec = _Record.unpack(raw)
                records[rec.item_id] = rec
                entry = next((i for i in manifest["items"] if i["id"] == rec.item_id), None)
                if entry is None or entry["hash"] != C.content_hash(raw) or entry["version"] != rec.version:
                    raise CorruptVault("record does not match manifest (replaced or rolled back)")
        except AuthError:
            raise CorruptVault("manifest is damaged") from None
        except (struct.error, KeyError, ValueError) as e:
            raise CorruptVault("file is truncated or malformed") from e
        if pos != len(data):
            raise CorruptVault("unexpected trailing data")
        if {i["id"] for i in manifest["items"]} != set(records):
            raise CorruptVault("records missing from file")
        return manifest, records, legacy

    # ---------- collections ----------
    def _ck(self, collection_id: bytes) -> bytes:
        c = self._coll(collection_id)
        return C.unwrap_key(bytes(self._vmk), c["wrapped_ck"], self._header.vault_id + collection_id)

    def _coll(self, collection_id: bytes) -> dict:
        for c in self._manifest["collections"]:
            if c["id"] == collection_id:
                return c
        raise VaultError("unknown collection")

    def add_collection(self, name: str) -> bytes:
        cid = uuid.uuid4().bytes
        ck = C.random_bytes(32)
        wrapped = C.wrap_key(bytes(self._vmk), ck, self._header.vault_id + cid)
        enc_name = C.aead_encrypt(ck, name.encode(), self._header.vault_id + cid + b"name")
        self._manifest["collections"].append({"id": cid, "wrapped_ck": wrapped, "name": enc_name})
        self.dirty = True
        return cid

    def collections(self) -> list[tuple[bytes, str]]:
        out = []
        for c in self._manifest["collections"]:
            ck = self._ck(c["id"])
            out.append((c["id"], C.aead_decrypt(ck, c["name"], self._header.vault_id + c["id"] + b"name").decode()))
        return out

    # ---------- items ----------
    def _aad(self, rec_or_ids, version: int) -> bytes:
        item_id, coll = rec_or_ids
        return (self._header.vault_id + item_id + coll + struct.pack("<IH", version, FORMAT_VERSION))

    def _seal(self, item_id: bytes, coll: bytes, version: int, data: dict) -> _Record:
        ck = self._ck(coll)
        ik = C.random_bytes(32)
        wrapped_ik = C.wrap_key(ck, ik, self._header.vault_id + item_id)
        blob = C.aead_encrypt(ik, _pad(cbor2.dumps(data)), self._aad((item_id, coll), version))
        return _Record(item_id, coll, version, wrapped_ik, blob)

    def _open_record(self, rec: _Record) -> dict:
        ck = self._ck(rec.collection_id)
        try:
            ik = C.unwrap_key(ck, rec.wrapped_ik, self._header.vault_id + rec.item_id)
            plain = C.aead_decrypt(ik, rec.blob, self._aad((rec.item_id, rec.collection_id), rec.version))
        except AuthError:
            raise CorruptVault("item is damaged or was moved") from None
        return cbor2.loads(_unpad(plain))

    def add_item(self, type_: str, title: str, fields: dict | None = None, *, notes: str = "",
                 tags: list[str] | None = None, collection_id: bytes | None = None,
                 reprompt_fields: list[str] | None = None) -> bytes:
        if type_ not in ITEM_TYPES:
            raise VaultError(f"unknown item type {type_!r}")
        coll = collection_id or self._manifest["collections"][0]["id"]
        item_id = uuid.uuid4().bytes
        now = _now()
        data = {"type": type_, "title": title, "fields": fields or {}, "notes": notes,
                "tags": tags or [], "favorite": False, "created_at": now, "updated_at": now,
                "reprompt": reprompt_fields if reprompt_fields is not None
                else (["cvv", "pin"] if type_ == "card" else [])}
        self._store(self._seal(item_id, coll, 1, data))
        return item_id

    def _store(self, rec: _Record) -> None:
        self._records[rec.item_id] = rec
        self._manifest["items"] = [i for i in self._manifest["items"] if i["id"] != rec.item_id]
        self._manifest["items"].append({"id": rec.item_id, "collection_id": rec.collection_id,
                                        "version": rec.version, "hash": C.content_hash(rec.pack())})
        self.dirty = True

    def import_items(self, items) -> int:
        """Add parsed items (see importers). Returns the number imported; call save() after."""
        n = 0
        for it in items:
            iid = self.add_item(it["type"], it["title"], it.get("fields"), notes=it.get("notes", ""))
            if it.get("custom_fields"):
                self.update_item(iid, custom_fields=it["custom_fields"])
            n += 1
        return n

    def get_item(self, item_id: bytes) -> dict:
        rec = self._records.get(item_id)
        if rec is None:
            raise VaultError("no such item")
        return {"id": item_id.hex(), "version": rec.version, **self._open_record(rec)}

    def update_item(self, item_id: bytes, **changes) -> None:
        rec = self._records[item_id]
        data = self._open_record(rec)
        fields = changes.pop("fields", None)
        if fields:
            data["fields"].update(fields)
            if "password" in fields and data["type"] == "login":
                hist = data["fields"].setdefault("password_history", [])
                old = self._open_record(rec)["fields"].get("password")
                if old and old != fields["password"]:
                    hist.insert(0, {"value": old, "changed_at": _now()})
                    del hist[10:]
        data.update(changes)
        data["updated_at"] = _now()
        self._store(self._seal(item_id, rec.collection_id, rec.version + 1, data))

    def delete_item(self, item_id: bytes) -> None:
        rec = self._records.pop(item_id, None)
        if rec is None:
            raise VaultError("no such item")
        self._manifest["items"] = [i for i in self._manifest["items"] if i["id"] != item_id]
        self._manifest["tombstones"].append({"id": item_id, "version": rec.version + 1, "at": _now()})
        self.dirty = True

    def list_items(self, query: str = "") -> list[dict]:
        q = query.lower()
        out = []
        for rec in self._records.values():
            d = self._open_record(rec)
            hay = " ".join([d["title"], d["fields"].get("username", ""), " ".join(d["fields"].get("urls", [])),
                            " ".join(d["tags"])]).lower()
            if not q or q in hay:
                out.append({"id": rec.item_id.hex(), "type": d["type"], "title": d["title"],
                            "username": d["fields"].get("username", "")})
        return sorted(out, key=lambda x: x["title"].lower())

    # ---------- credentials ----------
    def change_credentials(self, new_password: str, new_keyfile: bytes, *,
                           params: KdfParams | None = None, new_recovery: bool | None = None) -> str | None:
        """Rotates the VMK and re-wraps the collection keys; item records are not re-encrypted.

        A new VMK means that someone who learned the old password+keyfile (or the old recovery
        code) and kept an old copy of the file still cannot read files saved after this call:
        the body, manifest and header keys all come from the VMK. Returns a new recovery code
        if enabled."""
        if len(new_password) < 12:
            raise VaultError("master password must be at least 12 characters")
        params = params or self._header.params
        params.check(self._allow_weak)
        want_rec = bool(self._header.flags & FLAG_RECOVERY) if new_recovery is None else new_recovery
        salt = C.random_bytes(32)
        kek = C.derive_kek(new_password, new_keyfile, salt, self._header.vault_id, params)
        code = rec = None
        flags = FLAG_KEYFILE
        if want_rec:
            code = new_recovery_code()
            rec_salt = C.random_bytes(32)
            rec = (rec_salt, C.derive_kek_recovery(code, rec_salt, params))
            flags |= FLAG_RECOVERY
        vid = self._header.vault_id
        new_vmk = bytearray(C.random_bytes(32))
        for c in self._manifest["collections"]:
            ck = C.unwrap_key(bytes(self._vmk), c["wrapped_ck"], vid + c["id"])
            c["wrapped_ck"] = C.wrap_key(bytes(new_vmk), ck, vid + c["id"])
        hdr, _ = build_header(flags, vid, params, salt, kek, new_vmk, rec)
        C.wipe(self._vmk)
        self._vmk = new_vmk
        self._header, _ = parse_header(hdr)
        self._header_mac = self._header.mac
        self.dirty = True
        return code

    # ---------- persistence ----------
    @property
    def revision(self) -> int:
        return self._manifest["revision"]

    def save(self) -> None:
        self._manifest["revision"] += 1
        recs = list(self._records.values())
        k_man = C.hkdf(bytes(self._vmk), None, "manifest")
        hdr = self._header.raw + self._header.mac
        manifest_blob = C.aead_encrypt(k_man, _pad(cbor2.dumps(self._manifest)),
                                       self._header.vault_id + self._header.mac + b"manifest")
        inner = bytearray(struct.pack("<I", len(manifest_blob)) + manifest_blob)
        inner += struct.pack("<I", len(recs))
        for r in recs:
            raw = r.pack()
            inner += struct.pack("<I", len(raw)) + raw
        k_body = C.hkdf(bytes(self._vmk), None, "body")
        body = C.aead_encrypt(k_body, _pad(bytes(inner), BODY_MIN_PAD),
                              self._header.vault_id + self._header.mac + b"body")
        out = bytearray(hdr) + BODY_MAGIC + struct.pack("<I", len(body)) + body
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(out)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(self.path):
            shutil.copy2(self.path, self.path + ".bak")
        os.replace(tmp, self.path)
        self.dirty = False
        self.legacy_body = False

    def lock(self) -> None:
        C.wipe(self._vmk)
        self._records = {}
        self._manifest = {"revision": 0, "collections": [], "items": [], "tombstones": []}
