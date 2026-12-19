"""Can a .skr file be published? Checks of what the file shows and how it reacts to tampering.

Every test here looks at the file from the outside, as someone who has the file but not the
password and keyfile. See also `skrynia audit` (src/skrynia/audit.py).
"""
import os
import struct
import time

import cbor2
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from skrynia import audit
from skrynia import crypto as C
from skrynia import keyfile
from skrynia.crypto import KdfParams
from skrynia.vault import (BODY_MAGIC, CorruptVault, Vault, VaultError, WrongCredentials,
                           _pad, parse_header)

WEAK = KdfParams(m_kib=64, t=1, p=1)
PW = "correct horse battery staple"

SECRETS = {
    "title": "GitHubPersonal",
    "url": "https://github.com/login",
    "username": "serhii.example@mail.test",
    "password": "Tr0ub4dor&3-unique",
    "note": "backup codes for the bank",
    "tag": "finance-tag",
    "collection": "РоботаКолекція",
    "card": "4111111111111111",
}


@pytest.fixture
def kf():
    return keyfile.generate()


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "v.skr")


def make(path, kf, n_items=3, **kw):
    v, code = Vault.create(path, PW, kf, params=WEAK, allow_weak=True, **kw)
    coll = v.add_collection(SECRETS["collection"])
    v.add_item("login", SECRETS["title"], {"username": SECRETS["username"],
               "password": SECRETS["password"], "urls": [SECRETS["url"]]},
               notes=SECRETS["note"], tags=[SECRETS["tag"]], collection_id=coll)
    v.add_item("card", "Visa", {"number": SECRETS["card"], "cvv": "123", "pin": "0000"})
    for i in range(n_items - 2):
        v.add_item("note", f"note-{i}", {"body": f"text {i}"})
    v.save()
    return v, code


def reopen(path, kf, pw=PW, **kw):
    return Vault.open(path, pw, kf, allow_weak=True, **kw)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def header_len(data):
    return parse_header(data)[1]


def checks(report):
    """Audit results without the KDF-strength check (tests use weak Argon2id for speed)."""
    return {name: status for status, name, _ in report.checks if name != "KDF parameters"}


# ---------------------------------------------------------------- 1. what the file shows
def test_no_names_logins_or_counts_visible(path, kf):
    make(path, kf, n_items=7)
    data = read(path)
    r = audit.audit_bytes(data, find=list(SECRETS.values()))
    bad = {n: s for n, s in checks(r).items() if s != audit.OK}
    assert not bad, r.text()


def test_only_header_is_structured(path, kf):
    make(path, kf)
    data = read(path)
    pos = header_len(data)
    assert pos == 70 + 72 + 32 + 72 + 32  # fixed-size header with recovery wrap
    assert data[pos:pos + 4] == BODY_MAGIC
    (n,) = struct.unpack_from("<I", data, pos + 4)
    assert pos + 8 + n == len(data)  # nothing else: no record count, no per-record framing
    assert audit._looks_random(audit.randomness(data[pos + 8:]), n)


def test_size_does_not_reveal_item_count(tmp_path, kf):
    """The body is padded to a power of two, so the size gives only a rough bucket:
    about 1-12 small items -> 8 KiB body, 13-28 -> 16 KiB, and so on."""
    def size(n):
        p = str(tmp_path / f"v{n}.skr")
        make(p, kf, n_items=n)
        return len(read(p))
    assert size(2) == size(5) == size(10)
    assert size(15) == size(25)


def test_item_count_not_in_plain_anywhere(path, kf):
    make(path, kf, n_items=9)
    data = read(path)
    body = data[header_len(data) + 8:]
    for n in (9, 10):  # items; items+collections etc. as u32 little-endian would show framing
        assert body.count(struct.pack("<I", n)) <= 2  # chance level for 8 KiB of random data


# ---------------------------------------------------------------- 2. any change is detected
def test_every_single_byte_change_is_rejected(path, kf):
    make(path, kf)
    good = read(path)
    for i in range(len(good)):
        for mask in (0x01, 0x80):
            bad = bytearray(good)
            bad[i] ^= mask
            write(path, bad)
            with pytest.raises(VaultError):
                reopen(path, kf)
    write(path, good)
    reopen(path, kf)


def test_truncation_and_appending_rejected(path, kf):
    make(path, kf)
    good = read(path)
    for cut in list(range(0, 400)) + list(range(len(good) - 64, len(good))):
        write(path, good[:cut])
        with pytest.raises(VaultError):
            reopen(path, kf)
    for extra in (b"\x00", b"junk", os.urandom(4096)):
        write(path, good + extra)
        with pytest.raises(VaultError):
            reopen(path, kf)


def test_body_from_another_save_rejected(path, kf, tmp_path):
    """Splicing: header of one save with the body of another vault's file."""
    make(path, kf)
    other = str(tmp_path / "o.skr")
    make(other, kf)
    a, b = read(path), read(other)
    write(path, a[:header_len(a)] + b[header_len(b):])
    with pytest.raises(VaultError):
        reopen(path, kf)


# ---------------------------------------------------------------- 3. two saves differ
def test_two_saves_without_changes_differ(path, kf):
    v, _ = make(path, kf)
    v.save()
    a = read(path)
    v.save()
    b = read(path)
    pos = header_len(a)
    assert a != b and len(a) == len(b)
    assert a[:pos] == b[:pos]  # header: same salt/wrapped key until the credentials change
    r = audit.audit_bytes(b, compare=a)
    assert checks(r)["two saves differ"] == audit.OK, r.text()
    # nonce of the body blob is fresh
    assert a[pos + 8:pos + 8 + 24] != b[pos + 8:pos + 8 + 24]


# ---------------------------------------------------------------- 4. keyfile is required
def test_open_without_keyfile_or_with_foreign_keyfile_fails(path, kf):
    make(path, kf)
    for wrong in (b"", keyfile.generate(), bytes(76), kf[:-1]):
        with pytest.raises(WrongCredentials):
            reopen(path, wrong)
    flipped = bytearray(kf)
    flipped[20] ^= 1
    with pytest.raises(WrongCredentials):
        reopen(path, bytes(flipped))
    with pytest.raises(keyfile.KeyfileError):  # a damaged keyfile is refused before use
        keyfile.validate(bytes(flipped))
    with pytest.raises(WrongCredentials):
        reopen(path, kf, pw=PW + " ")
    reopen(path, kf)


# ---------------------------------------------------------------- 5. KDF parameters in header
def _with_params(data, m=None, t=None, p=None):
    d = bytearray(data)
    m0, t0, p0 = struct.unpack_from("<III", d, 25)
    struct.pack_into("<III", d, 25, m if m is not None else m0, t if t is not None else t0,
                     p if p is not None else p0)
    return bytes(d)


def test_weak_kdf_params_rejected_before_any_work(path, kf):
    v, _ = Vault.create(path, PW, kf, params=KdfParams(C.MIN_M_KIB, C.MIN_T, 1))
    good = read(path)
    for m, t in ((C.MIN_M_KIB // 2, None), (8, None), (None, C.MIN_T - 1), (None, 1)):
        write(path, _with_params(good, m=m, t=t))
        t0 = time.monotonic()
        with pytest.raises(CorruptVault, match="unsafe KDF"):
            Vault.open(path, PW, kf)
        assert time.monotonic() - t0 < 0.05  # refused before Argon2 runs
    write(path, good)
    Vault.open(path, PW, kf)


@pytest.mark.parametrize("m,t,p", [
    (C.MAX_M_KIB + 1, None, None),       # memory bomb
    (None, C.MAX_T + 1, None),           # hours of CPU
    (None, 2**32 - 1, None),
    (None, None, C.MAX_P + 1),           # thousands of threads
    (None, None, 0),
    (None, 0, None),
])
def test_dos_kdf_params_rejected_fast(path, kf, m, t, p):
    make(path, kf)
    write(path, _with_params(read(path), m=m, t=t, p=p))
    t0 = time.monotonic()
    with pytest.raises(CorruptVault):
        reopen(path, kf)  # even with allow_weak
    assert time.monotonic() - t0 < 0.05


# ---------------------------------------------------------------- credential change
def test_change_credentials_rotates_vmk(path, kf):
    v, code = make(path, kf)
    old_vmk = bytes(v._vmk)
    old_file = read(path)
    kf2 = keyfile.generate()
    v.change_credentials("a brand new long password", kf2, params=WEAK)
    v.save()
    new = read(path)
    # whoever recovered the old VMK (old password+keyfile or old recovery code + old file)
    # cannot read the body of files saved after the change
    pos = header_len(new)
    hdr, _ = parse_header(new)
    with pytest.raises(C.AuthError):
        C.aead_decrypt(C.hkdf(old_vmk, None, "body"), new[pos + 8:], hdr.vault_id + hdr.mac + b"body")
    assert bytes(v._vmk) != old_vmk
    v2 = Vault.open(path, "a brand new long password", kf2, allow_weak=True)
    assert {i["title"] for i in v2.list_items()} >= {SECRETS["title"], "Visa"}
    with pytest.raises(WrongCredentials):
        Vault.open_recovery(path, code, allow_weak=True)
    write(path, old_file)  # the old copy still opens with the old credentials (expected)
    reopen(path, kf)


# ---------------------------------------------------------------- legacy files
def _legacy_save(v):
    """The pre-audit writer: manifest and records after the header with no outer encryption."""
    v._manifest["revision"] += 1
    k_man = C.hkdf(bytes(v._vmk), None, "manifest")
    out = bytearray(v._header.raw + v._header.mac)
    mb = C.aead_encrypt(k_man, _pad(cbor2.dumps(v._manifest)),
                        v._header.vault_id + v._header.mac + b"manifest")
    out += struct.pack("<I", len(mb)) + mb + struct.pack("<I", len(v._records))
    for r in v._records.values():
        raw = r.pack()
        out += struct.pack("<I", len(raw)) + raw
    write(v.path, out)


def test_legacy_file_opens_is_flagged_and_converted(path, kf):
    v, _ = make(path, kf, n_items=4)
    _legacy_save(v)
    r = audit.audit_file(path)
    assert checks(r)["body sealed"] == audit.FAIL and "record count (4)" in r.text()
    v2 = reopen(path, kf)
    assert v2.legacy_body and len(v2.list_items()) == 4
    v2.save()
    assert checks(audit.audit_file(path))["body sealed"] == audit.OK
    assert not reopen(path, kf).legacy_body


def test_audit_warns_about_backup_file(path, kf):
    v, _ = make(path, kf)
    v.save()  # second save leaves .bak
    assert checks(audit.audit_file(path))[".bak file"] == audit.WARN


def test_audit_cli_exit_code(path, kf, capsys):
    from skrynia import cli
    make(path, kf)
    with pytest.raises(SystemExit) as e:  # weak test params -> FAIL -> exit 2
        cli.main(["audit", path, "--find", SECRETS["username"]])
    assert e.value.code == 2
    out = capsys.readouterr().out
    assert "not found" in out and "body sealed" in out


# ---------------------------------------------------------------- fuzzing
FUZZ = settings(max_examples=int(os.environ.get("SKRYNIA_FUZZ_EXAMPLES", "300")), deadline=None,
                suppress_health_check=[HealthCheck.function_scoped_fixture])


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    p = str(tmp_path_factory.mktemp("fz") / "v.skr")
    kf = keyfile.generate()
    make(p, kf)
    return p, kf, read(p)


@pytest.fixture
def small_kdf_caps(monkeypatch):
    # A fuzzed header may ask for up to 4 GiB / t=64 legitimately; keep fuzzing fast.
    monkeypatch.setattr(C, "MAX_M_KIB", 1024)
    monkeypatch.setattr(C, "MAX_T", 2)


def _open_bytes(tmp_path, kf, data):
    p = str(tmp_path / "fz.skr")
    write(p, data)
    return Vault.open(p, PW, kf, allow_weak=True)


@FUZZ
@given(data=st.binary(min_size=0, max_size=600))
def test_fuzz_parse_header_random_bytes(data):
    try:
        parse_header(data)
    except CorruptVault:
        pass


@FUZZ
@given(st.data())
def test_fuzz_header_mutations(sample, small_kdf_caps, tmp_path, data):
    p, kf, good = sample
    hl = header_len(good)
    bad = bytearray(good)
    for _ in range(data.draw(st.integers(1, 8))):
        i = data.draw(st.integers(0, hl - 1))
        bad[i] = data.draw(st.integers(0, 255).filter(lambda b, i=i: b != good[i]))
    with pytest.raises(VaultError):
        _open_bytes(tmp_path, kf, bytes(bad))


@FUZZ
@given(st.data())
def test_fuzz_file_mutations(sample, small_kdf_caps, tmp_path, data):
    p, kf, good = sample
    bad = bytearray(good)
    op = data.draw(st.sampled_from(["flip", "insert", "delete", "overwrite", "splice"]))
    i = data.draw(st.integers(0, len(good) - 1))
    if op == "flip":
        bad[i] ^= data.draw(st.integers(1, 255))
    elif op == "insert":
        bad[i:i] = data.draw(st.binary(min_size=1, max_size=64))
    elif op == "delete":
        del bad[i:i + data.draw(st.integers(1, 64))]
    elif op == "overwrite":
        chunk = data.draw(st.binary(min_size=1, max_size=64))
        bad[i:i + len(chunk)] = chunk
    else:
        j = data.draw(st.integers(0, len(good) - 1))
        bad = bad[:i] + good[j:]
    if bytes(bad) == good:
        return
    with pytest.raises(VaultError):
        _open_bytes(tmp_path, kf, bytes(bad))


@FUZZ
@given(data=st.binary(min_size=0, max_size=4096))
def test_fuzz_audit_never_crashes(sample, data):
    _, _, good = sample
    for blob in (data, good[:300] + data):
        r = audit.audit_bytes(blob)
        assert r.verdict in (audit.OK, audit.WARN, audit.FAIL)
