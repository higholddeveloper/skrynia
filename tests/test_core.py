import os
import struct

import pytest

from skrynia import crypto as C
from skrynia import generator, keyfile
from skrynia.crypto import KdfParams
from skrynia.vault import CorruptVault, RollbackDetected, Vault, VaultError, WrongCredentials

WEAK = KdfParams(m_kib=64, t=1, p=1)
PW = "correct horse battery staple"


@pytest.fixture
def kf():
    return keyfile.generate()


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "v.skr")


def make(path, kf, **kw):
    return Vault.create(path, PW, kf, params=WEAK, allow_weak=True, **kw)


def reopen(path, kf, pw=PW, **kw):
    return Vault.open(path, pw, kf, allow_weak=True, **kw)


# ---- primitives ----
def test_aead_roundtrip_and_tamper():
    k = os.urandom(32)
    blob = C.aead_encrypt(k, b"secret", b"aad")
    assert C.aead_decrypt(k, blob, b"aad") == b"secret"
    with pytest.raises(C.AuthError):
        C.aead_decrypt(k, blob, b"other")
    bad = bytearray(blob); bad[30] ^= 1
    with pytest.raises(C.AuthError):
        C.aead_decrypt(k, bytes(bad), b"aad")


def test_xchacha_known_answer():
    # draft-irtf-cfrg-xchacha-03, appendix A.3.1
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as enc
    pt = bytes.fromhex("4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657")
    out = enc(pt, aad, nonce, key)
    assert out[-16:].hex() == "c0875924c1c7987947deafd8780acf49"


def test_argon2id_deterministic_and_input_bound():
    # Full RFC 9106 vectors are covered by argon2-cffi's own test suite.
    a = C.argon2id(b"pw", b"s" * 16, WEAK)
    assert a == C.argon2id(b"pw", b"s" * 16, WEAK) and len(a) == 32
    assert a != C.argon2id(b"pw2", b"s" * 16, WEAK)
    assert a != C.argon2id(b"pw", b"t" * 16, WEAK)


def test_kdf_bounds():
    with pytest.raises(ValueError):
        KdfParams(m_kib=1024, t=3, p=4).check()
    with pytest.raises(ValueError):
        KdfParams(m_kib=5 * 1024 * 1024, t=3, p=4).check(allow_weak=True)
    KdfParams().check()


def test_password_nfc_normalization():
    assert C.normalize_password("é") == C.normalize_password("e\u0301")


# ---- keyfile ----
def test_keyfile_checksum(kf):
    keyfile.validate(kf)
    assert len(kf) == 76
    bad = bytearray(kf); bad[20] ^= 1
    with pytest.raises(keyfile.KeyfileError):
        keyfile.validate(bytes(bad))
    with pytest.raises(keyfile.KeyfileError):
        keyfile.validate(b"junk")


# ---- vault ----
def test_create_open_roundtrip(path, kf):
    v, code = make(path, kf)
    iid = v.add_item("login", "GitHub", {"username": "me", "password": "p@ss", "urls": ["https://github.com"]})
    v.save()
    v2 = reopen(path, kf)
    item = v2.get_item(iid)
    assert item["title"] == "GitHub" and item["fields"]["password"] == "p@ss"
    assert len(code.replace("-", "")) == 32


def test_wrong_password_or_keyfile_same_error(path, kf):
    make(path, kf)
    with pytest.raises(WrongCredentials) as e1:
        reopen(path, kf, pw="wrong password here")
    with pytest.raises(WrongCredentials) as e2:
        reopen(path, keyfile.generate())
    assert str(e1.value) == str(e2.value)


def test_no_plaintext_on_disk(path, kf):
    v, _ = make(path, kf)
    v.add_item("login", "UniqueTitleXYZ", {"username": "uniqueUserQ", "password": "uniquePassW0rd!"})
    v.add_item("card", "Visa", {"number": "4111111111111111", "cvv": "123"})
    v.save()
    raw = open(path, "rb").read()
    for needle in (b"UniqueTitleXYZ", b"uniqueUserQ", b"uniquePassW0rd", b"4111111111111111", b"Visa", b"cvv"):
        assert needle not in raw


def test_any_byte_flip_detected(path, kf):
    v, _ = make(path, kf)
    v.add_item("note", "n", {"body": "hello"})
    v.save()
    good = open(path, "rb").read()
    # bytes 25..36 hold the Argon2id parameters; flips there are covered by test_header_downgrade_rejected
    # (a flipped m_kib can legitimately ask for gigabytes, which is slow to try).
    for i in [j for j in range(len(good)) if not 25 <= j < 37]:
        bad = bytearray(good); bad[i] ^= 0x01
        open(path, "wb").write(bad)
        try:
            v2 = reopen(path, kf)
            # opened: damage may only have hit unused record padding bytes; data must still be exact
            for it in v2.list_items():
                assert v2.get_item(bytes.fromhex(it["id"]))["fields"]["body"] == "hello"
            raise AssertionError(f"byte {i} flip went unnoticed")
        except (CorruptVault, WrongCredentials, VaultError, struct.error):
            pass


def test_header_downgrade_rejected(path, kf):
    make(path, kf)
    data = bytearray(open(path, "rb").read())
    struct.pack_into("<I", data, 25, 8)  # lower m_kib in header
    open(path, "wb").write(data)
    with pytest.raises((CorruptVault, WrongCredentials, ValueError)):
        reopen(path, kf)


def test_record_swap_between_items_detected(path, kf):
    v, _ = make(path, kf)
    a = v.add_item("note", "a", {"body": "A"})
    b = v.add_item("note", "b", {"body": "B"})
    v._records[a], v._records[b] = (
        type(v._records[a])(a, v._records[a].collection_id, v._records[b].version,
                            v._records[b].wrapped_ik, v._records[b].blob),
        v._records[b])
    with pytest.raises(CorruptVault):
        v.get_item(a)


def test_rollback_detected(path, kf):
    v, _ = make(path, kf)
    v.add_item("note", "n", {"body": "x"}); v.save()
    seen = v.revision
    with pytest.raises(RollbackDetected):
        reopen(path, kf, min_revision=seen + 1)
    reopen(path, kf, min_revision=seen)


def test_update_history_delete(path, kf):
    v, _ = make(path, kf)
    iid = v.add_item("login", "x", {"username": "u", "password": "old"})
    v.update_item(iid, fields={"password": "new"})
    it = v.get_item(iid)
    assert it["version"] == 2 and it["fields"]["password_history"][0]["value"] == "old"
    v.delete_item(iid); v.save()
    v2 = reopen(path, kf)
    assert v2.list_items() == [] and v2._manifest["tombstones"][0]["id"] == iid


def test_change_credentials_does_not_touch_items(path, kf):
    v, code = make(path, kf)
    iid = v.add_item("login", "x", {"password": "p"})
    v.save()
    before = open(path, "rb").read()
    kf2 = keyfile.generate()
    new_code = v.change_credentials("another long password!", kf2, params=WEAK)
    v.save()
    after = open(path, "rb").read()
    assert new_code != code
    with pytest.raises(WrongCredentials):
        reopen(path, kf)
    with pytest.raises(WrongCredentials):
        Vault.open_recovery(path, code, allow_weak=True)
    v2 = Vault.open(path, "another long password!", kf2, allow_weak=True)
    assert v2.get_item(iid)["fields"]["password"] == "p"
    assert v2._records[iid].blob in after and v2._records[iid].blob in before  # same ciphertext


def test_recovery_code(path, kf):
    v, code = make(path, kf)
    iid = v.add_item("secret", "pins", {"value": "1234"}); v.save()
    r = Vault.open_recovery(path, code.lower().replace("-", " "), allow_weak=True)
    assert r.get_item(iid)["fields"]["value"] == "1234"
    with pytest.raises(WrongCredentials):
        Vault.open_recovery(path, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH", allow_weak=True)


def test_no_recovery_option(path, kf):
    make(path, kf, recovery=False)
    with pytest.raises(VaultError):
        Vault.open_recovery(path, "X", allow_weak=True)


def test_atomic_save_keeps_backup(path, kf):
    v, _ = make(path, kf)
    v.add_item("note", "n", {"body": "1"}); v.save()
    assert os.path.exists(path + ".bak") and not os.path.exists(path + ".tmp")


def test_short_password_rejected(path, kf):
    with pytest.raises(VaultError):
        Vault.create(path, "short", kf, params=WEAK, allow_weak=True)


def test_nonces_unique(path, kf):
    v, _ = make(path, kf)
    ids = [v.add_item("note", "n", {"body": "same"}) for _ in range(50)]
    blobs = {v._records[i].blob[:24] for i in ids}
    assert len(blobs) == 50


def test_ciphertext_hides_length(path, kf):
    v, _ = make(path, kf)
    a = v.add_item("login", "t", {"password": "a"})
    b = v.add_item("login", "t", {"password": "a" * 100})
    assert len(v._records[a].blob) == len(v._records[b].blob)


# ---- generator ----
def test_generator():
    pw = generator.password(24)
    assert len(pw) == 24 and any(c.isdigit() for c in pw) and any(c.isupper() for c in pw)
    assert generator.password(30, symbols=False).isalnum()
    with pytest.raises(ValueError):
        generator.password(4)
