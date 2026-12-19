import json

from skrynia import importers, keyfile, totp
from skrynia.crypto import KdfParams
from skrynia.vault import Vault

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32("12345678901234567890")


def test_totp_rfc6238_vectors():
    assert totp.code(SECRET, 59, digits=8) == "94287082"
    assert totp.code(SECRET, 1111111109, digits=8) == "07081804"
    assert totp.code(SECRET, 20000000000, digits=8) == "65353130"


def test_otpauth_parse():
    d = totp.parse_otpauth(f"otpauth://totp/GitHub:me?secret={SECRET}&digits=6&period=30&issuer=GitHub")
    assert d["secret"] == SECRET and d["label"] == "GitHub:me"
    for bad in ("https://x", "otpauth://hotp/x?secret=AAAA", "otpauth://totp/x"):
        try:
            totp.parse_otpauth(bad)
            assert False, bad
        except ValueError:
            pass


def test_bitwarden_import(tmp_path):
    p = tmp_path / "bw.json"
    p.write_text(json.dumps({"encrypted": False, "items": [
        {"type": 1, "name": "Site", "login": {"username": "u", "password": "p", "uris": [{"uri": "https://a.b"}],
                                              "totp": SECRET}},
        {"type": 3, "name": "Card", "card": {"number": "4111111111111111", "code": "123", "brand": "Visa"}},
        {"type": 2, "name": "Note", "notes": "text"},
        {"type": 4, "name": "Identity"}]}))
    items = list(importers.bitwarden_json(str(p)))
    assert [i["type"] for i in items] == ["login", "card", "note"]
    kf = keyfile.generate()
    v, _ = Vault.create(str(tmp_path / "v.skr"), "long enough password", kf,
                        params=KdfParams(64, 1, 1), allow_weak=True)
    assert v.import_items(items) == 3
    assert {i["title"] for i in v.list_items()} == {"Site", "Card", "Note"}


def test_bitwarden_encrypted_rejected(tmp_path):
    p = tmp_path / "e.json"
    p.write_text(json.dumps({"encrypted": True, "data": "x"}))
    try:
        list(importers.bitwarden_json(str(p)))
        assert False
    except ValueError:
        pass


def test_browser_csv(tmp_path):
    p = tmp_path / "c.csv"
    p.write_text("name,url,username,password\nGH,https://github.com,me,pw\n", encoding="utf-8")
    (item,) = importers.browser_csv(str(p))
    assert item["fields"]["urls"] == ["https://github.com"] and item["fields"]["password"] == "pw"
