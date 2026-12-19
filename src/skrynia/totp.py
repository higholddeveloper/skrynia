"""TOTP (RFC 6238) and otpauth:// parsing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse


def _key(secret: str) -> bytes:
    s = secret.replace(" ", "").replace("-", "").upper()
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


def code(secret: str, at: float | None = None, *, digits: int = 6, period: int = 30,
         algo: str = "sha1") -> str:
    counter = int((time.time() if at is None else at) // period)
    mac = hmac.new(_key(secret), struct.pack(">Q", counter), getattr(hashlib, algo)).digest()
    o = mac[-1] & 0x0F
    n = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(n).zfill(digits)


def seconds_left(period: int = 30, at: float | None = None) -> int:
    return period - int((time.time() if at is None else at) % period)


def parse_otpauth(uri: str) -> dict:
    u = urlparse(uri)
    if u.scheme != "otpauth" or u.netloc != "totp":
        raise ValueError("only otpauth://totp/ links are supported")
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    if "secret" not in q:
        raise ValueError("otpauth link has no secret")
    _key(q["secret"])  # validate Base32
    return {"label": unquote(u.path.lstrip("/")), "secret": q["secret"],
            "digits": int(q.get("digits", 6)), "period": int(q.get("period", 30)),
            "algo": q.get("algorithm", "SHA1").lower()}
