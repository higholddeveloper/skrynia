"""Password and passphrase generator on the OS CSPRNG (secrets)."""
from __future__ import annotations

import secrets
import string

LOWER, UPPER, DIGITS = string.ascii_lowercase, string.ascii_uppercase, string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


def password(length: int = 20, *, lower=True, upper=True, digits=True, symbols=True) -> str:
    if not 8 <= length <= 128:
        raise ValueError("length must be 8..128")
    sets = [s for s, on in ((LOWER, lower), (UPPER, upper), (DIGITS, digits), (SYMBOLS, symbols)) if on]
    if not sets:
        raise ValueError("choose at least one character set")
    alphabet = "".join(sets)
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in s for c in pw) for s in sets):
            return pw


def passphrase(words: list[str], count: int = 6, sep: str = "-") -> str:
    if len(words) < 1024:
        raise ValueError("word list too small (need >= 1024 words)")
    return sep.join(secrets.choice(words) for _ in range(count))
