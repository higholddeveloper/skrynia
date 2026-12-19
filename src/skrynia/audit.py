"""Offline audit of a .skr file: what does the file show to someone without the keys?

Needs no password or keyfile. Use it before putting a vault file somewhere public:

    skrynia audit vault.skr --find github.com --find myname@mail.com

Checks:
  * header parses, KDF parameters are within the allowed range;
  * the body is sealed (format "SKB2"), so no record count, ids, versions or sizes are visible;
  * no data after the body;
  * the bytes after the header look random (byte histogram, compressibility, runs);
  * the given strings (sites, logins, names) are not in the file in UTF-8 or UTF-16;
  * no .bak / .tmp next to the file (an old .bak may be in the legacy format);
  * with --compare, two saves of the same vault share no bytes after the header.
"""
from __future__ import annotations

import math
import os
import struct
import zlib
from dataclasses import dataclass, field

from . import crypto as C
from .vault import BODY_MAGIC, FLAG_RECOVERY, CorruptVault, parse_header

OK, WARN, FAIL = "OK", "WARN", "FAIL"


@dataclass
class Report:
    path: str
    checks: list[tuple[str, str, str]] = field(default_factory=list)  # (status, name, detail)

    def add(self, status: str, name: str, detail: str = "") -> None:
        self.checks.append((status, name, detail))

    @property
    def verdict(self) -> str:
        statuses = {s for s, _, _ in self.checks}
        return FAIL if FAIL in statuses else WARN if WARN in statuses else OK

    def text(self) -> str:
        lines = [f"Audit of {self.path}"]
        lines += [f"  [{s:4}] {n}" + (f": {d}" if d else "") for s, n, d in self.checks]
        lines.append(f"Verdict: {self.verdict}")
        return "\n".join(lines)


def randomness(data: bytes) -> dict:
    """Simple statistics; for ciphertext: chi2 near 255 (p-ish 200..320 for KBs), ratio ~1."""
    n = len(data)
    if n == 0:
        return {"chi2": 0.0, "compress_ratio": 1.0, "max_run": 0, "entropy": 0.0}
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    exp = n / 256
    chi2 = sum((c - exp) ** 2 / exp for c in counts)
    entropy = -sum(c / n * math.log2(c / n) for c in counts if c)
    max_run = run = 1
    for a, b in zip(data, data[1:]):
        run = run + 1 if a == b else 1
        max_run = max(max_run, run)
    return {"chi2": chi2, "compress_ratio": len(zlib.compress(data, 9)) / n,
            "max_run": max_run, "entropy": entropy}


def _looks_random(stats: dict, n: int) -> bool:
    # Loose bounds that random data of >= 4 KiB passes with overwhelming probability,
    # while any structured/plain data fails.
    chi2_limit = 255 + 8 * math.sqrt(2 * 255)  # ~ 8 sigma
    return (stats["chi2"] < chi2_limit and stats["compress_ratio"] > 0.99
            and stats["max_run"] < 12)


def _needles(text: str) -> set[bytes]:
    out = set()
    for t in {text, text.lower(), text.upper()}:
        out.add(t.encode("utf-8"))
        out.add(t.encode("utf-16-le"))
    return {n for n in out if len(n) >= 3}


def audit_bytes(data: bytes, path: str = "<bytes>", find: list[str] | None = None,
                compare: bytes | None = None) -> Report:
    r = Report(path)
    try:
        header, pos = parse_header(data)
    except CorruptVault as e:
        r.add(FAIL, "header", str(e))
        return r
    p = header.params
    r.add(OK, "header", f"{pos} bytes: magic, version, flags={header.flags}, vault_id, "
                        f"Argon2id m={p.m_kib} KiB t={p.t} p={p.p}, salt, wrapped VMK"
                        + (", recovery wrap" if header.flags & FLAG_RECOVERY else "") + ", MAC")
    try:
        p.check(allow_weak=False)
        r.add(OK, "KDF parameters", "within allowed range")
    except ValueError as e:
        r.add(FAIL, "KDF parameters", str(e))

    rest = data[pos:]
    if rest[:4] == BODY_MAGIC and len(rest) >= 8:
        (n,) = struct.unpack_from("<I", rest, 4)
        if 8 + n == len(rest):
            r.add(OK, "body sealed", f"one encrypted blob of {n} bytes; record count, ids, "
                                     "versions and sizes are not visible")
        else:
            r.add(FAIL, "body length", f"declared {n}, file has {len(rest) - 8} bytes after it")
        cipher = rest[8 + C.NONCE_LEN:]
    else:
        try:
            (mlen,) = struct.unpack_from("<I", rest, 0)
            (count,) = struct.unpack_from("<I", rest, 4 + mlen)
            detail = f"record count ({count}), item ids, versions and sizes are readable"
        except struct.error:
            detail = "body is not sealed"
        r.add(FAIL, "body sealed", "legacy format: " + detail + ". Open and save it once "
                                   "with the current version to convert it")
        cipher = rest

    stats = randomness(cipher)
    detail = (f"chi2={stats['chi2']:.0f} (random ~255), compress ratio={stats['compress_ratio']:.3f}, "
              f"longest run={stats['max_run']}, entropy={stats['entropy']:.3f} bit/byte")
    if len(cipher) < 1024:
        r.add(WARN, "randomness", "too little data to judge; " + detail)
    elif _looks_random(stats, len(cipher)):
        r.add(OK, "randomness", detail)
    else:
        r.add(FAIL, "randomness", "data after the header does not look like ciphertext; " + detail)

    for text in find or []:
        hits = [nd for nd in _needles(text) if nd in data]
        if hits:
            r.add(FAIL, f"search {text!r}", "found in the file")
        else:
            r.add(OK, f"search {text!r}", "not found")

    if compare is not None:
        try:
            _, pos2 = parse_header(compare)
        except CorruptVault as e:
            r.add(FAIL, "compare", f"second file: {e}")
        else:
            a, b = data[pos:], compare[pos2:]
            same = sum(x == y for x, y in zip(a, b))
            expected = min(len(a), len(b)) / 256
            limit = expected + 8 * math.sqrt(expected) + 16  # 16: magic and length field
            if same <= limit:
                r.add(OK, "two saves differ", f"{same} equal bytes at the same offsets "
                                              f"(chance level ~{expected:.0f})")
            else:
                r.add(FAIL, "two saves differ", f"{same} equal bytes at the same offsets, "
                                                f"chance level ~{expected:.0f}: parts are reused")
    return r


def audit_file(path: str, find: list[str] | None = None, compare: str | None = None) -> Report:
    with open(path, "rb") as f:
        data = f.read()
    other = None
    if compare:
        with open(compare, "rb") as f:
            other = f.read()
    r = audit_bytes(data, path, find, other)
    for ext in (".bak", ".tmp"):
        if os.path.exists(path + ext):
            r.add(WARN, f"{ext} file", f"{path + ext} exists; do not publish it with the vault "
                                       "(it is an older copy and may be in the legacy format)")
    return r
