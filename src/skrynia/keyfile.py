"""Keyfile SKRK v1: magic(4) | version u16 | reserved u16 | key(64) | checksum(4) = 76 bytes."""
from __future__ import annotations

import os
import struct

import blake3

from .crypto import random_bytes

MAGIC = b"SKRK"
VERSION = 1
SIZE = 76


class KeyfileError(Exception):
    pass


def generate() -> bytes:
    body = MAGIC + struct.pack("<HH", VERSION, 0) + random_bytes(64)
    return body + blake3.blake3(body).digest(4)


def validate(data: bytes) -> bytes:
    if len(data) != SIZE or data[:4] != MAGIC:
        raise KeyfileError("not a SKRK keyfile")
    version, _reserved = struct.unpack("<HH", data[4:8])
    if version != VERSION:
        raise KeyfileError(f"unsupported keyfile version {version}")
    if blake3.blake3(data[:-4]).digest(4) != data[-4:]:
        raise KeyfileError("keyfile is damaged (checksum mismatch)")
    return data


def write(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def read(path: str) -> bytes:
    with open(path, "rb") as f:
        return validate(f.read())


def to_hex(data: bytes) -> str:
    h = data.hex().upper()
    return " ".join(h[i:i + 8] for i in range(0, len(h), 8))
