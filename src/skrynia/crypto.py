"""Cryptographic primitives. The only module that touches crypto libraries.

Parameters follow the crypto-scheme document (step 2):
Argon2id (RFC 9106), HKDF-SHA-512, BLAKE3 derive_key, XChaCha20-Poly1305,
HMAC-SHA-512 truncated to 32 bytes.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import unicodedata
from dataclasses import dataclass

import blake3
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)
from nacl.exceptions import CryptoError

CTX = "skrynia/v1/"
KEY_LEN = 32
NONCE_LEN = 24
TAG_LEN = 16
WRAPPED_LEN = NONCE_LEN + KEY_LEN + TAG_LEN  # 72

# Argon2id: defaults and lower bound from the scheme (m in KiB).
DEFAULT_M_KIB = 256 * 1024
DEFAULT_T = 3
DEFAULT_P = 4
MIN_M_KIB = 64 * 1024
MIN_T = 3
MAX_M_KIB = 4 * 1024 * 1024  # 4 GiB, DoS guard on untrusted headers
MAX_T = 64  # DoS guard: a forged header must not make unlock run for hours
MAX_P = 64  # DoS guard: Argon2 lanes/threads


class AuthError(Exception):
    """AEAD or MAC verification failed."""


@dataclass(frozen=True)
class KdfParams:
    m_kib: int = DEFAULT_M_KIB
    t: int = DEFAULT_T
    p: int = DEFAULT_P

    def check(self, allow_weak: bool = False) -> None:
        if self.m_kib > MAX_M_KIB:
            raise ValueError("Argon2id memory above 4 GiB limit")
        if self.t > MAX_T or self.p > MAX_P:
            raise ValueError("Argon2id time or parallelism above the allowed maximum")
        if not allow_weak and (self.m_kib < MIN_M_KIB or self.t < MIN_T):
            raise ValueError("Argon2id parameters below the allowed minimum")
        if self.p < 1 or self.t < 1 or self.m_kib < 8 * self.p:
            raise ValueError("invalid Argon2id parameters")


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def normalize_password(password: str) -> bytes:
    return unicodedata.normalize("NFC", password).encode("utf-8")


def argon2id(secret: bytes, salt: bytes, params: KdfParams) -> bytes:
    return hash_secret_raw(
        secret=secret, salt=salt, time_cost=params.t,
        memory_cost=params.m_kib, parallelism=params.p,
        hash_len=KEY_LEN, type=Type.ID,
    )


def keyfile_key(keyfile_bytes: bytes) -> bytes:
    return blake3.blake3(keyfile_bytes, derive_key_context=CTX + "keyfile").digest(KEY_LEN)


def hkdf(ikm: bytes, salt: bytes | None, info: str, length: int = KEY_LEN) -> bytes:
    return HKDF(algorithm=hashes.SHA512(), length=length, salt=salt,
                info=(CTX + info).encode()).derive(ikm)


def derive_kek(password: str, keyfile_bytes: bytes, salt: bytes,
               vault_id: bytes, params: KdfParams) -> bytes:
    """KEK = HKDF(K_pw || K_kf, salt=vault_id, info=kek). Argon2id only on the password."""
    k_pw = argon2id(normalize_password(password), salt, params)
    k_kf = keyfile_key(keyfile_bytes)
    return hkdf(k_pw + k_kf, vault_id, "kek")


def derive_kek_recovery(code: str, salt: bytes, params: KdfParams) -> bytes:
    return argon2id(code.replace("-", "").replace(" ", "").upper().encode(), salt, params)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Returns nonce(24) || ciphertext || tag(16). Fresh random nonce every call."""
    nonce = random_bytes(NONCE_LEN)
    return nonce + crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)


def aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise AuthError("blob too short")
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    try:
        return crypto_aead_xchacha20poly1305_ietf_decrypt(ct, aad, nonce, key)
    except CryptoError as e:
        raise AuthError("authentication failed") from e


def wrap_key(kek: bytes, key: bytes, aad: bytes) -> bytes:
    return aead_encrypt(kek, key, aad)


def unwrap_key(kek: bytes, wrapped: bytes, aad: bytes) -> bytes:
    return aead_decrypt(kek, wrapped, aad)


def mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha512).digest()[:32]


def mac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(mac(key, data), tag)


def content_hash(data: bytes) -> bytes:
    return blake3.blake3(data).digest(32)


def wipe(buf: bytearray | None) -> None:
    """Best-effort zeroing. Python cannot guarantee no copies exist (see README)."""
    if buf:
        for i in range(len(buf)):
            buf[i] = 0
