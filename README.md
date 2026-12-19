# skrynia (stages 1-2: core + desktop UI)

Local-first password vault. Format `.skr` v1, see the crypto-scheme document.
Python 3.11+. License: GPL-3.0-or-later (proposed).

    python -m venv venv && venv/bin/pip install -e .[dev]
    venv/bin/pytest
    skrynia keygen my.skrk
    skrynia init vault.skr --keyfile my.skrk
    skrynia add vault.skr --keyfile my.skrk GitHub --username me
    skrynia list vault.skr --keyfile my.skrk

## Run the desktop app (Windows / Linux)

    py -m venv venv            # Windows;  python3 -m venv venv on Linux
    venv\Scripts\pip install -e .[dev]     # Linux: venv/bin/pip install -e .[dev]
    venv\Scripts\skrynia-gui

First start: "Создать новое…", create a keyfile, back up its HEX, set a long master password,
write down the recovery code.

## Settings file
The unlock window has a "Запомнить пути к хранилищу и keyfile" checkbox (off by default).
When ticked, the vault and keyfile paths are written after a successful unlock to
`%APPDATA%\Skrynia\config.json` (Linux: `~/.config/skrynia/config.json`). Unticking it
removes the paths at once. The file never holds the password or keyfile contents.

## Done in stage 2
- PySide6 window: unlock/create dialogs, search, four item types, reveal/copy with
  re-prompt for CVV/PIN, live TOTP, password generator, import (Bitwarden JSON, browser CSV),
  change password/keyfile, auto-lock after 5 min idle, clipboard marked secret and cleared after 30 s
- TOTP (RFC 6238 test vectors pass)
- Not yet: KDBX import, merge on external file change, ru/uk/en switch (UI is Russian only),
  settings screen, packaging into an .exe

## Done in stage 1
- Keyfile SKRK v1 (generate, validate, hex backup)
- Argon2id + HKDF-SHA-512 key derivation, XChaCha20-Poly1305, header MAC
- Key tree: KEK -> VMK -> collection key -> item key
- Encrypted manifest, per-item records, padding, rollback/replace detection
- Recovery code, credential change without re-encrypting items
- Atomic save with .bak, password generator, service CLI

## Before publishing a vault file
The `.skr` file is designed to be safe to keep in a public place (git, cloud, forum) as long as
the keyfile stays private. Check a file before publishing it:

    skrynia audit vault.skr --find github.com --find my.login@mail.com

It needs no password or keyfile and reports what an outsider sees: the header (Argon2id
parameters, salt, wrapped key), whether the body is sealed, whether the bytes look random,
and whether the given strings appear in the file. Exit code 2 means FAIL.

- Publish only `vault.skr`, never the `.skrk` keyfile, `.bak` or `.tmp` files.
- Files saved before the body was sealed (legacy format) show the number of entries;
  open and save them once with the current version. Old copies in git history keep showing it.
- The file size is padded to a power of two (8 KiB, 16 KiB, ...), so it shows only a rough
  number of entries.
- After changing the password/keyfile the vault master key is rotated: someone who knew the old
  credentials cannot read files saved after the change. Copies saved before it stay readable with
  the old credentials.
- Without the keyfile, protection rests on the password and Argon2id; keep the keyfile secret.

Automated checks: `tests/test_file_security.py` (every-byte tamper test, truncation, splicing,
two saves differ, keyfile required, KDF bounds, fuzzing with Hypothesis;
`SKRYNIA_FUZZ_EXAMPLES=5000 pytest -k fuzz` for a longer run).

## Known limitations (be aware)
- Python cannot reliably wipe secrets from memory (immutable str/bytes, GC copies).
  `wipe()` is best effort; requirement SR-03 is only partly met until the core moves
  to a Rust extension or the secrets are handled in a native module.
- No independent audit. Do not treat as audited software.
- Argon2id parameters in a file are read before the header MAC can be checked
  (the MAC key comes from the VMK). They are bounded (m 64 MiB..4 GiB, t 3..64, p 1..64)
  and checked before Argon2id runs, so a forged header can neither weaken nor stall unlocking.
- Rollback protection needs a "last seen revision" stored outside the vault file;
  the API supports `min_revision`, the app does not store it yet.

## Next
Desktop UI, clipboard clearing, auto-lock, TOTP, import (KDBX/Bitwarden JSON), merge on external change.
