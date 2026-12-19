"""Small plain-JSON settings file. Holds no secrets: only file paths and UI flags.

Location: %APPDATA%\\Skrynia\\config.json on Windows, $XDG_CONFIG_HOME/skrynia/config.json
(or ~/.config/skrynia/config.json) elsewhere. SKRYNIA_CONFIG overrides the full path (tests).
"""
from __future__ import annotations

import json
import os
from pathlib import Path


def config_path() -> Path:
    override = os.environ.get("SKRYNIA_CONFIG")
    if override:
        return Path(override)
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
        return base / "Skrynia" / "config.json"
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "skrynia" / "config.json"


def load() -> dict:
    try:
        data = json.loads(config_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save(data: dict) -> None:
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, p)


def remember_paths(remember: bool, vault_path: str = "", keyfile_path: str = "") -> None:
    """Store both paths when remember is on; otherwise drop them and keep only the flag."""
    data = load()
    data["remember_paths"] = bool(remember)
    if remember:
        data["vault_path"], data["keyfile_path"] = vault_path, keyfile_path
    else:
        data.pop("vault_path", None); data.pop("keyfile_path", None)
    save(data)
