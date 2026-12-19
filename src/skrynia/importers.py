"""Importers. Return plain dicts ready for Vault.add_item; nothing is written to disk."""
from __future__ import annotations

import csv
import json
from typing import Iterator


def bitwarden_json(path: str) -> Iterator[dict]:
    """Unencrypted Bitwarden export (.json). Encrypted exports are rejected."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("encrypted"):
        raise ValueError("encrypted Bitwarden export is not supported; export unencrypted JSON")
    for it in data.get("items", []):
        t = it.get("type")
        notes = it.get("notes") or ""
        extra = [{"name": c.get("name", ""), "value": c.get("value", ""), "hidden": c.get("type") == 1}
                 for c in it.get("fields") or []]
        if t == 1:
            lg = it.get("login") or {}
            fields = {"username": lg.get("username") or "", "password": lg.get("password") or "",
                      "urls": [u["uri"] for u in lg.get("uris") or [] if u.get("uri")]}
            if lg.get("totp"):
                fields["totp_secret"] = lg["totp"]
            yield {"type": "login", "title": it.get("name", ""), "fields": fields, "notes": notes,
                   "custom_fields": extra}
        elif t == 3:
            c = it.get("card") or {}
            yield {"type": "card", "title": it.get("name", ""), "notes": notes, "custom_fields": extra,
                   "fields": {"cardholder": c.get("cardholderName") or "", "number": c.get("number") or "",
                              "exp_month": c.get("expMonth") or "", "exp_year": c.get("expYear") or "",
                              "cvv": c.get("code") or "", "brand": c.get("brand") or ""}}
        elif t == 2:
            yield {"type": "note", "title": it.get("name", ""), "fields": {"body": notes}, "notes": "",
                   "custom_fields": extra}
        # identity (4) is not in the MVP data model: skipped on purpose


def browser_csv(path: str) -> Iterator[dict]:
    """Chrome/Edge/Firefox style CSV: name,url,username,password (header names vary)."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            r = {(k or "").strip().lower(): (v or "") for k, v in row.items()}
            url = r.get("url") or r.get("login_uri") or r.get("hostname") or ""
            yield {"type": "login", "title": r.get("name") or r.get("title") or url or "(без названия)",
                   "fields": {"username": r.get("username") or r.get("login_username") or "",
                              "password": r.get("password") or r.get("login_password") or "",
                              "urls": [url] if url else []},
                   "notes": r.get("note") or r.get("notes") or ""}
