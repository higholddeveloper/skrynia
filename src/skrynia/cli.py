"""Service CLI for testing the core. The desktop UI will call the same Vault API."""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from . import generator, keyfile
from .crypto import KdfParams
from .vault import HIDDEN_FIELDS, Vault, VaultError


def _pw(args, prompt="Master password: ") -> str:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    return getpass.getpass(prompt)


def _open(args) -> Vault:
    return Vault.open(args.vault, _pw(args), keyfile.read(args.keyfile), allow_weak=args.weak)


def cmd_keygen(args):
    keyfile.write(args.path, keyfile.generate())
    print(f"Keyfile written: {args.path}")
    print("Back it up now. Without it the vault cannot be opened.")
    print("Hex backup:", keyfile.to_hex(keyfile.read(args.path)))


def cmd_init(args):
    pw = _pw(args)
    if not args.password_stdin and getpass.getpass("Repeat: ") != pw:
        sys.exit("Passwords differ")
    params = KdfParams(m_kib=args.m_mib * 1024) if args.m_mib else KdfParams()
    _, code = Vault.create(args.vault, pw, keyfile.read(args.keyfile), params=params,
                           recovery=not args.no_recovery, allow_weak=args.weak)
    print(f"Vault created: {args.vault}")
    if code:
        print("RECOVERY CODE (shown once, store offline):", code)


def cmd_list(args):
    v = _open(args)
    for it in v.list_items(args.query or ""):
        print(f"{it['id'][:8]}  {it['type']:7} {it['title']}  {it['username']}")


def cmd_show(args):
    v = _open(args)
    matches = [i for i in v.list_items() if i["id"].startswith(args.id)]
    if len(matches) != 1:
        sys.exit("item not found or ambiguous")
    item = v.get_item(bytes.fromhex(matches[0]["id"]))
    if not args.reveal:
        for k in HIDDEN_FIELDS.get(item["type"], ()):
            if k in item["fields"]:
                item["fields"][k] = "********"
    print(json.dumps(item, ensure_ascii=False, indent=2, default=lambda b: b.hex()))


def cmd_add(args):
    v = _open(args)
    pw = args.item_password or generator.password(args.length)
    v.add_item("login", args.title, {"username": args.username, "password": pw,
                                     "urls": [args.url] if args.url else []})
    v.save()
    print("Added." + ("" if args.item_password else " Generated a password; use `show --reveal`."))


def cmd_passwd(args):
    v = _open(args)
    new_pw = getpass.getpass("New master password: ")
    new_kf = keyfile.read(args.new_keyfile) if args.new_keyfile else keyfile.read(args.keyfile)
    code = v.change_credentials(new_pw, new_kf)
    v.save()
    print("Credentials changed.")
    if code:
        print("NEW RECOVERY CODE (the old one no longer works):", code)


def cmd_gen(args):
    print(generator.password(args.length))


def cmd_audit(args):
    from . import audit
    r = audit.audit_file(args.vault, find=args.find, compare=args.compare)
    print(r.text())
    if r.verdict == audit.FAIL:
        sys.exit(2)


def main(argv=None):
    p = argparse.ArgumentParser(prog="skrynia")
    p.add_argument("--password-stdin", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--weak", action="store_true", help="allow weak Argon2id (tests only)")
    sub = p.add_subparsers(required=True)
    s = sub.add_parser("keygen"); s.add_argument("path"); s.set_defaults(f=cmd_keygen)
    for name, fn in (("init", cmd_init), ("list", cmd_list), ("show", cmd_show),
                     ("add", cmd_add), ("passwd", cmd_passwd)):
        s = sub.add_parser(name)
        s.add_argument("vault"); s.add_argument("--keyfile", required=True)
        s.set_defaults(f=fn)
        if name == "init":
            s.add_argument("--no-recovery", action="store_true")
            s.add_argument("--m-mib", type=int, default=0)
        if name == "list":
            s.add_argument("query", nargs="?")
        if name == "show":
            s.add_argument("id"); s.add_argument("--reveal", action="store_true")
        if name == "add":
            s.add_argument("title"); s.add_argument("--username", default="")
            s.add_argument("--url", default=""); s.add_argument("--item-password", default="")
            s.add_argument("--length", type=int, default=20)
        if name == "passwd":
            s.add_argument("--new-keyfile")
    s = sub.add_parser("audit", help="check what a .skr file shows without the keys")
    s.add_argument("vault")
    s.add_argument("--find", action="append", default=[], metavar="TEXT",
                   help="text that must not appear in the file (site, login, name); repeatable")
    s.add_argument("--compare", metavar="OTHER.skr", help="another save of the same vault")
    s.set_defaults(f=cmd_audit)
    s = sub.add_parser("gen"); s.add_argument("--length", type=int, default=20); s.set_defaults(f=cmd_gen)
    args = p.parse_args(argv)
    try:
        args.f(args)
    except VaultError as e:
        sys.exit(f"Error: {e}")
    except FileNotFoundError as e:
        sys.exit(f"Error: {e}")
    except keyfile.KeyfileError as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
