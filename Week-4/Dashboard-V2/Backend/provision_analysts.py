#!/usr/bin/env python3
"""DEPI P5 Dashboard-V2 - local analyst account provisioning (Phase 1B).

Creates or resets the three analyst accounts. Passwords are typed interactively
(hidden input) and only a salted hash is stored in Backend/instance/analysts.json,
which is git-ignored. Nothing is printed except status lines; no password is ever
echoed, logged or written in plaintext.

Run from any folder (PowerShell):
    python -B "$RepoRoot\\Week-4\\Dashboard-V2\\Backend\\provision_analysts.py"            # all three
    python -B "...\\provision_analysts.py" --user mohammed_walid                           # one account
    python -B "...\\provision_analysts.py" --list                                          # status only
    python -B "...\\provision_analysts.py" --disable shahinda_jamal                        # block sign-in
    python -B "...\\provision_analysts.py" --enable shahinda_jamal
"""
import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth  # noqa: E402


def list_accounts():
    accounts = auth.load_accounts()
    print(f"Accounts file: {auth.ACCOUNTS_FILE}")
    for username, default_name in auth.ANALYSTS.items():
        a = accounts.get(username)
        if not a:
            print(f"  {username:<16} NOT PROVISIONED")
        else:
            state = "active" if a.get("active") else "DISABLED"
            print(f"  {username:<16} {state:<9} display name: {a.get('display_name')}  "
                  f"(password set {a.get('password_set_utc', '?')})")


def provision(username):
    current = auth.load_accounts().get(username, {})
    default_name = current.get("display_name") or auth.ANALYSTS[username]
    print(f"\n== {username}")
    name = input(f"Display name recorded on decisions [{default_name}]: ").strip() or default_name
    for _attempt in range(3):
        first = getpass.getpass(f"New password for {username} (hidden, min {auth.MIN_PASSWORD_LENGTH} chars): ")
        second = getpass.getpass("Repeat password: ")
        if first != second:
            print("  Passwords do not match. Try again.")
            continue
        problems = auth.validate_new_password(username, first)
        if problems:
            print("  Password rejected: " + "; ".join(problems))
            continue
        auth.set_password(username, first, name)
        print(f"  STATUS: {username} provisioned (hash stored, plaintext not kept).")
        return True
    print(f"  STATUS: {username} NOT changed.")
    return False


def main():
    ap = argparse.ArgumentParser(description="Provision DEPI P5 dashboard analyst accounts.")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--user", choices=sorted(auth.ANALYSTS))
    g.add_argument("--list", action="store_true")
    g.add_argument("--disable", choices=sorted(auth.ANALYSTS))
    g.add_argument("--enable", choices=sorted(auth.ANALYSTS))
    args = ap.parse_args()

    if args.list:
        list_accounts()
        return
    if args.disable or args.enable:
        auth.set_active(args.disable or args.enable, bool(args.enable))
        list_accounts()
        return
    if not sys.stdin.isatty():
        sys.exit("STOP: run this in an interactive terminal so passwords can be typed securely.")
    targets = [args.user] if args.user else list(auth.ANALYSTS)
    ok = all([provision(u) for u in targets])
    auth.get_secret_key()  # make sure the session secret exists too
    print()
    list_accounts()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
