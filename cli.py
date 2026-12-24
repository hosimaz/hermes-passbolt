"""``hermes passbolt …``: this profile's Passbolt account, from a shell.

For the operator (``setup``, ``status``) and for the agent's terminal, where a
secret is USED without entering the conversation::

    pw=$(hermes passbolt get --id <uuid>)
    code=$(hermes passbolt get --id <uuid> --field totp)

It runs inside Hermes, so the account is the one of the profile it runs under
(``hermes -p <profile> passbolt …``, or the profile whose terminal runs it), read
the same way as the tools read it. The bundled helper does the Passbolt work and
writes straight to this command's stdout, so a value goes only to whatever
captures it. Secrets never go on a command line: ``create`` and ``update`` take
them on stdin.

Exit codes: 0 ok · 1 error · 2 usage · 5 not configured.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import account, backend

EXIT_ERROR, EXIT_USAGE, EXIT_CONFIG = 1, 2, 5
_FIELDS = ("password", "totp", "pin", "username", "uri", "description", "note", "name")


def _not_empty(value: str) -> str:
    """An empty --user (an unset shell variable) must not fall back to the default group."""
    if not value.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return value


def _ref(s: argparse.ArgumentParser) -> None:
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--id", help="resource UUID")
    g.add_argument("--name", help="exact resource name")


def build_parser(p: Optional[argparse.ArgumentParser] = None) -> argparse.ArgumentParser:
    """The ``hermes passbolt`` command tree (on ``p``, or a standalone parser for tests)."""
    p = p or argparse.ArgumentParser(prog="hermes passbolt")
    p.description = "Passbolt for this Hermes profile. Use `hermes -p <profile> passbolt …` for another profile."
    p.epilog = "Exit codes: 0 ok, 1 error, 2 usage, 5 not configured."
    sub = p.add_subparsers(dest="passbolt_command")

    sub.add_parser("setup", help="configure this profile's Passbolt account (URL, key, passphrase, share group)")
    s = sub.add_parser("status", help="which account this profile uses; tests the login")
    s.add_argument("--offline", action="store_true", help="check the configuration only")
    s.add_argument("--json", action="store_true")
    s.add_argument("--retrust", action="store_true",
                   help="accept a CHANGED server metadata key (only after confirming the rotation)")

    s = sub.add_parser("list", help="records shared with this account (metadata only)")
    s.add_argument("--search", help="only names, usernames or URIs containing this")
    s.add_argument("--json", action="store_true")
    s.add_argument("--retrust", action="store_true", help=argparse.SUPPRESS)

    s = sub.add_parser("show", help="a record without its secrets")
    _ref(s)
    s.add_argument("--retrust", action="store_true", help=argparse.SUPPRESS)

    s = sub.add_parser("get", help="ONE value, printed alone: capture it, e.g. pw=$(hermes passbolt get --id …)")
    _ref(s)
    g = s.add_mutually_exclusive_group()
    g.add_argument("--field", choices=_FIELDS, help="default: password")
    g.add_argument("--custom", metavar="FIELD-NAME", help="a custom field's value")
    s.add_argument("--min-validity", type=int, metavar="SECONDS",
                   help="TOTP: wait for a fresh code if this one expires sooner (default 5)")
    s.add_argument("--retrust", action="store_true", help=argparse.SUPPRESS)

    s = sub.add_parser("create", help="store a record; secrets come on stdin, never as arguments")
    s.add_argument("--name", required=True)
    for opt in ("--username", "--uri", "--description", "--note"):
        s.add_argument(opt)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--password-stdin", action="store_true", help="the password on stdin")
    g.add_argument("--secrets-stdin", action="store_true",
                   help='JSON on stdin: {"password": …, "totp": …, "custom_fields": {name: value}}')
    g.add_argument("--generate", action="store_true", help="generate the password")
    g.add_argument("--no-password", action="store_true", help="no password (e.g. a TOTP-only record)")
    s.add_argument("--length", type=int)
    g = s.add_mutually_exclusive_group()
    g.add_argument("--share-group")
    g.add_argument("--no-share", action="store_true")
    s.add_argument("--share-type", choices=account.SHARE_TYPES)
    s.add_argument("--json", action="store_true")
    s.add_argument("--retrust", action="store_true", help=argparse.SUPPRESS)

    s = sub.add_parser("update", help="replace a record's password, TOTP, note or custom-field values; "
                                      "new secrets come on stdin")
    _ref(s)
    g = s.add_mutually_exclusive_group()
    g.add_argument("--password-stdin", action="store_true", help="the new password on stdin")
    g.add_argument("--secrets-stdin", action="store_true",
                   help='JSON on stdin: {"password": …, "totp": …, "note": …, "custom_fields": {name: value}}')
    s.add_argument("--generate", action="store_true", help="generate a new password")
    s.add_argument("--length", type=int)
    s.add_argument("--note", help="the new note")
    s.add_argument("--json", action="store_true")
    s.add_argument("--retrust", action="store_true", help=argparse.SUPPRESS)

    s = sub.add_parser("delete", help="delete a record (by id, only if --expect-name matches; cannot be undone)")
    s.add_argument("--id", required=True)
    s.add_argument("--expect-name", required=True, metavar="NAME", help="the record's exact current name")
    s.add_argument("--json", action="store_true")
    s.add_argument("--retrust", action="store_true", help=argparse.SUPPRESS)

    s = sub.add_parser("share", help="share a record with one user or a group (owners only)")
    s.add_argument("--id", required=True)
    g = s.add_mutually_exclusive_group()
    g.add_argument("--user", type=_not_empty, metavar="EMAIL-OR-UUID", help="the one user to share with")
    g.add_argument("--group", metavar="NAME-OR-UUID", help="default: the share_group setting")
    s.add_argument("--type", choices=account.SHARE_TYPES, help="default: read for a user, owner for a group")
    s.add_argument("--json", action="store_true")
    s.add_argument("--retrust", action="store_true", help=argparse.SUPPRESS)
    return p


def helper_args(a: argparse.Namespace) -> List[str]:
    """The helper's own argv for a parsed ``hermes passbolt`` command."""
    out: List[str] = []

    def opt(flag: str, value) -> None:
        if value not in (None, False, ""):
            out.extend([flag] if value is True else [flag, str(value)])

    for flag, attr in (("--id", "id"), ("--name", "name"), ("--search", "search"), ("--field", "field"),
                       ("--custom", "custom"), ("--min-validity", "min_validity"), ("--username", "username"),
                       ("--uri", "uri"), ("--description", "description"), ("--note", "note"),
                       ("--password-stdin", "password_stdin"), ("--secrets-stdin", "secrets_stdin"),
                       ("--generate", "generate"), ("--no-password", "no_password"), ("--length", "length"),
                       ("--share-group", "share_group"), ("--no-share", "no_share"),
                       ("--share-type", "share_type"), ("--user", "user"), ("--group", "group"),
                       ("--expect-name", "expect_name"), ("--type", "type"),
                       ("--offline", "offline"), ("--json", "json"), ("--retrust", "retrust")):
        opt(flag, getattr(a, attr, None))
    return out


def run_args(a: argparse.Namespace) -> int:
    cmd = getattr(a, "passbolt_command", None) or "status"
    if cmd == "setup":
        return cmd_setup()
    try:
        acct = account.require()
        if cmd == "status" and not getattr(a, "json", False):
            return _status(acct, a)
        return backend.run_attached(acct, cmd, helper_args(a))
    except account.ConfigError as exc:
        print(f"hermes passbolt: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except backend.HelperError as exc:
        print(f"hermes passbolt: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _status(acct: account.Account, a: argparse.Namespace) -> int:
    out = backend.run(acct, "status", helper_args(a) + ["--json"])
    if out.stderr.strip():
        print(out.stderr.strip(), file=sys.stderr)
    data = json.loads(out.stdout)
    data["tools"] = acct.tool_mode
    data["reveal_secrets_in_tools"] = acct.reveal_secrets
    data["helper"] = str(backend.helper_path())
    for key, value in data.items():
        print(f"{key + ':':24} {value}")
    return 0


def run(argv: Optional[List[str]] = None) -> int:
    """Parse and run (tests)."""
    return run_args(build_parser().parse_args(argv))


def handle(args: argparse.Namespace) -> None:
    """``hermes passbolt`` entry point. Hermes ignores a command's return value, so exit with it."""
    rc = run_args(args)
    if rc:
        sys.exit(rc)


# --------------------------------------------------------------------------- #
# setup
# --------------------------------------------------------------------------- #
def _save_secret(name: str, value: str) -> bool:
    """Store a secret in the active profile's .env with Hermes' own writer."""
    try:
        from hermes_cli.config import save_env_value
    except Exception:
        return False
    try:
        save_env_value(name, value)
        return True
    except Exception as exc:
        print(f"could not save {name}: {exc}", file=sys.stderr)
        return False


def cmd_setup() -> int:
    ctx = account._CTX
    if ctx is None or not callable(getattr(ctx, "set_config", None)):
        print("hermes passbolt setup must run inside Hermes (`hermes [-p <profile>] passbolt setup`).",
              file=sys.stderr)
        return EXIT_CONFIG
    print(f"Passbolt account for the Hermes profile '{account.profile_name()}'")
    print("Use a Passbolt user made for this agent, and share with it only what it needs.\n")
    url = input("Passbolt URL (e.g. https://vault.example.com): ").strip().rstrip("/")
    if not url.startswith(("https://", "http://")):
        print("The URL must start with https://", file=sys.stderr)
        return EXIT_USAGE
    key_path = input("Path to the account's armored private key (.asc; empty keeps the current one): ").strip()
    key = ""
    if key_path:
        src = Path(key_path).expanduser()
        try:
            key = src.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Cannot read {src}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if "BEGIN PGP PRIVATE KEY BLOCK" not in key:
            print(f"{src} is not an armored PGP private key", file=sys.stderr)
            return EXIT_USAGE
    passphrase = getpass.getpass("Private key passphrase (input hidden; empty keeps the current one): ")
    group = input("Default group to share new records with (optional): ").strip()

    ctx.set_config("url", url)
    ctx.set_config("share_group", group)
    for name, value in ((account.KEY_ENV, account.encode_key(key) if key else ""),
                        (account.PASSPHRASE_ENV, passphrase)):
        if value and not _save_secret(name, value):
            print(f"\nSet {name} in this profile's .env yourself (or in the Desktop app's plugin settings); "
                  "it was not saved.", file=sys.stderr)
            return EXIT_CONFIG
    missing = [n for n in (account.KEY_ENV, account.PASSPHRASE_ENV) if not account.get_secret(n)]
    if missing:
        print(f"Still missing: {', '.join(missing)}.", file=sys.stderr)
        return EXIT_CONFIG
    print("\nSaved: settings in plugins.entries.passbolt.settings, the key and passphrase as "
          f"{account.KEY_ENV} / {account.PASSPHRASE_ENV} in this profile's .env.")
    if key_path:
        print(f"You can now delete the copy at {key_path}.")
    print("Testing the login...\n")
    return run(["status"])
