"""Plugin registration: the agent tools, the skill and the ``hermes passbolt`` command.

``register(ctx)`` is what the Hermes plugin loader calls (re-exported by the
package ``__init__``).
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import shutil
import sys
from pathlib import Path

from . import backend, config
from .tools import TOOLS, TOOLSET, read_tools_available, write_tools_available

logger = logging.getLogger(__name__)

PLUGIN_DIR = Path(__file__).resolve().parent
SKILL_PATH = PLUGIN_DIR / "skills" / "passbolt" / "SKILL.md"
CLI_NAMES = ("passbolt-get", "passbolt-show", "passbolt-list", "passbolt-create", "passbolt-share", "passbolt-status")


# --------------------------------------------------------------------------- #
# registration
# --------------------------------------------------------------------------- #
def _register_tools(ctx) -> None:
    register_tool = getattr(ctx, "register_tool", None)
    if not callable(register_tool):
        logger.debug("passbolt: this Hermes build has no plugin tool registration")
        return
    for name, schema, handler, write, emoji in TOOLS:
        try:
            register_tool(
                name=name,
                toolset=TOOLSET,
                schema=schema,
                handler=handler,
                check_fn=write_tools_available if write else read_tools_available,
                description=schema.get("description", ""),
                emoji=emoji,
            )
        except Exception:
            logger.warning("passbolt: could not register tool %s", name, exc_info=True)


def _register_skill(ctx) -> None:
    register_skill = getattr(ctx, "register_skill", None)
    if not callable(register_skill) or not SKILL_PATH.exists():
        return
    try:
        register_skill(
            name="passbolt",
            path=SKILL_PATH,
            description="How to read and store credentials with Passbolt without leaking them.",
        )
    except Exception:
        logger.debug("passbolt: could not register the skill", exc_info=True)


def _register_cli(ctx) -> None:
    register_cli_command = getattr(ctx, "register_cli_command", None)
    if not callable(register_cli_command):
        return
    try:
        register_cli_command(
            name="passbolt",
            help="Set up and check this profile's Passbolt account",
            setup_fn=register_cli,
            handler_fn=dispatch,
            description="Each Hermes profile has its own Passbolt account. "
            "Use `hermes -p <profile> passbolt …` for a named profile.",
        )
    except Exception:
        logger.debug("passbolt: could not register the CLI command", exc_info=True)


def register(ctx) -> None:
    """Plugin entry point."""
    _register_tools(ctx)
    _register_skill(ctx)
    _register_cli(ctx)


# --------------------------------------------------------------------------- #
# `hermes passbolt …`
# --------------------------------------------------------------------------- #
def register_cli(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="passbolt_command")
    st = sub.add_parser("status", help="Show this profile's account and test the login")
    st.add_argument("--offline", action="store_true", help="Check the configuration only")
    st.add_argument("--json", action="store_true")
    st.add_argument("--retrust", action="store_true",
                    help="Accept a CHANGED server metadata key (only after confirming the rotation)")
    sub.add_parser("setup", help="Configure this profile's Passbolt account")
    ic = sub.add_parser("install-cli", help="Put passbolt-get/-show/-list/-create/-share/-status on PATH")
    ic.add_argument("--bin-dir", default=str(Path.home() / ".local" / "bin"))


def dispatch(args: argparse.Namespace) -> int:
    """``hermes passbolt …``. Exits non-zero on failure (Hermes ignores the return value)."""
    cmd = getattr(args, "passbolt_command", None) or "status"
    if cmd == "setup":
        rc = cmd_setup()
    elif cmd == "install-cli":
        rc = cmd_install_cli(Path(getattr(args, "bin_dir", "") or Path.home() / ".local" / "bin"))
    else:
        rc = cmd_status(
            offline=getattr(args, "offline", False),
            as_json=getattr(args, "json", False),
            retrust=getattr(args, "retrust", False),
        )
    if rc:
        sys.exit(rc)
    return rc


def cmd_status(offline: bool = False, as_json: bool = False, retrust: bool = False) -> int:
    acct = config.account()
    if acct is None:
        print(config.not_configured_message(), file=sys.stderr)
        return 1
    cli = ["--json"]
    if offline:
        cli.append("--offline")
    if retrust:
        cli.append("--retrust")
    try:
        out = backend.run(acct, "status", cli)
    except backend.HelperError as exc:
        print(f"passbolt: {exc}", file=sys.stderr)
        return 1
    if out.stderr.strip():
        print(out.stderr.strip(), file=sys.stderr)
    data = json.loads(out.stdout)
    data["source"] = acct.source
    data["tools"] = config.tool_mode()
    data["helper"] = str(backend.helper_path())
    if as_json:
        print(json.dumps(data, indent=2))
    else:
        for key, value in data.items():
            print(f"{key + ':':14} {value}")
    return 0


def _save_env(home: Path, key: str, value: str) -> None:
    """Set KEY=value in the active profile's .env (Hermes' writer when available)."""
    try:
        from hermes_cli.config import save_env_value

        save_env_value(key, value)
        return
    except Exception:
        pass
    path = home / ".env"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    out, done = [], False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(f"{key}=") or stripped.startswith(f"export {key}="):
            if not done:
                out.append(f"{key}={value}")
                done = True
            continue
        out.append(line)
    if not done:
        out.append(f"{key}={value}")
    home.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def _write_private(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
    os.chmod(path, 0o600)


def cmd_setup() -> int:
    home = config.active_home()
    print(f"Passbolt account for the Hermes profile at {home}")
    print("Use a Passbolt user made for this agent, and share with it only what it needs.\n")

    url = input("Passbolt URL (e.g. https://vault.example.com): ").strip().rstrip("/")
    if not url.startswith(("https://", "http://")):
        print("The URL must start with https://", file=sys.stderr)
        return 1
    key_src = Path(input("Path to the account's armored private key (.asc): ").strip()).expanduser()
    try:
        key = key_src.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"Cannot read {key_src}: {exc}", file=sys.stderr)
        return 1
    if "BEGIN PGP PRIVATE KEY BLOCK" not in key:
        print(f"{key_src} is not an armored PGP private key", file=sys.stderr)
        return 1
    passphrase = getpass.getpass("Private key passphrase: ")
    if not passphrase:
        print("A passphrase is required.", file=sys.stderr)
        return 1
    group = input("Default group to share new credentials with (optional): ").strip()

    pb_dir = home / "passbolt"
    _write_private(pb_dir / "private.asc", key)
    _write_private(pb_dir / "passphrase", passphrase)
    _save_env(home, "PASSBOLT_URL", url)
    _save_env(home, "PASSBOLT_PRIVATE_KEY_FILE", "passbolt/private.asc")
    _save_env(home, "PASSBOLT_PASSPHRASE_FILE", "passbolt/passphrase")
    if group:
        _save_env(home, "PASSBOLT_SHARE_GROUP", group)
    print(f"\nSaved. The key and passphrase are in {pb_dir} (mode 0600).")
    print(f"You can now delete the copy at {key_src}.\nTesting the login…\n")
    return cmd_status()


def cmd_install_cli(bin_dir: Path) -> int:
    helper = backend.helper_path()
    if helper is None:
        print(backend.missing_helper_message(), file=sys.stderr)
        return 1
    bin_dir = bin_dir.expanduser()
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name in CLI_NAMES:
        link = bin_dir / name
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(helper)
        print(f"{link} -> {helper}")
    if str(bin_dir) not in os.environ.get("PATH", "").split(os.pathsep):
        print(f"\nNote: {bin_dir} is not on PATH.")
    if shutil.which("passbolt-get") is None:
        print("passbolt-get is not found on PATH yet; open a new shell or add the directory to PATH.")
    print("\nOne install serves every profile: the commands use the account of the profile "
          "($HERMES_HOME) they run under.")
    return 0
