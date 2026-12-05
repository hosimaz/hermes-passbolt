"""Run the bundled ``passbolt-helper`` binary for the active profile's account.

The helper is a static Go binary built on the official go-passbolt SDK, so it
speaks to Passbolt v4 and v5 (encrypted metadata) servers with nothing else
installed. This module finds the build for this machine, hands it the account
the plugin resolved through Hermes in a minimal child environment (never on the
command line, where every process on the host could read it) and returns its
output, or lets it write straight to the caller's terminal (``hermes passbolt``).
"""
from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from .account import Account

PLUGIN_DIR = Path(__file__).resolve().parent
BIN_DIR = PLUGIN_DIR / "bin"
TIMEOUT_SECONDS = 150
_STDERR_MAX = 600

# Passed through to the helper so proxies and custom trust stores keep working.
_PASSTHROUGH = (
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "TZ",
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
)


class HelperError(RuntimeError):
    """The helper failed; the message is safe to show (it never holds a secret)."""


@dataclass
class Result:
    stdout: str
    stderr: str


def _arch() -> str:
    machine = platform.machine().lower()
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)


def helper_path() -> Optional[Path]:
    """The helper for this OS/arch: PASSBOLT_HELPER, else ``bin/``, else PATH."""
    override = (os.environ.get("PASSBOLT_HELPER") or "").strip()
    if override:
        p = Path(override).expanduser()
        return p if p.is_file() else None
    system = platform.system().lower()
    candidate = BIN_DIR / f"passbolt-helper-{system}-{_arch()}"
    if candidate.is_file():
        _ensure_executable(candidate)
        return candidate
    found = shutil.which("passbolt-helper")
    return Path(found) if found else None


def _ensure_executable(path: Path) -> None:
    try:
        mode = path.stat().st_mode
        if not mode & stat.S_IXUSR:
            path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


def missing_helper_message() -> str:
    return (
        f"No passbolt-helper build for {platform.system()}/{platform.machine()} in {BIN_DIR}. "
        f"Build one with `{PLUGIN_DIR / 'scripts' / 'build.sh'}` (needs Go), "
        f"or point PASSBOLT_HELPER at a binary."
    )


def child_env(acct: Account) -> dict:
    env = {k: os.environ[k] for k in _PASSTHROUGH if k in os.environ}
    env.update(acct.helper_env())
    env["PASSBOLT_RESOLVED"] = "1"
    return env


def _error_text(stderr: str, code: int) -> str:
    """The helper's error first, its warnings after, bounded."""
    lines = [ln for ln in (stderr or "").strip().splitlines() if ln.strip()]
    notes = [ln for ln in lines if ln.startswith("passbolt: ")]
    errors = [ln for ln in lines if not ln.startswith("passbolt: ")]
    text = "\n".join(errors + notes) or f"exit status {code}"
    return text[:_STDERR_MAX]


def run(acct: Account, command: str, args: List[str], stdin: Optional[str] = None) -> Result:
    helper = helper_path()
    if helper is None:
        raise HelperError(missing_helper_message())
    try:
        proc = subprocess.run(
            [str(helper), command, *args],
            input=stdin if stdin is not None else "",
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            env=child_env(acct),
        )
    except subprocess.TimeoutExpired:
        raise HelperError(f"passbolt-helper {command} timed out after {TIMEOUT_SECONDS}s") from None
    except OSError as exc:
        raise HelperError(f"could not run passbolt-helper: {exc}") from None
    if proc.returncode != 0:
        raise HelperError(_error_text(proc.stderr, proc.returncode))
    return Result(proc.stdout or "", proc.stderr or "")


def run_attached(acct: Account, command: str, args: List[str]) -> int:
    """Run the helper on the caller's own stdin/stdout/stderr (``hermes passbolt get`` …).

    A secret the helper prints goes straight to whatever captures the command's
    output (``pw=$(hermes passbolt get …)``); it never passes through Hermes'
    output or logs."""
    helper = helper_path()
    if helper is None:
        raise HelperError(missing_helper_message())
    env = child_env(acct)
    try:
        sys.stdout.flush()
        return subprocess.run([str(helper), command, *args], env=env, timeout=TIMEOUT_SECONDS).returncode
    except subprocess.TimeoutExpired:
        raise HelperError(f"passbolt-helper {command} timed out after {TIMEOUT_SECONDS}s") from None
    except OSError as exc:
        raise HelperError(f"could not run passbolt-helper: {exc}") from None
