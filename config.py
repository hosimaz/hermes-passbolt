"""Which Passbolt account the active Hermes profile uses, and the plugin's settings.

Every Hermes profile has its own Passbolt account, configured in that profile's
``.env``::

    PASSBOLT_URL=https://vault.example.com
    PASSBOLT_PRIVATE_KEY_FILE=passbolt/private.asc   # relative to the profile home
    PASSBOLT_PASSPHRASE_FILE=passbolt/passphrase     # or PASSBOLT_PASSPHRASE=…

The credentials come from ONE source, never a mix:

1. the profile's secret scope, when the runtime installs one (authoritative);
2. the profile's own ``HERMES_HOME/.env``, when it sets ``PASSBOLT_URL``;
3. the process environment, for the **default profile only**.

A named profile without its own ``PASSBOLT_URL`` is "not configured". It never
falls back to the ambient environment, which belongs to whichever profile
started the gateway. The bundled ``passbolt-helper`` applies the same rule when
it runs from the agent's shell.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional

from . import profile_env

URL = "PASSBOLT_URL"

# Values that make up the account. They travel together from one source.
ACCOUNT_KEYS = (
    "PASSBOLT_URL",
    "PASSBOLT_PRIVATE_KEY_FILE",
    "PASSBOLT_GPG_PRIVATE_KEY_FILE",  # older name, still accepted
    "PASSBOLT_PASSPHRASE",
    "PASSBOLT_PASSPHRASE_FILE",
    "PASSBOLT_TOTP_SECRET",
    "PASSBOLT_CA_FILE",
    "PASSBOLT_METADATA_PIN",
    "PASSBOLT_SHARE_GROUP",
    "PASSBOLT_SHARE_TYPE",
)

TOOL_MODES = ("all", "read", "off")
SHARE_TYPES = ("read", "update", "owner")


@dataclass
class Account:
    home: Path
    source: str
    values: Dict[str, str] = field(default_factory=dict)

    @property
    def url(self) -> str:
        return (self.values.get(URL) or "").strip().rstrip("/")

    @property
    def share_group(self) -> str:
        return (self.values.get("PASSBOLT_SHARE_GROUP") or "").strip()

    @property
    def share_type(self) -> str:
        value = (self.values.get("PASSBOLT_SHARE_TYPE") or "owner").strip().lower()
        return value if value in SHARE_TYPES else "owner"


def default_home() -> Path:
    return Path.home() / ".hermes"


def active_home() -> Path:
    return profile_env.hermes_home() or default_home()


def is_default_home(home: Path) -> bool:
    try:
        return home.expanduser().resolve() == default_home().resolve()
    except OSError:  # pragma: no cover - defensive
        return home.expanduser() == default_home()


def account() -> Optional[Account]:
    """The active profile's account, or None when this profile has none."""
    home = active_home()

    # Rung 1: an installed profile scope is the whole answer.
    scoped: Dict[str, str] = {}
    authoritative = False
    for key in ACCOUNT_KEYS:
        value, auth = profile_env.scoped(key)
        authoritative = authoritative or auth
        if value is not None:
            scoped[key] = value
    if authoritative:
        if not (scoped.get(URL) or "").strip():
            return None
        return Account(home, "profile secret scope", scoped)

    # Rung 2: the profile's own .env.
    file_values = profile_env.dotenv()
    if (file_values.get(URL) or "").strip():
        values = {k: file_values[k] for k in ACCOUNT_KEYS if k in file_values}
        return Account(home, str(home / ".env"), values)

    # Rung 3: the process environment, default profile only.
    if is_default_home(home) and (os.environ.get(URL) or "").strip():
        values = {k: os.environ[k] for k in ACCOUNT_KEYS if k in os.environ}
        return Account(home, "process environment", values)
    return None


def not_configured_message(home: Optional[Path] = None) -> str:
    home = home or active_home()
    return (
        f"Passbolt is not configured for this Hermes profile. Set PASSBOLT_URL, "
        f"PASSBOLT_PRIVATE_KEY_FILE and PASSBOLT_PASSPHRASE_FILE (or PASSBOLT_PASSPHRASE) "
        f"in {home / '.env'}, or run `hermes passbolt setup`."
    )


def _setting(name: str, default: str) -> str:
    value = profile_env.resolve(name)
    return (value if value is not None else default).strip()


def tool_mode() -> str:
    """PASSBOLT_TOOLS: all (default) | read | off."""
    value = _setting("PASSBOLT_TOOLS", "all").lower()
    return value if value in TOOL_MODES else "all"


def reveal_secrets() -> bool:
    """PASSBOLT_TOOLS_REVEAL_SECRETS: let passbolt_get return a password (default false)."""
    return _setting("PASSBOLT_TOOLS_REVEAL_SECRETS", "false").lower() in ("1", "true", "yes", "on")
