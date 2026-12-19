"""Which Passbolt account the active Hermes profile uses, and its settings.

Every Hermes profile has its own Passbolt account, read only through Hermes:

* **Settings** live in the profile's ``config.yaml`` under
  ``plugins.entries.passbolt.settings``. ``plugin.yaml`` declares them as
  ``config_schema``, so the Desktop app shows them as a form. The plugin reads
  them with ``ctx.get_config``, which resolves the profile being served on every
  call, also on a gateway that serves several profiles.
* **The secrets** (the account's private key, its passphrase, and optionally the
  TOTP seed of the account's own login) are ``PASSBOLT_PRIVATE_KEY``,
  ``PASSBOLT_PASSPHRASE`` and ``PASSBOLT_TOTP_SECRET`` in the profile's ``.env``
  (or a secret source such as a vault), read with
  ``agent.secret_scope.get_secret``: on a multiplexed gateway a profile only ever
  sees its own values. The private key is stored base64-encoded on one line
  (``.env`` values are single lines); a secret source may hold it armored.

Set them with ``hermes -p <profile> passbolt setup``.

A profile without its own ``url`` setting is "not configured".
"""
from __future__ import annotations

import base64
import binascii
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

PLUGIN_ID = "passbolt"
KEY_ENV = "PASSBOLT_PRIVATE_KEY"
PASSPHRASE_ENV = "PASSBOLT_PASSPHRASE"
TOTP_ENV = "PASSBOLT_TOTP_SECRET"
SECRET_ENVS = (KEY_ENV, PASSPHRASE_ENV, TOTP_ENV)
TOOL_MODES = ("all", "read", "off")
SHARE_TYPES = ("read", "update", "owner")
_TRUE = ("1", "true", "yes", "on")
_ARMOR = "BEGIN PGP PRIVATE KEY BLOCK"

# Mirrors plugin.yaml's config_schema (a test keeps the two identical).
SETTINGS: Dict[str, Dict[str, Any]] = {
    "url": {"type": "str", "default": "", "label": "Passbolt URL", "required": True,
            "description": "Base URL of the Passbolt server, e.g. https://vault.example.com"},
    "share_group": {"type": "str", "default": "", "label": "Default share group",
                    "description": "Group (name or UUID) that new records are shared with. Empty: not shared."},
    "share_type": {"type": "str", "default": "owner", "choices": list(SHARE_TYPES), "label": "Share permission",
                   "description": "Permission the default group gets on new records."},
    "tools": {"type": "str", "default": "all", "choices": list(TOOL_MODES), "label": "Agent tools",
              "description": "all: read, create, update, delete and share; read: read only; off: no tools."},
    "reveal_secrets": {"type": "bool", "default": False, "label": "Reveal secrets to tools",
                       "description": "Let passbolt_get return secret values (password, TOTP code, PIN, "
                                      "custom-field values) into the conversation. Off: the agent uses them "
                                      "only in the terminal."},
    "ca_file": {"type": "str", "default": "", "label": "CA file",
                "description": "Absolute path to extra CA certificates (PEM) for a server with a private CA."},
    "private_key": {"type": "secret", "env": KEY_ENV, "label": "Private key",
                    "description": "The agent's Passbolt user's armored private key, base64-encoded on one line "
                                   "(`hermes passbolt setup` encodes it)."},
    "passphrase": {"type": "secret", "env": PASSPHRASE_ENV, "label": "Passphrase",
                   "description": "The private key's passphrase."},
    "totp_secret": {"type": "secret", "env": TOTP_ENV, "label": "Login TOTP seed",
                    "description": "Only if the agent's own Passbolt login has TOTP MFA. Records' TOTP codes "
                                   "need no setting."},
}


class ConfigError(Exception):
    """The profile's Passbolt settings are missing or invalid. Safe to show."""


# --------------------------------------------------------------------------- #
# Hermes routes (bound in register(); replaceable in tests)
# --------------------------------------------------------------------------- #
_CTX: Any = None


def bind(ctx: Any) -> None:
    """Remember the plugin context, whose ``get_config`` reads this plugin's settings."""
    global _CTX
    _CTX = ctx


def _get_config(key: str) -> Any:
    getter = getattr(_CTX, "get_config", None)
    if not callable(getter):
        return None
    try:
        return getter(key, default=None)
    except Exception:  # pragma: no cover - defensive
        logger.debug("passbolt: could not read setting %s", key, exc_info=True)
        return None


_OWN_SCOPES: Dict[str, Any] = {}
_OWN_SCOPE_TTL = 60.0  # seconds; a secret source can change without ``.env`` changing


def _routed_scope(secret_scope) -> Optional[Any]:
    """The scope Hermes bound, when it belongs to a profile OTHER than the process's own; else None.

    Hermes builds a routed profile's scope from that profile's files alone, so it is the answer. The
    scope it binds for the process's own (launch) profile on a gateway serving several profiles also
    carries the launch environment, so that profile's files are read directly instead. A Hermes that
    cannot say whose scope it is keeps the scope as the answer.
    """
    scope = secret_scope.current_secret_scope()
    if scope is None:
        return None
    try:
        import hermes_constants
        stamped = secret_scope.current_secret_scope_home()
        if not stamped:
            return None
        if Path(stamped).resolve() == Path(hermes_constants.get_process_hermes_home()).resolve():
            return None
    except Exception:
        pass
    return scope


def _own_scope(secret_scope, home: Path) -> Any:
    """``home``'s own secrets (``.env``, secret sources, managed values), built by Hermes and kept for a
    short time, or until its ``.env`` changes, so a tool call does not rebuild it for every read."""
    import time
    try:
        stat = (home / ".env").stat()
        stamp = (stat.st_mtime_ns, stat.st_size)
    except OSError:
        stamp = (-1, -1)
    now = time.monotonic()
    cached = _OWN_SCOPES.get(str(home))
    if cached is not None and cached[0] == stamp and now - cached[1] < _OWN_SCOPE_TTL:
        return cached[2]
    scope = secret_scope.build_profile_secret_scope(home)
    _OWN_SCOPES[str(home)] = (stamp, now, scope)
    return scope


def get_secret(name: str) -> Optional[str]:
    """The active profile's OWN secret, through Hermes: its ``.env``, secret sources and managed values.

    Never the process environment. Hermes' ``get_secret`` falls back to ``os.environ`` for the profile a
    process serves as its own, so ``hermes -p echo passbolt …`` run from a shell holding someone else's
    ``PASSBOLT_PASSPHRASE`` would act as that account. A profile must never act as another account, so the
    plugin reads the profile's secret mapping itself: the scope Hermes installed for a routed profile, or, with
    none installed (a single-profile process such as ``hermes passbolt`` in a terminal), a fresh build of
    the profile's own scope.

    On a gateway serving several profiles, a call with no scope installed belongs to no profile:
    like Hermes' own ``get_secret`` (which raises there), it gets nothing, unless a profile home is
    explicitly bound to the current context.
    """
    try:
        from agent import secret_scope
    except Exception:  # not running inside Hermes
        return None
    try:
        scope = _routed_scope(secret_scope)
        if scope is None:
            import hermes_constants
            if secret_scope.is_multiplex_active():
                home = hermes_constants.get_hermes_home_override()
                if not home:
                    return None  # no profile to speak for: never the gateway's default profile
            else:
                home = hermes_constants.get_hermes_home()
            scope = _own_scope(secret_scope, Path(home))
        value = scope.get(name)
    except Exception:  # pragma: no cover - defensive: no secret is better than a wrong one
        logger.debug("passbolt: could not read the profile's secrets", exc_info=True)
        return None
    if value is None or str(value) == "":
        return None
    return str(value)  # as stored: a passphrase may begin or end with a space


def profile_name() -> str:
    try:
        return str(getattr(_CTX, "profile_name", "") or "default")
    except Exception:  # pragma: no cover - defensive
        return "default"


def data_dir() -> Optional[Path]:
    """This plugin's data folder in the active profile (survives updates and removal)."""
    try:
        from plugins.plugin_storage import plugin_data_dir
    except Exception:
        return None
    try:
        return Path(plugin_data_dir(PLUGIN_ID))
    except Exception:  # pragma: no cover - defensive
        logger.debug("passbolt: no plugin data dir", exc_info=True)
        return None


def encode_key(armored: str) -> str:
    """The one-line form stored in ``.env``."""
    return base64.b64encode(armored.encode("utf-8")).decode("ascii")


def decode_key(value: str) -> str:
    """An armored key from its stored form (base64 on one line, or armored as is)."""
    if _ARMOR in value:
        return value
    try:
        text = base64.b64decode("".join(value.split()), validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise ConfigError(f"{KEY_ENV} is neither an armored PGP private key nor its base64 form") from None
    if _ARMOR not in text:
        raise ConfigError(f"{KEY_ENV} does not hold an armored PGP private key")
    return text


# --------------------------------------------------------------------------- #
# The account
# --------------------------------------------------------------------------- #
@dataclass
class Account:
    profile: str
    values: Dict[str, Any] = field(default_factory=dict)
    secret: Callable[[str], Optional[str]] = field(default=lambda name: get_secret(name))

    def get(self, key: str) -> str:
        value = self.values.get(key)
        if value is None:
            value = SETTINGS.get(key, {}).get("default", "")
        return str(value).strip()

    def flag(self, key: str) -> bool:
        value = self.values.get(key)
        if value is None:
            return bool(SETTINGS[key]["default"])
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in _TRUE

    @property
    def url(self) -> str:
        return self.get("url").rstrip("/")

    @property
    def share_group(self) -> str:
        return self.get("share_group")

    @property
    def share_type(self) -> str:
        value = self.get("share_type").lower()
        return value if value in SHARE_TYPES else "owner"

    @property
    def tool_mode(self) -> str:
        mode = self.get("tools").lower()
        return mode if mode in TOOL_MODES else "all"

    @property
    def reveal_secrets(self) -> bool:
        return self.flag("reveal_secrets")

    @property
    def ca_file(self) -> str:
        value = self.get("ca_file")
        return os.path.expanduser(value) if value else ""

    @property
    def has_secrets(self) -> bool:
        return bool(self.secret(KEY_ENV)) and bool(self.secret(PASSPHRASE_ENV))

    def pin_path(self) -> Path:
        """Where this profile pins the server's metadata key: one pin per profile AND server."""
        folder = data_dir()
        if folder is None:
            raise ConfigError("this Hermes has no plugin data folder (needs Hermes v0.22.5 or later)")
        host = urlparse(self.url).hostname or "server"
        safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in host)
        return folder / f"metadata-key-{safe}.pin"

    def helper_env(self) -> Dict[str, str]:
        """The account as the helper takes it. Holds secrets: only for the helper's own environment."""
        key = self.secret(KEY_ENV)
        passphrase = self.secret(PASSPHRASE_ENV)
        if not key or not passphrase:
            missing = [n for n, v in ((KEY_ENV, key), (PASSPHRASE_ENV, passphrase)) if not v]
            raise ConfigError(
                f"missing {' and '.join(missing)} for the Hermes profile '{self.profile}': run "
                "`hermes passbolt setup` in that profile (or set them in the plugin's settings in the Desktop app)")
        env = {
            "PASSBOLT_URL": self.url,
            KEY_ENV: decode_key(key),
            PASSPHRASE_ENV: passphrase,
            "PASSBOLT_METADATA_PIN": str(self.pin_path()),
            "PASSBOLT_SHARE_TYPE": self.share_type,
            "PASSBOLT_PROFILE": self.profile,
        }
        totp = self.secret(TOTP_ENV)
        if totp:
            env[TOTP_ENV] = totp.strip()
        if self.share_group:
            env["PASSBOLT_SHARE_GROUP"] = self.share_group
        if self.ca_file:
            env["PASSBOLT_CA_FILE"] = self.ca_file
        return env

    def validate(self) -> None:
        parsed = urlparse(self.url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise ConfigError(f"the Passbolt url setting must be an http(s) URL, got {self.url!r}")
        if self.ca_file and not os.path.isabs(self.ca_file):
            raise ConfigError(f"the Passbolt ca_file setting must be an absolute path, got {self.ca_file!r}")


def resolve() -> Optional[Account]:
    """The active profile's account, or None when this profile has no Passbolt URL."""
    values = {key: _get_config(key) for key, spec in SETTINGS.items() if spec["type"] != "secret"}
    values = {k: v for k, v in values.items() if v is not None}
    if not str(values.get("url") or "").strip():
        return None
    return Account(profile_name(), values)


def require() -> Account:
    acct = resolve()
    if acct is None:
        raise ConfigError(not_configured_message())
    acct.validate()
    return acct


def not_configured_message() -> str:
    return (f"Passbolt is not configured for the Hermes profile '{profile_name()}'. Run `hermes passbolt setup` "
            "in that profile (or set plugins.entries.passbolt.settings.url and the PASSBOLT_PRIVATE_KEY / "
            "PASSBOLT_PASSPHRASE secrets).")
