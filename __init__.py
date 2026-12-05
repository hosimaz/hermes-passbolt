"""Passbolt plugin for Hermes Agent.

Gives an agent its own Passbolt account (one per Hermes profile): agent tools to
list, read, create and share credentials, a skill on handling secrets, shell
commands (``passbolt-get`` …) that keep secret values out of the conversation,
and ``hermes passbolt setup|status|install-cli``.

Modules:
  * ``plugin``      — ``register(ctx)``: tools, skill, CLI command
  * ``tools``       — the agent tools
  * ``config``      — which account the active profile uses; plugin settings
  * ``profile_env`` — reading a setting for the active Hermes profile
  * ``backend``     — running the bundled ``passbolt-helper`` binary
"""
from __future__ import annotations

from .plugin import register  # noqa: F401

__all__ = ["register"]
