"""Passbolt plugin for Hermes Agent: registration.

Gives each Hermes profile its own Passbolt account: agent tools to list, read,
create, update, delete and share credentials without their secret values entering the
conversation, a skill on handling secrets, and ``hermes passbolt …`` for the
operator and for using a secret in the agent's terminal.

Modules:
  * ``schemas``   — what the model reads about each tool
  * ``tools``     — the tool handlers
  * ``account``   — the active profile's settings and secrets, through Hermes
  * ``backend``   — running the bundled ``passbolt-helper`` binary
  * ``cli``       — ``hermes passbolt …``
  * ``env_scrub`` — keeps the secrets out of the agent's shell
  * ``old_instructions`` — points the agent here when an older skill uses that key
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

try:  # keep the Passbolt secrets out of the agent's shell; never block loading
    from . import env_scrub as _env_scrub  # noqa: F401
except Exception:  # pragma: no cover
    pass

from . import account, cli, old_instructions  # noqa: E402
from .tools import (TOOLS, TOOLSET, read_tools_available, status_tools_available,  # noqa: E402
                    write_tools_available)

logger = logging.getLogger(__name__)

PLUGIN_DIR = Path(__file__).resolve().parent
SKILL_PATH = PLUGIN_DIR / "skills" / "passbolt" / "SKILL.md"


def register(ctx: Any) -> None:
    account.bind(ctx)
    try:
        old_instructions.register(ctx)
    except Exception:  # a missing note must not cost the tools
        logger.warning("passbolt: could not register the note for older skills", exc_info=True)
    for name, schema, handler, write, emoji in TOOLS:
        check = status_tools_available if write is None else (write_tools_available if write else
                                                              read_tools_available)
        try:
            ctx.register_tool(name=name, toolset=TOOLSET, schema=schema, handler=handler, check_fn=check,
                              description=schema.get("description", ""), emoji=emoji)
        except Exception:  # one tool failing must not take the others down
            logger.warning("passbolt: could not register tool %s", name, exc_info=True)
    if SKILL_PATH.exists():
        ctx.register_skill("passbolt", SKILL_PATH,
                           description="How to read and store credentials with Passbolt without leaking them.")
    ctx.register_cli_command(
        name="passbolt", help="This profile's Passbolt account: setup, status, and using a secret in the shell",
        setup_fn=cli.build_parser, handler_fn=cli.handle,
        description="Each Hermes profile has its own Passbolt account. Use `hermes -p <profile> passbolt …` "
                    "for a named profile.")


__all__ = ["register"]
