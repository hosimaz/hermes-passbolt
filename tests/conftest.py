"""Test fixtures. No network, no Hermes install needed.

The plugin directory is bound as the package ``hermes_passbolt`` so its relative
imports work whatever the checkout folder is called. This directory has no
``__init__.py`` on purpose, so it can never shadow the plugin package.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PKG = "hermes_passbolt"

FAKE_KEY = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxxxx\n-----END PGP PRIVATE KEY BLOCK-----\n"


def _bind():
    if PKG in sys.modules:
        return sys.modules[PKG]
    spec = importlib.util.spec_from_file_location(
        PKG, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)]
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[PKG] = mod
    spec.loader.exec_module(mod)
    return mod


_bind()


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    """A fake HOME with an empty default profile, and no PASSBOLT_* in the env."""
    for key in list(os.environ):
        if key.startswith("PASSBOLT_") or key == "HERMES_HOME":
            monkeypatch.delenv(key, raising=False)
    home = tmp_path / "home"
    (home / ".hermes").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    from hermes_passbolt import profile_env

    profile_env.invalidate_cache()
    yield home
    profile_env.invalidate_cache()


def make_profile(home: Path, url: str, extra: str = "") -> Path:
    (home / "passbolt").mkdir(parents=True, exist_ok=True)
    (home / "passbolt" / "private.asc").write_text(FAKE_KEY)
    (home / "passbolt" / "passphrase").write_text("secret pass\n")
    (home / ".env").write_text(
        f"PASSBOLT_URL={url}\n"
        "PASSBOLT_PRIVATE_KEY_FILE=passbolt/private.asc\n"
        "PASSBOLT_PASSPHRASE_FILE=passbolt/passphrase\n" + extra
    )
    return home


@pytest.fixture
def profiles(clean_env):
    """Two named profiles with different accounts, plus helpers to switch."""
    root = clean_env / ".hermes" / "profiles"
    a = make_profile(root / "alpha", "https://vault-a.example.com", "PASSBOLT_SHARE_GROUP=Ops\n")
    b = make_profile(root / "beta", "https://vault-b.example.com")
    return {"alpha": a, "beta": b}
