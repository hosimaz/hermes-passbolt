"""Test fixtures. No network, no Hermes install needed.

The plugin directory is bound as the package ``hermes_passbolt`` so its relative
imports work whatever the checkout folder is called. This directory has no
``__init__.py`` on purpose, so it can never shadow the plugin package.

``FakeHermes`` stands in for Hermes: per-profile settings (config.yaml
``plugins.entries.passbolt.settings``), per-profile secrets (``.env``), plugin
data folders, and which profile is being served.
"""
from __future__ import annotations

import base64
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


class FakeHermes:
    def __init__(self, root: Path):
        self.root = root
        self.settings = {}
        self.secrets = {}
        self.active = "default"

    @property
    def profile_name(self):
        return self.active

    def home(self, name):
        return self.root / ".hermes" if name == "default" else self.root / ".hermes" / "profiles" / name

    def get_config(self, key, default=None):
        return self.settings.get(self.active, {}).get(key, default)

    def set_config(self, key, value):
        self.settings.setdefault(self.active, {})[key] = value

    def get_secret(self, name):
        return self.secrets.get(self.active, {}).get(name)

    def data_dir(self):
        path = self.home(self.active) / "plugin-data" / "passbolt"
        path.mkdir(parents=True, exist_ok=True)
        return path


def hermes() -> FakeHermes:
    from hermes_passbolt import account

    return account._CTX


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    """A fresh FakeHermes bound to the plugin; no PASSBOLT_* in the environment."""
    for key in list(os.environ):
        if key.startswith("PASSBOLT_") or key == "HERMES_HOME":
            monkeypatch.delenv(key, raising=False)
    home = tmp_path / "home"
    (home / ".hermes").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    from hermes_passbolt import account

    account.bind(FakeHermes(home))
    monkeypatch.setattr(account, "get_secret", lambda name: account._CTX.get_secret(name))
    monkeypatch.setattr(account, "data_dir", lambda: account._CTX.data_dir())
    yield home
    account.bind(None)


def make_profile(name: str, url: str, key: str = FAKE_KEY, passphrase: str = "secret pass", **settings):
    h = hermes()
    h.settings[name] = {"url": url, **settings}
    secrets = {}
    if key:
        secrets["PASSBOLT_PRIVATE_KEY"] = base64.b64encode(key.encode()).decode()
    if passphrase:
        secrets["PASSBOLT_PASSPHRASE"] = passphrase
    h.secrets[name] = secrets
    return h.home(name)


def use(name: str):
    hermes().active = name


@pytest.fixture
def profiles(clean_env):
    """Two named profiles with different accounts."""
    return {"alpha": make_profile("alpha", "https://vault-a.example.com", share_group="Ops"),
            "beta": make_profile("beta", "https://vault-b.example.com")}
