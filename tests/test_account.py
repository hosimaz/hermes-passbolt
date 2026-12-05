"""Which account each Hermes profile gets, and what the helper is handed."""
from __future__ import annotations

import base64

import pytest
from conftest import FAKE_KEY, hermes, make_profile, use

from hermes_passbolt import account, backend


def test_each_profile_gets_its_own_account(monkeypatch, profiles):
    monkeypatch.setenv("PASSBOLT_URL", "https://ambient.example.com")  # never read
    for name, url in (("alpha", "https://vault-a.example.com"), ("beta", "https://vault-b.example.com")):
        use(name)
        acct = account.require()
        assert acct.url == url and acct.profile == name
        env = acct.helper_env()
        assert env["PASSBOLT_URL"] == url and env["PASSBOLT_PROFILE"] == name
        assert env["PASSBOLT_PRIVATE_KEY"] == FAKE_KEY and env["PASSBOLT_PASSPHRASE"] == "secret pass"
        host = url.split("//")[1]
        assert env["PASSBOLT_METADATA_PIN"] == str(profiles[name] / "plugin-data" / "passbolt"
                                                   / f"metadata-key-{host}.pin")


def test_unconfigured_profile(clean_env):
    use("gamma")
    assert account.resolve() is None
    with pytest.raises(account.ConfigError, match="not configured for the Hermes profile 'gamma'"):
        account.require()


def test_missing_secrets_are_named(clean_env):
    make_profile("half", "https://vault.example.com", key="", passphrase="")
    use("half")
    acct = account.require()
    assert not acct.has_secrets
    with pytest.raises(account.ConfigError, match="PASSBOLT_PRIVATE_KEY and PASSBOLT_PASSPHRASE.*'half'"):
        acct.helper_env()


def test_outside_hermes_there_is_no_secret(monkeypatch):
    monkeypatch.undo()
    monkeypatch.setenv("PASSBOLT_PASSPHRASE", "ambient")
    assert account.get_secret("PASSBOLT_PASSPHRASE") is None


def test_key_forms():
    assert account.decode_key(account.encode_key(FAKE_KEY)) == FAKE_KEY
    assert account.decode_key(FAKE_KEY) == FAKE_KEY  # a secret source may hold it armored
    with pytest.raises(account.ConfigError):
        account.decode_key("not base64 !!")
    with pytest.raises(account.ConfigError):
        account.decode_key(base64.b64encode(b"just text").decode())


def test_optional_settings_reach_the_helper(clean_env):
    make_profile("a", "https://vault.example.com/", share_group="Ops", share_type="READ", ca_file="/etc/ca.pem")
    hermes().secrets["a"]["PASSBOLT_TOTP_SECRET"] = " JBSWY3DPEHPK3PXP "
    use("a")
    env = account.require().helper_env()
    assert env["PASSBOLT_URL"] == "https://vault.example.com" and env["PASSBOLT_SHARE_GROUP"] == "Ops"
    assert env["PASSBOLT_SHARE_TYPE"] == "read" and env["PASSBOLT_CA_FILE"] == "/etc/ca.pem"
    assert env["PASSBOLT_TOTP_SECRET"] == "JBSWY3DPEHPK3PXP"


@pytest.mark.parametrize("settings", [{"url": "ftp://x"}, {"url": "https://x.example.com", "ca_file": "ca.pem"}])
def test_bad_settings(clean_env, settings):
    hermes().settings["a"] = settings
    use("a")
    with pytest.raises(account.ConfigError):
        account.require()


def test_settings_types(clean_env):
    make_profile("a", "https://vault.example.com", reveal_secrets="true", tools="READ")
    use("a")
    acct = account.require()
    assert acct.reveal_secrets and acct.tool_mode == "read"
    hermes().settings["a"].update(reveal_secrets=False, tools="bogus", share_type="admin")
    acct = account.require()
    assert not acct.reveal_secrets and acct.tool_mode == "all" and acct.share_type == "owner"


def test_child_env_is_minimal(monkeypatch, profiles):
    use("alpha")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-other")
    env = backend.child_env(account.require())
    assert env["PASSBOLT_RESOLVED"] == "1" and "OPENAI_API_KEY" not in env and "HERMES_HOME" not in env


def test_env_scrub_can_be_switched_off(monkeypatch):
    import sys
    mod = next(sys.modules[m] for m in list(sys.modules) if m.startswith("hermes_") and m.endswith(".env_scrub"))
    fake = type(sys)("tools.environments.local_env_policy")
    fake._ALWAYS_STRIP_KEYS = frozenset({"GH_TOKEN"})
    monkeypatch.setitem(sys.modules, "tools", type(sys)("tools"))
    monkeypatch.setitem(sys.modules, "tools.environments.local_env_policy", fake)
    monkeypatch.setenv(mod.SWITCH_ENV, "off")
    assert mod.install() is False and mod.covered() is False and mod.SWITCH_ENV in mod.reason()
    assert fake._ALWAYS_STRIP_KEYS == frozenset({"GH_TOKEN"})          # nothing touched
    monkeypatch.delenv(mod.SWITCH_ENV)
    assert mod.install() is True and mod.SECRET_ENV_KEYS <= fake._ALWAYS_STRIP_KEYS
