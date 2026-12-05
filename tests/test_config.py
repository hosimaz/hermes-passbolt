"""Which account each Hermes profile gets."""
from __future__ import annotations

from conftest import make_profile

from hermes_passbolt import backend, config, profile_env


def use(monkeypatch, home):
    monkeypatch.setenv("HERMES_HOME", str(home))
    profile_env.invalidate_cache()


def test_each_profile_gets_its_own_account(monkeypatch, profiles):
    monkeypatch.setenv("PASSBOLT_URL", "https://ambient.example.com")
    for name, url in (("alpha", "https://vault-a.example.com"), ("beta", "https://vault-b.example.com")):
        use(monkeypatch, profiles[name])
        acct = config.account()
        assert acct is not None and acct.url == url
        assert acct.home == profiles[name]
        assert acct.source.endswith(".env")


def test_named_profile_without_config_never_borrows_the_ambient_account(monkeypatch, clean_env):
    gamma = clean_env / ".hermes" / "profiles" / "gamma"
    gamma.mkdir(parents=True)
    monkeypatch.setenv("PASSBOLT_URL", "https://ambient.example.com")
    monkeypatch.setenv("PASSBOLT_PASSPHRASE", "x")
    use(monkeypatch, gamma)
    assert config.account() is None
    assert "not configured for this Hermes profile" in config.not_configured_message()


def test_default_profile_may_use_the_process_environment(monkeypatch, clean_env):
    monkeypatch.setenv("PASSBOLT_URL", "https://vault.example.com")
    monkeypatch.setenv("PASSBOLT_PASSPHRASE", "x")
    acct = config.account()
    assert acct is not None
    assert acct.source == "process environment"
    assert acct.values["PASSBOLT_PASSPHRASE"] == "x"


def test_default_profile_env_file_beats_the_environment(monkeypatch, clean_env):
    make_profile(clean_env / ".hermes", "https://from-file.example.com")
    monkeypatch.setenv("PASSBOLT_URL", "https://ambient.example.com")
    assert config.account().url == "https://from-file.example.com"


def test_credentials_are_never_mixed_across_sources(monkeypatch, profiles):
    # The ambient passphrase must not fill a gap in alpha's file.
    monkeypatch.setenv("PASSBOLT_PASSPHRASE", "ambient")
    use(monkeypatch, profiles["alpha"])
    assert "PASSBOLT_PASSPHRASE" not in config.account().values


def test_an_installed_profile_scope_is_authoritative(monkeypatch, profiles):
    use(monkeypatch, profiles["alpha"])
    scope = {"PASSBOLT_URL": "https://scoped.example.com"}
    monkeypatch.setattr(profile_env, "scoped", lambda name: (scope.get(name), True))
    assert config.account().url == "https://scoped.example.com"
    scope.clear()
    assert config.account() is None  # scope installed but empty: no fallthrough


def test_share_defaults(monkeypatch, profiles):
    use(monkeypatch, profiles["alpha"])
    acct = config.account()
    assert acct.share_group == "Ops"
    assert acct.share_type == "owner"


def test_tool_mode_and_reveal(monkeypatch, clean_env):
    assert config.tool_mode() == "all"
    assert config.reveal_secrets() is False
    monkeypatch.setenv("PASSBOLT_TOOLS", "READ")
    monkeypatch.setenv("PASSBOLT_TOOLS_REVEAL_SECRETS", "true")
    assert config.tool_mode() == "read"
    assert config.reveal_secrets() is True
    monkeypatch.setenv("PASSBOLT_TOOLS", "bogus")
    assert config.tool_mode() == "all"


def test_child_env_carries_only_the_resolved_account(monkeypatch, profiles):
    monkeypatch.setenv("PASSBOLT_TOTP_SECRET", "ambient-totp")
    monkeypatch.setenv("SOME_API_KEY", "leak")
    use(monkeypatch, profiles["beta"])
    env = backend.child_env(config.account())
    assert env["PASSBOLT_URL"] == "https://vault-b.example.com"
    assert env["PASSBOLT_RESOLVED"] == "1"
    assert env["HERMES_HOME"] == str(profiles["beta"])
    assert "PASSBOLT_TOTP_SECRET" not in env
    assert "SOME_API_KEY" not in env


def test_helper_error_text_puts_the_error_first():
    err = backend._error_text(
        "passbolt: warning: key is readable by other users\npassbolt-get: several resources are named \"x\"\n", 1
    )
    assert err.startswith("passbolt-get: several resources")
    assert "warning" in err
    assert backend._error_text("", 3) == "exit status 3"
