"""Registration, the manifest, and the real helper binary (offline)."""
from __future__ import annotations

import json
import platform
from pathlib import Path

import pytest
import yaml

from hermes_passbolt import backend, config, plugin, profile_env, tools

ROOT = Path(__file__).resolve().parent.parent


class Ctx:
    def __init__(self):
        self.tools, self.skills, self.cli = {}, {}, {}

    def register_tool(self, **kw):
        self.tools[kw["name"]] = kw

    def register_skill(self, name, path, description=""):
        self.skills[name] = Path(path)

    def register_cli_command(self, **kw):
        self.cli[kw["name"]] = kw


def test_register():
    ctx = Ctx()
    plugin.register(ctx)
    assert set(ctx.tools) == {"passbolt_list", "passbolt_get", "passbolt_status", "passbolt_create", "passbolt_share"}
    for name, kw in ctx.tools.items():
        assert kw["toolset"] == "passbolt"
        assert kw["schema"]["name"] == name
        assert kw["check_fn"] in (tools.read_tools_available, tools.write_tools_available)
    assert ctx.tools["passbolt_create"]["check_fn"] is tools.write_tools_available
    assert ctx.skills["passbolt"].is_file()
    assert "passbolt" in ctx.cli


def test_register_survives_an_older_hermes():
    class Bare:
        pass

    plugin.register(Bare())  # no register_* methods at all: must not raise


def test_manifest_matches_the_code():
    manifest = yaml.safe_load((ROOT / "plugin.yaml").read_text())
    assert manifest["name"] == "passbolt"
    assert manifest["kind"] == "standalone"
    assert sorted(manifest["provides_tools"]) == sorted(t[0] for t in tools.TOOLS)
    skill = (ROOT / "skills" / "passbolt" / "SKILL.md").read_text()
    assert skill.startswith("---\nname: passbolt\n")


def test_cli_parses():
    import argparse

    parser = argparse.ArgumentParser()
    plugin.register_cli(parser)
    ns = parser.parse_args(["status", "--offline", "--json"])
    assert ns.passbolt_command == "status" and ns.offline and ns.json


HELPER = backend.BIN_DIR / f"passbolt-helper-{platform.system().lower()}-{backend._arch()}"


@pytest.mark.skipif(not HELPER.is_file(), reason="no helper build for this platform")
def test_real_helper_resolves_each_profile(monkeypatch, profiles):
    """The bundled binary, driven through the plugin, sees each profile's account."""
    for name, host in (("alpha", "vault-a.example.com"), ("beta", "vault-b.example.com")):
        monkeypatch.setenv("HERMES_HOME", str(profiles[name]))
        profile_env.invalidate_cache()
        out = backend.run(config.account(), "status", ["--offline", "--json"])
        st = json.loads(out.stdout)
        assert st["url"] == f"https://{host}"
        assert st["pin_file"] == str(profiles[name] / "passbolt" / f"metadata-key-{host}.pin")
        assert st["logged_in"] is False


@pytest.mark.skipif(not HELPER.is_file(), reason="no helper build for this platform")
def test_real_helper_from_a_shell_uses_hermes_home(monkeypatch, profiles, clean_env):
    """As the agent's terminal runs it: only HERMES_HOME set, ambient env ignored."""
    import subprocess

    env = {"HOME": str(clean_env), "PATH": "/usr/bin:/bin", "HERMES_HOME": str(profiles["beta"]),
           "PASSBOLT_URL": "https://ambient.example.com"}
    out = subprocess.run([str(HELPER), "status", "--offline", "--json"], env=env,
                         capture_output=True, text=True, check=True)
    assert json.loads(out.stdout)["url"] == "https://vault-b.example.com"

    gamma = clean_env / ".hermes" / "profiles" / "gamma"
    gamma.mkdir(parents=True)
    env["HERMES_HOME"] = str(gamma)
    bad = subprocess.run([str(HELPER), "status", "--offline"], env=env, capture_output=True, text=True)
    assert bad.returncode == 1
    assert "not configured for this Hermes profile" in bad.stderr


@pytest.mark.skipif(not HELPER.is_file(), reason="no helper build for this platform")
def test_real_helper_refuses_a_password_on_argv(profiles):
    import subprocess

    out = subprocess.run([str(HELPER), "create", "--name", "x", "--password", "oops"],
                         capture_output=True, text=True)
    assert out.returncode == 2


@pytest.mark.skipif(not HELPER.is_file(), reason="no helper build for this platform")
def test_install_cli_links_every_command(tmp_path, monkeypatch):
    monkeypatch.delenv("PASSBOLT_HELPER", raising=False)
    assert plugin.cmd_install_cli(tmp_path / "bin") == 0
    for name in plugin.CLI_NAMES:
        link = tmp_path / "bin" / name
        assert link.is_symlink() and link.resolve() == HELPER.resolve()
    assert plugin.cmd_install_cli(tmp_path / "bin") == 0  # idempotent


def test_save_env_fallback_replaces_in_place(tmp_path, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def no_hermes(name, *a, **kw):
        if name.startswith("hermes_cli"):
            raise ImportError(name)
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_hermes)
    env = tmp_path / ".env"
    env.write_text("A=1\nexport PASSBOLT_URL=https://old.example.com\nB=2\n")
    plugin._save_env(tmp_path, "PASSBOLT_URL", "https://new.example.com")
    plugin._save_env(tmp_path, "PASSBOLT_SHARE_GROUP", "Ops")
    assert env.read_text() == "A=1\nPASSBOLT_URL=https://new.example.com\nB=2\nPASSBOLT_SHARE_GROUP=Ops\n"
    assert (env.stat().st_mode & 0o777) == 0o600


def test_write_private_is_0600(tmp_path):
    p = tmp_path / "passbolt" / "passphrase"
    plugin._write_private(p, "x")
    assert (p.stat().st_mode & 0o777) == 0o600
    assert (p.parent.stat().st_mode & 0o777) == 0o700


def test_dispatch_exits_nonzero_on_failure(monkeypatch, clean_env):
    import argparse

    gamma = clean_env / ".hermes" / "profiles" / "gamma"
    gamma.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(gamma))
    profile_env.invalidate_cache()
    with pytest.raises(SystemExit) as exc:
        plugin.dispatch(argparse.Namespace(passbolt_command="status", offline=True, json=False, retrust=False))
    assert exc.value.code == 1
