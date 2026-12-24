"""Registration, the manifest, `hermes passbolt`, and the real helper binary (offline)."""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
from pathlib import Path

import pytest
import yaml
from conftest import FAKE_KEY, FakeHermes, hermes, use

import hermes_passbolt
from hermes_passbolt import account, backend, cli, tools

ROOT = Path(__file__).resolve().parent.parent


class Ctx(FakeHermes):
    def __init__(self, root):
        super().__init__(root)
        self.tools, self.skills, self.cli = {}, {}, {}
        self.middleware = []

    def register_tool(self, **kw):
        self.tools[kw["name"]] = kw

    def register_skill(self, name, path, description=""):
        self.skills[name] = Path(path)

    def register_middleware(self, kind, callback):
        self.middleware.append(kind)

    def register_cli_command(self, **kw):
        self.cli[kw["name"]] = kw


def test_register_and_manifest(tmp_path):
    ctx = Ctx(tmp_path)
    hermes_passbolt.register(ctx)
    assert set(ctx.tools) == {"passbolt_list", "passbolt_get", "passbolt_status", "passbolt_create", "passbolt_update", "passbolt_delete",
                              "passbolt_share"}
    for name, kw in ctx.tools.items():
        assert kw["toolset"] == "passbolt" and kw["schema"]["name"] == name
    assert ctx.tools["passbolt_create"]["check_fn"] is tools.write_tools_available
    assert ctx.tools["passbolt_update"]["check_fn"] is tools.write_tools_available
    assert ctx.tools["passbolt_delete"]["check_fn"] is tools.write_tools_available
    assert ctx.tools["passbolt_get"]["check_fn"] is tools.read_tools_available
    assert ctx.tools["passbolt_status"]["check_fn"] is tools.status_tools_available
    assert ctx.skills["passbolt"].is_file() and "passbolt" in ctx.cli
    assert account._CTX is ctx

    manifest = yaml.safe_load((ROOT / "plugin.yaml").read_text())
    assert ctx.middleware == manifest["provides_middleware"] == ["tool_execution"]
    assert manifest["name"] == "passbolt" and manifest["kind"] == "standalone"
    assert manifest["manifest_version"] == 2 and manifest["requires_hermes"].startswith(">=")
    assert sorted(manifest["provides_tools"]) == sorted(ctx.tools)
    assert manifest["config_schema"] == account.SETTINGS
    assert not any(v.get("required") for v in manifest["config_schema"].values() if v["type"] == "secret")
    assert (ROOT / "skills" / "passbolt" / "SKILL.md").read_text().startswith("---\nname: passbolt\n")


@pytest.mark.parametrize("argv, helper", [
    (["get", "--id", "X", "--field", "totp"], ["--id", "X", "--field", "totp"]),
    (["get", "--name", "Mail relay", "--custom", "API key", "--min-validity", "10"],
     ["--name", "Mail relay", "--custom", "API key", "--min-validity", "10"]),
    (["list", "--search", "git", "--json"], ["--search", "git", "--json"]),
    (["show", "--id", "X", "--retrust"], ["--id", "X", "--retrust"]),
    (["create", "--name", "R", "--username", "u", "--secrets-stdin", "--no-share"],
     ["--name", "R", "--username", "u", "--secrets-stdin", "--no-share"]),
    (["update", "--id", "X", "--generate", "--length", "40", "--note", "rotated", "--json"],
     ["--id", "X", "--note", "rotated", "--generate", "--length", "40", "--json"]),
    (["update", "--name", "R", "--secrets-stdin"], ["--name", "R", "--secrets-stdin"]),
    (["delete", "--id", "X", "--expect-name", "Old relay", "--json"], ["--id", "X", "--expect-name", "Old relay", "--json"]),
    (["share", "--id", "X", "--group", "Ops", "--type", "read"], ["--id", "X", "--group", "Ops", "--type", "read"]),
    (["share", "--id", "X", "--user", "alice@example.com", "--type", "read", "--json"],
     ["--id", "X", "--user", "alice@example.com", "--type", "read", "--json"]),
    (["share", "--id", "X"], ["--id", "X"]),
    (["status", "--offline", "--json"], ["--offline", "--json"]),
])
def test_commands_map_to_the_helper(argv, helper):
    ns = cli.build_parser().parse_args(argv)
    assert ns.passbolt_command == argv[0] and cli.helper_args(ns) == helper


@pytest.mark.parametrize("target", [["--user", "alice@example.com", "--group", "Ops"], ["--user", ""]])
def test_share_refuses_two_targets_or_an_empty_user(target):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["share", "--id", "X", *target])


def test_no_secret_flags_exist():
    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["create", "--name", "x", "--password", "oops"])


HELPER = backend.BIN_DIR / f"passbolt-helper-{platform.system().lower()}-{backend._arch()}"
needs_helper = pytest.mark.skipif(not HELPER.is_file(), reason="no helper build for this platform")


@needs_helper
def test_real_helper_gets_each_profiles_account(profiles):
    for name, host in (("alpha", "vault-a.example.com"), ("beta", "vault-b.example.com")):
        use(name)
        st = json.loads(backend.run(account.require(), "status", ["--offline", "--json"]).stdout)
        assert st["url"] == f"https://{host}" and st["profile"] == name
        assert st["pin_file"] == str(profiles[name] / "plugin-data" / "passbolt" / f"metadata-key-{host}.pin")
        assert st["logged_in"] is False


@needs_helper
def test_hermes_passbolt_runs_the_helper_attached(profiles, capfd):
    use("beta")
    assert cli.run(["status", "--offline", "--json"]) == 0
    assert json.loads(capfd.readouterr().out)["url"] == "https://vault-b.example.com"
    use("gamma")
    assert cli.run(["get", "--id", "x"]) == 5
    assert "not configured for the Hermes profile 'gamma'" in capfd.readouterr().err


@needs_helper
def test_the_helper_alone_refuses_an_ambient_account(clean_env):
    env = {"HOME": str(clean_env), "PATH": "/usr/bin:/bin", "PASSBOLT_URL": "https://ambient.example.com",
           "PASSBOLT_PRIVATE_KEY": FAKE_KEY, "PASSBOLT_PASSPHRASE": "x", "PASSBOLT_METADATA_PIN": "/tmp/p"}
    out = subprocess.run([str(HELPER), "status", "--offline"], env=env, capture_output=True, text=True)
    assert out.returncode == 1 and "hermes [-p <profile>] passbolt" in out.stderr


@needs_helper
def test_real_helper_refuses_a_password_on_argv():
    out = subprocess.run([str(HELPER), "create", "--name", "x", "--password", "oops"],
                         capture_output=True, text=True)
    assert out.returncode == 2


def test_handle_exits_nonzero(clean_env):
    use("gamma")
    with pytest.raises(SystemExit) as exc:
        cli.handle(argparse.Namespace(passbolt_command="list", search=None, json=False, retrust=False))
    assert exc.value.code == 5


def test_setup_saves_settings_and_secrets(clean_env, monkeypatch, tmp_path, capsys):
    key_file = tmp_path / "agent.asc"
    key_file.write_text(FAKE_KEY)
    use("new")
    answers = iter(["https://vault.example.com", str(key_file), "Ops"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "pass phrase #1")
    saved = {}

    def save(name, value):
        saved[name] = value
        hermes().secrets.setdefault("new", {})[name] = value
        return True

    monkeypatch.setattr(cli, "_save_secret", save)
    monkeypatch.setattr(cli, "run", lambda argv: 0)  # the login test needs a server
    assert cli.cmd_setup() == 0
    assert hermes().settings["new"] == {"url": "https://vault.example.com", "share_group": "Ops"}
    assert account.decode_key(saved["PASSBOLT_PRIVATE_KEY"]) == FAKE_KEY and "\n" not in saved["PASSBOLT_PRIVATE_KEY"]
    assert saved["PASSBOLT_PASSPHRASE"] == "pass phrase #1"
    assert "pass phrase" not in capsys.readouterr().out
