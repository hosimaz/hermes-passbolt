"""The agent tools, with the helper replaced by a recorder."""
from __future__ import annotations

import json

import pytest

from hermes_passbolt import backend, profile_env, tools

ID = "0c7f5b8e-1d2a-4f3b-9a8c-123456789abc"


class Recorder:
    def __init__(self):
        self.calls = []
        self.replies = {}

    def __call__(self, acct, command, args, stdin=None):
        self.calls.append({"acct": acct, "command": command, "args": list(args), "stdin": stdin})
        reply = self.replies.get(command, ("", ""))
        if isinstance(reply, Exception):
            raise reply
        return backend.Result(*reply)


@pytest.fixture
def helper(monkeypatch, profiles):
    monkeypatch.setenv("HERMES_HOME", str(profiles["alpha"]))
    profile_env.invalidate_cache()
    rec = Recorder()
    monkeypatch.setattr(backend, "run", rec)
    return rec


def call(fn, **args):
    return json.loads(fn(args))


def test_list(helper):
    rows = [{"id": ID, "name": "GitHub deploy", "username": "ci", "uri": ""}]
    helper.replies["list"] = (json.dumps(rows), "")
    out = call(tools.passbolt_list, search="git")
    assert out["resources"] == rows and out["count"] == 1 and "note" in out
    assert helper.calls[0]["args"] == ["--json", "--search", "git"]


def test_get_metadata_field(helper):
    helper.replies["get"] = ("ci-bot\n", "")
    out = call(tools.passbolt_get, id=ID, field="username")
    assert out == {"field": "username", "value": "ci-bot", "id": ID, "note": tools._UNTRUSTED_NOTE}
    assert helper.calls[0]["args"] == ["--id", ID, "--field", "username"]


def test_get_password_is_refused_by_default(helper):
    out = call(tools.passbolt_get, name="GitHub deploy", field="password")
    assert "pw=$(passbolt-get --name 'GitHub deploy')" in out["error"]
    assert helper.calls == []  # the secret was never even fetched


def test_get_password_when_operator_allows_it(helper, monkeypatch):
    monkeypatch.setenv("PASSBOLT_TOOLS_REVEAL_SECRETS", "true")
    helper.replies["get"] = ("s3cret  \n", "")
    out = call(tools.passbolt_get, id=ID, field="password")
    assert out["value"] == "s3cret  "


@pytest.mark.parametrize(
    "args",
    [{}, {"id": ID, "name": "x"}, {"id": "not-a-uuid"}, {"id": ID, "field": "secret_note"}],
)
def test_get_rejects_bad_arguments(helper, args):
    assert "error" in call(tools.passbolt_get, **args)
    assert helper.calls == []


def test_create_generates_by_default_and_shares_with_the_default_group(helper):
    helper.replies["create"] = (json.dumps({"id": ID, "name": "SMTP"}), "")
    out = call(tools.passbolt_create, name="SMTP", username="relay")
    args = helper.calls[0]["args"]
    assert "--generate" in args and "--password-stdin" not in args
    assert args[args.index("--share-group") + 1] == "Ops"
    assert args[args.index("--share-type") + 1] == "owner"
    assert helper.calls[0]["stdin"] is None
    assert out["id"] == ID and "not shown" in out["password"]


def test_create_with_a_known_password_sends_it_on_stdin_only(helper):
    helper.replies["create"] = (json.dumps({"id": ID}), "")
    call(tools.passbolt_create, name="SMTP", password="p@ss word")
    c = helper.calls[0]
    assert c["stdin"] == "p@ss word"
    assert "p@ss word" not in " ".join(c["args"])
    assert "--password-stdin" in c["args"]


def test_create_validates(helper):
    assert "error" in call(tools.passbolt_create)
    assert "error" in call(tools.passbolt_create, name="x", password="p", generate=True)
    assert "error" in call(tools.passbolt_create, name="x", share_type="admin")
    assert helper.calls == []


def test_share_uses_defaults(helper):
    helper.replies["share"] = (json.dumps({"id": ID, "group": "Ops", "type": "owner"}), "")
    out = call(tools.passbolt_share, id=ID)
    assert helper.calls[0]["args"] == ["--id", ID, "--group", "Ops", "--type", "owner", "--json"]
    assert out["shared"] is True


def test_helper_errors_come_back_as_tool_errors(helper):
    helper.replies["list"] = backend.HelperError("REFUSING: the server's metadata key CHANGED.")
    assert "CHANGED" in call(tools.passbolt_list)["error"]


def test_unconfigured_profile(monkeypatch, clean_env):
    gamma = clean_env / ".hermes" / "profiles" / "gamma"
    gamma.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(gamma))
    profile_env.invalidate_cache()
    assert "not configured" in call(tools.passbolt_list)["error"]
    assert tools.read_tools_available() is False


def test_tool_modes(helper, monkeypatch):
    assert tools.read_tools_available() and tools.write_tools_available()
    monkeypatch.setenv("PASSBOLT_TOOLS", "read")
    assert tools.read_tools_available() and not tools.write_tools_available()
    monkeypatch.setenv("PASSBOLT_TOOLS", "off")
    assert not tools.read_tools_available() and not tools.write_tools_available()
