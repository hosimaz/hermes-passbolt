"""The agent tools, with the helper replaced by a recorder."""
from __future__ import annotations

import json

import pytest

from conftest import hermes, use

from hermes_passbolt import backend, tools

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
    use("alpha")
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


VIEW = {"id": ID, "name": "Mail", "username": "bot", "uris": [], "description": "d", "note": "n",
        "type": "v5-default-with-totp", "secrets": {"password": True, "totp": True, "pin": False},
        "custom_fields": [{"id": "c1", "name": "API key", "type": "text"}]}


def test_get_returns_the_safe_view(helper):
    helper.replies["show"] = (json.dumps(VIEW), "")
    out = call(tools.passbolt_get, id=ID)
    assert helper.calls[0]["command"] == "show" and helper.calls[0]["args"] == ["--id", ID]
    assert out["custom_fields"][0]["name"] == "API key" and out["note"] == "n"
    assert f"hermes passbolt get --id {ID} --field totp" in out["note_for_you"]


@pytest.mark.parametrize(
    "args, command",
    [
        ({"secret": "password"}, "pw=$(hermes passbolt get --name 'GitHub deploy')"),
        ({"secret": "totp"}, "code=$(hermes passbolt get --name 'GitHub deploy' --field totp)"),
        ({"secret": "pin"}, "pin=$(hermes passbolt get --name 'GitHub deploy' --field pin)"),
        ({"custom_field": "API key"}, "value=$(hermes passbolt get --name 'GitHub deploy' --custom 'API key')"),
    ],
)
def test_secret_values_are_refused_by_default(helper, args, command):
    out = call(tools.passbolt_get, name="GitHub deploy", **args)
    assert command in out["error"]
    assert helper.calls == []  # nothing was even fetched


def test_secret_values_when_the_operator_allows_them(helper):
    hermes().settings["alpha"]["reveal_secrets"] = True
    helper.replies["get"] = ("s3cret  \n", "")
    assert call(tools.passbolt_get, id=ID, secret="password")["value"] == "s3cret  "
    assert helper.calls[-1]["args"] == ["--id", ID, "--field", "password"]
    call(tools.passbolt_get, id=ID, custom_field="API key")
    assert helper.calls[-1]["args"] == ["--id", ID, "--custom", "API key"]


@pytest.mark.parametrize(
    "args",
    [{}, {"id": ID, "name": "x"}, {"id": "not-a-uuid"}, {"id": ID, "secret": "username"},
     {"id": ID, "secret": "totp", "custom_field": "x"}],
)
def test_get_rejects_bad_arguments(helper, args):
    assert "error" in call(tools.passbolt_get, **args)
    assert helper.calls == []


def stdin_of(helper):
    return json.loads(helper.calls[0]["stdin"])


def test_create_generates_by_default_and_shares_with_the_default_group(helper):
    helper.replies["create"] = (json.dumps({"id": ID, "name": "SMTP"}), "")
    out = call(tools.passbolt_create, name="SMTP", username="relay")
    args = helper.calls[0]["args"]
    assert "--generate" in args and "--secrets-stdin" in args
    assert args[args.index("--share-group") + 1] == "Ops"
    assert args[args.index("--share-type") + 1] == "owner"
    assert stdin_of(helper) == {}
    assert out["id"] == ID and "not shown" in out["password"]


def test_create_sends_every_secret_on_stdin_only(helper):
    helper.replies["create"] = (json.dumps({"id": ID}), "")
    call(tools.passbolt_create, name="SMTP", password="p@ss word", note="recovery codes in the safe",
         totp="otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", custom_fields={"API key": "k-1", "Port": 587})
    c = helper.calls[0]
    assert stdin_of(helper) == {"password": "p@ss word", "totp": "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
                                "custom_fields": {"API key": "k-1", "Port": 587}}
    argv = " ".join(c["args"])
    for secret in ("p@ss word", "JBSWY3DPEHPK3PXP", "k-1", "587"):
        assert secret not in argv
    assert "--generate" not in c["args"]
    assert c["args"][c["args"].index("--note") + 1] == "recovery codes in the safe"


def test_create_totp_only(helper):
    helper.replies["create"] = (json.dumps({"id": ID}), "")
    call(tools.passbolt_create, name="2FA", totp="JBSWY3DPEHPK3PXP", no_password=True)
    assert "--no-password" in helper.calls[0]["args"] and "--generate" not in helper.calls[0]["args"]


def test_create_validates(helper):
    assert "error" in call(tools.passbolt_create)
    assert "error" in call(tools.passbolt_create, name="x", password="p", generate=True)
    assert "error" in call(tools.passbolt_create, name="x", generate=True, no_password=True)
    assert "error" in call(tools.passbolt_create, name="x", share_type="admin")
    assert "error" in call(tools.passbolt_create, name="x", custom_fields={"a": {"nested": 1}})
    assert "error" in call(tools.passbolt_create, name="x", custom_fields=["a"])
    assert helper.calls == []


def test_update_sends_new_secrets_on_stdin_only(helper):
    helper.replies["update"] = (json.dumps({"id": ID, "updated": ["password", "totp", "note", "custom_field:API key"]}), "")
    out = call(tools.passbolt_update, id=ID, password="n3w p@ss", totp="JBSWY3DPEHPK3PXP", note="rotated",
               custom_fields={"API key": "k-2"})
    c = helper.calls[0]
    assert c["command"] == "update"
    assert c["args"] == ["--id", ID, "--json", "--secrets-stdin"]
    assert stdin_of(helper) == {"password": "n3w p@ss", "totp": "JBSWY3DPEHPK3PXP", "note": "rotated",
                                "custom_fields": {"API key": "k-2"}}
    assert out["password"] == "stored" and "n3w p@ss" not in json.dumps(out)


def test_update_generates_without_showing_it(helper):
    helper.replies["update"] = (json.dumps({"id": ID, "updated": ["password"], "generated": True}), "")
    out = call(tools.passbolt_update, id=ID, generate=True, length=48)
    args = helper.calls[0]["args"]
    assert args[args.index("--length") + 1] == "48" and "--generate" in args
    assert stdin_of(helper) == {}
    assert "not shown" in out["password"]


def test_update_can_clear_the_note(helper):
    helper.replies["update"] = (json.dumps({"id": ID, "updated": ["note"]}), "")
    call(tools.passbolt_update, id=ID, note="")
    assert stdin_of(helper) == {"note": ""}


def test_update_validates(helper):
    assert "error" in call(tools.passbolt_update, id=ID)  # nothing to change
    assert "error" in call(tools.passbolt_update, name="SMTP", generate=True)  # a UUID is required
    assert "error" in call(tools.passbolt_update, id="not-a-uuid", generate=True)
    assert "error" in call(tools.passbolt_update, id=ID, password="p", generate=True)
    assert "error" in call(tools.passbolt_update, id=ID, custom_fields={"a": {"nested": 1}})
    assert "error" in call(tools.passbolt_update, id=ID, generate=True, length="long")
    assert helper.calls == []


def test_update_refusal_comes_back_as_a_tool_error(helper):
    helper.replies["update"] = backend.HelperError("this record (type v5-default) has no place for a TOTP")
    assert "no place for a TOTP" in call(tools.passbolt_update, id=ID, totp="JBSWY3DPEHPK3PXP")["error"]


def test_delete_checks_the_name(helper):
    helper.replies["delete"] = (json.dumps({"id": ID, "name": "Old relay", "deleted": True}), "")
    out = call(tools.passbolt_delete, id=ID, name="Old relay")
    assert helper.calls[0]["command"] == "delete"
    assert helper.calls[0]["args"] == ["--id", ID, "--expect-name", "Old relay", "--json"]
    assert out["deleted"] is True


def test_delete_validates(helper):
    assert "error" in call(tools.passbolt_delete, id=ID)  # the name is required
    assert "error" in call(tools.passbolt_delete, name="Old relay")
    assert "error" in call(tools.passbolt_delete, id="not-a-uuid", name="Old relay")
    assert helper.calls == []
    helper.replies["delete"] = backend.HelperError('refusing to delete: resource is named "A", not "B"')
    assert "refusing" in call(tools.passbolt_delete, id=ID, name="B")["error"]


def test_share_uses_defaults(helper):
    helper.replies["share"] = (json.dumps({"id": ID, "group": "Ops", "type": "owner"}), "")
    out = call(tools.passbolt_share, id=ID)
    assert helper.calls[0]["args"] == ["--id", ID, "--group", "Ops", "--type", "owner", "--json"]
    assert out["shared"] is True


def test_share_with_a_user_ignores_the_default_group(helper):
    hermes().settings["alpha"]["share_type"] = "owner"
    helper.replies["share"] = (json.dumps({"id": ID, "user": "alice@example.com", "type": "read"}), "")
    out = call(tools.passbolt_share, id=ID, user="alice@example.com")
    assert helper.calls[0]["args"] == ["--id", ID, "--user", "alice@example.com", "--type", "read", "--json"]
    assert out["shared"] is True and "already_shared" not in out
    helper.replies["share"] = (helper.replies["share"][0], f"passbolt: {ID} is already shared with user alice@example.com at that level")
    assert call(tools.passbolt_share, id=ID, user="alice@example.com", type="update")["already_shared"] is True
    assert helper.calls[1]["args"][5] == "update"


def test_share_needs_one_clear_target(helper):
    assert "not both" in call(tools.passbolt_share, id=ID, user="alice@example.com", group="Ops")["error"]
    assert "empty" in call(tools.passbolt_share, id=ID, user=" ")["error"]
    assert "error" in call(tools.passbolt_share, id=ID, user="alice@example.com", type="admin")
    hermes().settings["alpha"]["share_group"] = ""
    assert "user or group" in call(tools.passbolt_share, id=ID)["error"]
    assert helper.calls == []


def test_helper_errors_come_back_as_tool_errors(helper):
    helper.replies["list"] = backend.HelperError("REFUSING: the server's metadata key CHANGED.")
    assert "CHANGED" in call(tools.passbolt_list)["error"]


def test_unconfigured_profile(clean_env):
    use("gamma")
    assert "not configured" in call(tools.passbolt_list)["error"]
    assert not tools.read_tools_available() and not tools.status_tools_available()


def test_tool_modes(helper):
    assert tools.read_tools_available() and tools.write_tools_available()
    hermes().settings["alpha"]["tools"] = "read"
    assert tools.read_tools_available() and not tools.write_tools_available()
    hermes().settings["alpha"]["tools"] = "off"
    assert not tools.read_tools_available() and not tools.write_tools_available()
    assert not tools.status_tools_available()


def test_tools_hidden_without_secrets_but_status_explains(clean_env):
    from conftest import make_profile

    make_profile("half", "https://vault.example.com", key="", passphrase="")
    use("half")
    assert tools.status_tools_available() and not tools.read_tools_available()
    assert "PASSBOLT_PRIVATE_KEY" in call(tools.passbolt_status)["error"]
