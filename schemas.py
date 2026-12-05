"""Tool schemas: what the model reads to decide when and how to call each tool."""
from __future__ import annotations

from typing import Any, Dict, List

from .account import SHARE_TYPES

SECRETS = ("password", "totp", "pin")


def _schema(name: str, description: str, properties: Dict[str, Any], required: List[str]) -> Dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "parameters": {"type": "object", "properties": properties, "required": required},
    }


LIST_SCHEMA = _schema(
    "passbolt_list",
    "List the Passbolt resources (credentials) shared with this agent's account: id, name, "
    "username, URI. Metadata only; no secret is decrypted.",
    {"search": {"type": "string", "description": "Only resources whose name, username or URI contains this text."}},
    [],
)

GET_SCHEMA = _schema(
    "passbolt_get",
    "Show one Passbolt record: name, username, URIs, description, note, the NAMES and types of its "
    "custom fields, and which secrets it holds (password, TOTP, PIN). Secret VALUES (password, "
    "TOTP code, PIN, custom-field values) are not returned; the result tells you the terminal "
    "command that uses them without showing them, e.g. code=$(hermes passbolt get --id <id> --field totp).",
    {
        "id": {"type": "string", "description": "Resource UUID (from passbolt_list)."},
        "name": {"type": "string", "description": "Exact resource name, instead of id."},
        "secret": {
            "type": "string",
            "enum": list(SECRETS),
            "description": "Only if you need the value itself here (normally refused; use the terminal).",
        },
        "custom_field": {
            "type": "string",
            "description": "Name of a custom field whose VALUE you need here (normally refused; use the terminal).",
        },
    },
    [],
)

CREATE_SCHEMA = _schema(
    "passbolt_create",
    "Store a new record in Passbolt and return its id. By default a password is generated and never "
    "shown. It can also hold a TOTP (2FA seed), a note and custom fields. If a default share group "
    "is configured the record is shared with it, and if that share fails it is deleted again.",
    {
        "name": {"type": "string", "description": "Record name, e.g. 'Mail relay SMTP'."},
        "username": {"type": "string"},
        "uri": {"type": "string", "description": "Service URL."},
        "description": {"type": "string", "description": "Short description (on v4 servers stored with the note)."},
        "note": {"type": "string", "description": "Longer note, stored encrypted."},
        "password": {
            "type": "string",
            "description": "Only when the credential already exists elsewhere. Omit to generate one.",
        },
        "generate": {"type": "boolean", "description": "Generate the password (default when no password is given)."},
        "no_password": {"type": "boolean", "description": "Store no password (e.g. a TOTP-only record)."},
        "length": {"type": "integer", "description": "Generated password length, 16-128 (default 32)."},
        "totp": {
            "type": "string",
            "description": "A 2FA seed to store: an otpauth://totp/... URI or the base32 secret.",
        },
        "custom_fields": {
            "type": "object",
            "description": "Extra named values, {name: value} (text, number or true/false); names are "
            "visible, values are encrypted.",
        },
        "share_group": {"type": "string", "description": "Group name or UUID; default: the share_group setting."},
        "share_type": {"type": "string", "enum": list(SHARE_TYPES)},
    },
    ["name"],
)

SHARE_SCHEMA = _schema(
    "passbolt_share",
    "Share an existing Passbolt resource with a group. Already shared at that level: no change.",
    {
        "id": {"type": "string", "description": "Resource UUID."},
        "group": {"type": "string", "description": "Group name or UUID; default: the share_group setting."},
        "type": {"type": "string", "enum": list(SHARE_TYPES), "description": "Default: owner."},
    },
    ["id"],
)

STATUS_SCHEMA = _schema(
    "passbolt_status",
    "Show which Passbolt account and server this agent uses and check that it can sign in.",
    {},
    [],
)
