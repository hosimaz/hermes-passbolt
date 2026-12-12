# Changelog

All notable changes. Versions follow [SemVer](https://semver.org): a new tool or
setting is a minor version, a fix is a patch.

## 2.1.1

- The profile a gateway is started as now follows the same rule as every other profile when the gateway
  serves several profiles. Hermes binds that profile a secret scope that also carries the gateway's
  launch environment, and the plugin used it, so a credential set only in the gateway's environment
  (a systemd `Environment=` or `EnvironmentFile=` line) was accepted there. The profile's own files are
  now read instead. If that profile's credential is only in the gateway's environment, move it into the
  profile's `.env` before upgrading.
- The profile's own secrets are built once and kept for up to a minute (or until its `.env` changes)
  instead of on every read.

## 2.1.0

- A profile's secrets now come only from that profile: its `.env`, its secret sources (`hermes secrets`)
  and administrator-managed values. The plugin no longer falls back to the process environment. Before,
  `hermes -p <profile> passbolt …` run from a shell that held another account's `PASSBOLT_*` acted as that
  account when the profile had no value of its own.
- On a gateway serving several profiles, a call that belongs to no profile gets no secret (it used to
  be refused by Hermes; the result is the same, "not configured").

**Upgrade note:** if you gave Hermes the credential only through the process environment (a systemd
`Environment=` line, `op run`, an exported variable), put it in the profile's `.env` or a secret source
instead: `hermes -p <profile> passbolt setup`. `hermes passbolt status` shows whether the profile has one.

## 2.0.1

- `HERMES_PLUGINS_SHELL_SCRUB=off` in the gateway's environment turns off hiding the secrets from the
  agent's shell. The hidden-names list is shared by the whole gateway, so on a gateway serving several
  profiles it also hid the starting profile's own credentials, which its `curl`-based tools still read.
  The status tool says why the secrets are not hidden.

## 2.0.0

Follows Hermes' standard plugin layout and settings. Needs Hermes v0.22.5 or later.

- **Settings moved** from `PASSBOLT_*` lines in the profile's `.env` to the
  profile's `config.yaml` (`plugins.entries.passbolt.settings`, declared as
  `config_schema` so the Desktop app shows a form): `url`, `share_group`,
  `share_type`, `tools`, `reveal_secrets` (was `PASSBOLT_TOOLS_REVEAL_SECRETS`),
  `ca_file` (now an absolute path).
- **Secrets** are read only through Hermes (`get_secret`), so vault-backed secret
  sources work and a multiplexed gateway gives each profile only its own:
  `PASSBOLT_PRIVATE_KEY` (the armored key, base64 on one line, or armored from a
  secret source), `PASSBOLT_PASSPHRASE`, `PASSBOLT_TOTP_SECRET`. The key and
  passphrase files and `PASSBOLT_*_FILE` are gone.
- **The shell commands became `hermes passbolt …`**: `passbolt-get` is
  `hermes passbolt get`, likewise `show`, `list`, `create`, `share`, `status`
  (same options). They run inside Hermes as the profile of the terminal that runs
  them; the helper writes a value straight to the command's output, so
  `pw=$(hermes passbolt get …)` still keeps it out of the conversation.
  `install-cli` is gone, and the helper refuses to run on its own: it no longer
  reads any profile file, only what the plugin hands it.
- The metadata-key pin lives in the profile's `plugin-data/passbolt/`.
- The key, passphrase and TOTP seed are kept out of the agent's shell, including
  sub-agents that inherit credentials; `passbolt_status` warns when they cannot
  be (`plugins.isolation: host`). `passbolt_status` stays available with a URL
  but no secrets, to say what is missing.
- The skill no longer shows `curl` or `os.environ` examples (Hermes' install
  scanner flagged them); it shows `--password-stdin` hand-offs instead.
- Tool schemas live in `schemas.py`; registration in `__init__.py`.
- Upgrade: run `hermes [-p <profile>] passbolt setup` once per profile, move the
  pin file into `plugin-data/passbolt/`, then remove the old `PASSBOLT_*` lines,
  the `passbolt/` folder and the `passbolt-*` links.

## 1.1.0

- **TOTP:** records' two-factor codes are generated locally from the stored seed
  (SHA1/SHA256/SHA512, 6-8 digits, any period; RFC 6238).
  `passbolt-get --field totp` waits for a fresh code when the current one is
  about to expire (`--min-validity`). New records can store a TOTP seed
  (`otpauth://` URI or base32), with or without a password.
- **Notes, PIN codes and custom fields** are read from every Passbolt record type
  (v4 and v5). Custom-field values: `passbolt-get --custom NAME`; notes:
  `--field note`; PINs: `--field pin`. New records can hold a note and custom
  fields (v5 servers).
- **What reaches the model:** `passbolt_get` now returns the whole record
  without its secrets (name, username, URIs, description, note, custom-field
  names and types, which secrets exist) and points to the terminal command for
  each secret. Password, TOTP, PIN and custom-field values are returned only with
  `PASSBOLT_TOOLS_REVEAL_SECRETS=true`. Its `field` argument is replaced by
  `secret` and `custom_field`.
- New shell command `passbolt-show`: a record without its secrets.
- `passbolt-create --secrets-stdin` takes password, TOTP and custom-field values
  as JSON on stdin; `--note`, `--no-password`.
- `passbolt-create` now shares with `PASSBOLT_SHARE_GROUP` like the tool does;
  `--no-share` skips it.
- `passbolt_list` shows each record's type and custom-field names.

## 1.0.0

First standalone release.

- Agent tools `passbolt_list`, `passbolt_get`, `passbolt_create`,
  `passbolt_share`, `passbolt_status` (toolset `passbolt`), switchable with
  `PASSBOLT_TOOLS=all|read|off`.
- Passwords never reach the conversation by default: `passbolt_get` refuses the
  password field unless `PASSBOLT_TOOLS_REVEAL_SECRETS=true`;
  `passbolt_create` generates the password and returns only the id.
- Shell commands `passbolt-get`, `passbolt-list`, `passbolt-create`,
  `passbolt-share`, `passbolt-status`, installed with `hermes passbolt install-cli`.
- One Passbolt account per Hermes profile, read from that profile's `.env`. A
  named profile never falls back to the process environment.
- One bundled helper binary (go-passbolt SDK) for Linux and macOS, amd64 and
  arm64: works with Passbolt v4 and v5 encrypted metadata, no `gpg` or
  `go-passbolt-cli` needed. Reproducible builds with `scripts/build.sh`.
- Trust-on-first-use pinning of the server's v5 metadata key, per profile and per
  server; a changed key is refused until `--retrust`.
- Create-and-share is atomic: if sharing with `PASSBOLT_SHARE_GROUP` fails, the
  new credential is deleted again.
- Optional TOTP two-factor login (`PASSBOLT_TOTP_SECRET`) and private CA
  (`PASSBOLT_CA_FILE`).
- `hermes passbolt setup | status | install-cli`.
- A `passbolt` skill on handling credentials safely.
