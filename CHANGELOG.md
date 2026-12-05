# Changelog

All notable changes. Versions follow [SemVer](https://semver.org): a new tool or
setting is a minor version, a fix is a patch.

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
