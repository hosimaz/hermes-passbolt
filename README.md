# Passbolt plugin for Hermes Agent

Give your [Hermes](https://github.com/NousResearch/hermes-agent) AI agent its own [Passbolt](https://www.passbolt.com) account. The agent can find credentials shared with it, use them without the secret value ever entering the conversation, store new credentials it creates, rotate the secrets of existing ones, delete what is obsolete, and share them with your team. Every Hermes profile gets its **own** Passbolt account, so several agents on one machine never see each other's secrets.

> A community plugin, not affiliated with Nous Research or Passbolt.

Supports Passbolt's v4 format and **v5 encrypted metadata**. Tested end to end against Passbolt CE 5.18, and run in Hermes v0.22.5 with several profiles, both as separate processes and on one gateway serving them all. Needs Hermes **v0.22.5 or later**.

**Contents**

- [What the agent gets](#what-the-agent-gets)
- [Set it up in 10 minutes](#set-it-up-in-10-minutes)
- [Several agents on one machine (profiles)](#several-agents-on-one-machine-profiles)
- [Settings](#settings)
- [How secrets stay out of the conversation](#how-secrets-stay-out-of-the-conversation)
- [Server key pinning (v5)](#server-key-pinning-v5)
- [Troubleshooting](#troubleshooting)
- [Building the helper](#building-the-helper)

---

## What the agent gets

**What a Passbolt record holds, and who may see what:**

| Part | Shown to the agent's model | Used only in the terminal |
|---|---|---|
| name, username, URIs, description, note | yes | |
| custom-field names and types | yes | |
| password | | `pw=$(hermes passbolt get --id …)` |
| TOTP (2FA) code | | `code=$(hermes passbolt get --id … --field totp)` |
| PIN code | | `pin=$(hermes passbolt get --id … --field pin)` |
| custom-field values | | `v=$(hermes passbolt get --id … --custom "API key")` |

The right-hand column never enters the conversation unless you allow it (the `reveal_secrets` setting).

**Tools** (toolset `passbolt`, on by default; switch it with `hermes tools`):

| Tool | Does |
|---|---|
| `passbolt_list` | List the records shared with the agent: id, name, username, URI, type, custom-field names, and whether it holds a TOTP. |
| `passbolt_get` | One record without its secrets: description, note, custom-field names, and which secrets it has (password, TOTP, PIN). Tells the agent the terminal command for each secret. |
| `passbolt_create` | Store a new record: generated (never shown) or given password, TOTP seed, note, description, custom fields. Optionally shared with a group right away. |
| `passbolt_update` | Replace secrets of an existing record: a new password (generated and never shown, or given), TOTP seed, note or custom-field values (a missing field is added). The rest is kept; nothing is removed. The record keeps its type, so a part it has no place for (a TOTP on a password-only record) is refused. |
| `passbolt_delete` | Delete a record (owners only; cannot be undone). Takes the id **and** the exact current name, and deletes nothing if the name does not match. |
| `passbolt_share` | Share a record with one user (by email; `read` unless you say otherwise) or with a group (read, update or owner). Only an owner of the record can share it. A user who already has more access keeps it. |
| `passbolt_status` | Which account and server the agent uses; tests the login. |

**Shell commands**, for using a secret in the agent's terminal without printing it:

```bash
pw=$(hermes passbolt get --name "GitHub deploy")              # the password, into a variable
code=$(hermes passbolt get --id <uuid> --field totp)          # the current 2FA code
token=$(hermes passbolt get --id <uuid> --custom "API token") # a custom field's value
hermes passbolt show --id <uuid>                              # the record without secrets
hermes passbolt list --search github
printf '%s' "$token" | hermes passbolt create --name "Mail relay" --password-stdin
hermes passbolt update --id <uuid> --generate                  # rotate: a new generated password
printf '%s' "$new" | hermes passbolt update --id <uuid> --password-stdin
hermes passbolt delete --id <uuid> --expect-name "Old mail relay"
hermes passbolt share --id <uuid> --user alice@example.com --type read
hermes passbolt share --id <uuid> --group Ops
hermes passbolt status
```

They run inside Hermes, as the profile whose terminal runs them, and read the account the same way the tools do. Nothing to install: Hermes puts its own `hermes` command on the PATH of every command the agent runs. TOTP codes support SHA1, SHA256 and SHA512, 6 to 8 digits and any period. If the current code is about to expire, `hermes passbolt get --field totp` waits for the next one, so the agent never submits a stale code.

**A skill** (`skills/passbolt/SKILL.md`) that teaches the agent the safe habits: read secrets into variables, never echo them, store new credentials in Passbolt, stop on a changed server key.

**Commands for you**: `hermes passbolt setup | status`.

Everything talks to Passbolt through one small bundled program, `passbolt-helper`, built on the official [go-passbolt](https://github.com/passbolt/go-passbolt) SDK. Nothing else needs installing: no `gpg`, no `go-passbolt-cli`, no Go toolchain. Builds for Linux and macOS (x86-64 and ARM) are included.

---

## Set it up in 10 minutes

### Step 1. Create a Passbolt user for the agent

In Passbolt, go to **Users → Create** and invite a user for the agent, for example `agent-1@example.com`. A normal user, not an admin.

Open the invitation link, finish the setup in the browser extension, and **download the recovery kit**: that is the account's private key (`passbolt-recovery-kit.asc`). Remember the passphrase you chose.

Then share with this user only the credentials the agent should have (directly, or through a group such as `Agents`).

### Step 2. Install the plugin

As the computer user that runs Hermes:

```bash
hermes plugins install hosimaz/hermes-passbolt --enable
```

(Or `git clone https://github.com/hosimaz/hermes-passbolt.git ~/.hermes/plugins/passbolt` and `hermes plugins enable passbolt`. Keep only one copy in `~/.hermes/plugins/`.)

### Step 3. Connect the account

```bash
hermes passbolt setup
```

It asks for the Passbolt URL, the path to the recovery kit, the passphrase (hidden as you type) and an optional share group, saves them, and tests the login. Like every Hermes plugin setting, they are stored per profile:

- the settings in the profile's `config.yaml`, under `plugins.entries.passbolt.settings`;
- the private key (base64-encoded on one line) and the passphrase as `PASSBOLT_PRIVATE_KEY` and `PASSBOLT_PASSPHRASE` in the profile's `.env`, or in a secret source such as Bitwarden or 1Password (see `hermes secrets`; there the key may also be stored armored).

You can delete your copy of the recovery kit afterwards. In the Hermes Desktop app the same settings appear as a form under **Settings → Plugins → Passbolt**.

### Step 4. Optional: the skill

The skill is available to the agent as `passbolt:passbolt`. To have it listed in the agent's skill index as well:

```bash
cp -r ~/.hermes/plugins/passbolt/skills/passbolt ~/.hermes/skills/
```

### Step 5. Restart and check

```bash
hermes passbolt status
hermes gateway restart        # if the agent runs as a gateway
```

Then ask the agent: *"Which Passbolt credentials can you see?"*

---

## Installing and updating

Let Hermes install the plugin, so it knows where the plugin came from. Install it without `--ref`: it then follows this repository, and `update` moves it to the latest version.

```bash
hermes plugins install hosimaz/hermes-passbolt --enable
hermes plugins check-updates
hermes plugins update passbolt
```

Restart the gateway after installing or updating (`hermes gateway restart`).

- **Run the latest version.** Only the latest release is supported; [CHANGELOG.md](CHANGELOG.md) says what each one changed.
- **Installed earlier with `--ref` or from a pack file?** That install is pinned, and `update` leaves it alone. Reinstall it once without `--ref`, and it follows the repository from then on: `hermes plugins install hosimaz/hermes-passbolt --force --enable`.
- **Per profile:** Hermes installs into the profile it runs for and tracks the version there. Add `-p <profile>` to each command for every profile that should have the plugin.
- **A folder you copied or symlinked** into `plugins/` loads, but Hermes does not track it and will not install over it: delete the copy or link first, then install. For a git clone you made yourself, `hermes plugins adopt passbolt` starts tracking it.

---

## Several agents on one machine (profiles)

Every Hermes profile is a separate agent with its own folder (`~/.hermes` for the default profile, `~/.hermes/profiles/<name>` for the others). This plugin keeps one Passbolt account per profile:

- The settings come from **that profile's `config.yaml`** and the key and passphrase from **that profile's secrets**, both read through Hermes (`ctx.get_config` and `get_secret`), never from another profile's files.
- A profile without its own `url` setting is "not configured". On a gateway serving several profiles, a profile never sees the secrets of the profile the gateway was started with: Hermes gives each turn only that profile's secrets.
- The server-key pin (below) is kept per profile and per server, in the profile's `plugin-data/passbolt/`.
- In a gateway serving several profiles, each tool call uses the account of the profile it runs for, and so do the `hermes passbolt` commands the agent runs in its terminal.

Checked on Hermes v0.22.5 with the gateway's own profile switching: two profiles each signed in as their own Passbolt user and saw only their own records; a third, unconfigured profile got "not configured" although the gateway's environment held an admin's key and passphrase; each profile's pin stayed in its own folder; no secret value appeared in any tool output; and neither the key nor the passphrase reached any profile's shell.

The credential is only ever read from the profile itself: its `.env`, its secret sources and administrator-managed values. A `PASSBOLT_*` that happens to be in the process environment (an exported variable, a systemd `Environment=` line, another agent's shell) is never used, so a profile cannot act as someone else's account by accident.

Hermes loads plugins from each profile's own `plugins/` folder, so install and configure per profile:

```bash
hermes -p research plugins install hosimaz/hermes-passbolt --enable
hermes -p research passbolt setup        # the research agent's own Passbolt user
hermes -p research passbolt status
```

Give each agent its own Passbolt user. Two profiles can use the same user if you really want them to share everything; nothing stops it, but then Passbolt cannot tell them apart.

---

## Settings

Per profile, under `plugins.entries.passbolt.settings` in that profile's `config.yaml` (`hermes [-p <profile>] config set plugins.entries.passbolt.settings.<name> <value>`, or the Desktop app's plugin settings). Only `url` and the two secrets are needed.

| Setting | Default | Meaning |
|---|---|---|
| `url` | | Server URL, e.g. `https://vault.example.com`. |
| `share_group` | none | Group that every new record is shared with, by the tool and by `hermes passbolt create` (`--no-share` skips it). If that share fails, the new record is deleted again, so nothing is left stored but unshared. |
| `share_type` | `owner` | Permission for that group: `read`, `update` or `owner`. |
| `tools` | `all` | `all`, `read` (list/get/status only: no create, update, delete or share) or `off`. |
| `reveal_secrets` | `false` | Let `passbolt_get` return secret values (password, TOTP code, PIN, custom-field values) into the conversation. See the next section before turning this on. |
| `ca_file` | | Absolute path to extra CA certificates (PEM) for a server with a private CA. |

Secrets, in the profile's `.env` or a Hermes secret source:

| Secret | Meaning |
|---|---|
| `PASSBOLT_PRIVATE_KEY` | The account's armored private key, base64-encoded on one line (`hermes passbolt setup` encodes it; a secret source may hold it armored). |
| `PASSBOLT_PASSPHRASE` | The key's passphrase. |
| `PASSBOLT_TOTP_SECRET` | Only if the agent's own Passbolt user signs in with TOTP two-factor. (Records' TOTP codes need no setting.) |

`PASSBOLT_HELPER` (process environment) points at a `passbolt-helper` binary, for platforms without a bundled build. Proxies (`HTTPS_PROXY`, `NO_PROXY`) and the system trust store are honoured.

**Upgrading from 1.x:** settings moved from `PASSBOLT_*` lines in `.env` to `config.yaml`, the key and passphrase files are gone, and the metadata-key pin moved to `plugin-data/passbolt/`. Run `hermes [-p <profile>] passbolt setup` once per profile (pointing it at the old `passbolt/private.asc`), move the server-key pin across so a changed key is still caught (`mkdir -p plugin-data/passbolt && mv passbolt/metadata-key-*.pin plugin-data/passbolt/` in the profile folder), then delete the old `PASSBOLT_*` lines and the `passbolt/` folder. The `passbolt-get`, `passbolt-show` … commands became `hermes passbolt get`, `show` …; remove their links from `~/.local/bin`.

---

## How secrets stay out of the conversation

Anything a tool returns becomes part of the conversation: it is sent to the model provider and saved in the session history. So by default:

- **Tools never return secret values**: passwords, TOTP seeds and codes, PIN codes, custom-field values. Asked for one, `passbolt_get` answers with the terminal command to use instead.
- **What tools do show**: name, username, URIs, description, note, custom-field names and types, and which secrets a record has.
- **The shell commands read into a variable**: `code=$(hermes passbolt get --id … --field totp)` uses the value without printing it.
- **`passbolt_create` and `passbolt_update` generate the password themselves** and return only the id and which parts changed. Secrets the agent already holds go in on stdin (`--password-stdin` or `--secrets-stdin` JSON), never as a command-line argument, which every process on the machine could read.
- **Names, usernames, URIs, descriptions and notes are marked as untrusted data**, since people write them.

The `reveal_secrets` setting lets `passbolt_get` return secret values. Use it only when the model provider and session storage are acceptable places for those secrets.

**Keeping the secrets out of the agent's shell** uses a Hermes internal: Hermes hides its own secrets from the commands the agent runs but has no public way yet for a plugin to add its own, so the plugin adds `PASSBOLT_PRIVATE_KEY`, `PASSBOLT_PASSPHRASE` and `PASSBOLT_TOTP_SECRET` to Hermes' list. It works with plugins running inside Hermes (the default). With `plugins.isolation: host` it cannot, and `passbolt_status` warns. Skills from before the plugin that call Passbolt with `PASSBOLT_PRIVATE_KEY` or `PASSBOLT_PASSPHRASE` from the terminal therefore fail. The plugin tells the agent so when it opens such a skill or runs such a command; to clean up for good, remove those skills from the profile's `skills/` folder, or point them at the `passbolt_*` tools.

**On a gateway serving several profiles** this list is shared by the whole gateway: once any profile loads the plugin, the names are hidden from every profile's shell, including the one that started the gateway. If that profile still has tools that read them from the environment (for example `curl`-based skills using the gateway's own credentials), set `HERMES_PLUGINS_SHELL_SCRUB=off` in the gateway's environment *before* enabling the plugin (with systemd, a drop-in such as `~/.config/systemd/user/hermes-gateway.service.d/20-plugins.conf` containing `[Service]` and `Environment=HERMES_PLUGINS_SHELL_SCRUB=off`, then `systemctl --user daemon-reload` and a gateway restart). The status tool then says the secrets are not hidden. A profile served by such a gateway never had its own secrets in the process environment, so this changes nothing for it; it only stops hiding the gateway's own.

**Be clear about the boundary.** The agent can run shell commands as your computer user, so it can read its profile's `.env` and anything its Passbolt user can decrypt. The real protection is in Passbolt: give each agent its own user and share with it only what it needs. Anyone who can talk to the agent can ask it to use those credentials, so limit who can reach the agent.

---

## Server key pinning (v5)

On a Passbolt v5 server with encrypted metadata, credentials' names and URIs are encrypted with a shared **metadata key** that the server hands out. A malicious or compromised server could swap that key. So the first time the plugin sees the key, it records its fingerprint in `plugin-data/passbolt/metadata-key-<host>.pin` in the profile folder, and from then on it **refuses** to store or share anything if the key changes:

```
REFUSING: the server's metadata key CHANGED.
```

If your Passbolt administrator really rotated the key (confirm with them in person or on another channel), accept the new one once:

```bash
hermes passbolt status --retrust          # or: hermes -p <profile> passbolt status --retrust
```

The pin is per profile and per server, so two agents on two different servers never trip over each other.

---

## Troubleshooting

| Message | What to do |
|---|---|
| `Passbolt is not configured for the Hermes profile '…'` | Run `hermes passbolt setup` for that profile (`hermes -p <name> passbolt setup`). |
| `missing PASSBOLT_PRIVATE_KEY …` | The URL is set but a secret is not; run `hermes -p <name> passbolt setup` again. |
| `passbolt-helper is run by the Hermes Passbolt plugin` | The helper was started on its own; use `hermes passbolt …`. |
| `No passbolt-helper build for …` | Your platform has no bundled build. Build one (below) or set `PASSBOLT_HELPER`. |
| `login to … : …` | Wrong URL, key or passphrase, or the user is disabled. `hermes passbolt status` shows which profile and server are used. |
| `no resource named "X" is shared with this account` | Not shared with the agent's user. Share it in Passbolt. |
| `You have read access to this record. Only an owner can share it…` | The agent's user is not an owner of the record. An owner shares it in Passbolt, or makes the agent's user an owner. |
| `no user with the email or id "X" is visible to this account` | Check the email; it must be the user's full Passbolt username. |
| `several resources are named "X"` | Use the id instead (`passbolt_list` shows ids). |
| `no custom field "X"; the record has: …` | Use one of the listed names (matching ignores case). |
| `custom fields need a Passbolt server using the v5 format` | The server stores records in the older v4 format, which has no custom fields. An administrator can enable encrypted metadata (v5). |
| `the server's metadata key CHANGED` | See [Server key pinning](#server-key-pinning-v5). |
| Tools missing in the agent | `hermes plugins list` (enabled?), `hermes tools` (is `passbolt` ticked for that platform?), the `tools` setting. |

---

## Building the helper

The binaries in `bin/` are built from `helper/` with:

```bash
scripts/build.sh            # Linux and macOS, amd64 and arm64; writes bin/SHA256SUMS
scripts/build.sh native     # only this machine
```

It needs Go (version in `helper/go.mod`). Builds are reproducible: CI rebuilds them and checks `bin/SHA256SUMS`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest                 # plugin tests, no network, no Hermes needed
(cd helper && go test ./...)     # helper tests
hermes plugins validate . && hermes plugins doctor . --ci    # Hermes' own checks
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

GNU General Public License v3.0 only (GPL-3.0-only). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
