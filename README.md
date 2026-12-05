# Passbolt plugin for Hermes Agent

Give your [Hermes](https://github.com/NousResearch/hermes-agent) AI agent its own [Passbolt](https://www.passbolt.com) account. The agent can find credentials shared with it, use them without the secret value ever entering the conversation, store new credentials it creates, and share them with your team. Every Hermes profile gets its **own** Passbolt account, so several agents on one machine never see each other's secrets.

> A community plugin, not affiliated with Nous Research or Passbolt.

Supports Passbolt's v4 format and **v5 encrypted metadata**. Tested end to end against Passbolt CE 5.18 in both formats, and with Hermes v0.18.2. Built for Hermes v0.22.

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
| password | | `pw=$(passbolt-get --id …)` |
| TOTP (2FA) code | | `code=$(passbolt-get --id … --field totp)` |
| PIN code | | `pin=$(passbolt-get --id … --field pin)` |
| custom-field values | | `v=$(passbolt-get --id … --custom "API key")` |

The right-hand column never enters the conversation unless you allow it (`PASSBOLT_TOOLS_REVEAL_SECRETS`).

**Tools** (toolset `passbolt`, on by default; switch it with `hermes tools`):

| Tool | Does |
|---|---|
| `passbolt_list` | List the records shared with the agent: id, name, username, URI, type, custom-field names. |
| `passbolt_get` | One record without its secrets: description, note, custom-field names, and which secrets it has (password, TOTP, PIN). Tells the agent the terminal command for each secret. |
| `passbolt_create` | Store a new record: generated (never shown) or given password, TOTP seed, note, description, custom fields. Optionally shared with a group right away. |
| `passbolt_share` | Share a record with a group (read, update or owner). |
| `passbolt_status` | Which account and server the agent uses; tests the login. |

**Shell commands**, for using a secret in the agent's terminal without printing it:

```bash
pw=$(passbolt-get --name "GitHub deploy")              # the password, into a variable
code=$(passbolt-get --id <uuid> --field totp)          # the current 2FA code
token=$(passbolt-get --id <uuid> --custom "API token") # a custom field's value
passbolt-show --id <uuid>                              # the record without secrets
passbolt-list --search github
printf '%s' "$token" | passbolt-create --name "Mail relay" --password-stdin
passbolt-share --id <uuid> --group Ops
passbolt-status
```

TOTP codes support SHA1, SHA256 and SHA512, 6 to 8 digits and any period. If the current code is about to expire, `passbolt-get --field totp` waits for the next one, so the agent never submits a stale code.

**A skill** (`skills/passbolt/SKILL.md`) that teaches the agent the safe habits: read secrets into variables, never echo them, store new credentials in Passbolt, stop on a changed server key.

**A command for you**: `hermes passbolt setup | status | install-cli`.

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

It asks for the Passbolt URL, the path to the recovery kit and the passphrase. It copies the key and passphrase into `~/.hermes/passbolt/` (readable only by you), writes the settings into `~/.hermes/.env`, and tests the login. You can delete your copy of the recovery kit afterwards.

Prefer to do it by hand? Put the key at `~/.hermes/passbolt/private.asc`, the passphrase in `~/.hermes/passbolt/passphrase` (both `chmod 600`), and add to `~/.hermes/.env`:

```bash
PASSBOLT_URL=https://vault.example.com
PASSBOLT_PRIVATE_KEY_FILE=passbolt/private.asc     # relative to the profile's folder
PASSBOLT_PASSPHRASE_FILE=passbolt/passphrase
```

### Step 4. Put the shell commands on PATH

```bash
hermes passbolt install-cli          # links passbolt-get, -show & co. into ~/.local/bin
```

One install serves every profile: the commands always use the account of the profile they run under.

### Step 5. Optional: the skill

The skill is available to the agent as `passbolt:passbolt`. To have it listed in the agent's skill index as well:

```bash
cp -r ~/.hermes/plugins/passbolt/skills/passbolt ~/.hermes/skills/
```

### Step 6. Restart and check

```bash
hermes passbolt status
hermes gateway restart        # if the agent runs as a gateway
```

Then ask the agent: *"Which Passbolt credentials can you see?"*

**Updating later:** `hermes plugins update passbolt`, then restart the gateway.

---

## Several agents on one machine (profiles)

Every Hermes profile is a separate agent with its own folder (`~/.hermes` for the default profile, `~/.hermes/profiles/<name>` for the others). This plugin keeps one Passbolt account per profile:

- The account is read from **that profile's own `.env`**. Relative paths (`passbolt/private.asc`) are relative to that profile's folder.
- A named profile **never** borrows another account. If its `.env` has no `PASSBOLT_URL`, it is simply "not configured", even if the gateway process happens to have `PASSBOLT_*` variables set. Only the default profile may also take its account from the process environment.
- The server-key pin (below) is kept per profile and per server.
- In a gateway serving several profiles, each tool call uses the account of the profile it runs for, and so do the shell commands the agent runs (Hermes sets `HERMES_HOME` for them).

Hermes loads plugins from each profile's own `plugins/` folder, so install and configure per profile:

```bash
hermes -p research plugins install hosimaz/hermes-passbolt --enable
hermes -p research passbolt setup        # the research agent's own Passbolt user
hermes -p research passbolt status
```

Give each agent its own Passbolt user. Two profiles can use the same user if you really want them to share everything; nothing stops it, but then Passbolt cannot tell them apart.

---

## Settings

All settings go in the profile's `.env`. Only the first three are needed.

| Setting | Default | Meaning |
|---|---|---|
| `PASSBOLT_URL` | | Server URL, e.g. `https://vault.example.com`. |
| `PASSBOLT_PRIVATE_KEY_FILE` | | The account's armored private key. Relative to the profile folder. (`PASSBOLT_GPG_PRIVATE_KEY_FILE` is accepted too.) |
| `PASSBOLT_PASSPHRASE_FILE` or `PASSBOLT_PASSPHRASE` | | The key's passphrase: a file (recommended) or the value itself. |
| `PASSBOLT_SHARE_GROUP` | none | Group that every new record is shared with, by the tool and by `passbolt-create` (`--no-share` skips it). If that share fails, the new record is deleted again, so nothing is left stored but unshared. |
| `PASSBOLT_SHARE_TYPE` | `owner` | Permission for that group: `read`, `update` or `owner`. |
| `PASSBOLT_TOOLS` | `all` | `all`, `read` (list/get/status only) or `off`. |
| `PASSBOLT_TOOLS_REVEAL_SECRETS` | `false` | Let `passbolt_get` return secret values (password, TOTP code, PIN, custom-field values) into the conversation. See the next section before turning this on. |
| `PASSBOLT_TOTP_SECRET` | | Only if the agent's own Passbolt user signs in with TOTP two-factor. (Records' TOTP codes need no setting.) |
| `PASSBOLT_CA_FILE` | | Extra CA certificates (PEM) for a server with a private CA. |
| `PASSBOLT_METADATA_PIN` | `passbolt/metadata-key-<host>.pin` | Where the server's metadata key fingerprint is pinned. |
| `PASSBOLT_HELPER` | bundled | Path to a `passbolt-helper` binary, for platforms without a bundled build. |

Proxies (`HTTPS_PROXY`, `NO_PROXY`) and the system trust store are honoured.

---

## How secrets stay out of the conversation

Anything a tool returns becomes part of the conversation: it is sent to the model provider and saved in the session history. So by default:

- **Tools never return secret values**: passwords, TOTP seeds and codes, PIN codes, custom-field values. Asked for one, `passbolt_get` answers with the terminal command to use instead.
- **What tools do show**: name, username, URIs, description, note, custom-field names and types, and which secrets a record has.
- **The shell commands read into a variable**: `code=$(passbolt-get --id … --field totp)` uses the value without printing it.
- **`passbolt_create` generates the password itself** and returns only the id. Secrets the agent already holds go in on stdin (`--password-stdin` or `--secrets-stdin` JSON), never as a command-line argument, which every process on the machine could read.
- **Names, usernames, URIs, descriptions and notes are marked as untrusted data**, since people write them.

`PASSBOLT_TOOLS_REVEAL_SECRETS=true` lets `passbolt_get` return secret values. Use it only when the model provider and session storage are acceptable places for those secrets.

**Be clear about the boundary.** The agent can run shell commands as your computer user, so it can read its own key file and anything its Passbolt user can decrypt. The real protection is in Passbolt: give each agent its own user and share with it only what it needs. Anyone who can talk to the agent can ask it to use those credentials, so limit who can reach the agent.

---

## Server key pinning (v5)

On a Passbolt v5 server with encrypted metadata, credentials' names and URIs are encrypted with a shared **metadata key** that the server hands out. A malicious or compromised server could swap that key. So the first time the plugin sees the key, it records its fingerprint in `passbolt/metadata-key-<host>.pin` in the profile folder, and from then on it **refuses** to store or share anything if the key changes:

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
| `Passbolt is not configured for this Hermes profile` | Run `hermes passbolt setup` for that profile (`hermes -p <name> passbolt setup`). |
| `No passbolt-helper build for …` | Your platform has no bundled build. Build one (below) or set `PASSBOLT_HELPER`. |
| `login to … : …` | Wrong URL, key or passphrase, or the user is disabled. `hermes passbolt status` shows which account and source are used. |
| `… is readable by other users` | `chmod 600` the key and passphrase files. |
| `no resource named "X" is shared with this account` | Not shared with the agent's user. Share it in Passbolt. |
| `several resources are named "X"` | Use the id instead (`passbolt_list` shows ids). |
| `no custom field "X"; the record has: …` | Use one of the listed names (matching ignores case). |
| `custom fields need a Passbolt server using the v5 format` | The server stores records in the older v4 format, which has no custom fields. An administrator can enable encrypted metadata (v5). |
| `the server's metadata key CHANGED` | See [Server key pinning](#server-key-pinning-v5). |
| Tools missing in the agent | `hermes plugins list` (enabled?), `hermes tools` (is `passbolt` ticked for that platform?), `PASSBOLT_TOOLS`. |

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
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

GNU General Public License v3.0 only (GPL-3.0-only). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
