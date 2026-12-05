# Contributing

Thanks for helping. Bug reports, fixes and well-scoped features are welcome.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on
  the approach.
- **Zero core edits, documented routes only.** The plugin talks to Hermes through
  the plugin API (`ctx.register_tool`, `ctx.register_skill`,
  `ctx.register_cli_command`, `ctx.get_config`/`ctx.set_config`), reads secrets
  with `agent.secret_scope.get_secret` and keeps state in `plugin_data_dir()`. It
  never reads `.env` or other credential files itself, and the helper reads only
  what the plugin hands it. The one exception is `env_scrub.py` (see its
  docstring), which must stay a silent no-op when Hermes changes.
- **Secrets stay out of results.** No tool, log line, error or command-line
  argument may carry a secret value unless a setting explicitly allows it.
- **One account per profile.** Settings come from `ctx.get_config` and secrets
  from `get_secret`, at call time, so a gateway serving several profiles gives
  each call the served profile's values. Never cache them across calls, and never
  read a source shared by all profiles.

## Running the tests

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest
(cd helper && go test ./...)
```

Before a release, also run Hermes' own checks against a Hermes install (the same
ones the plugin catalog runs):

```bash
hermes plugins validate /path/to/hermes-passbolt
hermes plugins doctor /path/to/hermes-passbolt --ci
```

The suite never touches the network. A change to `helper/` must come with
rebuilt binaries: run `scripts/build.sh` and commit `bin/` (CI checks that they
match the source).

Every behaviour change needs a test. A bug fix starts with a test that fails
without it.

## Pull requests

- Keep each PR to one change, and describe the user-visible effect.
- By contributing you agree that your contribution is licensed under the
  GNU General Public License v3.0 only, like the rest of the project.
- Add an entry to `CHANGELOG.md` and bump `version:` in `plugin.yaml` (and in
  the skill's front matter if it changed).
- Never commit real server URLs, keys, passphrases or user names: use
  `vault.example.com`, `alice`, `bob` and obviously fake ids.

## Security issues

Please don't open a public issue; see [SECURITY.md](SECURITY.md).
