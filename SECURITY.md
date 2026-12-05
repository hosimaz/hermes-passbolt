# Security policy

This plugin holds the private key of a Passbolt account and lets an AI agent use
the credentials shared with it, so security reports are taken seriously.

## Reporting a vulnerability

Please report privately through GitHub's
[security advisory form](../../security/advisories/new) for this repository
rather than in a public issue. Include what an attacker can do, the steps that
reproduce it, and the Hermes and Passbolt versions.

You should get an acknowledgement within a week. Fixes are released as a patch
version with a CHANGELOG entry that credits the reporter, unless you prefer not
to be named.

## Scope

In scope: anything that lets one Hermes profile use another profile's Passbolt
account; that puts a secret value into a tool result, a log, a command line or
an error message when the settings say it should not; that defeats the metadata
key pin; or that makes the helper talk to a host other than the configured
server.

Out of scope: an agent with shell access reading its own profile's secrets, and people who
can talk to the agent asking it to use the credentials shared with it. Both are
by design; the boundary is what you share with the agent's Passbolt user and who
can reach the agent. See *How secrets stay out of the conversation* in the README.
