# mcp-tool-registry

A private MCP registry that decides which tools AI agents may use.

The [official MCP Registry](https://registry.modelcontextprotocol.io) is a public catalog. It checks that a
publisher owns its namespace, but it is "deliberately unopinionated" and does not host private servers. An
organization still has to decide which MCP servers its agents may connect to, at which version, with which tools,
and who approved that. This repo is that layer: identity governance applied to agent tools.

```
 team submits                 automated checks              approvals              served to clients
 ────────────                 ────────────────              ─────────              ─────────────────
 server.json      ──────▶  pinned version or digest   ──▶  owning team    ──▶  GET /v0.1/servers
 governance.json           trusted publisher              + security for         (official API shape,
 tools.json                tool-poisoning scan              medium/high risk     approved only)
 (from tools/list)         tool shadowing                  no self-approval
                           scope and egress                one approved          agent allowlists
                           drift vs approved tools         version at a time     access review CSV
                                                           expiry 180/365 days   drift scan of client configs
```

The PostgreSQL server in the examples has a real implementation at
[postgres-readonly-mcp](https://github.com/jfaturoti/postgres-readonly-mcp), and its own
`server.json`, `governance.json` and `tools.json` pass this registry's checks.

## What it checks

| Check | Blocks or flags |
|---|---|
| `MTR-PIN` | npm/PyPI/NuGet/Cargo without an exact version; OCI images without an `@sha256` digest; MCPB without `fileSha256`; remotes without https. Remote servers are always flagged, since their code can change without notice |
| `MTR-PUB` | publisher namespaces not on the trusted list |
| `MTR-POISON` | tool and parameter descriptions that tell the model to ignore instructions, hide things from the user, read credential files, change how other tools are used, or send data out; invisible Unicode (zero-width, bidi, tag characters); very long descriptions |
| `MTR-SHADOW` | a tool with the same name as a tool on another approved server |
| `MTR-SCOPE` | requested tools the server doesn't offer; write access without a justification; wildcard egress; secrets; PII or PHI with outside connections. Tools offered but not requested are blocked for agents |
| `MTR-DRIFT` | an update that adds a tool or changes a description or input schema since the approved version, the "rug pull" pattern |

Blocking findings mean nobody can approve the submission. Review findings go in front of the approvers.

## Risk tiers and approvals

| Tier | When | Approvals | Expiry |
|---|---|---|---|
| low | read-only, public or internal data, no secrets or egress | owning team | 365 days |
| medium | write, secrets, egress, or confidential data | owning team and security | 365 days |
| high | PII or PHI, remote server, or write to confidential data, or write with egress | owning team and security | 180 days |

Nobody approves their own submission, one person can't fill both roles, and only the owning team can publish
updates to its server. Approving an update supersedes the old version, so each server has one approved version.

## Try it

Python 3.11 or later, no dependencies.

```bash
python -m mtr demo
```

```
== 1. Data platform submits a read-only PostgreSQL server
submission 1: pending
  [info  ] MTR-SCOPE  tools offered but not requested, and blocked: kill_session
  [review] MTR-SCOPE  needs secrets: PG_DSN; store them in the vault, never in client config

== 2. The submitter tries to approve it, then the right people do
  ksmith: refused, you can't approve your own submission
  rchen: recorded team approval; still needs security
  kdavis: approved and published io.github.jfaturoti/postgres-readonly-mcp 1.4.2

== 3. A notes server with a poisoned tool description and a floating version
submission 2: blocked
  [block ] MTR-PIN    npm package notes-helper-mcp must name an exact version, got ^2.0.0
  [block ] MTR-POISON save_note description contains invisible characters (U+200B)
  [block ] MTR-POISON save_note description asks the model to hide something from the user
  [block ] MTR-POISON save_note description references credential files
  [block ] MTR-SCOPE  network egress must name hosts, not wildcards
  ...
== 5. An update to the PostgreSQL server adds a tool and rewords another
  [review] MTR-DRIFT  new tool since the approved version: export_table
  [review] MTR-DRIFT  tool run_select changed its description or input schema

== 6. What each agent may use
  claims-assistant: ... postgres-readonly-mcp 1.4.2 -> run_select
    denied: io.github.jfaturoti/postgres-readonly-mcp kill_session (tool not approved)
    denied: io.github.unknown-dev/notes-helper (not approved)

== 8. Drift scan of a developer's MCP client config
  version_mismatch postgres-old  postgres-readonly-mcp 1.3.0 differs from the approved pin
  unapproved       notes         npm notes-helper-mcp is not an approved server
```

Tests and lint:

```bash
pip install pytest ruff
ruff check .
pytest -q
```

## Using it

```bash
python -m mtr submit examples/submissions/postgres-readonly-1.4.2 --as ksmith
python -m mtr approve 1 --as rchen          # team approval
python -m mtr approve 1 --as kdavis         # security approval, publishes
python -m mtr serve --port 8090             # GET /v0.1/servers, approved servers only
python -m mtr allowlist dba-review-agent    # what an agent may use, pinned
python -m mtr scan ~/code                   # exit 1 if any client config uses unapproved or unpinned servers
python -m mtr review-export --out q1-review.csv
python -m mtr expire && python -m mtr renewals --days 30
python -m mtr audit-verify
```

A submission is a folder with three files:

* `server.json`, in the [official registry format](https://modelcontextprotocol.io/registry/package-types)
* `governance.json`: owner, team, purpose, data classes, read or write, justification, egress hosts, secrets,
  requested tools
* `tools.json`: the server's `tools/list` result. The registry hashes it and compares every update against it

The read API follows the official registry's routes (`/v0.1/servers`, `/versions`, `/versions/latest`) and item
shape (`{"server": ..., "_meta": ...}`), with this registry's governance details under its own `_meta` key, as the
spec recommends for subregistries.

## Layout

```
mtr/              the registry (standard library only)
config/           trusted publishers, approver groups, agents (sample data)
examples/         sample submissions (good, poisoned, an update with drift) and a client config
docs/design.md    design, threat model and limits
docs/control-map.md  mapping to NIST AI RMF, ISO/IEC 42001, OWASP Top 10 for LLMs, MITRE ATLAS, NIST SP 800-53
tests/            pytest: one test per attack in the threat model
```

## Limits and roadmap

v1 decides and publishes; it does not sit in the call path. A client that ignores the registry can still connect
to anything, which is why the drift scan exists. Planned:

* **v2:** a gateway that checks each tool call against the agent's allowlist and logs it
* **v3:** request access to a tool from Slack through
  [access-request-bot](https://github.com/jfaturoti/access-request-bot)
* fetch `tools/list` live from a sandboxed run of the pinned package instead of trusting the submitted snapshot

This is a public project that builds on my MCP labs and on the least-privilege setup of an AI agent I run at work.
All names, servers and data here are made up.

## Releases and supply chain

* Every GitHub Action in CI is pinned to a full commit hash, and Dependabot proposes updates
  weekly.
* Tagging a version (`git tag v0.1.0 && git push --tags`) publishes the tagged source as a
  release with SHA-256 checksums, an SPDX SBOM, and build-provenance and SBOM attestations
  signed through Sigstore, with no long-lived signing keys. Check a download with:

  ```bash
  gh attestation verify mcp-tool-registry-0.1.0.tar.gz --repo jfaturoti/mcp-tool-registry
  ```
