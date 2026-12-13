# Roja

**One policy gate in front of every tool an agent can call.**

Roja is a small, dependency-free Python package that answers a single
question — *may this action happen, and who said so?* — and records the
answer in a tamper-evident log. It gives an agent a kill switch, a declarative
allow/ask/deny policy, a taint check for content that came from outside, and
an MCP (Model Context Protocol) server so the same gate can sit in front of
any tool host.

It is deliberately boring: standard library only, no network, no database, no
daemon.

## Demo

- This project was built for **Agent Stack 48 — Tools & Toolkits for AI Agents**.
- Short walkthrough (1 min 50 s, captioned): [`docs/roja-demo.mp4`](docs/roja-demo.mp4)
- Project page: [`docs/index.html`](docs/index.html) · slides: [`docs/roja-slides.pdf`](docs/roja-slides.pdf)

## The problem

Agent instructions live in a prompt. Prompts are not a control: the model can
be talked out of them, and the code that actually runs a tool never sees them.
When an agent can send email, write files, publish pages, or move money, the
decision "is this allowed?" needs to live *outside* the model — in code that
the model cannot rewrite, applied to every call, with a log that survives the
session.

Roja is that chokepoint. Call `check()` before the tool, append the verdict to
the ledger, and treat anything other than `allow` as a stop.

## Quickstart

No install needed to try it:

```bash
cd roja

# allow
python3 -m roja.cli check --policy examples/dev-agent.json \
    --domain files --action read --json
# {"allow": true, "reason": "rule:read-local", ...}

# deny (the "never" list wins over everything)
python3 -m roja.cli check --policy examples/dev-agent.json \
    --domain bank --action transfer --json
echo $?          # 1

# ask — a human must approve
python3 -m roja.cli check --policy examples/dev-agent.json \
    --domain files --action write --json
echo $?          # 2
```

Optional install (adds the `roja` and `roja-mcp` entry points):

```bash
python3 -m pip install -e .
```

Exit codes are part of the interface:

| code | meaning |
| ---- | ------- |
| 0 | `allow` |
| 1 | `deny` or `halt` |
| 2 | `ask` — approval required, nothing happened |
| 3 | usage/policy/ledger error — nothing was allowed |

## Policy format

A policy is one JSON object. See `examples/` for three complete profiles.

```json
{
  "version": 1,
  "halted": false,
  "default_stance": "ask",
  "never": [
    {"domain": "bank", "reason": "irreversible money movement"}
  ],
  "rules": [
    {"id": "read-local", "match": {"domain": "files", "action": "read"}, "stance": "allow"},
    {"id": "write-local", "match": {"domain": "files", "action": "write"}, "stance": "ask"},
    {"id": "send-email", "match": {"domain": "email", "action": "send", "account": "work"}, "stance": "allow"}
  ],
  "taint": {"block_external_when_unverified": true}
}
```

| field | meaning |
| ----- | ------- |
| `version` | must be `1` |
| `halted` | kill switch; `true` turns every check into `halt` |
| `halt_reason` | optional free text shown in halt verdicts |
| `default_stance` | `allow` / `ask` / `deny` when no rule matches; missing means `ask` |
| `never` | list of `{domain, account, action, reason}`; a match is always `deny` |
| `rules` | ordered list of `{id, match, stance}`; the **first** match wins |
| `taint.block_external_when_unverified` | deny external actions on unverified content (default `true`) |

`match` fields (`domain`, `account`, `action`) are all optional. Each is an
exact string comparison, or `"*"` for "anything". A rule with `"match": {}`
matches every action, which is why rule order matters.

### Decision order (fail-closed)

1. empty `domain` or `action` → `deny` (`invalid_request`)
2. `halted` → `halt`
3. a `never` entry matches → `deny`
4. `external: true` and the content is unverified → `deny` (`tainted_external_content`)
5. the first matching rule → its stance
6. `default_stance` (missing → `ask`)

Every verdict has the same shape:

```json
{
  "allow": false,
  "stance": "ask",
  "rule_id": "write-local",
  "reason": "rule:write-local",
  "requires_approval": true
}
```

`ask` is `allow: false` on purpose: approval is a separate step, not something
the gate grants itself.

## Audit ledger

One JSON object per line, appended with an exclusive lock and `fsync`:

```json
{"seq":1,"ts":"2026-12-11T16:00:00Z","account":"work","action":"files:read","detail":"...","result":"allow","prev_hash":"","hash":"..."}
```

```
hash = sha256(prev_hash + "\n" + canonical_json(record without "hash"))
```

`roja verify --ledger audit.jsonl` returns `(ok, first_bad_seq)`. Any malformed
line, wrong sequence number, broken link, or edited field fails the chain and
reports the sequence at which the first problem appears. The CLI exits 1 and
prints the exact sequence.

The chain detects edits, deletions and reordering. It is **not** a signature:
someone who can rewrite the file *and* run the verifier can rebuild a
consistent chain. For that threat, keep the ledger (or its latest hash) on a
different machine or in an append-only sink.

## Taint: external content

`mark(source_id, content_sha256, origin)` records where a piece of content came
from. A marked source is unverified until an explicit decision flips it
(`verify_source()` or `mark(..., verified=True)`). When the policy asks for it,
an action with `external: true` is denied unless the source (and, if given,
the exact content hash) is verified.

```python
from roja import TaintStore

store = TaintStore("/var/lib/roja/taint.json")
store.mark("web:example.com/article", "<sha256>", origin="web")
# ... a human or trusted code reviews it ...
store.verify_source("web:example.com/article")
```

Then let the gate decide:

```bash
python3 -m roja.cli check --policy examples/dev-agent.json \
    --domain email --action send --external \
    --source-id web:example.com/article \
    --taint-file /var/lib/roja/taint.json --json
```

With no source id, or an unverified one, an external action is denied — that
is the fail-closed default. Set `taint.block_external_when_unverified` to
`false` only if your policy genuinely does not care where content came from.

## MCP server

`roja.mcp_server` speaks JSON-RPC 2.0 over stdio, one object per line, with no
dependencies. It reads `ROJA_POLICY`, `ROJA_LEDGER` and (optionally)
`ROJA_TAINT` from the environment.

```json
{
  "mcpServers": {
    "roja": {
      "command": "python3",
      "args": ["-m", "roja.mcp_server"],
      "env": {
        "ROJA_POLICY": "/absolute/path/policy.json",
        "ROJA_LEDGER": "/absolute/path/audit.jsonl"
      }
    }
  }
}
```

Supported methods: `initialize`, `tools/list`, `tools/call`. Unknown methods
return `-32601`; notifications get no response; malformed JSON returns
`-32700`.

| tool | purpose |
| ---- | ------- |
| `policy_check` | run the gate for `{domain, action, account?, external?, source_id?, content_sha256?}` and log the verdict when `ROJA_LEDGER` is set |
| `audit_append` | append `{account?, action, detail?, result?}` to the ledger |
| `ledger_verify` | verify the chain; returns `{ok, first_bad_seq}` |
| `halt` | set the kill switch (`{reason?}`) or clear it (`{resume: true}`) |

Tool failures come back as MCP tool results with `isError: true` and a JSON
payload, so a caller can distinguish "the tool refused" from "the server
broke".

Try it by hand:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | ROJA_POLICY=examples/dev-agent.json python3 -m roja.mcp_server
```

## Tests

```bash
python3 -m pytest -q
```

The suite covers policy lint, every branch of the decision precedence, ledger
tampering (edited field, deleted line, broken link, corrupt JSON, blank line),
taint persistence, the CLI end to end through subprocesses, and the MCP server
through real stdin/stdout pipes.

## Design note

The design is extracted and generalized from the guardrail of a production
personal agent that runs shell, browser, email and file tools under a single
policy gate with a hash-chained audit log and an external-content taint check.
This repository is a clean-room rewrite for release: no production code, data,
secrets or personal configuration is included.

## Limits and non-goals

- Single-writer assumption. Appends take a file lock, but the ledger is not a
  database; do not point many concurrent writers at one file.
- The policy file is trusted input. Protect it like code — review changes and
  keep it out of paths the agent can write.
- Taint is a provenance registry, not an identity system. A verified source is
  trusted for the hash that was marked; a different payload from the same
  source is not.
- No signing, no remote attestation, no network. Those belong in the layer
  around Roja.

## License

MIT. See [LICENSE](LICENSE).
