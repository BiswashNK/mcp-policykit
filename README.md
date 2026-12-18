# mcp-policykit

[![CI](https://github.com/BiswashNK/mcp-policykit/actions/workflows/ci.yml/badge.svg)](https://github.com/BiswashNK/mcp-policykit/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**A policy layer for any MCP server.** Role-based tool access, argument guardrails, PII redaction and a
tamper-evident audit log, as a drop-in stdio proxy. No changes to your server code.

```
 Claude / Cursor / any MCP client
              │  JSON-RPC over stdio
              ▼
 ┌──────────────────────────────────────────────┐
 │ mcp-policykit (role = analyst)               │
 │  tools/list  → hide tools the role can't use │
 │  tools/call  → allow/deny + argument rules   │
 │               + rate limit                   │
 │  results     → redact PII                    │
 │  every call  → hash-chained audit log        │
 └──────────────────────────────────────────────┘
              │  unchanged protocol
              ▼
 Your MCP server (BigQuery, CRM, HR, billing…)
```

## Why

MCP servers usually expose every tool to every user, return raw data to the model, and leave no record of
what an agent did. That's fine on a laptop. It's not fine when the same server holds HR, billing and customer
data and is used by people in different roles. `mcp-policykit` puts one reviewable YAML file between
the agent and the server:

- **Least privilege per role:** a warehouse user's agent never even *sees* `delete_customer`.
- **Guardrails on arguments:** block write SQL, cap row limits, cap refund amounts, enforce ID formats.
- **PII never reaches the model:** emails, phones, SSNs, card numbers (Luhn-checked) and IPs are
  redacted from tool results, plus any custom patterns you add.
- **An audit trail you can trust:** every call is logged with role, decision, reason, latency and
  redaction counts, in a SHA-256 hash chain that detects edits, deletions and reordering.
- **Safe rollout:** `mode: monitor` logs what *would* be blocked without blocking anything.

## Quickstart

```bash
git clone https://github.com/BiswashNK/mcp-policykit && cd mcp-policykit
uv sync                     # or: pip install -e . mcp

uv run mcp-policykit check examples/policy.yaml
uv run mcp-policykit run -p examples/policy.yaml -r analyst -- python examples/demo_server.py
```

What an `analyst` session looks like against the [demo server](examples/demo_server.py) (real output):

```text
tools: ['get_customer', 'run_sql']          # delete_customer and issue_refund are hidden

get_customer{'customer_id': 'C-1001'} -> OK
  name: Dana Whitfield
  email: [REDACTED:email]
  phone: [REDACTED:phone]
  ssn: [REDACTED:ssn]
  card: [REDACTED:credit_card]
  plan: enterprise

run_sql{'sql': 'DELETE FROM customers'} -> ERROR
  Blocked by policy: Only read-only SQL (SELECT) is allowed

delete_customer{'customer_id': 'C-1001'} -> ERROR
  Blocked by policy: tool 'delete_customer' is not in this role's allow list
```

Blocked calls never reach your server. They're answered with `isError: true` and a reason, so the model
can explain or change course instead of retrying blindly.

## Use it with Claude Desktop, Claude Code or Cursor

Wrap the server command you already have:

```json
{
  "mcpServers": {
    "crm": {
      "command": "mcp-policykit",
      "args": ["run", "-p", "/path/to/policy.yaml", "-r", "support", "--",
               "python", "/path/to/crm_server.py"]
    }
  }
}
```

The role can also come from `MCP_POLICYKIT_ROLE` or the policy's `default_role`.

## Policy reference

```yaml
version: 1
mode: enforce               # enforce | monitor
default_role: viewer

roles:
  analyst:
    allow: ["get_*", "run_sql"]          # fnmatch globs, case-sensitive
    deny:  ["*_delete*"]                 # deny always wins over allow
    redact: true                         # redact PII in results (default true)
    rate_limit: { calls: 120, per_seconds: 60 }   # token bucket per role
  admin:
    allow: ["*"]
    redact: false                        # still audited

rules:                                   # argument constraints; skipped if the arg is absent
  - tool: run_sql
    arg: sql
    deny_pattern: '(?i)\b(insert|update|delete|drop|alter|truncate)\b'
    message: Only read-only SQL is allowed      # shown to the model when blocked
  - tool: run_sql
    arg: limit
    max: 1000
  - tool: issue_refund
    arg: amount
    roles: [support]                     # rule applies only to these roles
    max: 250
  - tool: "*"
    arg: filter.region                   # dotted paths reach nested arguments
    one_of: [us, eu]
  - tool: "*"
    arg: customer_id
    allow_pattern: 'C-\d{4}'             # full match required

redaction:
  detectors: [email, phone, ssn, credit_card, ipv4]
  custom:
    - { name: api_key, pattern: 'sk-[A-Za-z0-9]{20,}' }
  replacement: "[REDACTED:{type}]"

audit:
  path: ./audit.jsonl
  include_arguments: true    # arguments are always redacted before they're written
  include_results: false
```

Decision order for each `tools/call`: role exists → tool allowed and not denied → every applicable
argument rule passes → rate limit has capacity. The first failure is the reason returned to the model.
Policies are validated strictly: unknown keys, unknown roles in rules, rules with no constraint and invalid
regexes are rejected at startup.

## CLI

| Command | What it does |
|---|---|
| `mcp-policykit run -p POLICY [-r ROLE] [--audit FILE] [--trace] -- CMD…` | Run `CMD` as the upstream server behind the proxy |
| `mcp-policykit check POLICY` | Validate a policy and print a summary |
| `mcp-policykit explain POLICY -r ROLE -t TOOL [-a JSON]` | Dry-run one call (exit code 0 = allow, 1 = deny); handy in CI |
| `mcp-policykit verify AUDIT.jsonl` | Verify the audit log's hash chain |

```text
$ mcp-policykit explain examples/policy.yaml -r support -t issue_refund -a '{"customer_id":"C-1002","amount":900}'
DENY  role=support tool=issue_refund
  reason: Support can refund at most $250; escalate larger refunds to an admin
```

## Audit log

One JSON object per line:

```json
{"seq": 2, "ts": "2026-12-18T23:17:12.902+00:00", "session": "57cd77f3c6b7", "role": "analyst",
 "tool": "run_sql", "arguments": {"sql": "DELETE FROM customers"}, "decision": "deny",
 "reason": "Only read-only SQL (SELECT) is allowed",
 "prev_hash": "3d06fea5…", "hash": "b0075652…"}
```

`hash = sha256(prev_hash ‖ canonical_json(record))`. `mcp-policykit verify` recomputes the chain and
reports the first line that was edited, removed or reordered. The chain resumes across restarts. Ship the
file to append-only storage (S3 Object Lock, BigQuery, a SIEM) if you need protection against someone
rewriting the *whole* file.

## How it works

The proxy speaks newline-delimited JSON-RPC on both sides and is protocol-version agnostic. It intercepts
only `tools/list` responses, `tools/call` requests and `tools/call` responses. Everything else, including
`initialize`/`server/discover`, resources, prompts, notifications and server-initiated sampling, passes
through untouched. It's tested end to end with the official MCP Python SDK against both the 2026-07-28
stateless protocol and the classic `initialize` handshake.

The routing logic ([`proxy.py`](src/mcp_policykit/proxy.py)) is a pure function from message to routed
messages, so most behaviour is unit-tested without processes. [`test_e2e.py`](tests/test_e2e.py) runs a
real client → proxy → server session.

## Limitations (read before relying on it)

- **Defense in depth, not a substitute for backend permissions.** A regex SQL guard is not a SQL parser.
  Give your server read-only database credentials *and* use the policy layer.
- **Regex PII detection is best-effort.** It's tuned for low false positives, so it will miss things like
  names and free-text addresses. Add `custom` patterns for your own identifiers.
- **stdio transport only for now.** One proxy process enforces one role, which matches how desktop MCP
  clients launch servers. Streamable HTTP with per-request identity is on the roadmap.
- `resources/read` and `prompts/get` are passed through without redaction.

## Roadmap

- [ ] Streamable HTTP transport with role from an OAuth token claim
- [ ] Redaction for `resources/read` and `prompts/get`
- [ ] Per-tool rate limits and daily quotas
- [ ] Human-approval hook for high-risk tools
- [ ] OpenTelemetry spans for each tool call
- [ ] Publish to PyPI

## Development

```bash
uv sync
uv run pytest            # unit, CLI and end-to-end tests
uv run ruff check . && uv run ruff format --check .
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [MIT](LICENSE).
