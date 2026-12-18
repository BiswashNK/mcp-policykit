# Changelog

## 0.1.0 (2026-12-18)

First release.

- stdio proxy for any MCP server (`mcp-policykit run … -- <server command>`)
- Role-based tool allow/deny globs; disallowed tools are hidden from `tools/list`
- Argument rules: `deny_pattern`, `allow_pattern`, `min`, `max`, `one_of`, dotted paths, role scoping
- Per-role token-bucket rate limiting
- PII redaction in tool results and error messages: email, phone, SSN, credit card (Luhn), IPv4, custom regex
- Hash-chained JSONL audit log with `verify` command
- `monitor` mode for shadow rollout
- `check` and `explain` commands for validating policies in CI
- Tested against the MCP 2026-07-28 protocol and the classic `initialize` handshake
