# Contributing

Thanks for helping. Issues and PRs are welcome.

## Setup

```bash
git clone https://github.com/BiswashNK/mcp-policykit && cd mcp-policykit
uv sync
uv run pytest
```

## Guidelines

- **Security-sensitive behaviour needs a test.** Any change to what gets allowed, denied, redacted or
  logged must come with a test that would fail without it.
- **Fail closed.** Unknown roles, malformed rules and unexpected input should deny, not allow.
- **Keep the proxy protocol-agnostic.** Intercept only what the policy needs; pass everything else through
  byte-for-byte equivalent.
- **Low false positives in redaction.** New detectors need positive *and* look-alike negative test cases
  (see `tests/test_redact.py`).
- Run `uv run ruff check . && uv run ruff format .` before pushing.

## Reporting vulnerabilities

Please don't open a public issue for a bypass. Email biswashkunwar81@gmail.com with a reproduction, and
you'll get a reply within a few days.
