"""Command-line interface: ``mcp-policykit {run,check,explain,verify}``."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from pydantic import ValidationError

from . import __version__
from .audit import AuditLog, verify
from .policy import Policy, PolicyEngine
from .proxy import PolicyProxy, run_stdio_proxy

ROLE_ENV = "MCP_POLICYKIT_ROLE"


def _load(path: str) -> Policy:
    try:
        return Policy.load(path)
    except FileNotFoundError:
        sys.exit(f"error: policy file not found: {path}")
    except ValidationError as e:
        lines = [f"  - {'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}" for err in e.errors()]
        sys.exit(f"error: invalid policy {path}\n" + "\n".join(lines))
    except ValueError as e:
        sys.exit(f"error: {e}")


def cmd_run(a: argparse.Namespace) -> int:
    command = a.command[1:] if a.command and a.command[0] == "--" else a.command
    if not command:
        sys.exit("error: missing upstream server command, e.g. `mcp-policykit run -p policy.yaml -- python server.py`")
    policy = _load(a.policy)
    if a.audit:
        policy.audit.path = a.audit
    try:
        proxy = PolicyProxy(policy, a.role or os.environ.get(ROLE_ENV), AuditLog(policy.audit.path))
    except ValueError as e:
        sys.exit(f"error: {e}")
    print(
        f"[mcp-policykit] role={proxy.role} mode={policy.mode} audit={policy.audit.path or 'off'}",
        file=sys.stderr,
        flush=True,
    )
    return asyncio.run(run_stdio_proxy(proxy, command, trace=a.trace or bool(os.environ.get("MCP_POLICYKIT_TRACE"))))


def cmd_check(a: argparse.Namespace) -> int:
    p = _load(a.policy)
    print(f"OK  {a.policy}: {len(p.roles)} roles, {len(p.rules)} rules, mode={p.mode}")
    for name, role in p.roles.items():
        rl = f", {role.rate_limit.calls}/{role.rate_limit.per_seconds:g}s" if role.rate_limit else ""
        print(f"    {name}: allow={role.allow} deny={role.deny} redact={role.redact}{rl}")
    return 0


def cmd_explain(a: argparse.Namespace) -> int:
    engine = PolicyEngine(_load(a.policy))
    try:
        args = json.loads(a.args) if a.args else {}
    except json.JSONDecodeError as e:
        sys.exit(f"error: --args is not valid JSON: {e}")
    role = engine.resolve_role(a.role)
    d = engine.evaluate(role, a.tool, args, consume=False)
    if d.allowed:
        verdict = "ALLOW"
    elif d.enforced:
        verdict = "DENY"
    else:
        verdict = "DENY (monitor mode: would be logged, not blocked)"
    print(f"{verdict}  role={role} tool={a.tool}\n  reason: {d.reason}")
    return 0 if d.allowed else 1


def cmd_verify(a: argparse.Namespace) -> int:
    if not Path(a.log).exists():
        sys.exit(f"error: audit log not found: {a.log}")
    r = verify(a.log)
    if r.ok:
        print(f"OK  {a.log}: {r.records} records, hash chain intact")
        return 0
    print(f"TAMPERED  {a.log}: line {r.line}: {r.error} ({r.records} records verified before it)")
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcp-policykit", description="Policy-enforcing proxy for MCP servers.")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run an MCP server behind the policy proxy (stdio)")
    r.add_argument("-p", "--policy", required=True, help="policy YAML file")
    r.add_argument("-r", "--role", help=f"role to enforce (default: ${ROLE_ENV} or the policy's default_role)")
    r.add_argument("--audit", help="override the audit log path from the policy")
    r.add_argument("--trace", action="store_true", help="log every JSON-RPC message to stderr (debugging)")
    r.add_argument("command", nargs=argparse.REMAINDER, help="upstream server command, after --")
    r.set_defaults(fn=cmd_run)

    c = sub.add_parser("check", help="validate a policy file")
    c.add_argument("policy")
    c.set_defaults(fn=cmd_check)

    e = sub.add_parser("explain", help="dry-run a single tool call against a policy")
    e.add_argument("policy")
    e.add_argument("-r", "--role")
    e.add_argument("-t", "--tool", required=True)
    e.add_argument("-a", "--args", help="tool arguments as JSON")
    e.set_defaults(fn=cmd_explain)

    v = sub.add_parser("verify", help="verify an audit log's hash chain")
    v.add_argument("log")
    v.set_defaults(fn=cmd_verify)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
