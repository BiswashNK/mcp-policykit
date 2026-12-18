"""Policy-enforcing MCP proxy.

``PolicyProxy`` holds the protocol logic as pure functions over JSON-RPC messages,
so it can be unit-tested without processes. ``run_stdio_proxy`` wires it between
the MCP client (our stdin/stdout) and an upstream server subprocess.

Intercepted traffic:

* ``tools/list``  responses: tools the role may not call are removed.
* ``tools/call``  requests: checked against the policy; blocked calls are answered
  directly with ``isError: true`` so the model sees why, and never reach the server.
* ``tools/call``  responses: PII is redacted (if the role requires it) and the call
  is written to the audit log with latency and redaction counts.

Everything else (initialize, resources, prompts, notifications, server-initiated
requests) passes through unchanged.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLog
from .policy import Policy, PolicyEngine
from .redact import Redactor, redact_tool_result

Message = dict[str, Any]
STREAM_LIMIT = 64 * 1024 * 1024  # MCP results can be large; asyncio's 64 KiB default line limit is not enough


@dataclass
class _Pending:
    method: str
    started: float
    tool: str | None = None
    arguments: dict[str, Any] | None = None
    decision_reason: str | None = None
    monitored_denial: bool = False


@dataclass
class Routed:
    """Output of handling one message: what to send to each side."""

    to_server: list[Message] = field(default_factory=list)
    to_client: list[Message] = field(default_factory=list)


class PolicyProxy:
    def __init__(self, policy: Policy, role: str | None = None, audit: AuditLog | None = None) -> None:
        self.policy = policy
        self.engine = PolicyEngine(policy)
        self.role = self.engine.resolve_role(role)
        self.audit = audit or AuditLog(policy.audit.path)
        rc = policy.redaction
        self.redactor = Redactor.build(rc.detectors, [(c.name, c.pattern) for c in rc.custom], rc.replacement)
        self.pending: dict[Any, _Pending] = {}
        self.stats = {"allowed": 0, "blocked": 0, "monitored": 0, "redactions": 0}

    @property
    def _redacts(self) -> bool:
        return self.policy.roles[self.role].redact

    # ---- client -> server -------------------------------------------------

    def from_client(self, msg: Any) -> Routed:
        out = Routed()
        if not _is_request(msg):
            out.to_server.append(msg)
            return out
        method, rid = msg["method"], msg["id"]
        if method == "tools/list":
            self.pending[rid] = _Pending("tools/list", time.perf_counter())
            out.to_server.append(msg)
        elif method == "tools/call":
            self._on_tool_call(msg, out)
        else:
            out.to_server.append(msg)
        return out

    def _on_tool_call(self, msg: Message, out: Routed) -> None:
        params = msg.get("params") or {}
        tool = params.get("name", "")
        args = params.get("arguments") or {}
        decision = self.engine.evaluate(self.role, tool, args)
        if decision.forwarded:
            self.pending[msg["id"]] = _Pending(
                "tools/call", time.perf_counter(), tool, args, decision.reason, monitored_denial=not decision.allowed
            )
            out.to_server.append(msg)
            return
        self.stats["blocked"] += 1
        self._audit(tool, args, decision="deny", reason=decision.reason)
        out.to_client.append(
            {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "content": [{"type": "text", "text": f"Blocked by policy: {decision.reason}"}],
                    "isError": True,
                    # Required by the 2026-07-28 protocol revision; ignored by older clients.
                    "resultType": "complete",
                },
            }
        )

    # ---- server -> client -------------------------------------------------

    def from_server(self, msg: Any) -> Routed:
        out = Routed()
        if not _is_response(msg) or msg["id"] not in self.pending:
            out.to_client.append(msg)
            return out
        pending = self.pending.pop(msg["id"])
        if pending.method == "tools/list":
            out.to_client.append(self._filter_tools(msg))
        else:
            out.to_client.append(self._finish_call(msg, pending))
        return out

    def _filter_tools(self, msg: Message) -> Message:
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return msg
        if self.policy.mode == "monitor":
            return msg
        visible = [t for t in result["tools"] if self.engine.tool_visible(self.role, t.get("name", ""))]
        return {**msg, "result": {**result, "tools": visible}}

    def _finish_call(self, msg: Message, p: _Pending) -> Message:
        latency_ms = round((time.perf_counter() - p.started) * 1000, 1)
        if self._redacts:
            if isinstance(msg.get("result"), dict):
                msg = {**msg, "result": redact_tool_result(msg["result"], self.redactor)}
            elif self.policy.redaction.redact_errors and isinstance(msg.get("error"), dict):
                msg = {**msg, "error": self.redactor.redact(msg["error"])}
        counts = self.redactor.take_counts()
        self.stats["redactions"] += sum(counts.values())
        if p.monitored_denial:
            self.stats["monitored"] += 1
        else:
            self.stats["allowed"] += 1
        result = msg.get("result") if isinstance(msg.get("result"), dict) else None
        self._audit(
            p.tool or "",
            p.arguments,
            decision="monitor_deny" if p.monitored_denial else "allow",
            reason=p.decision_reason,
            latency_ms=latency_ms,
            is_error=bool(result and result.get("isError")) or "error" in msg,
            redactions=counts or None,
            result=result if self.policy.audit.include_results else None,
        )
        return msg

    # ---- audit ------------------------------------------------------------

    def _audit(self, tool: str, args: dict[str, Any] | None, **fields: Any) -> None:
        if not self.audit.enabled:
            return
        record: dict[str, Any] = {"role": self.role, "tool": tool}
        if self.policy.audit.include_arguments and args is not None:
            # Arguments are always redacted before they touch disk, regardless of role.
            record["arguments"] = self.redactor.redact(args)
            self.redactor.take_counts()
        record.update({k: v for k, v in fields.items() if v is not None})
        self.audit.write(**record)


def _is_request(msg: Any) -> bool:
    return isinstance(msg, dict) and "method" in msg and "id" in msg


def _is_response(msg: Any) -> bool:
    return isinstance(msg, dict) and "id" in msg and "method" not in msg and ("result" in msg or "error" in msg)


# ---- stdio transport ------------------------------------------------------


async def run_stdio_proxy(proxy: PolicyProxy, command: list[str], *, trace: bool = False) -> int:
    """Run ``command`` as the upstream MCP server and proxy our stdio to it. Returns its exit code."""
    upstream = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,  # upstream logs go straight to our stderr
        limit=STREAM_LIMIT,
        env=os.environ.copy(),
    )
    up_in, up_out = upstream.stdin, upstream.stdout
    assert up_in is not None and up_out is not None
    loop = asyncio.get_running_loop()

    client_in = asyncio.StreamReader(limit=STREAM_LIMIT)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(client_in), sys.stdin)
    w_transport, w_protocol = await loop.connect_write_pipe(asyncio.streams.FlowControlMixin, sys.stdout)
    client_out = asyncio.StreamWriter(w_transport, w_protocol, None, loop)
    write_lock = asyncio.Lock()

    async def send_client(m: Message) -> None:
        if trace:
            _log(f"-> client {json.dumps(m)[:2000]}")
        async with write_lock:
            client_out.write(_encode(m))
            await client_out.drain()

    async def send_server(m: Message) -> None:
        if trace:
            _log(f"-> server {json.dumps(m)[:2000]}")
        up_in.write(_encode(m))
        await up_in.drain()

    async def pump_client() -> None:
        while line := await client_in.readline():
            for msg in _decode(line):
                routed = proxy.from_client(msg)
                for m in routed.to_server:
                    await send_server(m)
                for m in routed.to_client:
                    await send_client(m)
        up_in.close()  # client hung up: let the server shut down cleanly

    async def pump_server() -> None:
        while line := await up_out.readline():
            for msg in _decode(line):
                for m in proxy.from_server(msg).to_client:
                    await send_client(m)

    client_task = asyncio.create_task(pump_client())
    server_task = asyncio.create_task(pump_server())
    await server_task  # server stdout closed -> session is over
    client_task.cancel()
    code = await upstream.wait()
    _log(
        f"session {proxy.audit.session} ended: {proxy.stats['allowed']} allowed, "
        f"{proxy.stats['blocked']} blocked, {proxy.stats['monitored']} monitored, "
        f"{proxy.stats['redactions']} redactions"
    )
    return code


def _encode(m: Message) -> bytes:
    return (json.dumps(m, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def _decode(line: bytes) -> list[Any]:
    line = line.strip()
    if not line:
        return []
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        _log(f"dropping non-JSON line ({len(line)} bytes)")
        return []
    return data if isinstance(data, list) else [data]  # tolerate legacy JSON-RPC batches


def _log(text: str) -> None:
    print(f"[mcp-policykit] {text}", file=sys.stderr, flush=True)
