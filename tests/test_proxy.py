"""Unit tests for the proxy's message routing, with no processes involved."""

import json

from mcp_policykit.audit import AuditLog, verify
from mcp_policykit.proxy import PolicyProxy

from .conftest import make_policy

TOOLS = [{"name": n, "inputSchema": {"type": "object"}} for n in ("get_customer", "run_sql", "delete_customer")]


def call(rid, name, args=None):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}


def ok(rid, text):
    return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}], "isError": False}}


def make(tmp_path, role="analyst", **overrides):
    p = make_policy(**overrides)
    return PolicyProxy(p, role, AuditLog(tmp_path / "audit.jsonl"))


def audit_records(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]


def test_passthrough_for_other_methods(tmp_path):
    px = make(tmp_path)
    for msg in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
    ):
        assert px.from_client(msg).to_server == [msg]
    srv = {"jsonrpc": "2.0", "id": 99, "method": "sampling/createMessage", "params": {}}
    assert px.from_server(srv).to_client == [srv]


def test_tools_list_is_filtered(tmp_path):
    px = make(tmp_path)
    px.from_client({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    out = px.from_server({"jsonrpc": "2.0", "id": 1, "result": {"tools": TOOLS, "nextCursor": "abc"}})
    result = out.to_client[0]["result"]
    assert [t["name"] for t in result["tools"]] == ["get_customer", "run_sql"]
    assert result["nextCursor"] == "abc"


def test_admin_sees_everything(tmp_path):
    px = make(tmp_path, role="admin")
    px.from_client({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    out = px.from_server({"jsonrpc": "2.0", "id": 1, "result": {"tools": TOOLS}})
    assert len(out.to_client[0]["result"]["tools"]) == 3


def test_blocked_call_never_reaches_server(tmp_path):
    px = make(tmp_path)
    out = px.from_client(call(7, "delete_customer", {"customer_id": "C-1"}))
    assert out.to_server == []
    reply = out.to_client[0]
    assert reply["id"] == 7 and reply["result"]["isError"] is True
    assert reply["result"]["content"][0]["text"].startswith("Blocked by policy:")
    rec = audit_records(tmp_path)[0]
    assert rec["decision"] == "deny" and rec["tool"] == "delete_customer" and rec["role"] == "analyst"


def test_argument_rule_blocks(tmp_path):
    px = make(tmp_path)
    out = px.from_client(call(3, "run_sql", {"sql": "drop table users"}))
    assert out.to_server == [] and "read-only SQL" in out.to_client[0]["result"]["content"][0]["text"]


def test_allowed_call_is_redacted_and_audited(tmp_path):
    px = make(tmp_path)
    req = call(5, "get_customer", {"customer_id": "C-1", "note": "from a@b.io"})
    assert px.from_client(req).to_server == [req]
    out = px.from_server(ok(5, "email: dana@example.com ssn: 123-45-6789"))
    text = out.to_client[0]["result"]["content"][0]["text"]
    assert text == "email: [REDACTED:email] ssn: [REDACTED:ssn]"
    rec = audit_records(tmp_path)[0]
    assert rec["decision"] == "allow"
    assert rec["redactions"] == {"email": 1, "ssn": 1}
    assert rec["arguments"]["note"] == "from [REDACTED:email]"  # args redacted on disk
    assert rec["latency_ms"] >= 0
    assert verify(tmp_path / "audit.jsonl").ok


def test_unredacted_role(tmp_path):
    px = make(tmp_path, role="admin")
    px.from_client(call(1, "get_customer"))
    out = px.from_server(ok(1, "dana@example.com"))
    assert out.to_client[0]["result"]["content"][0]["text"] == "dana@example.com"
    assert "redactions" not in audit_records(tmp_path)[0]


def test_error_response_is_redacted(tmp_path):
    px = make(tmp_path)
    px.from_client(call(1, "get_customer"))
    err = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "no row for dana@example.com"}}
    out = px.from_server(err)
    assert out.to_client[0]["error"]["message"] == "no row for [REDACTED:email]"
    assert audit_records(tmp_path)[0]["is_error"] is True


def test_monitor_mode(tmp_path):
    px = make(tmp_path, mode="monitor")
    req = call(1, "delete_customer")
    assert px.from_client(req).to_server == [req]
    px.from_server(ok(1, "deleted"))
    assert audit_records(tmp_path)[0]["decision"] == "monitor_deny"
    # tools/list is not filtered in monitor mode
    px.from_client({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    out = px.from_server({"jsonrpc": "2.0", "id": 2, "result": {"tools": TOOLS}})
    assert len(out.to_client[0]["result"]["tools"]) == 3


def test_unknown_response_ids_pass_through(tmp_path):
    px = make(tmp_path)
    msg = ok(42, "a@b.io")
    assert px.from_server(msg).to_client == [msg]


def test_no_audit_file_when_disabled(tmp_path):
    px = PolicyProxy(make_policy(), "analyst", AuditLog(None))
    px.from_client(call(1, "delete_customer"))
    assert not (tmp_path / "audit.jsonl").exists()
