"""End-to-end: a real MCP client talks to the demo server through the proxy subprocess."""

import json
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from mcp_policykit.audit import verify

ROOT = Path(__file__).parent.parent
POLICY = ROOT / "examples" / "policy.yaml"
SERVER = ROOT / "examples" / "demo_server.py"

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


def proxied(role: str, audit: Path) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "mcp_policykit",
            "run",
            "-p",
            str(POLICY),
            "-r",
            role,
            "--audit",
            str(audit),
            "--",
            sys.executable,
            str(SERVER),
        ],
    )


def text(result) -> str:
    return "".join(c.text for c in result.content if getattr(c, "type", None) == "text")


@pytest.mark.parametrize("mode", ["auto", "legacy"])  # 2026-07-28 stateless protocol and the initialize handshake
async def test_analyst_session(tmp_path, mode):
    audit = tmp_path / "audit.jsonl"
    async with Client(proxied("analyst", audit), mode=mode) as client:
        tools = {t.name for t in (await client.list_tools()).tools}
        assert tools == {"get_customer", "run_sql"}

        r = await client.call_tool("get_customer", {"customer_id": "C-1001"})
        body = text(r)
        assert "Dana Whitfield" in body
        for secret in ("dana.whitfield@example.com", "123-45-6789", "4111 1111 1111 1111", "555-0134"):
            assert secret not in body
        assert "[REDACTED:email]" in body and "[REDACTED:ssn]" in body and "[REDACTED:credit_card]" in body

        r = await client.call_tool("run_sql", {"sql": "DELETE FROM customers"})
        assert r.is_error and "read-only SQL" in text(r)

        r = await client.call_tool("delete_customer", {"customer_id": "C-1001"})
        assert r.is_error and "Blocked by policy" in text(r)

        r = await client.call_tool("get_customer", {"customer_id": "1001; drop"})
        assert r.is_error and "C-1234" in text(r)

    records = [json.loads(line) for line in audit.read_text().splitlines()]
    assert [r["decision"] for r in records] == ["allow", "deny", "deny", "deny"]
    assert records[0]["redactions"]["email"] == 1
    assert verify(audit).ok


async def test_admin_session_unredacted(tmp_path):
    audit = tmp_path / "audit.jsonl"
    async with Client(proxied("admin", audit)) as client:
        tools = {t.name for t in (await client.list_tools()).tools}
        assert {"delete_customer", "issue_refund"} <= tools
        r = await client.call_tool("get_customer", {"customer_id": "C-1002"})
        assert "luis@ortega.example.org" in text(r)


async def test_support_refund_cap(tmp_path):
    audit = tmp_path / "audit.jsonl"
    async with Client(proxied("support", audit)) as client:
        r = await client.call_tool("issue_refund", {"customer_id": "C-1002", "amount": 100})
        assert not r.is_error and "refunded $100.00" in text(r)
        r = await client.call_tool("issue_refund", {"customer_id": "C-1002", "amount": 900})
        assert r.is_error and "$250" in text(r)
