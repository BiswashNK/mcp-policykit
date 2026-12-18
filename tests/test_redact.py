import pytest

from mcp_policykit.redact import Redactor, redact_tool_result

ALL = ["email", "phone", "ssn", "credit_card", "ipv4"]


@pytest.fixture
def r() -> Redactor:
    return Redactor.build(ALL)


@pytest.mark.parametrize(
    "text, kind",
    [
        ("reach me at jane.doe+work@example.co.uk today", "email"),
        ("call (415) 555-0134", "phone"),
        ("call 415-555-0134", "phone"),
        ("call +1 212.555.0199", "phone"),
        ("ssn 123-45-6789", "ssn"),
        ("visa 4111 1111 1111 1111", "credit_card"),
        ("mc 5555-5555-5555-4444", "credit_card"),
        ("amex 378282246310005", "credit_card"),
        ("host 10.0.12.7 down", "ipv4"),
    ],
)
def test_detects(r, text, kind):
    out = r.redact_text(text)
    assert f"[REDACTED:{kind}]" in out
    assert r.take_counts() == {kind: 1}


@pytest.mark.parametrize(
    "text",
    [
        "order 1234567890123 shipped",  # 13 digits, fails Luhn
        "invoice 4111 1111 1111 1112",  # fails Luhn
        "ssn-like 000-12-3456 and 666-12-3456 and 900-12-3456",  # reserved SSN ranges
        "version 1.2.3.4.5",  # not an IP (dotted run too long)
        "address 256.1.1.1",  # invalid octet
        "timestamp 2026-12-14 20:25:40",
        "total $300,000.00 across 26 clients",
        "sku ABC-123-4567-XYZ",
    ],
)
def test_ignores_lookalikes(r, text):
    assert r.redact_text(text) == text


def test_card_not_mistaken_for_phone(r):
    assert r.redact_text("4111 1111 1111 1111") == "[REDACTED:credit_card]"


def test_custom_detector_and_replacement():
    r = Redactor.build(["email"], custom=[("employee_id", r"EMP-\d{6}")], replacement="<{type}>")
    assert r.redact_text("EMP-004213 / a@b.io") == "<employee_id> / <email>"


def test_only_selected_detectors(r):
    only_email = Redactor.build(["email"])
    assert only_email.redact_text("123-45-6789 a@b.io") == "123-45-6789 [REDACTED:email]"


def test_nested_json_keys_untouched(r):
    data = {"a@b.io": ["x", {"contact": "ping c@d.io"}], "n": 5, "ok": True, "none": None}
    out = r.redact(data)
    assert out == {"a@b.io": ["x", {"contact": "ping [REDACTED:email]"}], "n": 5, "ok": True, "none": None}
    assert data["a@b.io"][1]["contact"] == "ping c@d.io"  # input not mutated


def test_tool_result_blocks(r):
    result = {
        "content": [
            {"type": "text", "text": "email a@b.io"},
            {"type": "image", "data": "a@b.io-not-text", "mimeType": "image/png"},
            {"type": "resource", "resource": {"uri": "file:///x", "text": "ssn 123-45-6789"}},
        ],
        "structuredContent": {"phone": "415-555-0134"},
        "isError": False,
    }
    out = redact_tool_result(result, r)
    assert out["content"][0]["text"] == "email [REDACTED:email]"
    assert out["content"][1]["data"] == "a@b.io-not-text"  # binary untouched
    assert out["content"][2]["resource"]["text"] == "ssn [REDACTED:ssn]"
    assert out["structuredContent"] == {"phone": "[REDACTED:phone]"}
    assert r.take_counts() == {"email": 1, "ssn": 1, "phone": 1}
