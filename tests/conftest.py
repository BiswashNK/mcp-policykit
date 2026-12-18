from pathlib import Path

import pytest

from mcp_policykit.policy import Policy

EXAMPLE_POLICY = Path(__file__).parent.parent / "examples" / "policy.yaml"


def make_policy(**overrides) -> Policy:
    base = {
        "version": 1,
        "default_role": "analyst",
        "roles": {
            "analyst": {"allow": ["get_*", "run_sql"], "redact": True},
            "support": {"allow": ["get_*", "issue_refund"], "deny": ["delete_*"]},
            "admin": {"allow": ["*"], "redact": False},
        },
        "rules": [
            {"tool": "run_sql", "arg": "sql", "deny_pattern": r"(?i)\b(drop|delete)\b", "message": "read-only SQL"},
            {"tool": "run_sql", "arg": "limit", "max": 1000},
            {"tool": "issue_refund", "arg": "amount", "roles": ["support"], "max": 250},
        ],
    }
    base.update(overrides)
    return Policy.model_validate(base)


@pytest.fixture
def policy() -> Policy:
    return make_policy()
