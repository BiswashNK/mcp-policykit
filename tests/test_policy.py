import pytest
from pydantic import ValidationError

from mcp_policykit.policy import Policy, PolicyEngine
from mcp_policykit.ratelimit import RateLimiter

from .conftest import EXAMPLE_POLICY, make_policy


class TestToolPermissions:
    def test_allow_glob(self, policy):
        e = PolicyEngine(policy)
        assert e.evaluate("analyst", "get_customer", {}).allowed
        assert e.evaluate("analyst", "run_sql", {"sql": "select 1"}).allowed

    def test_not_in_allow_list(self, policy):
        d = PolicyEngine(policy).evaluate("analyst", "delete_customer", {})
        assert not d.allowed
        assert "not in this role's allow list" in d.reason

    def test_deny_beats_allow(self):
        p = make_policy(roles={"r": {"allow": ["*"], "deny": ["delete_*"]}}, rules=[], default_role=None)
        e = PolicyEngine(p)
        assert e.evaluate("r", "get_x", {}).allowed
        d = e.evaluate("r", "delete_x", {})
        assert not d.allowed and "denied" in d.reason

    def test_unknown_role(self, policy):
        assert not PolicyEngine(policy).evaluate("intern", "get_customer", {}).allowed

    def test_glob_is_case_sensitive(self, policy):
        assert not PolicyEngine(policy).evaluate("analyst", "GET_customer", {}).allowed


class TestArgumentRules:
    def test_deny_pattern(self, policy):
        d = PolicyEngine(policy).evaluate("analyst", "run_sql", {"sql": "DROP TABLE users"})
        assert not d.allowed and d.reason == "read-only SQL"

    def test_max(self, policy):
        e = PolicyEngine(policy)
        assert e.evaluate("analyst", "run_sql", {"sql": "select 1", "limit": 1000}).allowed
        d = e.evaluate("analyst", "run_sql", {"sql": "select 1", "limit": 1001})
        assert not d.allowed and "<= 1000" in d.reason

    def test_numeric_rule_rejects_non_numbers(self, policy):
        d = PolicyEngine(policy).evaluate("analyst", "run_sql", {"sql": "select 1", "limit": "lots"})
        assert not d.allowed and "number" in d.reason

    def test_bool_is_not_a_number(self, policy):
        assert not PolicyEngine(policy).evaluate("analyst", "run_sql", {"sql": "x", "limit": True}).allowed

    def test_missing_argument_skips_rule(self, policy):
        assert PolicyEngine(policy).evaluate("analyst", "run_sql", {}).allowed

    def test_role_scoped_rule(self, policy):
        e = PolicyEngine(policy)
        assert not e.evaluate("support", "issue_refund", {"amount": 500}).allowed
        assert e.evaluate("admin", "issue_refund", {"amount": 500}).allowed

    def test_allow_pattern_is_full_match(self):
        p = make_policy(rules=[{"tool": "*", "arg": "id", "allow_pattern": r"C-\d{4}"}])
        e = PolicyEngine(p)
        assert e.evaluate("analyst", "get_x", {"id": "C-1234"}).allowed
        assert not e.evaluate("analyst", "get_x", {"id": "C-1234; drop"}).allowed

    def test_one_of_and_min(self):
        p = make_policy(
            rules=[
                {"tool": "get_*", "arg": "region", "one_of": ["us", "eu"]},
                {"tool": "get_*", "arg": "days", "min": 1},
            ]
        )
        e = PolicyEngine(p)
        assert e.evaluate("analyst", "get_x", {"region": "eu", "days": 7}).allowed
        assert not e.evaluate("analyst", "get_x", {"region": "apac"}).allowed
        assert not e.evaluate("analyst", "get_x", {"days": 0}).allowed

    def test_dotted_path(self):
        p = make_policy(rules=[{"tool": "get_*", "arg": "page.size", "max": 50}])
        e = PolicyEngine(p)
        assert e.evaluate("analyst", "get_x", {"page": {"size": 50}}).allowed
        assert not e.evaluate("analyst", "get_x", {"page": {"size": 51}}).allowed


class TestRateLimit:
    def test_bucket_refills(self):
        now = [0.0]
        limiter = RateLimiter(clock=lambda: now[0])
        p = make_policy(
            roles={"r": {"allow": ["*"], "rate_limit": {"calls": 2, "per_seconds": 10}}}, rules=[], default_role=None
        )
        e = PolicyEngine(p, limiter)
        assert e.evaluate("r", "t", {}).allowed
        assert e.evaluate("r", "t", {}).allowed
        d = e.evaluate("r", "t", {})
        assert not d.allowed and "rate limit" in d.reason
        now[0] = 5.0  # half the window -> one token back
        assert e.evaluate("r", "t", {}).allowed
        assert not e.evaluate("r", "t", {}).allowed

    def test_dry_run_does_not_consume(self):
        p = make_policy(
            roles={"r": {"allow": ["*"], "rate_limit": {"calls": 1, "per_seconds": 60}}}, rules=[], default_role=None
        )
        e = PolicyEngine(p)
        for _ in range(5):
            assert e.evaluate("r", "t", {}, consume=False).allowed
        assert e.evaluate("r", "t", {}).allowed

    def test_denied_calls_do_not_consume(self):
        p = make_policy(
            roles={"r": {"allow": ["ok"], "rate_limit": {"calls": 1, "per_seconds": 60}}}, rules=[], default_role=None
        )
        e = PolicyEngine(p)
        assert not e.evaluate("r", "nope", {}).allowed
        assert e.evaluate("r", "ok", {}).allowed


class TestModesAndRoles:
    def test_monitor_mode_forwards_denials(self):
        d = PolicyEngine(make_policy(mode="monitor")).evaluate("analyst", "delete_customer", {})
        assert not d.allowed and not d.enforced and d.forwarded

    def test_resolve_role(self, policy):
        e = PolicyEngine(policy)
        assert e.resolve_role(None) == "analyst"
        assert e.resolve_role("admin") == "admin"
        with pytest.raises(ValueError, match="unknown role"):
            e.resolve_role("intern")

    def test_no_role_and_no_default(self):
        with pytest.raises(ValueError, match="no default_role"):
            PolicyEngine(make_policy(default_role=None)).resolve_role(None)


class TestValidation:
    def test_example_policy_loads(self):
        p = Policy.load(EXAMPLE_POLICY)
        assert {"viewer", "analyst", "support", "admin"} <= set(p.roles)

    @pytest.mark.parametrize(
        "patch, match",
        [
            ({"default_role": "ghost"}, "default_role"),
            ({"rules": [{"tool": "x", "arg": "y"}]}, "no constraint"),
            ({"rules": [{"tool": "x", "arg": "y", "max": 1, "roles": ["ghost"]}]}, "unknown role"),
            ({"rules": [{"tool": "x", "arg": "y", "deny_pattern": "("}]}, "missing"),
            ({"redaction": {"detectors": ["dna"]}}, "unknown detectors"),
            ({"roles": {}}, "at least one role"),
            ({"surprise": 1}, "Extra inputs"),
        ],
    )
    def test_invalid(self, patch, match):
        with pytest.raises(ValidationError, match=match):
            make_policy(**patch)
