"""Policy model and decision engine.

A policy answers one question for every tool call: *may this role call this tool
with these arguments right now?* Evaluation order (first failure wins):

1. Role exists.
2. Tool matches an ``allow`` glob for the role and no ``deny`` glob (deny wins).
3. Every argument rule that applies to (tool, role) passes.
4. The role's rate limit has capacity.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .ratelimit import RateLimiter

BUILTIN_DETECTORS = ("email", "phone", "ssn", "credit_card", "ipv4")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RateLimit(_Strict):
    calls: int = Field(gt=0, description="Calls allowed per window")
    per_seconds: float = Field(gt=0, description="Window length in seconds")


class Role(_Strict):
    description: str = ""
    allow: list[str] = Field(default_factory=list, description="Tool-name globs this role may call")
    deny: list[str] = Field(default_factory=list, description="Tool-name globs that are always blocked")
    redact: bool = Field(default=True, description="Redact PII in tool results for this role")
    rate_limit: RateLimit | None = None

    def permits(self, tool: str) -> tuple[bool, str]:
        for pattern in self.deny:
            if fnmatch.fnmatchcase(tool, pattern):
                return False, f"tool '{tool}' is denied for this role (matches '{pattern}')"
        for pattern in self.allow:
            if fnmatch.fnmatchcase(tool, pattern):
                return True, f"allowed by '{pattern}'"
        return False, f"tool '{tool}' is not in this role's allow list"


class ArgRule(_Strict):
    """Constraint on a single tool argument. Rules are skipped when the argument is absent."""

    tool: str = Field(description="Tool-name glob the rule applies to")
    arg: str = Field(description="Argument name; dotted paths reach into nested objects (e.g. 'filter.limit')")
    roles: list[str] | None = Field(default=None, description="Restrict the rule to these roles (default: all)")
    deny_pattern: str | None = Field(default=None, description="Regex that must NOT match the argument")
    allow_pattern: str | None = Field(default=None, description="Regex that MUST match the argument (full match)")
    max: float | None = None
    min: float | None = None
    one_of: list[Any] | None = None
    message: str | None = Field(default=None, description="Explanation returned to the model when the rule blocks")

    @field_validator("deny_pattern", "allow_pattern")
    @classmethod
    def _valid_regex(cls, v: str | None) -> str | None:
        if v is not None:
            _compile(v)
        return v

    @model_validator(mode="after")
    def _has_constraint(self) -> ArgRule:
        if all(x is None for x in (self.deny_pattern, self.allow_pattern, self.max, self.min, self.one_of)):
            raise ValueError(f"rule for {self.tool}.{self.arg} has no constraint")
        return self

    def applies(self, tool: str, role: str) -> bool:
        return fnmatch.fnmatchcase(tool, self.tool) and (self.roles is None or role in self.roles)

    def check(self, arguments: dict[str, Any]) -> str | None:
        """Return a violation message, or None if the arguments pass."""
        found, value = _lookup(arguments, self.arg)
        if not found:
            return None
        label = self.message or None
        if self.one_of is not None and value not in self.one_of:
            return label or f"'{self.arg}' must be one of {self.one_of}"
        if self.max is not None or self.min is not None:
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                return label or f"'{self.arg}' must be a number"
            if self.max is not None and value > self.max:
                return label or f"'{self.arg}' must be <= {self.max:g}"
            if self.min is not None and value < self.min:
                return label or f"'{self.arg}' must be >= {self.min:g}"
        if self.deny_pattern is not None or self.allow_pattern is not None:
            text = value if isinstance(value, str) else str(value)
            if self.deny_pattern is not None and re.search(self.deny_pattern, text):
                return label or f"'{self.arg}' matches a blocked pattern"
            if self.allow_pattern is not None and not re.fullmatch(self.allow_pattern, text):
                return label or f"'{self.arg}' does not match the allowed pattern"
        return None


class CustomDetector(_Strict):
    name: str
    pattern: str

    @field_validator("pattern")
    @classmethod
    def _valid_regex(cls, v: str) -> str:
        _compile(v)
        return v


class RedactionConfig(_Strict):
    detectors: list[str] = Field(default_factory=lambda: list(BUILTIN_DETECTORS))
    custom: list[CustomDetector] = Field(default_factory=list)
    replacement: str = "[REDACTED:{type}]"
    redact_errors: bool = Field(default=True, description="Also redact JSON-RPC error messages")

    @field_validator("detectors")
    @classmethod
    def _known(cls, v: list[str]) -> list[str]:
        unknown = sorted(set(v) - set(BUILTIN_DETECTORS))
        if unknown:
            raise ValueError(f"unknown detectors {unknown}; built-ins are {list(BUILTIN_DETECTORS)}")
        return v


class AuditConfig(_Strict):
    path: str | None = Field(default=None, description="JSONL file; omit to disable auditing")
    include_arguments: bool = True
    include_results: bool = False


class Policy(_Strict):
    version: Literal[1] = 1
    mode: Literal["enforce", "monitor"] = Field(
        default="enforce", description="'monitor' logs would-be denials but lets calls through"
    )
    default_role: str | None = None
    roles: dict[str, Role]
    rules: list[ArgRule] = Field(default_factory=list)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)

    @model_validator(mode="after")
    def _references(self) -> Policy:
        if not self.roles:
            raise ValueError("policy must define at least one role")
        if self.default_role is not None and self.default_role not in self.roles:
            raise ValueError(f"default_role '{self.default_role}' is not a defined role")
        for rule in self.rules:
            for r in rule.roles or []:
                if r not in self.roles:
                    raise ValueError(f"rule for {rule.tool}.{rule.arg} references unknown role '{r}'")
        return self

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        data = yaml.safe_load(Path(path).read_text())
        if not isinstance(data, dict):
            raise ValueError(f"{path}: policy file must be a YAML mapping")
        return cls.model_validate(data)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    enforced: bool = True  # False in monitor mode: the call goes through even if not allowed

    @property
    def forwarded(self) -> bool:
        return self.allowed or not self.enforced


class PolicyEngine:
    def __init__(self, policy: Policy, limiter: RateLimiter | None = None) -> None:
        self.policy = policy
        self.limiter = limiter or RateLimiter()
        for name, role in policy.roles.items():
            if role.rate_limit:
                self.limiter.configure(name, role.rate_limit.calls, role.rate_limit.per_seconds)

    def resolve_role(self, requested: str | None) -> str:
        role = requested or self.policy.default_role
        if role is None:
            raise ValueError("no role given and the policy has no default_role")
        if role not in self.policy.roles:
            raise ValueError(f"unknown role '{role}'; defined roles: {sorted(self.policy.roles)}")
        return role

    def tool_visible(self, role: str, tool: str) -> bool:
        r = self.policy.roles.get(role)
        return bool(r and r.permits(tool)[0])

    def evaluate(self, role: str, tool: str, arguments: dict[str, Any] | None, *, consume: bool = True) -> Decision:
        enforced = self.policy.mode == "enforce"
        r = self.policy.roles.get(role)
        if r is None:
            return Decision(False, f"unknown role '{role}'", enforced)
        ok, why = r.permits(tool)
        if not ok:
            return Decision(False, why, enforced)
        args = arguments or {}
        for rule in self.policy.rules:
            if rule.applies(tool, role):
                violation = rule.check(args)
                if violation:
                    return Decision(False, violation, enforced)
        if consume and not self.limiter.try_acquire(role):
            return Decision(False, f"rate limit exceeded for role '{role}'", enforced)
        return Decision(True, why, enforced)


def _compile(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as e:
        raise ValueError(f"invalid regex {pattern!r}: {e}") from None


def _lookup(obj: Any, dotted: str) -> tuple[bool, Any]:
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur
