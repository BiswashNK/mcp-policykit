"""PII detection and redaction for arbitrary JSON values.

Detectors are deliberately conservative (validated octets for IPv4, Luhn check for
card numbers, reserved-range exclusion for SSNs) to keep false positives low on
the IDs, timestamps and amounts that tool results are full of.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE = re.compile(r"(?<![\w-])(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![\w-])")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"
)


def _luhn(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _card_ok(match: str) -> bool:
    digits = re.sub(r"\D", "", match)
    return 13 <= len(digits) <= 19 and _luhn(digits)


@dataclass(frozen=True)
class Detector:
    name: str
    pattern: re.Pattern[str]
    validate: Callable[[str], bool] | None = None


BUILTINS: dict[str, Detector] = {
    "email": Detector("email", _EMAIL),
    "ssn": Detector("ssn", _SSN),
    "credit_card": Detector("credit_card", _CARD, _card_ok),
    "phone": Detector("phone", _PHONE),
    "ipv4": Detector("ipv4", _IPV4),
}

# Order matters: card numbers before phones so a card isn't half-eaten as a phone number.
_ORDER = ("email", "ssn", "credit_card", "phone", "ipv4")


@dataclass
class Redactor:
    detectors: list[Detector]
    replacement: str = "[REDACTED:{type}]"
    # Distinct (type, value) pairs since the last take_counts(); the same email appearing in both
    # `content` and `structuredContent` counts once.
    _seen: set[tuple[str, str]] = field(default_factory=set)

    @classmethod
    def build(
        cls,
        names: Iterable[str],
        custom: Iterable[tuple[str, str]] = (),
        replacement: str = "[REDACTED:{type}]",
    ) -> Redactor:
        wanted = set(names)
        dets = [BUILTINS[n] for n in _ORDER if n in wanted]
        dets += [Detector(name, re.compile(pat)) for name, pat in custom]
        return cls(dets, replacement)

    def redact_text(self, text: str) -> str:
        for det in self.detectors:

            def _sub(m: re.Match[str], det: Detector = det) -> str:
                if det.validate and not det.validate(m.group(0)):
                    return m.group(0)
                self._seen.add((det.name, m.group(0)))
                return self.replacement.format(type=det.name)

            text = det.pattern.sub(_sub, text)
        return text

    def redact(self, value: Any) -> Any:
        """Return a redacted deep copy of any JSON-compatible value (dict keys are left alone)."""
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, list):
            return [self.redact(v) for v in value]
        if isinstance(value, dict):
            return {k: self.redact(v) for k, v in value.items()}
        return value

    def take_counts(self) -> dict[str, int]:
        """Return distinct redacted values per detector since the last call, and reset."""
        out = dict(Counter(kind for kind, _ in self._seen))
        self._seen.clear()
        return out


def redact_tool_result(result: dict[str, Any], redactor: Redactor) -> dict[str, Any]:
    """Redact an MCP ``CallToolResult``: text content, structured content and embedded resources.

    Binary payloads (image/audio blobs) are passed through untouched.
    """
    out = dict(result)
    if isinstance(out.get("content"), list):
        out["content"] = [_redact_block(b, redactor) for b in out["content"]]
    if "structuredContent" in out:
        out["structuredContent"] = redactor.redact(out["structuredContent"])
    return out


def _redact_block(block: Any, redactor: Redactor) -> Any:
    if not isinstance(block, dict):
        return block
    kind = block.get("type")
    if kind == "text" and isinstance(block.get("text"), str):
        return {**block, "text": redactor.redact_text(block["text"])}
    if kind == "resource" and isinstance(block.get("resource"), dict):
        res = block["resource"]
        if isinstance(res.get("text"), str):
            return {**block, "resource": {**res, "text": redactor.redact_text(res["text"])}}
    return block
