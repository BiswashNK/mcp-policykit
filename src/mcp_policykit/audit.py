"""Tamper-evident audit log.

Each JSONL record carries ``prev_hash`` and ``hash = sha256(prev_hash || canonical_json(record))``.
Editing, deleting or reordering any line breaks the chain, which ``verify`` detects.
The chain resumes across restarts by reading the last record of an existing file.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _digest(prev_hash: str, record: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode() + _canonical(record)).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        self.session = uuid.uuid4().hex[:12]
        self._prev = GENESIS
        self._seq = 0
        if self.path and self.path.exists():
            last = _last_line(self.path)
            if last:
                rec = json.loads(last)
                self._prev, self._seq = rec["hash"], rec["seq"]
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def write(self, **fields: Any) -> dict[str, Any] | None:
        if not self.path:
            return None
        self._seq += 1
        record = {
            "seq": self._seq,
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "session": self.session,
            **fields,
            "prev_hash": self._prev,
        }
        record["hash"] = _digest(self._prev, record)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        self._prev = record["hash"]
        return record


@dataclass
class VerifyResult:
    ok: bool
    records: int
    error: str | None = None
    line: int | None = None


def verify(path: str | Path) -> VerifyResult:
    prev, expected_seq, n = GENESIS, None, 0
    with Path(path).open(encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError as e:
                return VerifyResult(False, n, f"invalid JSON: {e.msg}", lineno)
            claimed = rec.pop("hash", None)
            if rec.get("prev_hash") != prev:
                return VerifyResult(False, n, "chain broken: prev_hash does not match previous record", lineno)
            if claimed != _digest(prev, rec):
                return VerifyResult(False, n, "hash mismatch: record was modified", lineno)
            if expected_seq is not None and rec.get("seq") != expected_seq:
                return VerifyResult(False, n, f"sequence gap: expected {expected_seq}, got {rec.get('seq')}", lineno)
            expected_seq = rec.get("seq", 0) + 1
            prev, n = claimed, n + 1
    return VerifyResult(True, n)


def _last_line(path: Path) -> str | None:
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        end = f.tell()
        if end == 0:
            return None
        block, data = 4096, b""
        pos = end
        while pos > 0:
            step = min(block, pos)
            pos -= step
            f.seek(pos)
            data = f.read(step) + data
            lines = data.rstrip(b"\n").split(b"\n")
            if len(lines) > 1 or pos == 0:
                return lines[-1].decode() or None
    return None
