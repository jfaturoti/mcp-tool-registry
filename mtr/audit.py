"""Append-only, hash-chained audit log.

Each line is a JSON object that carries the SHA-256 of the line before it. Editing,
deleting or reordering any line breaks the chain, and `python -m mtr audit-verify` says
exactly where.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, record: dict) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        rec = json.loads(last)
        return rec["seq"], rec["hash"]

    def append(self, event: str, **fields: object) -> dict:
        seq, prev = self._last()
        record = {"seq": seq + 1, "ts": round(time.time(), 3), "event": event, **fields, "prev": prev}
        record["hash"] = _digest(prev, record)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return record


def verify(path: Path) -> tuple[bool, int, str]:
    """Return (ok, records_checked, message)."""
    if not path.exists():
        return False, 0, f"{path} does not exist"
    prev, expected_seq, count = GENESIS, 1, 0
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, count, f"line {lineno}: not valid JSON"
            stored = rec.pop("hash", None)
            if rec.get("prev") != prev:
                return False, count, f"line {lineno}: chain broken (prev does not match)"
            if rec.get("seq") != expected_seq:
                return False, count, f"line {lineno}: sequence gap"
            if _digest(prev, rec) != stored:
                return False, count, f"line {lineno}: record was changed"
            prev, expected_seq, count = stored, expected_seq + 1, count + 1
    return True, count, f"{count} records, chain intact"
