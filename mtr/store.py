"""State in SQLite: submissions, approvals and approved server versions.

Status changes are compare-and-set, so two approvers acting at once cannot both move the
same submission, and an approval cannot land on a submission that was already rejected.
One connection is shared across the API server's threads under a short lock.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
create table if not exists submissions (
  id            integer primary key,
  name          text not null,
  version       text not null,
  submitter     text not null,
  team          text not null,
  tier          text not null check (tier in ('low','medium','high')),
  status        text not null check (status in ('blocked','pending','approved','rejected','revoked','expired',
                                                'superseded')),
  server_json   text not null,
  governance    text not null,
  tools_json    text not null,
  tools_sha256  text not null,
  findings      text not null,
  needs         text not null,
  created_at    real not null,
  decided_at    real,
  expires_at    real,
  decided_by    text,
  reason        text,
  unique (name, version)
);
create table if not exists approvals (
  submission_id integer not null references submissions(id),
  approver      text not null,
  role          text not null check (role in ('team','security')),
  approved_at   real not null,
  primary key (submission_id, role)
);
"""


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("pragma foreign_keys = on")
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def q(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, params).fetchall()

    def x(self, sql: str, params: tuple = ()) -> tuple[int, int]:
        with self._lock:
            cur = self._db.execute(sql, params)
            return cur.rowcount, int(cur.lastrowid or 0)

    def one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        rows = self.q(sql, params)
        return rows[0] if rows else None

    def add_submission(self, **row: object) -> int:
        # Column names come from this package's code, never from input.
        row.setdefault("created_at", time.time())
        cols, marks = ", ".join(row), ", ".join("?" for _ in row)
        return self.x(f"insert into submissions ({cols}) values ({marks})", tuple(row.values()))[1]

    def get(self, sid: int) -> sqlite3.Row | None:
        return self.one("select * from submissions where id = ?", (sid,))

    def by_version(self, name: str, version: str) -> sqlite3.Row | None:
        return self.one("select * from submissions where name = ? and version = ?", (name, version))

    def transition(self, sid: int, frm: str, to: str, **fields: object) -> bool:
        sets = ", ".join(["status = ?"] + [f"{k} = ?" for k in fields])
        n, _ = self.x(f"update submissions set {sets} where id = ? and status = ?", (to, *fields.values(), sid, frm))
        return n == 1

    def add_approval(self, sid: int, approver: str, role: str, at: float) -> bool:
        n, _ = self.x("insert or ignore into approvals values (?, ?, ?, ?)", (sid, approver, role, at))
        return n == 1

    def approvals(self, sid: int) -> list[sqlite3.Row]:
        return self.q("select * from approvals where submission_id = ? order by approved_at, rowid", (sid,))

    def approved(self) -> list[sqlite3.Row]:
        return self.q("select * from submissions where status = 'approved' order by name, id")

    def approved_for(self, name: str) -> sqlite3.Row | None:
        return self.one("select * from submissions where name = ? and status = 'approved' order by id desc limit 1",
                        (name,))

    def versions(self, name: str) -> list[sqlite3.Row]:
        return self.q("select * from submissions where name = ? order by id", (name,))

    def all(self) -> list[sqlite3.Row]:
        return self.q("select * from submissions order by id")


def dumps(obj: object) -> str:
    return json.dumps(obj, sort_keys=True)
