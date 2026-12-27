import copy
import json
import shutil
from pathlib import Path

import pytest

from mtr.audit import AuditLog
from mtr.policy import load_policy
from mtr.store import Store
from mtr.workflow import Registry

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "submissions"
DAY = 86400


class Clock:
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def reg(tmp_path, clock):
    r = Registry(Store(tmp_path / "registry.db"), AuditLog(tmp_path / "audit.jsonl"),
                 load_policy(ROOT / "config" / "policy.json"), clock=clock)
    yield r
    r.store.close()


@pytest.fixture
def make(tmp_path):
    """Copy an example submission and apply edits: make('postgres-readonly-1.4.2', server=fn, ...)."""
    counter = [0]

    def _make(example: str, server=None, governance=None, tools=None) -> Path:
        counter[0] += 1
        dest = tmp_path / f"sub{counter[0]}"
        shutil.copytree(EX / example, dest)
        for name, fn in (("server.json", server), ("governance.json", governance), ("tools.json", tools)):
            if fn:
                data = json.loads((dest / name).read_text())
                edited = copy.deepcopy(data)
                result = fn(edited)
                data = edited if result is None else result
                (dest / name).write_text(json.dumps(data))
        return dest
    return _make


def publish(reg, folder, submitter="ksmith", approvers=("rchen", "kdavis")):
    from mtr.schema import load
    sid, status, findings = reg.submit(load(folder, submitter))
    assert status == "pending", findings
    for a in approvers:
        reg.approve(a, sid)
    return sid
