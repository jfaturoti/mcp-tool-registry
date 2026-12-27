import json
import os
import subprocess
import sys

from conftest import EX, ROOT


def run(tmp_path, *args):
    env = {**os.environ, "MTR_HOME": str(tmp_path)}
    return subprocess.run([sys.executable, "-m", "mtr", *args], cwd=ROOT, env=env, capture_output=True,
                          text=True, timeout=60)


def test_demo_runs():
    out = subprocess.run([sys.executable, "-m", "mtr", "demo"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "chain intact" in out.stdout and "submission 2: blocked" in out.stdout


def test_exit_codes_and_full_flow(tmp_path):
    assert run(tmp_path, "submit", str(EX / "notes-helper"), "--as", "ksmith").returncode == 1
    assert run(tmp_path, "submit", str(EX / "postgres-readonly-1.4.2"), "--as", "ksmith").returncode == 0
    assert run(tmp_path, "approve", "2", "--as", "ksmith").returncode == 2  # self-approval
    assert run(tmp_path, "approve", "2", "--as", "rchen").returncode == 0
    assert "published" in run(tmp_path, "approve", "2", "--as", "kdavis").stdout
    al = json.loads(run(tmp_path, "allowlist", "dba-review-agent").stdout)
    assert al["servers"][0]["allowedTools"] == ["list_tables", "describe_table", "run_select"]
    scan = run(tmp_path, "scan", str(ROOT / "examples" / "client-configs"))
    assert scan.returncode == 1 and "notes-helper-mcp" in scan.stdout
    review = run(tmp_path, "review-export")
    assert review.stdout.splitlines()[0].startswith("agent,agent_owner,server")
    assert run(tmp_path, "audit-verify").returncode == 0
    assert run(tmp_path, "submit", str(tmp_path / "missing"), "--as", "ksmith").returncode == 2
