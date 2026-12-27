"""Command line: python -m mtr <command>

  submit FOLDER --as USER        check a submission (server.json, governance.json, tools.json)
  approve ID --as USER           add a team or security approval
  reject ID --as USER --reason   reject a pending or blocked submission
  revoke NAME --as USER --reason security pulls an approved server
  list | show ID                 what is in the registry and why
  serve [--host --port]          read API in the official registry's shape, approved servers only
  allowlist AGENT                what an agent may use, pinned
  review-export [--out FILE]     quarterly access review as CSV
  scan PATH                      find MCP client configs that use unapproved or unpinned servers
  expire                         end approvals past their expiry
  renewals [--days N]            approvals expiring soon
  audit-verify                   check the audit log's hash chain
  demo                           run the whole flow in a temporary folder

Exit codes: 0 ok, 1 findings (blocked submission, drift, broken audit chain), 2 bad input.
Settings: MTR_HOME (state and audit log, default ./var), MTR_CONFIG (default ./config).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from . import api, audit
from .agents import allowlist, review_rows, scan
from .audit import AuditLog
from .policy import PolicyError, load_agents, load_policy
from .schema import SubmissionError, load
from .store import Store
from .workflow import Registry, WorkflowError

ROOT = Path(__file__).resolve().parent.parent


def config_dir() -> Path:
    return Path(os.environ.get("MTR_CONFIG", str(ROOT / "config")))


def open_registry(home: Path, clock=time.time) -> Registry:
    return Registry(Store(home / "registry.db"), AuditLog(home / "audit.jsonl"),
                    load_policy(config_dir() / "policy.json"), clock=clock)


def print_findings(findings) -> None:
    for f in findings:
        print(f"  [{f.severity:6}] {f.check:10} {f.message}")


def cmd_submit(reg: Registry, folder: Path, user: str) -> int:
    sid, status, findings = reg.submit(load(folder, user))
    print(f"submission {sid}: {status}")
    print_findings(findings)
    return 1 if status == "blocked" else 0


def demo() -> int:
    ex = ROOT / "examples"
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        now = [time.time()]
        reg = open_registry(home, clock=lambda: now[0])

        def step(title: str) -> None:
            print(f"\n== {title}")

        step("1. Data platform submits a read-only PostgreSQL server")
        cmd_submit(reg, ex / "submissions/postgres-readonly-1.4.2", "ksmith")
        step("2. The submitter tries to approve it, then the right people do")
        for user in ("ksmith", "rchen", "kdavis"):
            try:
                print(f"  {user}: {reg.approve(user, 1)}")
            except WorkflowError as exc:
                print(f"  {user}: refused, {exc}")

        step("3. A notes server with a poisoned tool description and a floating version")
        cmd_submit(reg, ex / "submissions/notes-helper", "ksmith")
        try:
            reg.approve("kdavis", 2)
        except WorkflowError as exc:
            print(f"  kdavis: refused, {exc}")

        step("4. A remote ticketing server (write access, PII, outside connection) needs team and security")
        cmd_submit(reg, ex / "submissions/ticketing-remote", "ksmith")
        print(f"  jsmith: {reg.approve('jsmith', 3)}")
        print(f"  tnguyen: {reg.approve('tnguyen', 3)}")

        step("5. An update to the PostgreSQL server adds a tool and rewords another")
        cmd_submit(reg, ex / "submissions/postgres-readonly-1.5.0", "ksmith")
        why = "export_table would let agents pull whole tables; resubmit without it"
        print(f"  kdavis: {reg.reject('kdavis', 4, why)}")

        step("6. What each agent may use")
        for agent in load_agents(config_dir() / "agents.json").values():
            al = allowlist(reg.store, agent, now[0])
            print(f"  {agent.id}: " + "; ".join(f"{s['name']} {s['version']} -> {', '.join(s['allowedTools'])}"
                                                for s in al["servers"]))
            for d in al["denied"]:
                print(f"    denied: {d['server']} {d.get('tool', '')} ({d['reason']})".replace("  (", " ("))

        step("7. The registry API serves only approved servers")
        status, body = api.handle(reg.store, "/v0.1/servers", now[0])
        for s in body["servers"]:
            meta = s["_meta"][api.META_KEY]
            print(f"  {s['server']['name']} {s['server']['version']} tier={meta['tier']} "
                  f"approvedBy={[a['user'] for a in meta['approvedBy']]} expires={meta['expiresAt']}")

        step("8. Drift scan of a developer's MCP client config")
        for f in scan(reg.store, ex / "client-configs", now[0]):
            print(f"  {f.kind:16} {f.server:13} {f.detail}")

        step("9. Seven months later")
        now[0] += 200 * 86400
        print(f"  expired: {', '.join(reg.expire_due()) or 'none'}")

        ok, count, msg = audit.verify(home / "audit.jsonl")
        print(f"\nAudit log: {msg}")
        reg.store.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mtr", description="Private MCP registry with approvals and drift checks.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("submit")
    s.add_argument("folder", type=Path)
    s.add_argument("--as", dest="user", required=True)
    a = sub.add_parser("approve")
    a.add_argument("id", type=int)
    a.add_argument("--as", dest="user", required=True)
    r = sub.add_parser("reject")
    r.add_argument("id", type=int)
    r.add_argument("--as", dest="user", required=True)
    r.add_argument("--reason", required=True)
    v = sub.add_parser("revoke")
    v.add_argument("name")
    v.add_argument("--as", dest="user", required=True)
    v.add_argument("--reason", required=True)
    sub.add_parser("list")
    sh = sub.add_parser("show")
    sh.add_argument("id", type=int)
    sv = sub.add_parser("serve")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8090)
    al = sub.add_parser("allowlist")
    al.add_argument("agent")
    rv = sub.add_parser("review-export")
    rv.add_argument("--out", type=Path)
    sc = sub.add_parser("scan")
    sc.add_argument("path", type=Path)
    sc.add_argument("--json", action="store_true")
    sub.add_parser("expire")
    rn = sub.add_parser("renewals")
    rn.add_argument("--days", type=int, default=30)
    sub.add_parser("audit-verify")
    sub.add_parser("demo")
    args = p.parse_args(argv)
    home = Path(os.environ.get("MTR_HOME", "var"))

    try:
        if args.cmd == "demo":
            return demo()
        if args.cmd == "audit-verify":
            ok, count, msg = audit.verify(home / "audit.jsonl")
            print(msg)
            return 0 if ok else 1
        reg = open_registry(home)
        if args.cmd == "submit":
            return cmd_submit(reg, args.folder, args.user)
        if args.cmd == "approve":
            print(reg.approve(args.user, args.id))
            return 0
        if args.cmd == "reject":
            print(reg.reject(args.user, args.id, args.reason))
            return 0
        if args.cmd == "revoke":
            print(reg.revoke(args.user, args.name, args.reason))
            return 0
        if args.cmd == "list":
            for row in reg.store.all():
                print(f"{row['id']:>3} {row['status']:10} {row['tier']:6} {row['name']} {row['version']}")
            return 0
        if args.cmd == "show":
            row = reg.store.get(args.id)
            if row is None:
                print(f"no submission {args.id}", file=sys.stderr)
                return 2
            print(json.dumps({**dict(row), "findings": json.loads(row["findings"]),
                              "approvals": [dict(a) for a in reg.store.approvals(args.id)]}, indent=2, default=str))
            return 0
        if args.cmd == "serve":
            api.serve(reg.store, args.host, args.port)
            return 0
        agents = load_agents(config_dir() / "agents.json")
        if args.cmd == "allowlist":
            if args.agent not in agents:
                print(f"unknown agent {args.agent}", file=sys.stderr)
                return 2
            print(json.dumps(allowlist(reg.store, agents[args.agent]), indent=2))
            return 0
        if args.cmd == "review-export":
            rows = review_rows(reg.store, agents)
            out = args.out.open("w", newline="") if args.out else sys.stdout
            w = csv.DictWriter(out, fieldnames=list(rows[0]) if rows else ["agent"])
            w.writeheader()
            w.writerows(rows)
            return 0
        if args.cmd == "scan":
            findings = scan(reg.store, args.path)
            if args.json:
                print(json.dumps([f.__dict__ for f in findings], indent=2))
            else:
                for f in findings:
                    print(f"{f.kind:16} {f.file}  {f.server}: {f.detail}")
                print(f"{len(findings)} finding(s)")
            return 1 if findings else 0
        if args.cmd == "expire":
            ended = reg.expire_due()
            print(f"{len(ended)} approval(s) expired" + (f": {', '.join(ended)}" if ended else ""))
            return 0
        if args.cmd == "renewals":
            for row in reg.due_for_renewal(args.days):
                print(f"{row['name']} {row['version']} expires "
                      f"{time.strftime('%Y-%m-%d', time.gmtime(row['expires_at']))}")
            return 0
    except (SubmissionError, WorkflowError, PolicyError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2
