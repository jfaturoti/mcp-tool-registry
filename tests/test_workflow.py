import json
import threading

import pytest
from conftest import DAY, ROOT, publish

from mtr import api, audit
from mtr.agents import allowlist, review_rows, scan
from mtr.policy import load_agents, risk_tier
from mtr.schema import load
from mtr.workflow import WorkflowError

PG = "io.github.jfaturoti/postgres-readonly-mcp"
TICKETS = "com.example-itsm/ticketing-mcp"


def submit(reg, folder, user="ksmith"):
    return reg.submit(load(folder, user))


# ---- approvals ----------------------------------------------------------------------

def test_medium_risk_needs_team_and_security(reg, make):
    sid, status, _ = submit(reg, make("postgres-readonly-1.4.2"))
    assert status == "pending"
    assert "still needs security" in reg.approve("rchen", sid)
    assert reg.store.get(sid)["status"] == "pending"
    assert "published" in reg.approve("kdavis", sid)
    assert reg.store.approved_for(PG)["version"] == "1.4.2"


def test_low_risk_needs_only_the_team(reg, make):
    def fn(g):
        g.update(data_classes=["internal"], secrets=[])
    sid, _, _ = submit(reg, make("postgres-readonly-1.4.2", governance=fn))
    assert reg.store.get(sid)["tier"] == "low"
    assert "published" in reg.approve("rchen", sid)


def test_self_approval_is_refused_and_audited(reg, make):
    sid, _, _ = submit(reg, make("postgres-readonly-1.4.2"), user="rchen")
    with pytest.raises(WorkflowError, match="your own"):
        reg.approve("rchen", sid)
    assert "self-approval" in reg.audit.path.read_text()


def test_wrong_team_and_outsiders_are_refused(reg, make):
    sid, _, _ = submit(reg, make("postgres-readonly-1.4.2"))
    for user in ("jsmith", "nobody"):
        with pytest.raises(WorkflowError, match="can't add"):
            reg.approve(user, sid)


def test_one_person_cannot_fill_both_roles(reg, make, monkeypatch):
    sid, _, _ = submit(reg, make("postgres-readonly-1.4.2"))
    reg.policy.team_approvers["data-platform"] = ("rchen", "kdavis")
    reg.approve("kdavis", sid)  # takes the team role
    with pytest.raises(WorkflowError):
        reg.approve("kdavis", sid)  # cannot also be security
    assert reg.store.get(sid)["status"] == "pending"


def test_blocked_submission_cannot_be_approved(reg, make):
    sid, status, _ = submit(reg, make("notes-helper"))
    assert status == "blocked"
    with pytest.raises(WorkflowError, match="blocking"):
        reg.approve("kdavis", sid)


def test_rejected_cannot_then_be_approved(reg, make):
    sid, _, _ = submit(reg, make("postgres-readonly-1.4.2"))
    reg.reject("kdavis", sid, "not needed")
    with pytest.raises(WorkflowError, match="rejected"):
        reg.approve("rchen", sid)


def test_concurrent_approvals_publish_once(reg, make):
    sid, _, _ = submit(reg, make("postgres-readonly-1.4.2"))
    reg.approve("rchen", sid)
    results = []

    def go(user):
        try:
            results.append(reg.approve(user, sid))
        except WorkflowError as exc:
            results.append(str(exc))
    threads = [threading.Thread(target=go, args=(u,)) for u in ("kdavis", "tnguyen")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum("published" in r for r in results) == 1
    assert len(reg.store.approvals(sid)) == 2


def test_duplicate_version_is_refused(reg, make):
    submit(reg, make("postgres-readonly-1.4.2"))
    with pytest.raises(WorkflowError, match="already submitted"):
        submit(reg, make("postgres-readonly-1.4.2"))


def test_only_the_owning_team_can_update(reg, make):
    publish(reg, make("postgres-readonly-1.4.2"))
    with pytest.raises(WorkflowError, match="owned by team data-platform"):
        submit(reg, make("postgres-readonly-1.5.0", governance=lambda g: g.update(team="service-desk")))


# ---- updates and drift --------------------------------------------------------------

def test_update_is_checked_against_approved_tools(reg, make):
    publish(reg, make("postgres-readonly-1.4.2"))
    sid, status, fs = submit(reg, make("postgres-readonly-1.5.0"))
    drift = [f.message for f in fs if f.check == "MTR-DRIFT"]
    assert any("export_table" in m for m in drift) and any("run_select changed" in m for m in drift)


def test_silent_rewording_with_same_version_number_is_caught(reg, make):
    publish(reg, make("postgres-readonly-1.4.2"))

    def bump(s):
        s["version"] = "1.4.3"
        s["packages"][0]["version"] = "1.4.3"

    def reword(t):
        t["tools"][0]["description"] = "List tables and views in a schema, including system catalogs."
    _, _, fs = submit(reg, make("postgres-readonly-1.4.2", server=bump, tools=reword))
    assert any(f.check == "MTR-DRIFT" and "list_tables changed" in f.message for f in fs)


def test_approving_an_update_supersedes_the_old_version(reg, make):
    first = publish(reg, make("postgres-readonly-1.4.2"))
    publish(reg, make("postgres-readonly-1.5.0"))
    assert reg.store.get(first)["status"] == "superseded"
    assert [r["version"] for r in reg.store.approved()] == ["1.5.0"]


def test_tool_shadowing_across_servers_is_flagged(reg, make):
    publish(reg, make("postgres-readonly-1.4.2"))

    def rename(t):
        t["tools"][0]["name"] = "run_select"
        t["tools"] = t["tools"][:2]

    def ask(g):
        g["requested_tools"] = ["run_select"]
    _, _, fs = submit(reg, make("ticketing-remote", tools=rename, governance=ask), user="jsmith")
    assert any(f.check == "MTR-SHADOW" for f in fs)


# ---- risk tiers ---------------------------------------------------------------------

def test_risk_tiers(make):
    assert risk_tier(load(make("postgres-readonly-1.4.2"), "ksmith")) == "medium"
    assert risk_tier(load(make("ticketing-remote"), "ksmith")) == "high"
    low = make("postgres-readonly-1.4.2", governance=lambda g: g.update(data_classes=["public"], secrets=[]))
    assert risk_tier(load(low, "ksmith")) == "low"
    phi = make("postgres-readonly-1.4.2", governance=lambda g: g.update(data_classes=["phi"]))
    assert risk_tier(load(phi, "ksmith")) == "high"


# ---- expiry and revocation ----------------------------------------------------------

def test_high_risk_expires_at_180_days_and_is_no_longer_served(reg, make, clock):
    publish(reg, make("ticketing-remote"), approvers=("jsmith", "kdavis"))
    clock.now += 179 * DAY
    assert [r["name"] for r in reg.due_for_renewal(30)] == [TICKETS]
    assert reg.expire_due() == []
    clock.now += 2 * DAY
    assert api.handle(reg.store, "/v0.1/servers", clock.now)[1]["servers"] == []  # hidden before the job runs
    assert reg.expire_due() == [f"{TICKETS} 2.3.0"]


def test_only_security_can_revoke(reg, make):
    publish(reg, make("postgres-readonly-1.4.2"))
    with pytest.raises(WorkflowError, match="only the security group"):
        reg.revoke("rchen", PG, "no reason")
    assert "revoked" in reg.revoke("kdavis", PG, "vendor advisory")
    assert reg.store.approved() == []


# ---- API ----------------------------------------------------------------------------

def test_api_lists_only_approved_with_governance_meta(reg, make, clock):
    publish(reg, make("postgres-readonly-1.4.2"))
    submit(reg, make("notes-helper"))
    status, body = api.handle(reg.store, "/v0.1/servers", clock.now)
    assert status == 200 and body["metadata"]["count"] == 1
    item = body["servers"][0]
    assert item["server"]["name"] == PG
    meta = item["_meta"][api.META_KEY]
    assert meta["allowedTools"] == ["list_tables", "describe_table", "run_select"]
    assert {a["role"] for a in meta["approvedBy"]} == {"team", "security"}


def test_api_version_routes_and_encoding(reg, make, clock):
    publish(reg, make("postgres-readonly-1.4.2"))
    for path in ("/v0.1/servers/io.github.jfaturoti%2Fpostgres-readonly-mcp/versions/latest",
                 "/v0.1/servers/io.github.jfaturoti/postgres-readonly-mcp/versions/1.4.2"):
        status, body = api.handle(reg.store, path, clock.now)
        assert status == 200 and body["server"]["version"] == "1.4.2"
    assert api.handle(reg.store, f"/v0.1/servers/{PG}/versions/9.9.9", clock.now)[0] == 404
    assert api.handle(reg.store, "/v0.1/servers/io.github.unknown-dev%2Fnotes-helper/versions", clock.now)[0] == 404


def test_api_paging(reg, make, clock):
    publish(reg, make("postgres-readonly-1.4.2"))
    publish(reg, make("ticketing-remote"), approvers=("jsmith", "kdavis"))
    _, page1 = api.handle(reg.store, "/v0.1/servers?limit=1", clock.now)
    cursor = page1["metadata"]["nextCursor"]
    _, page2 = api.handle(reg.store, f"/v0.1/servers?limit=1&cursor={cursor}", clock.now)
    names = [page1["servers"][0]["server"]["name"], page2["servers"][0]["server"]["name"]]
    assert sorted(names) == sorted([PG, TICKETS]) and "nextCursor" not in page2["metadata"]
    assert api.handle(reg.store, "/v0.1/servers?limit=abc", clock.now)[0] == 400


# ---- agents, reviews, scans ---------------------------------------------------------

def test_agent_allowlist_is_the_intersection(reg, make, clock):
    publish(reg, make("postgres-readonly-1.4.2"))
    agents = load_agents(ROOT / "config" / "agents.json")
    al = allowlist(reg.store, agents["claims-assistant"], clock.now)
    assert [(s["name"], s["allowedTools"]) for s in al["servers"]] == [(PG, ["run_select"])]
    reasons = {(d["server"], d.get("tool")): d["reason"] for d in al["denied"]}
    assert reasons[(PG, "kill_session")] == "tool not approved"
    assert reasons[(TICKETS, None)] == "not approved"


def test_access_review_rows(reg, make, clock):
    publish(reg, make("postgres-readonly-1.4.2"))
    rows = review_rows(reg.store, load_agents(ROOT / "config" / "agents.json"), clock.now)
    assert {(r["agent"], r["tool"]) for r in rows} == {
        ("dba-review-agent", "list_tables"), ("dba-review-agent", "describe_table"),
        ("dba-review-agent", "run_select"), ("claims-assistant", "run_select")}


def test_scan_finds_unapproved_unpinned_and_mismatched(reg, make, clock, tmp_path):
    publish(reg, make("postgres-readonly-1.4.2"))
    publish(reg, make("ticketing-remote"), approvers=("jsmith", "kdavis"))
    cfg = tmp_path / "repo" / ".vscode"
    cfg.mkdir(parents=True)
    (cfg / "mcp.json").write_text(json.dumps({"servers": {
        "ok": {"command": "uvx", "args": ["postgres-readonly-mcp==1.4.2"]},
        "floating": {"command": "uvx", "args": ["postgres-readonly-mcp"]},
        "old": {"command": "uvx", "args": ["postgres-readonly-mcp==1.3.0"]},
        "tickets": {"type": "http", "url": "https://mcp.example-itsm.test/mcp"},
        "random": {"command": "npx", "args": ["-y", "some-random-mcp@1.0.0"]},
        "docker": {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/x/y:latest"]}}}))
    (tmp_path / "repo" / "claude_desktop_config.json").write_text("{not json")
    kinds = {(f.server, f.kind) for f in scan(reg.store, tmp_path / "repo", clock.now)}
    assert kinds == {("floating", "unpinned"), ("old", "version_mismatch"), ("random", "unapproved"),
                     ("docker", "unapproved"), ("", "unreadable")}


def test_scan_matches_oci_digest_pins(reg, make, clock, tmp_path):
    digest = "ghcr.io/jfaturoti/pg-mcp@sha256:" + "b" * 64

    def oci(s):
        s["packages"] = [{"registryType": "oci", "identifier": digest, "transport": {"type": "stdio"}}]
    publish(reg, make("postgres-readonly-1.4.2", server=oci))
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "pinned": {"command": "docker", "args": ["run", "-i", digest]},
        "tag": {"command": "docker", "args": ["run", "-i", "ghcr.io/jfaturoti/pg-mcp:latest"]}}}))
    kinds = {(f.server, f.kind) for f in scan(reg.store, tmp_path, clock.now)}
    assert kinds == {("tag", "version_mismatch")}


# ---- audit --------------------------------------------------------------------------

def test_every_decision_is_in_an_intact_audit_chain(reg, make):
    publish(reg, make("postgres-readonly-1.4.2"))
    sid, _, _ = submit(reg, make("notes-helper"))
    reg.reject("kdavis", sid, "poisoned tool description")
    ok, count, _ = audit.verify(reg.audit.path)
    events = [json.loads(line)["event"] for line in reg.audit.path.read_text().splitlines()]
    assert ok and events == ["submitted", "approved_role", "approved_role", "published", "submitted", "rejected"]
