"""Submission lifecycle: submit, check, approve or reject, publish, supersede, revoke, expire.

Rules enforced here:
  * A submission with any blocking finding is stored as 'blocked' and cannot be approved.
  * Nobody approves their own submission.
  * A team approval must come from the owning team's approvers; a security approval from
    the security group. Medium and high risk need both. One person cannot fill both roles.
  * Only one version of a server is approved at a time. Approving a new version supersedes
    the old one, and the update is checked against the old version's tools.
  * Approvals expire (180 days for high risk, 365 otherwise) and must be renewed.
"""

from __future__ import annotations

import json
import time

from . import checks
from .audit import AuditLog
from .policy import EXPIRY_DAYS, Policy, required_groups, risk_tier
from .schema import Submission, Tool, validate_tools
from .store import Store, dumps

DAY = 86400


class WorkflowError(ValueError):
    pass


def _tools_from(row) -> list[Tool]:
    return validate_tools(json.loads(row["tools_json"]))


class Registry:
    def __init__(self, store: Store, audit: AuditLog, policy: Policy, clock=time.time) -> None:
        self.store, self.audit, self.policy, self.clock = store, audit, policy, clock

    def approved_tool_owners(self) -> dict[str, str]:
        owners = {}
        for row in self.store.approved():
            for t in json.loads(row["tools_json"]):
                owners.setdefault(t["name"], row["name"])
        return owners

    def submit(self, sub: Submission) -> tuple[int, str, list[checks.Finding]]:
        if self.store.by_version(sub.name, sub.version):
            raise WorkflowError(f"{sub.name} {sub.version} was already submitted; publish a new version")
        current = self.store.approved_for(sub.name)
        previous = _tools_from(current) if current else None
        if current and current["team"] != sub.governance.team:
            raise WorkflowError(f"{sub.name} is owned by team {current['team']}; only that team can update it")
        findings = checks.run_all(sub, trusted=set(self.policy.trusted_publishers),
                                  approved_tools=self.approved_tool_owners(), previous=previous)
        tier = risk_tier(sub)
        status = "blocked" if checks.blocked(findings) else "pending"
        sid = self.store.add_submission(
            name=sub.name, version=sub.version, submitter=sub.submitter, team=sub.governance.team, tier=tier,
            status=status, server_json=dumps(sub.server), governance=dumps(sub.governance.__dict__),
            tools_json=dumps([{"name": t.name, "description": t.description, "inputSchema": t.input_schema}
                              for t in sub.tools]),
            tools_sha256=sub.tools_sha256(), findings=dumps([f.__dict__ for f in findings]),
            needs=dumps(required_groups(tier)), created_at=self.clock())
        self.audit.append("submitted", submission=sid, server=sub.name, version=sub.version, by=sub.submitter,
                          tier=tier, status=status, blocking=sum(f.severity == "block" for f in findings),
                          tools_sha256=sub.tools_sha256())
        return sid, status, findings

    def _role_for(self, user: str, row) -> str | None:
        needs = json.loads(row["needs"])
        done = {a["role"] for a in self.store.approvals(row["id"])}
        already = {a["approver"] for a in self.store.approvals(row["id"])}
        if user in already:
            return None
        if "team" in needs and "team" not in done and user in self.policy.team_approvers.get(row["team"], ()):
            return "team"
        if "security" in needs and "security" not in done and user in self.policy.security:
            return "security"
        return None

    def approve(self, user: str, sid: int) -> str:
        row = self.store.get(sid)
        if row is None:
            raise WorkflowError(f"no submission {sid}")
        if row["status"] == "blocked":
            raise WorkflowError(f"submission {sid} has blocking findings and cannot be approved")
        if row["status"] != "pending":
            raise WorkflowError(f"submission {sid} is {row['status']}")
        if user == row["submitter"]:
            self.audit.append("approval_refused", submission=sid, by=user, reason="self-approval")
            raise WorkflowError("you can't approve your own submission")
        role = self._role_for(user, row)
        if role is None:
            self.audit.append("approval_refused", submission=sid, by=user, reason="not an eligible approver")
            raise WorkflowError(f"{user} can't add an approval this submission still needs")
        now = self.clock()
        if not self.store.add_approval(sid, user, role, now):
            raise WorkflowError("that approval was already recorded")
        self.audit.append("approved_role", submission=sid, by=user, role=role)
        done = {a["role"] for a in self.store.approvals(sid)}
        if not set(json.loads(row["needs"])) <= done:
            return f"recorded {role} approval; still needs {', '.join(sorted(set(json.loads(row['needs'])) - done))}"
        expires = now + EXPIRY_DAYS[row["tier"]] * DAY
        if not self.store.transition(sid, "pending", "approved", decided_at=now, decided_by=user, expires_at=expires):
            raise WorkflowError(f"submission {sid} changed while approving")
        # Only one approved version per server. Supersede every other approved version, which
        # also covers two updates approved at the same moment.
        for other in self.store.q("select id from submissions where name = ? and status = 'approved' and id != ?",
                                  (row["name"], sid)):
            if self.store.transition(other["id"], "approved", "superseded", reason=f"replaced by {row['version']}"):
                self.audit.append("superseded", submission=other["id"], by_submission=sid)
        self.audit.append("published", submission=sid, server=row["name"], version=row["version"],
                          expires_at=round(expires))
        return f"approved and published {row['name']} {row['version']}"

    def reject(self, user: str, sid: int, reason: str) -> str:
        row = self.store.get(sid)
        if row is None:
            raise WorkflowError(f"no submission {sid}")
        if user not in self.policy.security and user not in self.policy.team_approvers.get(row["team"], ()):
            raise WorkflowError(f"{user} can't reject this submission")
        reason = " ".join(reason.split())[:300]
        for frm in ("pending", "blocked"):
            if self.store.transition(sid, frm, "rejected", decided_by=user, decided_at=self.clock(), reason=reason):
                self.audit.append("rejected", submission=sid, by=user, reason=reason)
                return f"rejected submission {sid}"
        raise WorkflowError(f"submission {sid} is {row['status']}")

    def revoke(self, user: str, name: str, reason: str) -> str:
        if user not in self.policy.security:
            raise WorkflowError("only the security group can revoke an approved server")
        row = self.store.approved_for(name)
        if row is None:
            raise WorkflowError(f"{name} has no approved version")
        reason = " ".join(reason.split())[:300]
        self.store.transition(row["id"], "approved", "revoked", decided_by=user, decided_at=self.clock(), reason=reason)
        self.audit.append("revoked", submission=row["id"], server=name, by=user, reason=reason)
        return f"revoked {name} {row['version']}"

    def expire_due(self) -> list[str]:
        ended = []
        for row in self.store.approved():
            if row["expires_at"] and row["expires_at"] <= self.clock():
                if self.store.transition(row["id"], "approved", "expired", reason="approval expired"):
                    self.audit.append("expired", submission=row["id"], server=row["name"])
                    ended.append(f"{row['name']} {row['version']}")
        return ended

    def due_for_renewal(self, within_days: int = 30) -> list:
        limit = self.clock() + within_days * DAY
        return [r for r in self.store.approved() if r["expires_at"] and r["expires_at"] <= limit]
