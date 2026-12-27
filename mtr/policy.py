"""Organization settings: trusted publishers, approver groups, risk rules and agents.

config/policy.json holds the publishers and groups; config/agents.json lists the AI
agents, who owns each one, and which servers and tools each one asks for.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .schema import USER_RE, Submission

AGENT_RE = re.compile(r"^[a-z][a-z0-9-]{2,39}$")
EXPIRY_DAYS = {"low": 365, "medium": 365, "high": 180}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    trusted_publishers: frozenset[str]
    team_approvers: dict[str, tuple[str, ...]]
    security: tuple[str, ...]


@dataclass(frozen=True)
class Agent:
    id: str
    owner: str
    purpose: str
    requests: dict[str, tuple[str, ...]]


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise PolicyError(msg)


def load_policy(path: Path) -> Policy:
    data = json.loads(path.read_text(encoding="utf-8"))
    pubs = frozenset(data.get("trusted_publishers", []))
    teams = {t: tuple(m) for t, m in data.get("team_approvers", {}).items()}
    security = tuple(data.get("security", []))
    for user in [u for m in teams.values() for u in m] + list(security):
        _need(bool(USER_RE.match(user)), f"bad username {user!r} in policy")
    _need(bool(security), "policy needs at least one security approver")
    return Policy(pubs, teams, security)


def load_agents(path: Path) -> dict[str, Agent]:
    data = json.loads(path.read_text(encoding="utf-8"))
    agents = {}
    for raw in data.get("agents", []):
        aid = raw.get("id", "")
        _need(bool(AGENT_RE.match(aid)), f"bad agent id {aid!r}")
        _need(aid not in agents, f"duplicate agent {aid}")
        _need(bool(USER_RE.match(raw.get("owner", ""))), f"{aid}: owner must be a username")
        requests = {name: tuple(tools) for name, tools in raw.get("servers", {}).items()}
        agents[aid] = Agent(aid, raw["owner"], raw.get("purpose", ""), requests)
    return agents


def risk_tier(sub: Submission) -> str:
    g = sub.governance
    classes = set(g.data_classes)
    remote = bool(sub.server.get("remotes"))
    if classes & {"pii", "phi"} or (g.access == "write" and "confidential" in classes) or remote or (
            g.egress and g.access == "write"):
        return "high"
    if g.access == "write" or g.secrets or g.egress or "confidential" in classes:
        return "medium"
    return "low"


def required_groups(tier: str) -> list[str]:
    """Which approvals a tier needs. 'team' means an approver for the owning team."""
    return ["team"] if tier == "low" else ["team", "security"]
