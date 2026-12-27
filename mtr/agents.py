"""Agent allowlists, access reviews, and drift scanning of MCP client configs.

allowlist(agent)  what an agent may actually use: the intersection of what it asks for and
                  what is approved, with each server pinned to its approved package.
review_rows()     one row per agent, server and tool for a quarterly access review.
scan(folder)      reads MCP client configs found in a repo or home folder (mcp.json,
                  .mcp.json, .vscode/mcp.json, claude_desktop_config.json) and reports
                  servers that are not approved, not pinned, or pinned to another version.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from .policy import Agent
from .store import Store

CONFIG_NAMES = ("mcp.json", ".mcp.json", "claude_desktop_config.json")


@dataclass(frozen=True)
class ScanFinding:
    file: str
    server: str
    kind: str
    detail: str


def _approved_index(store: Store, now: float) -> dict[str, dict]:
    out = {}
    for row in store.approved():
        if row["expires_at"] and row["expires_at"] <= now:
            continue
        server = json.loads(row["server_json"])
        gov = json.loads(row["governance"])
        out[row["name"]] = {"row": row, "server": server, "allowed": set(gov["requested_tools"])}
    return out


def allowlist(store: Store, agent: Agent, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    approved = _approved_index(store, now)
    servers, denied = [], []
    for name, tools in sorted(agent.requests.items()):
        entry = approved.get(name)
        if entry is None:
            denied.append({"server": name, "reason": "not approved"})
            continue
        allowed = [t for t in tools if t in entry["allowed"]]
        for t in tools:
            if t not in entry["allowed"]:
                denied.append({"server": name, "tool": t, "reason": "tool not approved"})
        if allowed:
            servers.append({"name": name, "version": entry["row"]["version"], "tier": entry["row"]["tier"],
                            "packages": entry["server"].get("packages", []),
                            "remotes": entry["server"].get("remotes", []),
                            "allowedTools": allowed, "toolsSha256": entry["row"]["tools_sha256"]})
    return {"agent": agent.id, "owner": agent.owner, "servers": servers, "denied": denied}


def review_rows(store: Store, agents: dict[str, Agent], now: float | None = None) -> list[dict]:
    rows = []
    for agent in agents.values():
        al = allowlist(store, agent, now)
        for s in al["servers"]:
            expires = next((r["expires_at"] for r in store.approved() if r["name"] == s["name"]), None)
            for tool in s["allowedTools"]:
                rows.append({"agent": agent.id, "agent_owner": agent.owner, "server": s["name"],
                             "version": s["version"], "tool": tool, "tier": s["tier"],
                             "approval_expires": time.strftime("%Y-%m-%d", time.gmtime(expires)) if expires else "",
                             "keep": "", "reviewer": "", "notes": ""})
    return rows


# ---- drift scan ---------------------------------------------------------------------

NPX_RE = re.compile(r"^(@?[^@\s]+(?:/[^@\s]+)?)(?:@(.+))?$")


def _identify(entry: dict) -> tuple[str, str, str | None]:
    """Return (kind, identifier, version) from a client config entry."""
    if entry.get("url"):
        return "remote", entry["url"], None
    cmd = Path(str(entry.get("command", ""))).name
    args = [a for a in entry.get("args", []) if isinstance(a, str)]
    plain = [a for a in args if not a.startswith("-")]
    if cmd == "npx" and plain:
        m = NPX_RE.match(plain[0])
        if m:
            return "npm", m.group(1), m.group(2)
    if cmd in ("uvx", "pipx") and plain:
        pkg = plain[0]
        if "==" in pkg:
            name, ver = pkg.split("==", 1)
            return "pypi", name, ver
        return "pypi", pkg, None
    if cmd in ("docker", "podman") and "run" in args:
        image = next((a for a in reversed(plain) if "/" in a or ":" in a or "@" in a), plain[-1] if plain else "")
        return "oci", image, None
    return "command", " ".join([cmd, *args]).strip(), None


def _oci_repo(ref: str) -> str:
    """registry/namespace/repo with any tag or digest removed."""
    ref = ref.removeprefix("docker.io/").split("@", 1)[0]
    head, _, last = ref.rpartition("/")
    return f"{head}/{last.split(':', 1)[0]}" if head else last.split(":", 1)[0]


def _package_matches(kind: str, ident: str, version: str | None, server: dict) -> tuple[bool, bool]:
    """(same package, same pinned version)."""
    for p in server.get("packages", []):
        if p["registryType"] != kind:
            continue
        if kind == "oci":
            if _oci_repo(ident) == _oci_repo(p["identifier"]):
                return True, ident.removeprefix("docker.io/") == p["identifier"].removeprefix("docker.io/")
        elif p["identifier"] == ident:
            return True, version == str(p.get("version"))
    for r in server.get("remotes", []):
        if kind == "remote" and r["url"].rstrip("/") == ident.rstrip("/"):
            return True, True
    return False, False


def scan(store: Store, folder: Path, now: float | None = None) -> list[ScanFinding]:
    now = time.time() if now is None else now
    approved = _approved_index(store, now)
    findings: list[ScanFinding] = []
    files = [p for p in folder.rglob("*") if p.is_file() and (p.name in CONFIG_NAMES
                                                              or (p.name == "mcp.json" and p.parent.name == ".vscode"))]
    for path in sorted(files):
        rel = str(path.relative_to(folder))
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(ScanFinding(rel, "", "unreadable", str(exc)[:120]))
            continue
        entries = data.get("mcpServers") or data.get("servers") or {}
        if not isinstance(entries, dict):
            continue
        for label, entry in entries.items():
            if not isinstance(entry, dict):
                continue
            kind, ident, version = _identify(entry)
            match = None
            for name, a in approved.items():
                same, pinned = _package_matches(kind, ident, version, a["server"])
                if same:
                    match = (name, pinned)
                    break
            if match is None:
                findings.append(ScanFinding(rel, label, "unapproved", f"{kind} {ident} is not an approved server"))
                continue
            name, pinned = match
            if kind in ("npm", "pypi") and version is None:
                findings.append(ScanFinding(rel, label, "unpinned", f"{ident} runs without a version; approved "
                                                                    f"{approved[name]['row']['version']}"))
            elif not pinned:
                findings.append(ScanFinding(rel, label, "version_mismatch",
                                            f"{ident} {version or ''} differs from the approved pin".strip()))
    return findings
