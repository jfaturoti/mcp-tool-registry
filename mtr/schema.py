"""Load and validate a submission: the server's server.json, its governance request, and a
snapshot of the tools it exposes.

server.json follows the official MCP Registry format (name in reverse-DNS form, version,
packages with registryType/identifier/version/transport, or remotes with type/url). Only
the fields this registry relies on are validated here; other fields pass through untouched.

governance.json is this registry's own request: who owns the server, why it is needed,
what data it touches, read or write, where it may connect, which secrets it needs, and
which tools are requested.

tools.json is the result of the server's tools/list call (name, description, inputSchema).
The submitter captures it; the registry stores a hash of it and compares every update
against it, so a server cannot quietly add or reword tools after approval.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]/[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
USER_RE = re.compile(r"^[a-z][a-z0-9._-]{1,39}$")
HOST_RE = re.compile(r"^(\*|[a-z0-9*][a-z0-9.-]{0,252})$")
REGISTRY_TYPES = ("npm", "pypi", "nuget", "cargo", "oci", "mcpb")
TRANSPORTS = ("stdio", "streamable-http", "sse")
DATA_CLASSES = ("public", "internal", "confidential", "pii", "phi")


class SubmissionError(ValueError):
    pass


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise SubmissionError(msg)


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict


@dataclass(frozen=True)
class Governance:
    owner: str
    team: str
    purpose: str
    data_classes: tuple[str, ...]
    access: str
    write_justification: str
    egress: tuple[str, ...]
    secrets: tuple[str, ...]
    requested_tools: tuple[str, ...]


@dataclass
class Submission:
    server: dict
    governance: Governance
    tools: list[Tool]
    submitter: str
    source: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.server["name"]

    @property
    def version(self) -> str:
        return self.server["version"]

    @property
    def namespace(self) -> str:
        return self.name.split("/", 1)[0]

    def tools_sha256(self) -> str:
        return tools_digest(self.tools)


def tools_digest(tools: list[Tool]) -> str:
    canon = [{"name": t.name, "description": t.description, "inputSchema": t.input_schema}
             for t in sorted(tools, key=lambda t: t.name)]
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def tool_digest(tool: Tool) -> str:
    return tools_digest([tool])


def validate_server(server: dict) -> None:
    _need(isinstance(server, dict), "server.json must be an object")
    name = server.get("name", "")
    _need(bool(NAME_RE.match(name)), f"server name {name!r} must be reverse-DNS, like io.github.user/server")
    _need(bool(VERSION_RE.match(str(server.get("version", "")))), "server version is missing or invalid")
    _need(str(server.get("version")) != "latest", "server version may not be 'latest'")
    desc = server.get("description", "")
    _need(isinstance(desc, str) and 0 < len(desc) <= 300, "description is required, at most 300 characters")
    packages, remotes = server.get("packages", []), server.get("remotes", [])
    _need(isinstance(packages, list) and isinstance(remotes, list), "packages and remotes must be lists")
    _need(bool(packages or remotes), "server.json needs at least one package or remote")
    for p in packages:
        _need(p.get("registryType") in REGISTRY_TYPES, f"registryType must be one of {REGISTRY_TYPES}")
        _need(isinstance(p.get("identifier"), str) and p["identifier"], "package identifier is required")
        _need(p.get("transport", {}).get("type") in TRANSPORTS, f"package transport must be one of {TRANSPORTS}")
    for r in remotes:
        _need(r.get("type") in ("streamable-http", "sse"), "remote type must be streamable-http or sse")
        _need(isinstance(r.get("url"), str) and r["url"], "remote url is required")


def validate_governance(raw: dict) -> Governance:
    _need(isinstance(raw, dict), "governance.json must be an object")
    owner = raw.get("owner", "")
    _need(bool(USER_RE.match(owner)), "owner must be a username")
    team = raw.get("team", "")
    _need(bool(re.fullmatch(r"[a-z][a-z0-9-]{1,39}", team)), "team must be a short lowercase name")
    purpose = " ".join(str(raw.get("purpose", "")).split())
    _need(20 <= len(purpose) <= 500, "purpose must be 20 to 500 characters")
    classes = tuple(raw.get("data_classes", []))
    _need(bool(classes) and all(c in DATA_CLASSES for c in classes), f"data_classes must come from {DATA_CLASSES}")
    access = raw.get("access", "")
    _need(access in ("read", "write"), "access must be read or write")
    egress = tuple(str(h).lower() for h in raw.get("egress", []))
    _need(all(HOST_RE.match(h) for h in egress), "egress entries must be host names")
    secrets = tuple(raw.get("secrets", []))
    _need(all(re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", s) for s in secrets), "secrets must be environment variable names")
    tools = tuple(raw.get("requested_tools", []))
    _need(bool(tools) and all(TOOL_NAME_RE.match(t) for t in tools), "requested_tools must list tool names")
    return Governance(owner, team, purpose, classes, access, " ".join(str(raw.get("write_justification", "")).split()),
                      egress, secrets, tools)


def validate_tools(raw: object) -> list[Tool]:
    items = raw.get("tools") if isinstance(raw, dict) else raw
    _need(isinstance(items, list) and items, "tools.json must list the tools from tools/list")
    tools, seen = [], set()
    for t in items:
        name = t.get("name", "")
        _need(bool(TOOL_NAME_RE.match(name)), f"bad tool name {name!r}")
        _need(name not in seen, f"duplicate tool {name!r}")
        seen.add(name)
        desc = t.get("description", "")
        _need(isinstance(desc, str), f"{name}: description must be text")
        schema = t.get("inputSchema", {})
        _need(isinstance(schema, dict), f"{name}: inputSchema must be an object")
        tools.append(Tool(name, desc, schema))
    return tools


def load(folder: Path, submitter: str) -> Submission:
    _need(bool(USER_RE.match(submitter)), "submitter must be a username")

    def read(name: str) -> object:
        path = folder / name
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise SubmissionError(f"{folder.name}: missing {name}") from exc
        except json.JSONDecodeError as exc:
            raise SubmissionError(f"{folder.name}/{name}: {exc}") from exc

    server = read("server.json")
    validate_server(server)
    return Submission(server, validate_governance(read("governance.json")), validate_tools(read("tools.json")),
                      submitter, source=folder.name)
