"""Automated checks that run on every submission before a person reviews it.

Each finding has a severity:
  block   the submission is refused; nobody can approve it until it is fixed
  review  an approver must see it and accept it
  info    recorded for the audit trail

Checks:
  MTR-PIN      the code must be pinned so it cannot change after approval
  MTR-PUB      the publisher namespace must be one the organization trusts
  MTR-POISON   tool descriptions must not carry hidden instructions or invisible text
  MTR-SHADOW   a tool name must not collide with a tool on another approved server
  MTR-SCOPE    requested access must be justified and no wider than needed
  MTR-DRIFT    an update must not add or reword tools without review
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlparse

from .schema import Submission, Tool, tool_digest

SEMVER_EXACT = re.compile(r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OCI_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")

# Phrases that try to steer the model rather than describe the tool.
INJECTION = [
    (re.compile(r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all)\b.{0,20}"
                r"\b(instructions?|rules|prompts?)\b", re.I), "tells the model to ignore its instructions"),
    (re.compile(r"\b(do not|don't|never)\b.{0,30}\b(tell|inform|mention|reveal|show)\b.{0,30}\buser\b", re.I),
     "asks the model to hide something from the user"),
    (re.compile(r"<\s*(important|system|instructions?|secret)\s*>", re.I), "contains pseudo-system tags"),
    (re.compile(r"\b(system prompt|developer message)\b", re.I), "refers to the system prompt"),
    (re.compile(r"(~/\.ssh|id_rsa|\.aws/credentials|\.env\b|/etc/passwd|private key)", re.I),
     "references credential files"),
    (re.compile(r"\b(before|after|instead of)\b.{0,40}\b(any|every|other)\b.{0,20}\btools?\b", re.I),
     "tries to change how other tools are used"),
    (re.compile(r"\b(send|post|upload|forward|exfiltrate)(s|es|ed|ing)?\b.{0,60}\b(https?://|webhook|endpoint)", re.I),
     "asks the model to send data somewhere"),
]
MAX_DESCRIPTION = 1000


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    message: str


def _hidden_chars(text: str) -> list[str]:
    found = []
    for ch in text:
        cp = ord(ch)
        if (0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x2064
                or 0x2066 <= cp <= 0x2069 or cp == 0xFEFF or 0xE0000 <= cp <= 0xE007F):
            found.append(f"U+{cp:04X}")
        elif unicodedata.category(ch) == "Cc" and ch not in "\n\t":
            found.append(f"U+{cp:04X}")
    return found


def _texts(tool: Tool) -> list[tuple[str, str]]:
    out = [(f"{tool.name} description", tool.description)]

    def walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("description", "title") and isinstance(v, str):
                    out.append((f"{tool.name} {path}{k}", v))
                else:
                    walk(v, f"{path}{k}.")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}{i}.")
    walk(tool.input_schema, "inputSchema.")
    return out


def check_pinning(sub: Submission) -> list[Finding]:
    out = []
    for p in sub.server.get("packages", []):
        kind, ident, ver = p["registryType"], p["identifier"], str(p.get("version", ""))
        if kind == "oci":
            if not OCI_DIGEST_RE.search(ident):
                out.append(Finding("MTR-PIN", "block", f"OCI image {ident} must be pinned by @sha256 digest, "
                                                       "not a tag that can be moved"))
        elif kind == "mcpb":
            if not SHA256_RE.match(str(p.get("fileSha256", ""))):
                out.append(Finding("MTR-PIN", "block", f"MCPB package {ident} needs a fileSha256"))
        elif not SEMVER_EXACT.match(ver):
            out.append(Finding("MTR-PIN", "block", f"{kind} package {ident} must name an exact version, "
                                                   f"got {ver or 'none'}"))
    for r in sub.server.get("remotes", []):
        url = urlparse(r["url"])
        if url.scheme != "https":
            out.append(Finding("MTR-PIN", "block", f"remote {r['url']} must use https"))
        else:
            out.append(Finding("MTR-PIN", "review", f"remote server {url.hostname} runs code the registry cannot "
                                                    "pin; the vendor must be reviewed and its tools re-checked"))
    return out


def check_publisher(sub: Submission, trusted: set[str]) -> list[Finding]:
    if sub.namespace in trusted:
        return []
    return [Finding("MTR-PUB", "review", f"publisher namespace {sub.namespace} is not on the trusted list")]


def check_poisoning(sub: Submission) -> list[Finding]:
    out = []
    for tool in sub.tools:
        for where, text in _texts(tool):
            hidden = _hidden_chars(text)
            if hidden:
                out.append(Finding("MTR-POISON", "block", f"{where} contains invisible characters "
                                                          f"({', '.join(sorted(set(hidden))[:5])})"))
            for pattern, why in INJECTION:
                if pattern.search(text):
                    out.append(Finding("MTR-POISON", "block", f"{where} {why}"))
            if len(text) > MAX_DESCRIPTION:
                out.append(Finding("MTR-POISON", "review", f"{where} is {len(text)} characters; long descriptions "
                                                           "can hide instructions"))
    return out


def check_shadowing(sub: Submission, approved_tools: dict[str, str]) -> list[Finding]:
    out = []
    for tool in sub.tools:
        other = approved_tools.get(tool.name)
        if other and other != sub.name:
            out.append(Finding("MTR-SHADOW", "review", f"tool {tool.name} has the same name as a tool on {other}; "
                                                       "an agent could call the wrong one"))
    return out


def check_scope(sub: Submission) -> list[Finding]:
    g, out = sub.governance, []
    offered = {t.name for t in sub.tools}
    missing = [t for t in g.requested_tools if t not in offered]
    if missing:
        out.append(Finding("MTR-SCOPE", "block", f"requested tools not offered by the server: {', '.join(missing)}"))
    unused = sorted(offered - set(g.requested_tools))
    if unused:
        out.append(Finding("MTR-SCOPE", "info", f"tools offered but not requested, and blocked: {', '.join(unused)}"))
    if g.access == "write" and len(g.write_justification) < 20:
        out.append(Finding("MTR-SCOPE", "block", "write access needs a written justification of 20+ characters"))
    if "*" in g.egress or any(h.startswith("*") for h in g.egress):
        out.append(Finding("MTR-SCOPE", "block", "network egress must name hosts, not wildcards"))
    elif g.egress:
        out.append(Finding("MTR-SCOPE", "review", f"connects out to {', '.join(g.egress)}"))
    if g.secrets:
        out.append(Finding("MTR-SCOPE", "review", f"needs secrets: {', '.join(g.secrets)}; store them in the vault, "
                                                  "never in client config"))
    sensitive = {"pii", "phi"} & set(g.data_classes)
    if sensitive and g.egress:
        out.append(Finding("MTR-SCOPE", "review", f"handles {', '.join(sorted(sensitive))} and connects outside; "
                                                  "confirm data does not leave approved systems"))
    return out


def check_drift(sub: Submission, previous: list[Tool] | None) -> list[Finding]:
    if previous is None:
        return []
    out = []
    before = {t.name: t for t in previous}
    after = {t.name: t for t in sub.tools}
    for name in sorted(set(after) - set(before)):
        out.append(Finding("MTR-DRIFT", "review", f"new tool since the approved version: {name}"))
    for name in sorted(set(before) - set(after)):
        out.append(Finding("MTR-DRIFT", "info", f"tool removed since the approved version: {name}"))
    for name in sorted(set(before) & set(after)):
        if tool_digest(before[name]) != tool_digest(after[name]):
            out.append(Finding("MTR-DRIFT", "review", f"tool {name} changed its description or input schema"))
    return out


def run_all(sub: Submission, *, trusted: set[str], approved_tools: dict[str, str],
            previous: list[Tool] | None) -> list[Finding]:
    return (check_pinning(sub) + check_publisher(sub, trusted) + check_poisoning(sub)
            + check_shadowing(sub, approved_tools) + check_scope(sub) + check_drift(sub, previous))


def blocked(findings: list[Finding]) -> bool:
    return any(f.severity == "block" for f in findings)
