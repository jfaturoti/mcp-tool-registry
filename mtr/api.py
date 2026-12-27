"""Read API in the shape of the official MCP Registry OpenAPI spec, serving approved servers only.

  GET /v0.1/servers                                  list (cursor and limit paging, search)
  GET /v0.1/servers/{serverName}/versions            all approved-and-current versions (at most one)
  GET /v0.1/servers/{serverName}/versions/{version}  one version; "latest" is accepted
  GET /healthz

Each item is {"server": <server.json>, "_meta": {...}}, as in the official API. This
registry adds its governance details under its own key, as the spec recommends for
subregistries. Blocked, pending, rejected, revoked, expired and superseded versions are
never served, so a client pointed at this registry only sees what was approved.

Read-only and unauthenticated by design, like the official API. Approvals happen through
the CLI, never over HTTP. Put it behind TLS and your SSO proxy if the catalog itself is
sensitive.
"""

from __future__ import annotations

import json
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .store import Store

META_KEY = "io.github.jfaturoti.mcp-tool-registry/governance"
MAX_LIMIT = 100


def _iso(ts: float | None) -> str | None:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None


def item(row, approvals) -> dict:
    gov = json.loads(row["governance"])
    return {
        "server": json.loads(row["server_json"]),
        "_meta": {META_KEY: {
            "status": "approved",
            "tier": row["tier"],
            "team": row["team"],
            "owner": gov["owner"],
            "access": gov["access"],
            "dataClasses": gov["data_classes"],
            "allowedTools": list(gov["requested_tools"]),
            "toolsSha256": row["tools_sha256"],
            "approvedBy": [{"user": a["approver"], "role": a["role"]} for a in approvals],
            "approvedAt": _iso(row["decided_at"]),
            "expiresAt": _iso(row["expires_at"]),
        }},
    }


def handle(store: Store, path: str, now: float | None = None) -> tuple[int, dict]:
    url = urllib.parse.urlsplit(path)
    parts = [urllib.parse.unquote(p) for p in url.path.split("/") if p]
    query = urllib.parse.parse_qs(url.query)
    now = time.time() if now is None else now
    live = [r for r in store.approved() if not r["expires_at"] or r["expires_at"] > now]

    if parts == ["healthz"]:
        return 200, {"ok": True, "approved": len(live)}
    if parts[:2] != ["v0.1", "servers"]:
        return 404, {"error": "not found"}

    if len(parts) == 2:
        try:
            limit = max(1, min(int(query.get("limit", ["30"])[0]), MAX_LIMIT))
        except ValueError:
            return 400, {"error": "limit must be a number"}
        cursor = query.get("cursor", [""])[0]
        search = query.get("search", [""])[0].lower()
        rows = sorted(live, key=lambda r: (r["name"], r["version"]))
        if search:
            rows = [r for r in rows if search in r["name"].lower()]
        if cursor:
            rows = [r for r in rows if f"{r['name']}:{r['version']}" > cursor]
        page = rows[:limit]
        body = {"servers": [item(r, store.approvals(r["id"])) for r in page], "metadata": {"count": len(page)}}
        if len(rows) > limit:
            body["metadata"]["nextCursor"] = f"{page[-1]['name']}:{page[-1]['version']}"
        return 200, body

    # Server names contain "/" (io.github.user/server). Clients URL-encode it, but accept
    # either form by rejoining the path between "servers" and "versions".
    try:
        vi = parts.index("versions", 2)
    except ValueError:
        return 404, {"error": "not found"}
    name = "/".join(parts[2:vi])
    matches = [r for r in live if r["name"] == name]
    if not matches:
        return 404, {"error": f"{name} has no approved version"}
    if len(parts) == vi + 1:
        return 200, {"servers": [item(r, store.approvals(r["id"])) for r in matches],
                     "metadata": {"count": len(matches)}}
    if len(parts) == vi + 2:
        version = parts[vi + 1]
        row = matches[-1] if version == "latest" else next((r for r in matches if r["version"] == version), None)
        if row is None:
            return 404, {"error": f"{name} {version} is not approved"}
        return 200, item(row, store.approvals(row["id"]))
    return 404, {"error": "not found"}


def serve(store: Store, host: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        server_version = "mcp-tool-registry"

        def do_GET(self) -> None:  # noqa: N802
            status, body = handle(store, self.path)
            data = json.dumps(body, indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt: str, *args: object) -> None:
            if args and isinstance(args[0], str):
                print(f"{self.address_string()} {args[0].split(' HTTP')[0]} {args[1] if len(args) > 1 else ''}")

    ThreadingHTTPServer((host, port), Handler).serve_forever()
