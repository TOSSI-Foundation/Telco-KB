# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Bearer-token access to the knowledge API.

Every request to the REST and MCP servers must carry `Authorization: Bearer <token>`.
Tokens are issued per client, stored only as SHA-256 hashes (api_token), and can be
revoked at any time; a revocation takes effect within CACHE_SECONDS. Each accepted
request is logged with the token's name.

Usage: python -m telco_kb.auth add NAME [--note TEXT]     (prints the token once)
       python -m telco_kb.auth list
       python -m telco_kb.auth revoke NAME
"""

import argparse
import hashlib
import json
import secrets
import sys
import time

import psycopg

from . import config

CACHE_SECONDS = 30
EXEMPT = {"/docs", "/openapi.json", "/docs/oauth2-redirect"}   # the API description, no data
_cache = {}   # sha256 -> (name or None, checked at)


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def check(token):
    """Name of the client holding token, or None (unknown or revoked)."""
    h = digest(token)
    hit = _cache.get(h)
    if hit and time.monotonic() - hit[1] < CACHE_SECONDS:
        return hit[0]
    with psycopg.connect(config.PG_DSN) as conn:
        row = conn.execute(
            """UPDATE api_token SET last_used_at = now()
               WHERE token_sha256 = %s AND revoked_at IS NULL RETURNING name""", (h,)).fetchone()
    name = row[0] if row else None
    _cache[h] = (name, time.monotonic())
    return name


class BearerAuth:
    """ASGI middleware: refuses HTTP requests without a valid bearer token."""

    def __init__(self, app, service):
        self.app, self.service = app, service

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in EXEMPT:
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        value = headers.get(b"authorization", b"").decode("latin-1")
        token = value[7:].strip() if value[:7].lower() == "bearer " else ""
        name = None
        if token:
            import anyio
            name = await anyio.to_thread.run_sync(check, token)
        client = (scope.get("client") or ("?",))[0]
        if not name:
            print(f"[auth] {self.service} refused {client} {scope.get('method')} {scope.get('path')}",
                  flush=True)
            body = json.dumps({"error": "missing or invalid bearer token"}).encode()
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"www-authenticate", b'Bearer realm="telco-kb"')]})
            await send({"type": "http.response.body", "body": body})
            return
        print(f"[auth] {self.service} {name} {client} {scope.get('method')} {scope.get('path')}",
              flush=True)
        await self.app(scope, receive, send)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["add", "list", "revoke"])
    ap.add_argument("name", nargs="?")
    ap.add_argument("--note")
    a = ap.parse_args()
    with psycopg.connect(config.PG_DSN) as conn:
        if a.mode == "add":
            if not a.name:
                sys.exit("add needs a NAME")
            token = "xkb_" + secrets.token_urlsafe(32)
            conn.execute("INSERT INTO api_token (name, token_sha256, note) VALUES (%s, %s, %s)",
                         (a.name, digest(token), a.note))
            print(token)
            print(f"token for {a.name!r}: shown once, store it now", file=sys.stderr)
        elif a.mode == "revoke":
            n = conn.execute("UPDATE api_token SET revoked_at = now() WHERE name = %s "
                             "AND revoked_at IS NULL", (a.name,)).rowcount
            print(f"revoked {n} token(s) named {a.name!r}")
        else:
            for name, note, created, used, revoked in conn.execute(
                    "SELECT name, note, created_at, last_used_at, revoked_at FROM api_token ORDER BY name"):
                state = f"revoked {revoked:%Y-%m-%d}" if revoked else "active"
                last = f"{used:%Y-%m-%d %H:%M}" if used else "never"
                print(f"{name:24s} {state:18s} created {created:%Y-%m-%d}  last used {last:16s} {note or ''}")


if __name__ == "__main__":
    main()
