# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""REST client for telco-kb. Every call needs a bearer token issued by the knowledge-base
operator. Settings: TELCO_KB_URL (default http://127.0.0.1:16080) and TELCO_KB_TOKEN."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request


class TelcoKBError(RuntimeError):
    pass


class TelcoKB:
    def __init__(self, url=None, token=None, timeout=300):
        self.url = (url or os.environ.get("TELCO_KB_URL") or "http://127.0.0.1:16080").rstrip("/")
        self.token = token or os.environ.get("TELCO_KB_TOKEN")
        if not self.token:
            raise TelcoKBError("no token: pass token= or set TELCO_KB_TOKEN")
        self.timeout = timeout

    def get(self, path, **params):
        query = urllib.parse.urlencode(
            [(k, x) for k, v in params.items() if v is not None
             for x in (v if isinstance(v, (list, tuple)) else [v])])
        req = urllib.request.Request(f"{self.url}{path}" + (f"?{query}" if query else ""),
                                     headers={"Authorization": f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise TelcoKBError(f"{e.code} {e.reason}: {e.read()[:300]!r}") from None

    # one method per tool (same names and parameters as the MCP tools)
    def context_pack(self, question, budget_tokens=6000):
        return self.get("/context_pack", q=question, budget_tokens=budget_tokens)["context"]

    def lookup(self, urn):
        return self.get("/lookup", urn=urn)

    def message(self, name):
        return self.get(f"/message/{urllib.parse.quote(name)}")

    def field(self, name_or_urn, table=None):
        return self.get("/field", name_or_urn=name_or_urn, table=table)

    def compare(self, structure, repos=None):
        return self.get(f"/compare/{urllib.parse.quote(structure)}", repo=repos)

    def quirks(self, stack=None, state=None):
        return self.get("/quirks", stack=stack, state=state)

    def code_search(self, query, repo=None, max_hits=20, raw=False):
        return self.get("/code_search", q=query, repo=repo, max_hits=max_hits,
                        raw=str(raw).lower())

    def read_code(self, location, before=10, after=30):
        return self.get("/read_code", location=location, before=before, after=after)

    def explain_log(self, line, mode=None):
        return self.get("/explain_log", line=line, mode=mode)

    def tlv_support(self, sender, receiver=None, message="CONFIG", tag=None):
        return self.get("/tlv_support", sender=sender, receiver=receiver, message=message, tag=tag)

    def search(self, query, kinds=None, limit=10):
        return self.get("/search", q=query, kind=kinds, limit=limit)
