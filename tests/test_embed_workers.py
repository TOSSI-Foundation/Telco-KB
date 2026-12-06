# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""index() spreads batches over every embed server; a server that fails hands its batch back."""
from contextlib import contextmanager

from telco_kb import semantic as s

items = [{"key": f"k{i}", "kind": "spec_clause", "urn": f"u{i}", "text": f"t{i}",
          "meta": {"doc": "38.999" if i % 2 else "38.998"}} for i in range(100)]
stored = {}


def fake_embed(texts, url):
    if url == "http://bad:1":
        raise OSError("down")
    return [[0.0] * 4 for _ in texts]


def fake_http(method, url, body=None, timeout=600):
    if url.endswith("points?wait=true"):
        stored.update({p["id"]: p for p in body["points"]})
    return {"result": []}


@contextmanager
def fake_conn(*a, **k):
    yield None


s.EMBED_URLS = ["http://good:1", "http://bad:1"]
s.chunks = lambda conn, kinds: iter(items)
s.embed = lambda texts, url=s.EMBED_URL: fake_embed(texts, url)
s.http = fake_http
s.ensure_collection = lambda dim: None
s.existing_hashes = lambda ids: {}
s.psycopg.connect = fake_conn
s.index(None, batch=7)
assert len(stored) == 100, len(stored)
stored.clear()
s.index(None, docs={"38.999"}, batch=7)
assert len(stored) == 50 and all(p["payload"]["doc"] == "38.999" for p in stored.values())
print("ok")
