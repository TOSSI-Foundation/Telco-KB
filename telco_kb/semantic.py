# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Semantic search over the knowledge base (Qdrant + an embedding model).

Chunks are built from Postgres, never from raw files, so every hit carries the URN of
the fact it came from:
  spec_clause   clause text, split at ~1200 characters, prefixed with its breadcrumb
  spec_table    caption, columns and rows rendered as text, split by rows
  fapi_field    canonical field: name, type, table, loop, description
  quirk         observed / expected / evidence
  code_type     a FAPI struct of one implementation: members, types, file:line
Each point has a dense vector (embedding model) and a sparse keyword vector (hashed
identifiers and words, IDF-weighted by Qdrant), and search fuses both (RRF), so exact
names such as ul_sinr_metric or 0x102D still match.
Point ids are derived from the chunk key; unchanged chunks (same content hash) are not
re-embedded.

Embedding server (OpenAI-compatible /embeddings): TELCO_KB_EMBED_URL, TELCO_KB_EMBED_MODEL.
TELCO_KB_EMBED_URL may list several servers, comma-separated (all running the same model and
quantization): index then embeds on all of them at once, each taking the next batch as soon
as it is free; searches use the first.

Usage: python -m telco_kb.semantic chunks            (count chunks, no embedding)
       python -m telco_kb.semantic index [--kind spec_clause] [--docs FILE]
           (--docs: only spec chunks of the spec numbers listed in FILE, one per line)
       python -m telco_kb.semantic search "how is the PDSCH bandwidth part signalled" [--kind ...]
"""

import argparse
import hashlib
import json
import os
import queue
import re
import sys
import threading
import urllib.request
import uuid
import zlib
from collections import Counter

import psycopg

from . import config

EMBED_URLS = os.environ.get("TELCO_KB_EMBED_URL", "http://127.0.0.1:11434/v1").split(",")
EMBED_URL = EMBED_URLS[0]
EMBED_MODEL = os.environ.get("TELCO_KB_EMBED_MODEL", "qwen3-embedding:8b")
QDRANT_URL = os.environ.get("TELCO_KB_QDRANT_URL", "http://127.0.0.1:16333")
COLLECTION = "kb"
CHUNK_CHARS = 1200
# Qwen3-Embedding: queries carry a task instruction, documents are embedded as is.
QUERY_INSTRUCTION = ("Given a telecom question (3GPP, O-RAN, IETF, ETSI, 5G FAPI, or a RAN or core "
                     "implementation), retrieve the specification text, tables, field definitions, "
                     "code and known quirks that answer it")
# Optional cross-encoder reranker (vLLM/Jina-style POST /rerank), e.g. OTel-Reranker-4B:
# search takes RERANK_POOL fused candidates and keeps the best `limit` by its score.
RERANK_URL = os.environ.get("TELCO_KB_RERANK_URL")
RERANK_MODEL = os.environ.get("TELCO_KB_RERANK_MODEL", "farbodtavakkoli/OTel-Reranker-4B")
RERANK_POOL = 40
NS = uuid.UUID("6c1f5a0e-2f1b-4a4e-9d0e-8f3c1a7b2d40")
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|0x[0-9A-Fa-f]+|\d+(?:\.\d+)*")


# ------------------------------------------------------------------ chunks

def split(text, size=CHUNK_CHARS):
    paras, out, cur = re.split(r"\n(?=\S)", text), [], ""
    for p in paras:
        while len(p) > size:                # a single huge paragraph
            out.append((cur + p[:size]).strip()) if not cur else out.append(cur.strip())
            cur, p = "", p[size:] if not cur else p
        if len(cur) + len(p) > size and cur:
            out.append(cur.strip())
            cur = ""
        cur += p + "\n"
    if cur.strip():
        out.append(cur.strip())
    return out or [text[:size]]


def chunks(conn, kinds=None):
    want = lambda k: not kinds or k in kinds
    if want("spec_clause"):
        for urn, org, number, version, cnum, title, text in conn.execute(
                """SELECT c.urn, d.org, d.number, d.version, c.number, c.title, c.text
                   FROM spec_clause c JOIN spec_doc d ON d.id = c.doc_id WHERE length(c.text) > 40"""):
            crumb = f"{org.upper()} {number} v{version} › {cnum or ''} {title or ''}".strip()
            for i, part in enumerate(split(text)):
                yield {"key": f"{urn}#{i}", "kind": "spec_clause", "urn": urn,
                       "text": f"{crumb}\n{part}",
                       "meta": {"org": org, "doc": number, "version": version, "clause": cnum}}
    if want("spec_table"):
        for urn, org, number, version, label, caption, cols, rows in conn.execute(
                """SELECT t.urn, d.org, d.number, d.version, t.label, t.caption, t.columns, t.rows
                   FROM spec_table t JOIN spec_doc d ON d.id = t.doc_id"""):
            head = f"{org.upper()} {number} v{version} › {label or 'table'} {caption or ''}".strip()
            lines = []
            for r in rows:
                cells = r if isinstance(r, list) else [
                    str(r.get(c, "")) for c in cols] + ([r["_span"]] if "_span" in r else [])
                lines.append(" | ".join(" ".join(str(c).split()) for c in cells if c))
            colline = "columns: " + " | ".join(str(c) for c in cols)
            for i, part in enumerate(split("\n".join(lines))):    # every part: title and columns
                yield {"key": f"{urn}#{i}", "kind": "spec_table", "urn": urn,
                       "text": f"{head}\n{colline}\n{part}",
                       "meta": {"org": org, "doc": number, "version": version, "table": label}}
    if want("fapi_field"):
        for urn, name, ftype, tag, desc, label, caption, loop, kind in conn.execute(
                """SELECT f.urn, f.name, f.type, f.tag, f.description, s.label, s.name,
                          (SELECT p.loop_expr FROM fapi_field p WHERE p.id = f.parent_id), f.kind
                   FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id
                   WHERE f.kind IN ('field', 'tlv')"""):
            text = (f"FAPI field {name} ({ftype or kind}{', tag ' + tag if tag else ''}) in "
                    f"{label} {caption}" + (f", inside {loop}" if loop else "") +
                    (f"\n{desc}" if desc else ""))
            yield {"key": urn, "kind": "fapi_field", "urn": urn, "text": text[:CHUNK_CHARS * 2],
                   "meta": {"table": label}}
    if want("quirk"):
        for urn, scope, subject, observed, expected, state, ev in conn.execute(
                "SELECT urn, scope, subject_urn, observed, expected, state, evidence FROM quirk"):
            yield {"key": urn, "kind": "quirk", "urn": urn,
                   "text": f"Quirk {urn} ({scope}, {state}) on {subject}\nobserved: {observed}\n"
                           f"expected: {expected}\nevidence: {json.dumps(ev)[:600]}",
                   "meta": {"state": state}}
    if want("code_type"):
        for tid, urn, name, kind, fpath, line, size, repo, stack in conn.execute(
                """SELECT DISTINCT ON (ct.urn) ct.id, ct.urn, ct.name, ct.kind, ct.file_path, ct.line,
                          ct.size_bytes, r.name, s.name
                   FROM code_type ct JOIN repo r ON r.id = ct.repo_id JOIN stack s ON s.id = r.stack_id
                   WHERE EXISTS (SELECT 1 FROM structure_binding sb WHERE sb.root_type = ct.name
                                 AND sb.repo_id = ct.repo_id)
                   ORDER BY ct.urn, ct.valid_to DESC"""):
            members = conn.execute("SELECT name, type_spelling FROM code_field WHERE type_id = %s "
                                   "ORDER BY ord", (tid,)).fetchall()
            text = (f"{stack} {repo} {kind} {name} ({fpath}:{line}, {size} bytes)\nmembers: " +
                    "; ".join(f"{t} {n}" for n, t in members))
            yield {"key": urn, "kind": "code_type", "urn": urn, "text": text[:CHUNK_CHARS * 2],
                   "meta": {"stack": stack, "repo": repo, "file": fpath, "line": line}}


# ------------------------------------------------------------ vectors

def sparse(text):
    """Hashed term frequencies; Qdrant applies IDF (modifier 'idf' on the collection)."""
    toks = []
    for t in TOKEN_RE.findall(text):
        tl = t.lower()
        toks.append(tl)
        parts = [p for p in re.split(r"[_\-]|(?<=[a-z])(?=[A-Z])", t) if p]
        if len(parts) > 1:
            toks += [p.lower() for p in parts]
    counts = Counter(toks)
    idx = {}
    for t, n in counts.items():
        h = zlib.crc32(t.encode()) & 0x7FFFFFFF
        idx[h] = idx.get(h, 0) + n
    return {"indices": list(idx), "values": [float(v) for v in idx.values()]}


def http(method, url, body=None, timeout=600):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def embed(texts, url=EMBED_URL):
    d = http("POST", f"{url}/embeddings", {"model": EMBED_MODEL, "input": texts})
    return [x["embedding"] for x in sorted(d["data"], key=lambda x: x["index"])]


def ensure_collection(dim):
    try:
        info = http("GET", f"{QDRANT_URL}/collections/{COLLECTION}")
        have = info["result"]["config"]["params"]["vectors"]["dense"]["size"]
        if have != dim:
            sys.exit(f"collection {COLLECTION} has dimension {have}, model gives {dim}: drop it first")
        return
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    http("PUT", f"{QDRANT_URL}/collections/{COLLECTION}", {
        "vectors": {"dense": {"size": dim, "distance": "Cosine"}},
        "sparse_vectors": {"keywords": {"modifier": "idf"}}})
    for field in ("kind", "urn", "hash", "doc"):     # doc: drop_doc deletes by it
        http("PUT", f"{QDRANT_URL}/collections/{COLLECTION}/index",
             {"field_name": field, "field_schema": "keyword"})


def drop_doc(org, doc, version):
    """Delete the search points of one spec version."""
    http("POST", f"{QDRANT_URL}/collections/{COLLECTION}/points/delete?wait=true",
         {"filter": {"must": [{"key": k, "match": {"value": v}}
                              for k, v in (("org", org), ("doc", doc), ("version", version))]}})


def existing_hashes(ids):
    out = {}
    for i in range(0, len(ids), 500):
        d = http("POST", f"{QDRANT_URL}/collections/{COLLECTION}/points",
                 {"ids": ids[i:i + 500], "with_payload": ["hash"], "with_vector": False})
        out.update({p["id"]: p["payload"].get("hash") for p in d["result"]})
    return out


def _vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def merge_versions(items):
    """A spec chunk whose text is the same in several versions of the document (same
    clause or table, same part) is indexed once, under its newest version; the older
    versions are listed in its also_in payload."""
    groups, out = {}, []
    for it in items:
        m = it["meta"]
        if not m.get("version"):
            out.append(it)
            continue
        base = f"spec:{m['org']}/{m['doc']}/{m['version']}"
        groups.setdefault((it["kind"], it["key"].replace(base, "", 1), it["text"].split("\n", 1)[-1]),
                          []).append(it)
    for group in groups.values():
        group.sort(key=lambda it: _vkey(it["meta"]["version"]), reverse=True)
        head = group[0]
        if len(group) > 1:
            head["meta"] = {**head["meta"], "also_in": [it["meta"]["version"] for it in group[1:]]}
        out.append(head)
    return out


def index(kinds, docs=None, batch=32):
    with psycopg.connect(config.PG_DSN) as conn:
        items = [it for it in chunks(conn, kinds) if docs is None or it["meta"].get("doc") in docs]
    n_all, items = len(items), merge_versions(items)
    for it in items:
        it["id"] = str(uuid.uuid5(NS, it["key"]))
        it["hash"] = hashlib.sha256(it["text"].encode()).hexdigest()[:16]
    dim = len(embed(["dimension probe"])[0])
    ensure_collection(dim)
    have = existing_hashes([it["id"] for it in items])
    todo = [it for it in items if have.get(it["id"]) != it["hash"]]
    # unchanged points: only the list of older versions sharing their text may have changed
    also = [it for it in items if have.get(it["id"]) == it["hash"]]
    for i in range(0, len(also), 500):
        for versions in {tuple(it["meta"].get("also_in", [])) for it in also[i:i + 500]}:
            ids = [it["id"] for it in also[i:i + 500] if tuple(it["meta"].get("also_in", [])) == versions]
            http("POST", f"{QDRANT_URL}/collections/{COLLECTION}/points/payload?wait=true",
                 {"payload": {"also_in": list(versions)}, "points": ids})
    print(f"{n_all} chunks ({n_all - len(items)} shared with a newer version), {len(items) - len(todo)} "
          f"unchanged, embedding {len(todo)} with {EMBED_MODEL} (dim {dim})", flush=True)
    work = queue.Queue()
    for i in range(0, len(todo), batch):
        work.put(todo[i:i + batch])
    done, lock = Counter(), threading.Lock()

    def worker(url):
        while True:
            try:
                part = work.get_nowait()
            except queue.Empty:
                return
            try:
                vecs = embed([it["text"] for it in part], url)
            except Exception as e:      # this server is gone: hand the batch to the others
                work.put(part)
                print(f"  [stopped] {url}: {e}", flush=True)
                return
            points = [{"id": it["id"],
                       "vector": {"dense": v, "keywords": sparse(it["text"])},
                       "payload": {"kind": it["kind"], "urn": it["urn"], "key": it["key"],
                                   "hash": it["hash"], "text": it["text"], **it["meta"]}}
                      for it, v in zip(part, vecs)]
            http("PUT", f"{QDRANT_URL}/collections/{COLLECTION}/points?wait=true", {"points": points})
            with lock:
                done[url] += len(part)
                if sum(done.values()) % (batch * 20) < len(part):
                    print(f"  {sum(done.values())}/{len(todo)} " +
                          " ".join(f"{u.split('//')[1].split(':')[0]}={n}" for u, n in done.items()),
                          flush=True)

    threads = [threading.Thread(target=worker, args=(u,)) for u in EMBED_URLS]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    left = work.qsize() * batch
    print(f"done, {sum(done.values())} embedded" + (f", ~{left} left (no server)" if left else ""))


def rerank(query, hits, limit):
    """Hits reordered by the cross-encoder; the fused order when no reranker answers."""
    try:
        d = http("POST", f"{RERANK_URL}/rerank", {"model": RERANK_MODEL, "query": query, "top_n": limit,
                                                  "documents": [h["text"][:2000] for h in hits]}, timeout=60)
    except Exception:
        return hits[:limit]
    return [{**hits[r["index"]], "score": round(r["relevance_score"], 4)}
            for r in sorted(d["results"], key=lambda r: -r["relevance_score"])][:limit]


def search(query, kinds=None, limit=10):
    """Dense + keyword search fused (RRF), reranked when a reranker is configured. The same
    text in several versions of a spec is one hit, the other versions in also_in."""
    qv = embed([f"Instruct: {QUERY_INSTRUCTION}\nQuery: {query}"])[0]
    flt = {"must": [{"key": "kind", "match": {"any": kinds}}]} if kinds else None
    pool = max(limit, RERANK_POOL) if RERANK_URL else limit * 2
    body = {"prefetch": [
                {"query": qv, "using": "dense", "limit": pool * 2, **({"filter": flt} if flt else {})},
                {"query": sparse(query), "using": "keywords", "limit": pool * 2,
                 **({"filter": flt} if flt else {})}],
            "query": {"fusion": "rrf"}, "limit": pool, "with_payload": True}
    d = http("POST", f"{QDRANT_URL}/collections/{COLLECTION}/points/query", body)
    hits, seen = [], {}
    for p in d["result"]["points"]:
        h = {"score": p["score"], **p["payload"]}
        body_text = h["text"].split("\n", 1)[-1]          # without the versioned breadcrumb
        key = (h.get("org"), h.get("doc"), h["kind"], body_text)
        if key in seen:
            first = seen[key]
            if h.get("version") and h["version"] != first.get("version"):
                first["also_in"] = sorted({*first.get("also_in", []), h["version"]})
            continue
        seen[key] = h
        hits.append(h)
    return rerank(query, hits, limit) if RERANK_URL else hits[:limit]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["chunks", "index", "search"])
    ap.add_argument("query", nargs="?")
    ap.add_argument("--kind", action="append")
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--docs", help="file of spec numbers (one per line): index only their chunks")
    a = ap.parse_args()
    if a.mode == "chunks":
        with psycopg.connect(config.PG_DSN) as conn:
            c = Counter(ch["kind"] for ch in chunks(conn, a.kind))
        print(dict(c), "total", sum(c.values()))
    elif a.mode == "index":
        index(a.kind, set(open(a.docs).read().split()) if a.docs else None)
    else:
        for h in search(a.query, a.kind, a.limit):
            print(f"{h['score']:.3f} [{h['kind']}] {h['urn']}\n    {h['text'][:220].replace(chr(10), ' / ')}")


if __name__ == "__main__":
    main()
