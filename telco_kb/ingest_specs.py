# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Load the specs recorded in <data_root>/specs/manifest.json into Postgres.

SCF and O-RAN PDFs go through scf_pdf (bookmark or heading-line clauses + ruled
tables), SCF YANG modules are stored as clauses of their document, and 3GPP and
O-RAN .docx files go through docx_3gpp. A document whose source hash is already loaded is skipped;
a changed source replaces the stored document.

Usage: python -m telco_kb.ingest_specs [--only KEY] [--force]
"""

import argparse
import hashlib
import json
import re

import psycopg

from . import config, docx_3gpp, scf_pdf, semantic, rfc_text

EXTRACTOR_VERSION = "specs/1"


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "untitled"


class DocWriter:
    def __init__(self, conn, doc_id, doc_urn):
        self.conn, self.doc_id, self.doc_urn = conn, doc_id, doc_urn
        self.urns, self.stack = set(), []   # stack of (depth, clause_id)

    def unique(self, urn):
        base, n = urn, 2
        while urn in self.urns:
            urn, n = f"{base}~{n}", n + 1
        self.urns.add(urn)
        return urn

    def clause(self, number, title, depth, ord_, text):
        while self.stack and self.stack[-1][0] >= depth:
            self.stack.pop()
        parent = self.stack[-1][1] if self.stack else None
        urn = self.unique(f"{self.doc_urn}/{number or slug(title)}")
        cid = self.conn.execute(
            """INSERT INTO spec_clause (urn, doc_id, number, title, parent_id, ord, text, text_sha256)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (urn, self.doc_id, number, title, parent, ord_, text, sha(text))).fetchone()[0]
        self.stack.append((depth, cid))
        return cid

    def table(self, clause_id, label, caption, columns, rows, n):
        key = label.split(None, 1)[1] if label else f"n{n}"
        urn = self.unique(f"{self.doc_urn}#table:{key}")
        self.conn.execute(
            """INSERT INTO spec_table (urn, doc_id, clause_id, label, caption, columns, rows)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (urn, self.doc_id, clause_id, label, caption, json.dumps(columns), json.dumps(rows)))


def start_doc(conn, entry, title, run_id, force):
    org, number, version = entry["org"], entry["number"], entry["version"]
    urn = f"spec:{org}/{number}/{version}"
    src_sha = entry.get("sha256") or entry.get("zip_sha256")
    row = conn.execute("SELECT id, source_sha256 FROM spec_doc WHERE urn = %s", (urn,)).fetchone()
    if row and row[1] == src_sha and not force:
        return None
    if row:
        conn.execute("DELETE FROM spec_doc WHERE id = %s", (row[0],))
    doc_id = conn.execute(
        """INSERT INTO spec_doc (urn, org, number, title, version, release, source_path,
               source_sha256, pipeline_run_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
        (urn, org, number, title, version, entry.get("release"),
         entry.get("file") or entry.get("zip"), src_sha, run_id)).fetchone()[0]
    # versions the manifest no longer lists are replaced, with their search vectors; the
    # extra (older) versions it lists stay
    keep = entry.get("_keep") or [version]
    for (old,) in conn.execute("DELETE FROM spec_doc WHERE org = %s AND number = %s AND id <> %s "
                               "AND NOT (version = ANY(%s)) RETURNING version",
                               (org, number, doc_id, keep)).fetchall():
        semantic.drop_doc(org, number, old)
        print(f"[replaced] {org}/{number} {old} -> {version}", flush=True)
    return DocWriter(conn, doc_id, urn)


def load_scf(conn, entry, run_id, force):
    w = start_doc(conn, entry, entry["title"], run_id, force)
    if w is None:
        return "unchanged"
    path = config.DATA_ROOT / entry["file"]
    clauses, tables = scf_pdf.parse(path)
    order = sorted(range(len(clauses)), key=lambda i: (clauses[i].page, clauses[i].top or 0))
    positions = []  # (page, top, clause_id) in reading order
    for ord_, i in enumerate(order):
        c = clauses[i]
        cid = w.clause(c.number, c.title, c.depth, ord_, c.text)
        positions.append((c.page, c.top or 0, cid))
    for n, t in enumerate(tables):
        owner = None
        for page, top, cid in positions:
            if (page, top) <= (t.pages[0], t.top):
                owner = cid
        rows = [{k: v for k, v in r.items()} for r in t.rows]
        w.table(owner, t.label, t.caption, t.header, rows, n)
    if entry.get("yang_dir"):
        w.clause(None, "YANG modules", 0, len(order), "")
        for k, y in enumerate(sorted((config.DATA_ROOT / entry["yang_dir"]).glob("*.yang"))):
            w.clause(f"yang:{y.stem}", f"YANG module {y.stem}", 1, len(order) + 1 + k,
                     y.read_text())
    return f"{len(clauses)} clauses, {len(tables)} tables"


def load_rfc(conn, entry, run_id, force):
    w = start_doc(conn, entry, entry["title"], run_id, force)
    if w is None:
        return "unchanged"
    cs = rfc_text.clauses((config.DATA_ROOT / entry["file"]).read_text(errors="replace"))
    for ord_, (number, title, depth, text) in enumerate(cs):
        w.clause(number, title, depth, ord_, text)
    return f"{len(cs)} clauses, 0 tables"


def load_3gpp(conn, entry, run_id, force):
    files = sorted(f for f in entry["files"] if f.endswith(".docx"))
    w = start_doc(conn, entry, None, run_id, force)
    if w is None:
        return "unchanged"
    total_c = total_t = 0
    ord_ = 0
    for f in files:
        clauses, tables = docx_3gpp.parse(config.DATA_ROOT / f)
        ids = {}
        for c in clauses:
            if c.number is None and c.title == "(front matter)" and not c.text:
                continue
            ids[c.order] = w.clause(c.number, c.title, c.depth, ord_, c.text)
            ord_ += 1
        for n, t in enumerate(tables):
            w.table(ids.get(t.clause_order), t.label, t.caption, t.header, t.rows,
                    f"{total_t + n}")
        total_c += len(clauses)
        total_t += len(tables)
    return f"{total_c} clauses, {total_t} tables"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", help="manifest keys, e.g. scf/222 or 3gpp/38.214")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    manifest = json.loads((config.SPECS_DIR / "manifest.json").read_text())
    versions = {}
    for e in manifest.values():
        versions.setdefault((e["org"], e["number"]), []).append(e["version"])
    for e in manifest.values():
        e["_keep"] = versions[e["org"], e["number"]]
    with psycopg.connect(config.PG_DSN) as conn:
        for key, entry in sorted(manifest.items()):
            if a.only and key not in a.only:
                continue
            try:
                with conn.transaction():
                    run_id = conn.execute(
                        "INSERT INTO pipeline_run (pipeline, extractor_version, params) "
                        "VALUES ('specs', %s, %s) RETURNING id",
                        (EXTRACTOR_VERSION, json.dumps({"key": key}))).fetchone()[0]
                    pdf = entry["org"] == "scf" or entry.get("file", "").endswith(".pdf")
                    load = load_rfc if entry["org"] == "ietf" else load_scf if pdf else load_3gpp
                    result = load(conn, entry, run_id, a.force)
                    conn.execute("UPDATE pipeline_run SET status = 'ok', finished_at = now(), "
                                 "params = params || %s WHERE id = %s",
                                 (json.dumps({"result": result}), run_id))
            except Exception as e:      # one unparsable document must not stop the other ~3,000
                print(f"[error] {key}: {type(e).__name__}: {e}", flush=True)
                continue
            print(f"[ok] {key}: {result}", flush=True)


if __name__ == "__main__":
    main()
