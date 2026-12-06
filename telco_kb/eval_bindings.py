# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Evaluate vendor bindings and export a review sheet.

Checks that need no labelled data:
  coverage     share of each P5/P7 message-body and PDU structure's fields that
               have a binding, per repo and build profile
  agreement    OAI members bound both from pack-function wire order and from
               struct declaration order: do the two sources pick the same field?
  wire widths  OAI built for Aerial packs the wire Aerial reads, so an OAI member
               and an Aerial member bound to the same canonical field must have
               the same width; a difference is a binding error or a real
               incompatibility

The review sheet lists every positional and name-only binding, every binding
with a deviation, and a fixed-seed random sample of the rest, for engineers to
accept or reject.

Usage: python -m telco_kb.eval_bindings [--sample N]
"""

import argparse
import csv
import datetime as dt
import json
import random
from collections import defaultdict

import psycopg

from . import config

BINDINGS = """
SELECT b.id, s2.name AS stack, r.name AS repo, bp.name AS profile, b.code_path, b.code_field_id,
       f.id AS fapi_id, f.urn AS fapi_urn, f.name AS fapi_name, f.type AS fapi_type,
       st.label, st.name AS structure, st.kind AS skind, b.method, b.deviations, b.confidence,
       b.evidence, cf.size_bits, cf.array_dims
FROM vendor_binding b
JOIN code_version cv ON cv.id = b.code_version_id
JOIN source_version sv ON sv.id = cv.source_version_id
JOIN repo r ON r.id = sv.repo_id JOIN stack s2 ON s2.id = r.stack_id
JOIN build_profile bp ON bp.id = cv.build_profile_id
JOIN fapi_field f ON f.id = b.fapi_field_id
JOIN fapi_structure st ON st.id = f.structure_id
LEFT JOIN code_field cf ON cf.id = b.code_field_id
"""


def coverage(conn, rows):
    leaf = defaultdict(int)
    for sid, n in conn.execute(
            """SELECT s.id, count(*) FROM fapi_structure s JOIN fapi_field f ON f.structure_id = s.id
               JOIN spec_doc d ON d.id = s.spec_doc_id
               WHERE d.urn = 'spec:scf/222/222.10.00' AND f.kind = 'field'
                 AND s.kind IN ('message_body', 'pdu') GROUP BY s.id"""):
        leaf[sid] = n
    labels = dict(conn.execute("SELECT id, label || ' ' || coalesce(name, '') FROM fapi_structure"))
    sid_of = dict(conn.execute("SELECT id, structure_id FROM fapi_field"))
    bound = defaultdict(set)
    for r in rows:
        sid = sid_of[r["fapi_id"]]
        if sid in leaf:
            bound[(r["repo"], r["profile"], sid)].add(r["fapi_id"])
    by_repo = defaultdict(lambda: [0, 0])
    detail = []
    for (repo, profile, sid), fids in bound.items():
        by_repo[(repo, profile)][0] += len(fids)
        detail.append((repo, profile, labels[sid], len(fids), leaf[sid]))
    for (repo, profile) in by_repo:
        by_repo[(repo, profile)][1] = sum(leaf.values())
    return by_repo, sorted(detail)


def agreement(rows, repo):
    """For members of repo bound by both serializer and struct-declaration sources."""
    by_member = defaultdict(lambda: defaultdict(set))
    for r in rows:
        if r["repo"] != repo or r["code_field_id"] is None:
            continue
        for ev in r["evidence"]:
            by_member[(r["profile"], r["code_field_id"])][ev["source"]].add(r["fapi_id"])
    both = agree = 0
    disagreements = []
    for key, srcs in by_member.items():
        if "pack_function" in srcs and "struct_decl" in srcs:
            both += 1
            if srcs["pack_function"] & srcs["struct_decl"]:
                agree += 1
            else:
                disagreements.append((key, srcs))
    return both, agree, disagreements


def wire_widths(rows, aerial_profile):
    """OAI (aerial profile, pack-function source) vs Aerial members per canonical field."""
    oai, aerial = defaultdict(set), defaultdict(set)
    for r in rows:
        width = None
        for ev in r["evidence"]:
            w = ev.get("parts", {}).get("width")
            if w == "equal":
                width = "spec"
            elif w and w.startswith("code "):
                width = w.split()[1]
        if r["repo"] == "openairinterface5g" and r["profile"] == "aerial" and \
                any(ev["source"] == "pack_function" for ev in r["evidence"]):
            oai[r["fapi_id"]].add((r["code_path"], width, r["fapi_name"], r["fapi_type"]))
        if r["repo"] == "aerial-cuda-accelerated-ran" and r["profile"] == aerial_profile:
            aerial[r["fapi_id"]].add((r["code_path"], width, r["fapi_name"], r["fapi_type"]))
    shared = set(oai) & set(aerial)
    mismatch = []
    for fid in shared:
        ow = {w for _, w, _, _ in oai[fid]}
        aw = {w for _, w, _, _ in aerial[fid]}
        if None in ow or None in aw:
            continue
        if not (ow & aw):
            mismatch.append((fid, sorted(oai[fid]), sorted(aerial[fid])))
    return len(shared), mismatch


def write_quirks(conn, rows):
    """Record each OAI-vs-Aerial wire width mismatch as a proposed quirk (no severity or
    workaround: those are an engineer's call)."""
    stack_id = conn.execute("SELECT id FROM stack WHERE name = 'oai'").fetchone()[0]
    n = 0
    for prof in ("default", "fapi_10_04_srs", "fapi_10_04"):
        _, mismatch = wire_widths(rows, prof)
        for fid, o, ae in mismatch:
            furn, fname, ftype = conn.execute("SELECT urn, name, type FROM fapi_field WHERE id = %s",
                                              (fid,)).fetchone()
            oai_rows = [r for r in rows if r["fapi_id"] == fid and r["repo"] == "openairinterface5g"
                        and r["profile"] == "aerial"]
            aer_rows = [r for r in rows if r["fapi_id"] == fid and r["profile"] == prof
                        and r["repo"] == "aerial-cuda-accelerated-ran"]
            oai_lines = sorted({f"{e['file']}:{e['line']}" for r in oai_rows for e in r["evidence"]
                                if e.get("line")})
            aer_lines = sorted({f"{t[0]}:{t[1]}" for r in aer_rows if r["code_field_id"]
                                for t in conn.execute(
                                    "SELECT ct.file_path, cf.line FROM code_field cf JOIN code_type ct "
                                    "ON ct.id = cf.type_id WHERE cf.id = %s", (r["code_field_id"],))})
            table = furn.split("/")[1]
            slug = f"{table}-{fname.lower()}-width-vs-aerial-{prof}".replace("_", "-")
            observed = (f"OAI built with OAI_AERIAL writes {', '.join(p for p, _, _, _ in o)} as "
                        f"{'/'.join(w for _, w, _, _ in o)} bits at the position of {fname}")
            expected = (f"Aerial built with profile {prof} reads "
                        f"{', '.join(p for p, _, _, _ in ae)} as the spec type {ftype}")
            evidence = [{"binding_ids": [r["id"] for r in oai_rows + aer_rows]},
                        {"oai": oai_lines}, {"aerial": aer_lines}]
            conn.execute(
                """INSERT INTO quirk (urn, stack_id, scope, subject_urn, observed, expected, state,
                       evidence) VALUES (%s, %s, 'field', %s, %s, %s, 'proposed', %s)
                   ON CONFLICT (urn) DO UPDATE SET observed = EXCLUDED.observed,
                       expected = EXCLUDED.expected, evidence = EXCLUDED.evidence
                   WHERE quirk.state = 'proposed'""",
                (f"quirk:oai/{slug}", stack_id, furn, observed, expected, json.dumps(evidence)))
            n += 1
    return n


def review_sheet(rows, sample, path):
    rng = random.Random(20261012)
    must = [r for r in rows if r["method"] != "aligned" or r["deviations"]]
    rest = [r for r in rows if r not in must]
    picked = must + rng.sample(rest, min(sample, len(rest)))
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["binding_id", "stack", "repo", "profile", "code_path", "canonical_field",
                    "canonical_type", "table", "structure", "method", "deviations", "confidence",
                    "sources", "evidence_lines", "verdict (accept/reject/fix)", "correct_field",
                    "reviewer_note"])
        for r in sorted(picked, key=lambda r: (r["repo"], r["profile"], r["label"] or "",
                                               r["code_path"])):
            lines = "; ".join(f"{e['file']}:{e['line']}" for e in r["evidence"] if e.get("line"))
            w.writerow([r["id"], r["stack"], r["repo"], r["profile"], r["code_path"],
                        r["fapi_name"], r["fapi_type"], r["label"], r["structure"], r["method"],
                        "; ".join(r["deviations"]), f"{r['confidence']:.2f}",
                        ", ".join(sorted({e["source"] for e in r["evidence"]})), lines,
                        "", "", ""])
    return len(picked), len(must)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=150)
    ap.add_argument("--write-quirks", action="store_true",
                    help="record wire width mismatches as proposed quirks")
    a = ap.parse_args()
    with psycopg.connect(config.PG_DSN) as conn:
        cur = conn.execute(BINDINGS)
        cols = [c.name for c in cur.description]
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]

        print(f"bindings: {len(rows)}")
        by_repo, detail = coverage(conn, rows)
        print("\ncoverage of SCF222 message-body and PDU fields (canonical fields with >=1 binding):")
        for (repo, profile), (b, t) in sorted(by_repo.items()):
            print(f"  {repo:30s} {profile:15s} {b:5d} / {t}  ({100 * b / t:.0f}%)")

        print("\nsource agreement (members bound by both serializer code and struct declaration):")
        for repo in ("openairinterface5g", "OCUDU-RAN__fapi_split"):
            both, agree, dis = agreement(rows, repo)
            print(f"  {repo:30s} {agree}/{both} pick the same canonical field"
                  + (f" ({100 * agree / both:.1f}%)" if both else ""))
            for (profile, cfid), srcs in dis[:5]:
                print(f"      disagree +{profile} code_field {cfid}: {dict(srcs)}")

        print("\nOAI built for Aerial (pack functions) vs each Aerial build: canonical fields bound "
              "in both, and how many have different wire widths")
        for prof in ("default", "fapi_10_04_srs", "fapi_10_04"):
            shared, mismatch = wire_widths(rows, prof)
            print(f"  Aerial +{prof:15s} {shared} shared, {len(mismatch)} width mismatches")
            for fid, o, ae in mismatch[:10]:
                print(f"      {o[0][2]} ({o[0][3]}): OAI {[(p, w) for p, w, _, _ in o]} | "
                      f"Aerial {[(p, w) for p, w, _, _ in ae][:2]}")

        if a.write_quirks:
            with conn.transaction():
                print(f"\nproposed quirks written: {write_quirks(conn, rows)}")

        out = config.DATA_ROOT / "reviews"
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"bindings_review_{dt.date.today().isoformat()}.csv"
        n, must = review_sheet(rows, a.sample, path)
        print(f"\nreview sheet: {path} ({n} rows: {must} positional/name-only/deviation, "
              f"{n - must} random aligned)")


if __name__ == "__main__":
    main()
