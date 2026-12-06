# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Bind implementation struct members to canonical FAPI fields.

Sources, strongest first:
  pack_function  OAI pack functions: the order members are written to the SCF wire
  packed_struct  packed structs (Aerial): declaration order is the wire layout
  struct_decl    any other struct (OCUDU, xFAPI, OAI structs): declaration order only

Each source sequence is paired with the canonical structure it aligns best to
(align.local_align), then a second pass keeps only well-supported matches:
  aligned     in-order match with a strong name match (>= NAME_STRONG)
  positional  in-order match with a weak name, accepted only when both
              neighbours are adjacent strong matches and no other canonical
              field of the structure matches the name strongly (a rename,
              e.g. dataScramblingId -> nID-PDSCH)
  name_only   a code member left unmatched by the alignment that strongly
              matches a still-free canonical field by name; recorded with the
              deviation "order differs from spec"
Every binding is stored as 'proposed' with its evidence; bindings of the same
member produced by several sources are merged and their confidences combined.

Usage: python -m telco_kb.bindings [--source KEY]
"""

import argparse
import json
from collections import defaultdict

import psycopg
import yaml

from . import align, config, layouts, wire_seq, wire_seq_cpp

EXTRACTOR_VERSION = "bindings/1"
CANONICAL_DOC = "spec:scf/222/222.10.00"
NAME_STRONG = 0.75
NAME_REBIND = 0.85
NAME_EXACT = 0.95  # name-only rebinding across a width difference needs a near-exact name
MIN_MATCHED, MIN_SCORE = 2, 3.0
NAME_BONUS = 3.0   # structure choice: weight of type-name vs caption overlap (breaks ties
                   # between structures that share fields, e.g. PDSCH vs PUSCH codewords)
SOURCE_BASE = {"pack_function": 0.9, "packed_struct": 0.85, "struct_decl": 0.65}

# Which structs of each source are FAPI message/PDU types worth binding.
STRUCT_FILTERS = {
    "ocudu/ocudu": lambda name: "::fapi::" in name and "formatter" not in name
                                and "builder" not in name,
    "ocudu/OCUDU-RAN__fapi_split": lambda name: "::fapi::" in name and "formatter" not in name
                                                and "builder" not in name,
    "ocudu/OCUDU-RAN__xFAPI_Aerial_support": lambda name: "::fapi::" in name
                                                          and "formatter" not in name
                                                          and "builder" not in name,
    "xfapi/xFAPI": lambda name: True,
    "aerial/aerial-cuda-accelerated-ran": lambda name: True,
    "oai/openairinterface5g": lambda name: name.startswith("nfapi_nr_"),
}


# ------------------------------------------------------------- canonical set

class Canonical:
    def __init__(self, conn):
        doc_id = conn.execute("SELECT id FROM spec_doc WHERE urn = %s", (CANONICAL_DOC,)).fetchone()[0]
        self.structures, self.captions = [], {}
        for sid, urn, caption in conn.execute(
                "SELECT id, urn, name FROM fapi_structure WHERE spec_doc_id = %s", (doc_id,)):
            self.captions[sid] = caption or ""
            items = align.canonical_items(conn, sid)
            toks = {t for it in items for t in align.tokens(it.name)}
            if items:
                self.structures.append((sid, urn, items, toks))

    def candidates(self, code_items, type_name, k=10, min_overlap=0.3):
        """Structures sharing field-name tokens with the code items, plus structures whose
        caption carries the type name's specific tokens (generic message headers such as
        sfn/slot would otherwise crowd the right message out)."""
        ctoks = {t for it in code_items for t in align.tokens(it.name)}
        if not ctoks:
            return []
        scored = sorted(((len(ctoks & toks) / len(ctoks), s) for s in self.structures
                         for toks in [s[3]]), key=lambda x: -x[0])
        out = [s for ov, s in scored[:k] if ov >= min_overlap]
        seen = {s[0] for s in out}
        out += [s for s in self.structures if s[0] not in seen
                and caption_overlap(type_name, self.captions[s[0]]) >= 0.5]
        return out


GENERIC = {"t", "fapi", "scf", "nfapi", "nr", "ocudu", "pdu", "request", "indication",
           "message", "body", "info", "s", "rel", "15", "16", "17"}


def caption_overlap(type_name, caption):
    """Share of the type name's specific tokens found in the structure caption,
    e.g. scf_fapi_pdsch_codeword_t vs 'PDSCH PDU' -> {pdsch} -> 1.0."""
    tt = {t for t in align.tokens(type_name.split("::")[-1]) if t not in GENERIC}
    ct = set(align.tokens(caption))
    return len(tt & ct) / len(tt) if tt else 0.0


# ------------------------------------------------------------ second pass

def classify(code, canon, pairs):
    """Turn raw alignment pairs into (code_idx, canon_idx, method, parts) bindings."""
    out, used_c, used_k = [], set(), set()
    strong = {i: j for i, j, s, p in pairs if p.get("name", 0) >= NAME_STRONG}
    for n, (i, j, s, parts) in enumerate(pairs):
        name = parts.get("name", 0)
        if name >= NAME_STRONG:
            out.append((i, j, "aligned", parts))
            used_c.add(i), used_k.add(j)
            continue
        prev_ok = strong.get(i - 1) == j - 1
        next_ok = strong.get(i + 1) == j + 1
        better_elsewhere = any(align.name_sim(code[i].name, k.name) >= NAME_REBIND
                               for jj, k in enumerate(canon) if jj != j
                               and k.is_container == code[i].is_container)
        if prev_ok and next_ok and not better_elsewhere and not code[i].is_container:
            out.append((i, j, "positional", parts))
            used_c.add(i), used_k.add(j)
    for i, c in enumerate(code):
        if i in used_c:
            continue
        best, bj = 0.0, None
        for j, k in enumerate(canon):
            if j in used_k or k.is_container != c.is_container or k.depth != c.depth:
                continue
            ns = align.name_sim(c.name, k.name)
            if c.width and k.width and c.width != k.width and ns < NAME_EXACT:
                continue
            if ns > best:
                best, bj = ns, j
        if bj is not None and best >= NAME_REBIND:
            _, parts = align.score(c, canon[bj])
            parts["order"] = "differs from spec"
            out.append((i, bj, "name_only", parts))
            used_c.add(i), used_k.add(bj)
    # Interval ends: when X.start is bound, X.stop belongs to the adjacent length field
    # (the interval helper writes start then stop; the spec carries start and size).
    bound = {i: j for i, j, _, _ in out}
    for i, c in enumerate(code):
        if i in used_c or not str(c.key).endswith(".stop"):
            continue
        start_key = str(c.key)[:-5] + ".start"
        si = next((x for x, cc in enumerate(code) if cc.key == start_key), None)
        if si is None or si not in bound:
            continue
        sj = bound[si]
        for j in (sj - 1, sj + 1):
            if 0 <= j < len(canon) and j not in used_k and not canon[j].is_container and \
                    set(align.tokens(canon[j].name)) & {"size", "num", "length"}:
                _, parts = align.score(c, canon[j])
                parts["interval"] = f"end of {start_key[:-6]} interval"
                out.append((i, j, "positional", parts))
                used_c.add(i), used_k.add(j)
                break
    return out


def representation_notes(code_path, canonical_name):
    """Representation differences visible from the code path: an interval end where the
    spec carries a length (the interval helper writes start then stop)."""
    toks = set(align.tokens(canonical_name))
    if code_path.endswith(".stop") and toks & {"size", "num", "length", "symbols"}:
        return ["representation: interval end in code vs length in spec (length = stop - start)"]
    return []


def deviations(parts):
    out = []
    for key in ("width", "count", "depth", "order"):
        v = parts.get(key)
        if v and v != "equal":
            out.append(f"{key}: {v}")
    return out


def confidence(kind, method, parts):
    base = SOURCE_BASE[kind]
    devs = len([d for d in deviations(parts) if not d.startswith("order")])
    if method == "aligned":
        c = base * (0.7 + 0.3 * parts.get("name", 0)) - 0.1 * devs
    elif method == "positional":
        c = base * 0.65 - 0.1 * devs
    else:
        c = base * 0.6 * parts.get("name", 0) - 0.1 * devs
    return max(0.05, min(0.99, c))


# --------------------------------------------------------------- sources

def code_version(conn, key, profile):
    stack, repo = key.split("/", 1)
    return conn.execute(
        """SELECT cv.id, r.id, bp.id FROM code_version cv
           JOIN source_version sv ON sv.id = cv.source_version_id
           JOIN repo r ON r.id = sv.repo_id JOIN stack s ON s.id = r.stack_id
           JOIN build_profile bp ON bp.id = cv.build_profile_id
           WHERE s.name = %s AND r.name = %s AND bp.name = %s
           ORDER BY sv.seq DESC LIMIT 1""", (stack, repo, profile)).fetchone()


def sources(conn):
    """(key, layout profile, kind, source_ref, root_type, items, CodeTypes, cv_id)."""
    roots = yaml.safe_load(layouts.ROOTS_FILE.read_text())
    wire = yaml.safe_load((config.AI_ROOT / "wire_sources.yaml").read_text())
    for key, cfg in roots.items():
        for profile in cfg["profiles"]:
            cv = code_version(conn, key, profile)
            if cv is None:
                continue
            cv_id, repo_id, bp_id = cv
            types = align.CodeTypes(conn, repo_id, bp_id)
            packed = dict(conn.execute(
                "SELECT name, bool_or(is_packed) FROM code_type WHERE repo_id = %s AND "
                "build_profile_id = %s GROUP BY name", (repo_id, bp_id)).fetchall())
            if key in wire and "profiles" in wire[key]:  # serializers whose layout profile is this one
                for wprof, wcfg in wire[key]["profiles"].items():
                    if wcfg["layout_profile"] != profile:
                        continue
                    if wire[key].get("style") == "writer":   # C++ serialize() overloads
                        fns = wire_seq_cpp.extract(wire[key], layouts.source_root(key), wcfg)
                        label = lambda usr, pf: f"serialize({pf.root_type})"
                    else:                                    # C pack_* functions
                        fns = wire_seq.extract(wire[key], layouts.source_root(key), wcfg)
                        label = lambda name, pf: name
                    for name, pf in sorted(fns.items()):
                        yield (key, profile, "pack_function", label(name, pf), pf.root_type,
                               align.wire_items(wire_seq.inline(fns, name)), types, cv_id)
            keep = STRUCT_FILTERS.get(key, lambda n: True)
            for tname in sorted(types.types):
                if not keep(tname):
                    continue
                kind = "packed_struct" if packed.get(tname) else "struct_decl"
                yield (key, profile, kind, tname, tname, types.items(tname), types, cv_id)


# ------------------------------------------------------------------- main

def run(conn, run_id, only=None):
    canonical = Canonical(conn)
    field_urn = dict(conn.execute("SELECT id, urn FROM fapi_field"))
    merged = {}   # (cv_id, code_path, fapi_field_id) -> binding dict
    stats = defaultdict(lambda: defaultdict(int))
    for key, profile, kind, ref, root, items, types, cv_id in sources(conn):
        if only and key not in only:
            continue
        leaf = [it for it in items if not it.is_container]
        if len(leaf) < 2:
            continue
        results = []
        for sid, surn, canon, _ in canonical.candidates(items, root):
            best, pairs = align.local_align(items, canon)
            bonus = NAME_BONUS * caption_overlap(root, canonical.captions[sid])
            results.append((best + bonus, sid, surn, canon, pairs, best))
        if not results:
            continue
        results.sort(key=lambda r: (-r[0], len(r[3])))
        _, sid, surn, canon, pairs, best = results[0]
        if best < MIN_SCORE or len(pairs) < MIN_MATCHED:
            continue
        runner = {"structure": results[1][2], "score": round(results[1][0], 2)} \
            if len(results) > 1 else None
        conn.execute(
            """INSERT INTO structure_binding (repo_id, build_profile_id, code_version_id,
                   source_kind, source_ref, root_type, fapi_structure_id, score, runner_up,
                   matched, code_items, canonical_items, pipeline_run_id)
               SELECT sv.repo_id, cv.build_profile_id, cv.id, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
               FROM code_version cv JOIN source_version sv ON sv.id = cv.source_version_id
               WHERE cv.id = %s ON CONFLICT DO NOTHING""",
            (kind, ref, root, sid, best, json.dumps(runner), len(pairs), len(items), len(canon),
             run_id, cv_id))
        stats[(key, profile)]["structures"] += 1
        for i, j, method, parts in classify(items, canon, pairs):
            c, k = items[i], canon[j]
            path = c.key
            if str(path).startswith("<"):
                continue   # a literal written to the wire (presence flag ...): no member to bind
            code_path = f"{root}.{path}"
            fid = types.resolve(root, path)
            conf = confidence(kind, method, parts)
            ev = {"source": kind, "ref": ref, "structure": surn, "method": method,
                  "parts": parts, "confidence": round(conf, 3)}
            if c.info.get("line"):
                ev.update({"file": c.info["file"], "line": c.info["line"]})
            if c.info.get("conds"):
                ev["conditions"] = c.info["conds"]
            if c.info.get("expr"):
                ev["expr"] = c.info["expr"]
            mk = (cv_id, code_path, k.key)
            b = merged.get(mk)
            if b is None:
                merged[mk] = {"cv": cv_id, "fid": fid, "path": code_path, "k": k.key,
                              "method": method,
                              "dev": deviations(parts) + representation_notes(code_path, k.name),
                              "conf": conf,
                              "ev": [ev], "stat": (key, profile)}
            else:
                b["ev"].append(ev)
                b["conf"] = 1 - (1 - b["conf"]) * (1 - conf)
                if conf > max(e["confidence"] for e in b["ev"][:-1]):
                    b["method"], b["dev"] = method, deviations(parts)
    for b in merged.values():
        # A binding a reviewer has decided on (reviewed, rejected, manual) is never replaced.
        if conn.execute("SELECT 1 FROM vendor_binding WHERE code_version_id = %s AND code_path = %s "
                        "AND fapi_field_id = %s", (b["cv"], b["path"], b["k"])).fetchone():
            continue
        conn.execute(
            """INSERT INTO vendor_binding (code_version_id, code_field_id, code_path, fapi_field_id,
                   method, deviations, state, confidence, evidence, pipeline_run_id)
               VALUES (%s,%s,%s,%s,%s,%s,'proposed',%s,%s,%s)""",
            (b["cv"], b["fid"], b["path"], b["k"], b["method"], json.dumps(b["dev"]),
             min(0.99, b["conf"]), json.dumps(b["ev"]), run_id))
        s = stats[b["stat"]]
        s["bindings"] += 1
        s[b["method"]] += 1
        s["with_deviation"] += bool(b["dev"])
    return stats, field_urn


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", action="append")
    a = ap.parse_args()
    with psycopg.connect(config.PG_DSN) as conn:
        with conn.transaction():
            conn.execute("DELETE FROM vendor_binding WHERE state = 'proposed' AND method NOT IN ('json', 'ie_id')")
            conn.execute("DELETE FROM structure_binding")
            run_id = conn.execute(
                "INSERT INTO pipeline_run (pipeline, extractor_version, params) VALUES "
                "('bindings', %s, %s) RETURNING id",
                (EXTRACTOR_VERSION, json.dumps({"canonical": CANONICAL_DOC}))).fetchone()[0]
            stats, _ = run(conn, run_id, a.source)
            conn.execute("UPDATE pipeline_run SET status = 'ok', finished_at = now(), "
                         "params = params || %s WHERE id = %s",
                         (json.dumps({f"{k[0]}+{k[1]}": v for k, v in stats.items()}), run_id))
    for (key, profile), s in sorted(stats.items()):
        print(f"[ok] {key} +{profile}: {dict(s)}")


if __name__ == "__main__":
    main()
