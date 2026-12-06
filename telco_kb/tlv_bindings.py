# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Bind P5 TLV members to canonical fields by tag value.

Tag facts (tag_facts.py) say which member a tag is packed from or decoded into; the
canonical TLV tables of SCF222 give each tag's field. A PARAM message's tags are looked
up in the PARAM tables (section 3.3.1), a CONFIG message's in the CONFIG tables
(section 3.3.2). Bindings are 'proposed', method 'tag'; reviewed bindings are kept.

Usage: python -m telco_kb.tlv_bindings
"""

import json
import re
from collections import defaultdict
from difflib import SequenceMatcher

import psycopg
import yaml

from . import align, bindings, config, layouts, tag_facts

EXTRACTOR_VERSION = "tlv_bindings/2"
CONFIDENCE = {"pairing": 0.97, "case": 0.9}


def clean(path):
    path = re.sub(r"(\[\])?\.tl(\.tag|\.length)?$", "", path)
    return re.sub(r"\.value$", "", path)


GENERIC_LEAVES = {"value", "tl", "tag", "length"}   # TLV wrapper parts, never name-matched


def tag_values(tag):
    """'0x1001' -> [0x1001]; '0x0101 – 0x0105' -> 0x0101..0x0105 (one field per index)."""
    if not tag:
        return []
    nums = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", tag)]
    if len(nums) == 2 and re.search(r"[–-]", tag.replace("0x", "")):
        return list(range(nums[0], nums[1] + 1))
    return nums


VENDOR_TAGS = range(0xA000, 0xB000)   # SCF222 v10 3.3.3: reserved for vendor-specific TLVs
VENDOR_CLAUSE = "spec:scf/222/222.10.00/3.3.3"
# P5 abbreviations, applied to both names when matching an older tag's name to a v10 field
P5_SYNONYMS = {"uplink": "ul", "downlink": "dl", "seq": "sequence", "conf": "config"}
OLDER_TAG_AGREE = 0.8     # every tag/member name scoring this high must point to one field
OLDER_TAG_MIN = 0.9       # and at least one name must reach this for it ...
OLDER_TAG_MARGIN = 0.04   # ... ahead of its next field by this much
MEMBER_SLACK = 0.05       # a member is bound when the field is (within this) its own best match


def p5_sim(a, b):
    ta = [P5_SYNONYMS.get(t, t) for t in align.tokens(a)]
    tb = [P5_SYNONYMS.get(t, t) for t in align.tokens(b)]
    if not ta or not tb:
        return 0.0
    return max(len(set(ta) & set(tb)) / len(set(ta) | set(tb)),
               SequenceMatcher(None, "".join(ta), "".join(tb)).ratio())


def tag_name(constant):
    """NFAPI_NR_CONFIG_DL_BANDWIDTH_TAG / CONFIG_TLV_DL_BANDWIDTH -> DL_BANDWIDTH."""
    c = re.sub(r"^(NFAPI_NR_(CONFIG|PARAM|FAPI)_|(CONFIG|PARAM)_TLV_(VENDOR_)?)", "", constant)
    return re.sub(r"(_VENDOR_EXTENSION)?_TAG$", "", c)


def decide_older_tags(tag_names, p5_fields):
    """Tags absent from SCF222 v10 (per-field CONFIG/PARAM tags both OAI and Aerial use):
    the tag's constant names and member names, from every stack, must agree on one v10
    field of the same section. Returns {(tag, section): field or None} and the candidates."""
    decided, seen = {}, {}
    for (tag, sec), names in tag_names.items():
        pool = [x for x in p5_fields if x[1].startswith(sec)]
        per = {n: sorted(((p5_sim(n, x[2]), x) for x in pool), key=lambda t: -t[0])[:3]
               for n in sorted(names)}
        seen[(tag, sec)] = {n: [(round(sc, 2), x[2], x[1]) for sc, x in v] for n, v in per.items()}
        # every name that points somewhere with confidence points to the same field, and at
        # least one name names it clearly (>= OLDER_TAG_MIN, ahead of its runner-up)
        confident = [v for v in per.values() if v and v[0][0] >= OLDER_TAG_AGREE]
        tops = {v[0][1][0] for v in confident}
        clear = [v for v in confident if v[0][0] >= OLDER_TAG_MIN and
                 (len(v) < 2 or v[0][0] - v[1][0] >= OLDER_TAG_MARGIN)]
        decided[(tag, sec)] = clear[0][0][1] if len(tops) == 1 and clear else None
    return decided, seen


def tag_members(facts):
    """(tag, root type) -> [(path, fact)]: the deepest members each tag is paired with or
    decoded into. A pack/unpack call pairing the tag with a member is the direct statement;
    when one exists, case-block writes (bookkeeping such as lists allocated for the value)
    are dropped."""
    paired = {(f.tag, f.root_type) for f in facts if f.shape == "pairing"}
    best = {}
    for f in facts:
        if f.shape != "pairing" and (f.tag, f.root_type) in paired:
            continue
        k = (f.tag, f.root_type, clean(f.path))
        if k not in best or f.shape == "pairing":
            best[k] = f
    by_tag = defaultdict(list)
    for (tag, rt, path), f in best.items():
        by_tag[(tag, rt)].append((path, f))
    out = {}
    for k, items in by_tag.items():
        paths = [p for p, _ in items]
        out[k] = [(p, f) for p, f in items
                  if not any(q.startswith(p + ".") or q.startswith(p + "[].") for q in paths)]
    return out


def leaf_of(path):
    return path.split(".")[-1].replace("[]", "")


def section_for(root_type, constant=""):
    """PARAM (3.3.1) or CONFIG (3.3.2) tables: from the tag constant's name when it says
    (NFAPI_NR_CONFIG_*, CONFIG_TLV_*), else from the struct the member belongs to."""
    if re.match(r"(NFAPI_NR_PARAM_|PARAM_TLV_)", constant):
        return "3.3.1"
    if re.match(r"(NFAPI_NR_CONFIG_|CONFIG_TLV_)", constant):
        return "3.3.2"
    t = root_type.lower()
    return "3.3.1" if "param" in t else "3.3.2" if "config" in t else None


def record_ignored(conn, key, facts, canon, run_id):
    """A TLV the decoder accepts but whose value it never reads becomes a proposed quirk,
    with the case's source lines as evidence."""
    stack, repo = key.split("/", 1)
    stack_id = conn.execute("SELECT id FROM stack WHERE name = %s", (stack,)).fetchone()[0]
    for f in facts:
        cands = [c for c in canon.get(f.tag, []) if c[1].startswith("3.3.2")] or canon.get(f.tag, [])
        cands = [c for c in cands if c[4] == "field"] or cands
        field = conn.execute("SELECT urn FROM fapi_field WHERE id = %s",
                             (cands[0][0],)).fetchone()[0] if len(cands) == 1 else None
        spec = (f"SCF222 v10 defines TLV {hex(f.tag)} as {cands[0][2]} (table {cands[0][1]})"
                if len(cands) == 1 else
                f"TLV {hex(f.tag)} is not in SCF222 v10.00" if not cands else
                f"SCF222 v10 has {len(cands)} entries for TLV {hex(f.tag)}")
        lines = (layouts.source_root(key) / f.file).read_text(errors="replace").splitlines()
        snippet = [f"{f.file}:{i + 1}: {lines[i].strip()[:200]}"
                   for i in range(f.line - 1, min(f.line + 5, len(lines)))
                   if lines[i].strip() and lines[i].strip() not in "{}"]
        conn.execute(
            """INSERT INTO quirk (urn, stack_id, scope, subject_urn, observed, expected, state,
                   evidence, pipeline_run_id)
               VALUES (%s, %s, 'field', %s, %s, %s, 'proposed', %s, %s)
               ON CONFLICT (urn) DO UPDATE SET subject_urn = EXCLUDED.subject_urn,
                   observed = EXCLUDED.observed, expected = EXCLUDED.expected,
                   evidence = EXCLUDED.evidence,
                   pipeline_run_id = EXCLUDED.pipeline_run_id
               WHERE quirk.state = 'proposed'""",
            (f"quirk:{stack}/config-tlv-{f.tag:#06x}-value-not-read", stack_id, field,
             f"{repo} {f.file}:{f.line} accepts CONFIG TLV {hex(f.tag)} ({f.constant}) and "
             f"never reads its value", spec,
             json.dumps([{"source": "tlv_tag", "shape": "ignored", "file": f.file, "line": f.line,
                          "source_lines": snippet}]), run_id))


def _quirk(conn, urn, stack, subject, observed, expected, evidence, run_id):
    stack_id = conn.execute("SELECT id FROM stack WHERE name = %s", (stack,)).fetchone()[0]
    conn.execute(
        """INSERT INTO quirk (urn, stack_id, scope, subject_urn, observed, expected, state,
               evidence, pipeline_run_id)
           VALUES (%s, %s, 'field', %s, %s, %s, 'proposed', %s, %s)
           ON CONFLICT (urn) DO UPDATE SET subject_urn = EXCLUDED.subject_urn,
               observed = EXCLUDED.observed, expected = EXCLUDED.expected,
               evidence = EXCLUDED.evidence, pipeline_run_id = EXCLUDED.pipeline_run_id
           WHERE quirk.state = 'proposed'""",
        (urn, stack_id, subject, observed, expected, json.dumps(evidence), run_id))


def _members(items):
    """[(fact, root type, path)] over profiles -> sorted unique 'root.path', constants, sites."""
    paths = sorted({f"{rt}.{p}" for _, rt, p in items})
    consts = sorted({f.constant for f, _, _ in items})
    sites = sorted({f"{f.file}:{f.line}" for f, _, _ in items})
    return paths, consts, sites


def record_vendor_tlvs(conn, rows, run_id):
    """Vendor-specific TLVs (0xA000-0xAFFF): per stack and tag, what each build profile
    does with it (sends, parses and how), and the other stacks that use the same tag."""
    by_tag = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["tag"] is not None and r["tag"] in VENDOR_TAGS:
            by_tag[r["tag"]][r["key"]].append(r)
    for tag, per_key in by_tag.items():
        for key, rs in per_key.items():
            stack, repo = key.split("/", 1)
            consts = sorted({c for r in rs for c in r["constants"]})
            members = sorted({m for r in rs for m in r["members"]})
            what = "; ".join(
                f"{r['profile']}: {'sends' if r['sends'] else 'does not send'}, "
                f"{'parses (' + r['parses'] + ')' if r['parses'] else 'does not parse'}"
                for r in sorted(rs, key=lambda r: r["profile"]))
            others = [{"source": k, "builds": [{"profile": r["profile"], "sends": r["sends"],
                                                "parses": r["parses"], "urn": r["urn"]} for r in o]}
                      for k, o in per_key.items() if k != key]
            _quirk(conn, f"quirk:{stack}/vendor-tlv-{tag:#06x}", stack, rs[0]["urn"],
                   f"{repo} uses vendor-specific TLV {hex(tag)} ({', '.join(consts)}), not an "
                   f"SCF222 field. {what}" + (f". Members: {', '.join(members[:6])}" if members else ""),
                   f"SCF222 v10.00 3.3.3 reserves 0xA000-0xAFFF for vendor-specific TLVs; a peer "
                   f"that does not implement {hex(tag)} treats it as unknown",
                   [{"source": "tlv_tag", "spec": VENDOR_CLAUSE, "support": [r["urn"] for r in rs],
                     "same_tag_elsewhere": others}], run_id)


def record_older_tags(conn, older, seen, tag_names, p5_fields, run_id):
    """Per-field tags with no SCF222 v10 field the tag names agree on: one proposed quirk
    per stack and tag, with the closest v10 names (CONFIG/PARAM) for a reviewer."""
    for (key, tag, sec), items in older.items():
        stack, repo = key.split("/", 1)
        paths, consts, sites = _members(items)
        other_sec = "3.3.1" if sec == "3.3.2" else "3.3.2"
        other = {n: sorted(((round(p5_sim(n, x[2]), 2), x[2], x[1]) for x in p5_fields
                            if x[1].startswith(other_sec)), reverse=True)[:2]
                 for n in sorted(tag_names[(tag, sec)])}
        kind = "CONFIG" if sec == "3.3.2" else "PARAM"
        _quirk(conn, f"quirk:{stack}/{kind.lower()}-tlv-{tag:#06x}-no-v10-field", stack,
               f"code:{key}/{paths[0]}",
               f"{repo} uses {kind} TLV {hex(tag)} ({', '.join(consts)}) for {', '.join(paths)}; "
               f"SCF222 v10.00 has no {kind} TLV {hex(tag)} and no {kind} field its name "
               f"matches unambiguously",
               f"a peer following SCF222 v10.00 {kind} tables will not recognise TLV {hex(tag)}",
               [{"source": "tlv_tag", "sites": sites, "tag_names": sorted(tag_names[(tag, sec)]),
                 f"closest_{kind.lower()}_fields": seen.get((tag, sec)),
                 f"closest_{'param' if kind == 'CONFIG' else 'config'}_fields": other}], run_id)


def _message(sec):
    return {"3.3.1": "PARAM", "3.3.2": "CONFIG"}.get(sec)


def _site(f, key):
    return f"{key}:{f.file}:{f.line} ({f.function})"   # usable as a read_code location


def unknown_behaviour(key, tcfg, switches, facts, receive_re):
    """{message: (note, sites)}: what the parser does with a tag it has no branch for."""
    root = layouts.source_root(key)
    out = defaultdict(lambda: ([], []))
    # a source whose parser is a lookup table declares its unknown-tag branch (unknown_tags);
    # its switches then handle matched tags only and say nothing about unknown ones
    for sw in [] if tcfg.get("unknown_tags") else switches:
        if not receive_re or not receive_re.search(sw["function"]):
            continue
        secs = {section_for("", f.constant) for f in facts if f.shape == "case_label"
                and f.file == sw["file"] and f.function == sw["function"]}
        msg = next((_message(x) for x in secs if _message(x)), None)
        if not msg:
            continue
        notes, sites = out[msg]
        if sw["default_line"]:
            lines = (root / sw["file"]).read_text(errors="replace").splitlines()
            body = [l.strip() for l in lines[sw["default_line"]:sw["default_line"] + 6]
                    if l.strip() and l.strip() not in "{}"]
            notes.append(f"{sw['function']}: default branch, then the TLV is skipped: "
                         f"{body[0][:160] if body else ''}")
            sites.append(f"{key}:{sw['file']}:{sw['default_line']} ({sw['function']})")
        else:
            notes.append(f"{sw['function']}: no default branch; a tag without a case is "
                         f"skipped without a message")
            sites.append(f"{key}:{sw['file']}:{sw['line']} ({sw['function']})")
    for u in tcfg.get("unknown_tags", []):
        text = (root / u["file"]).read_text(errors="replace").splitlines()
        start = next((i for i, l in enumerate(text)
                      if re.match(rf"^\S.*\b{re.escape(u['function'])}\s*\(", l)), 0)
        line = next((i + 1 for i in range(start, len(text)) if u["anchor"] in text[i]), None)
        if line is None:
            print(f"[warn] {key}: anchor {u['anchor']!r} not found in {u['file']}")
            continue
        for msg in ("CONFIG",) if "config" in u["function"] else ("PARAM",):
            notes, sites = out[msg]
            notes.append(f"{u['function']}: {' '.join(u['behaviour'].split())}")
            sites.append(f"{key}:{u['file']}:{line} ({u['function']})")
    return out


def build_support(conn, support_runs, canon, older, run_id):
    """tlv_support rows: per build, message and tag, whether the build sends the tag and
    what its parser does with it; plus one 'unknown' row per parser and message."""
    urn_of = dict(conn.execute("SELECT id, urn FROM fapi_field WHERE id = ANY(%s)",
                               ([c[0] for cs in canon.values() for c in cs] +
                                [v[0] for v in older.values() if v],)).fetchall())
    conn.execute("DELETE FROM tlv_support")
    rows = []
    for key, profile, tcfg, facts, switches in support_runs:
        repo = key.split("/", 1)[1]
        cv_id = bindings.code_version(conn, key, profile)[0]
        send_re = re.compile(tcfg["send_functions"]) if tcfg.get("send_functions") else None
        recv_re = re.compile(tcfg["receive_functions"]) if tcfg.get("receive_functions") else None
        groups = defaultdict(list)
        for f in facts:
            msg = _message(section_for(f.root_type, f.constant))
            if msg:
                groups[(msg, f.tag)].append(f)
        for (msg, tag), fs in sorted(groups.items()):
            sent = [f for f in fs if send_re and send_re.search(f.function) and f.shape == "pairing"]
            recv = [f for f in fs if recv_re and recv_re.search(f.function)]
            if not sent and not recv:
                continue
            members = sorted({clean(f.path) for f in recv if f.shape in ("pairing", "case") and f.path})
            parses = None
            if recv:
                parses = ("applied" if members else
                          "discarded" if any(f.shape == "ignored" for f in recv) else "handled")
            sec = "3.3.1" if msg == "PARAM" else "3.3.2"
            cands = [c for c in canon.get(tag, []) if c[1].startswith(sec)]
            cands = [c for c in cands if c[4] == "field"] or cands
            field = (urn_of.get(cands[0][0]) if len(cands) == 1 else
                     urn_of.get(older[(tag, sec)][0]) if older.get((tag, sec)) else None)
            note = ("vendor-specific tag (SCF222 3.3.3)" if tag in VENDOR_TAGS else
                    None if field or cands else f"no SCF222 v10.00 {msg} field for this tag")
            rows.append({"key": key, "repo": repo, "profile": profile, "message": msg, "tag": tag,
                         "urn": f"tlv:{repo}+{profile}/{msg}/{tag:#06x}", "cv": cv_id,
                         "constants": sorted({f.constant for f in fs}), "sends": bool(sent),
                         "send_sites": sorted({_site(f, key) for f in sent}), "parses": parses,
                         "parse_sites": sorted({_site(f, key) for f in recv}), "members": members,
                         "field": field, "note": note})
        for msg, (notes, sites) in unknown_behaviour(key, tcfg, switches, facts, recv_re).items():
            rows.append({"key": key, "repo": repo, "profile": profile, "message": msg, "tag": None,
                         "urn": f"tlv:{repo}+{profile}/{msg}/unknown", "cv": cv_id,
                         "constants": [], "sends": False, "send_sites": [], "parses": "unknown",
                         "parse_sites": sites, "members": [], "field": None,
                         "note": " | ".join(notes)})
    with conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO tlv_support (urn, code_version_id, repo, profile, message, tag, constants,
                   sends, send_sites, parses, parse_sites, members, fapi_field_urn, note,
                   pipeline_run_id)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            [(r["urn"], r["cv"], r["repo"], r["profile"], r["message"], r["tag"],
              json.dumps(r["constants"]), r["sends"], json.dumps(r["send_sites"]), r["parses"],
              json.dumps(r["parse_sites"]), json.dumps(r["members"]), r["field"], r["note"], run_id)
             for r in rows])
    print(f"[ok] tlv_support: {len(rows)} rows "
          f"({sum(r['sends'] for r in rows)} sent, {sum(bool(r['parses']) for r in rows)} parsed)")
    return rows


def main():
    cfg = yaml.safe_load((config.AI_ROOT / "wire_sources.yaml").read_text())
    with psycopg.connect(config.PG_DSN) as conn:
        canon = defaultdict(list)    # tag -> [(fapi_field id, clause number, name, base_type)]
        members = defaultdict(list)  # TLV node id -> its member fields
        p5_fields = []               # every field of the PARAM/CONFIG tables, for older tags
        rows = conn.execute(
            """SELECT f.id, f.kind, f.tag, split_part(s.clause_urn, '/', 4), f.name, f.base_type,
                      f.parent_id, (SELECT p.tag FROM fapi_field p WHERE p.id = f.parent_id)
               FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id
               JOIN spec_doc d ON d.id = s.spec_doc_id
               WHERE d.urn = %s AND s.kind = 'tlv_group'""", (bindings.CANONICAL_DOC,)).fetchall()
        for fid, kind, tag, cnum, name, btype, parent, parent_tag in rows:
            for v in tag_values(tag):
                canon[v].append((fid, cnum or "", name, btype, kind))
            if kind == "field":
                if parent is not None:
                    members[parent].append((fid, name, btype))
                p5_fields.append((fid, cnum or "", name, btype, parent_tag or tag))
        run_id = conn.execute(
            "INSERT INTO pipeline_run (pipeline, extractor_version, params) VALUES "
            "('tlv_bindings', %s, '{}') RETURNING id", (EXTRACTOR_VERSION,)).fetchone()[0]
        # Remove only this step's evidence; a binding the aligner also produced stays.
        conn.execute("""UPDATE vendor_binding SET evidence = coalesce((SELECT jsonb_agg(e)
                            FROM jsonb_array_elements(evidence) e WHERE e->>'source' <> 'tlv_tag'),
                            '[]'::jsonb)
                        WHERE state = 'proposed' AND evidence @> '[{"source": "tlv_tag"}]'""")
        conn.execute("DELETE FROM vendor_binding WHERE state = 'proposed' AND evidence = '[]'::jsonb")
        conn.execute("""DELETE FROM quirk WHERE state = 'proposed'
                        AND evidence @> '[{"source": "tlv_tag"}]'""")

        # pass 1: tag facts of every source and profile
        runs, support_runs = [], []
        for key, tcfg in cfg["tlv_tags"].items():
            repo = key.split("/", 1)[1]
            macros = {n: int(v, 0) for n, v in conn.execute(
                "SELECT DISTINCT m.name, m.value_text FROM code_macro m JOIN repo r ON r.id = m.repo_id "
                "WHERE r.name = %s AND m.value_text ~ '^(0x[0-9a-fA-F]+|[0-9]+)$'", (repo,))}
            for profile, files in tcfg["profiles"].items():
                switches = []
                facts = tag_facts.extract(cfg[key], layouts.source_root(key), files, macros,
                                          tcfg["constant_pattern"],
                                          tcfg.get("case_writes", "any"), switches)
                record_ignored(conn, key, [f for f in facts if f.shape == "ignored"], canon, run_id)
                runs.append((key, profile, [f for f in facts if f.shape in ("pairing", "case")]))
                support_runs.append((key, profile, tcfg, facts, switches))

        # older per-field tags: decide each tag's v10 field from all stacks' tag names
        tag_names, tag_stacks = defaultdict(set), defaultdict(set)
        for key, profile, facts in runs:
            # when a tag is paired with a member anywhere, only paired members vote
            paired_tags = {f.tag for f in facts if f.shape == "pairing"}
            for (tag, rt), items in tag_members(facts).items():
                f = items[0][1]
                sec = section_for(rt, f.constant)
                if sec and tag not in canon and tag not in VENDOR_TAGS and \
                        not f.constant.startswith("NFAPI_NR_NFAPI_"):
                    tag_names[(tag, sec)] |= {tag_name(x.constant) for _, x in items}
                    tag_names[(tag, sec)] |= {leaf_of(p) for p, x in items
                                              if leaf_of(p) not in GENERIC_LEAVES and
                                              (x.shape == "pairing" or tag not in paired_tags)}
                    tag_stacks[(tag, sec)].add(key.split("/")[0])
        older, older_seen = decide_older_tags(tag_names, p5_fields)
        notes = {"vendor": defaultdict(list), "older": defaultdict(list)}

        # pass 2: bindings
        for key, profile, facts in runs:
            cv_id, repo_id, bp_id = bindings.code_version(conn, key, profile)
            types = align.CodeTypes(conn, repo_id, bp_id)
            stats = defaultdict(int)
            for (tag, rt), items in tag_members(facts).items():
                cands = canon.get(tag, [])
                sec = section_for(rt, items[0][1].constant)
                if sec and len(cands) > 1:
                    cands = [c for c in cands if c[1].startswith(sec)] or cands
                # Prefer a field carrying the tag (single-field TLV) over the TLV node.
                direct = [c for c in cands if c[4] == "field"]
                cands = direct or cands
                for path, f in items:
                    devs, method, conf = [], "tag", CONFIDENCE[f.shape]
                    extra = {}
                    leaf = leaf_of(path)
                    if leaf in GENERIC_LEAVES:
                        stats["generic_member_skipped"] += 1
                        continue
                    if tag in VENDOR_TAGS:
                        notes["vendor"][(key, tag)].append((f, rt, path))
                        stats["vendor_tlv"] += 1
                        continue
                    if len(cands) == 1 and cands[0][4] == "field":
                        fid, btype = cands[0][0], cands[0][3]
                        if cands[0][2].startswith("<"):
                            devs.append(f"SCF222 v10 lists tag {hex(tag)} as {cands[0][2]}")
                    elif len(cands) == 1:      # grouped TLV: pick the member by name
                        ms = members.get(cands[0][0], [])
                        scored = sorted(((align.name_sim(leaf, n), i, b) for i, n, b in ms),
                                        reverse=True)
                        if not scored or scored[0][0] < bindings.NAME_REBIND:
                            stats["grouped_tlv_no_member_match"] += 1
                            continue
                        _, fid, btype = scored[0]
                        devs.append(f"member of grouped TLV {hex(tag)}")
                    elif not cands:
                        # Tag absent from SCF222 v10: the field all stacks' tag names agree
                        # on, if this member's own name does not point elsewhere.
                        if f.constant.startswith("NFAPI_NR_NFAPI_"):   # nFAPI (SCF225) tag
                            stats["nfapi_tag"] += 1
                            continue
                        field = older.get((tag, sec))
                        if field is None:
                            notes["older"][(key, tag, sec)].append((f, rt, path))
                            stats["tag_not_in_spec_unmatched"] += 1
                            continue
                        pool = [x for x in p5_fields if x[1].startswith(sec)]
                        own = max((p5_sim(leaf, x[2]) for x in pool), default=0.0)
                        if p5_sim(leaf, field[2]) < own - MEMBER_SLACK:
                            stats["member_not_named_for_tag_field"] += 1
                            continue
                        fid, btype, container = field[0], field[3], field[4]
                        method, conf = "name_only", 0.7 if len(tag_stacks[(tag, sec)]) > 1 else 0.6
                        devs.append(f"tag {hex(tag)} ({f.constant}) is not in SCF222 v10; v10 "
                                    f"carries this field in TLV {container}")
                        extra = {"tag_names": sorted(tag_names[(tag, sec)]),
                                 "tag_stacks": sorted(tag_stacks[(tag, sec)])}
                    else:
                        stats["ambiguous"] += 1
                        continue
                    code_fid = types.resolve(rt, path)
                    value_fid = types.resolve(rt, path + ".value") or code_fid
                    width = conn.execute("SELECT size_bits FROM code_field WHERE id = %s",
                                         (value_fid,)).fetchone() if value_fid else None
                    spec_w = align.WIDTHS.get(btype, (None, None))[0]
                    if width and spec_w and width[0] and width[0] != spec_w:
                        devs.append(f"width: code {width[0]} vs spec {spec_w}")
                    ev = [{"source": "tlv_tag", "shape": f.shape, "constant": f.constant,
                           "tag": hex(tag), "file": f.file, "line": f.line,
                           "confidence": conf, **extra}]
                    row = conn.execute(
                        """INSERT INTO vendor_binding (code_version_id, code_field_id, code_path,
                               fapi_field_id, method, deviations, state, confidence, evidence,
                               pipeline_run_id)
                           VALUES (%s,%s,%s,%s,%s,%s,'proposed',%s,%s,%s)
                           ON CONFLICT (code_version_id, code_path, fapi_field_id) DO UPDATE
                               SET method = EXCLUDED.method,
                                   confidence = GREATEST(vendor_binding.confidence,
                                   EXCLUDED.confidence),
                                   evidence = vendor_binding.evidence || EXCLUDED.evidence
                               WHERE vendor_binding.state = 'proposed'
                           RETURNING id""",
                        (cv_id, code_fid, f"{rt}.{path}", fid, method, json.dumps(devs),
                         conf, json.dumps(ev), run_id)).fetchone()
                    stats[f"bindings_{method}"] += 1 if row else 0
            print(f"[ok] {key} +{profile}: {len(facts)} tag facts, {dict(stats)}")
        rows = build_support(conn, support_runs, canon, older, run_id)
        record_vendor_tlvs(conn, rows, run_id)
        record_older_tags(conn, notes["older"], older_seen, tag_names, p5_fields, run_id)
        conn.execute("UPDATE pipeline_run SET status = 'ok', finished_at = now() WHERE id = %s",
                     (run_id,))


if __name__ == "__main__":
    main()
