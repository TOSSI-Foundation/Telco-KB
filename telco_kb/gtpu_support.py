# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""What each UPF / gNB implements of GTP-U (TS 29.281) and the PDU Session Container (TS 38.415).

Per implementation (gtpu_support.yaml): the constants its code defines for GTP-U message
types, extension header types, IE types and PDU types are bound by value to the canonical
lists (gtpu:29.281/Message_Types, /Extension_Header_Types, the message IEs) and frames
(gtpu:38.415/DL_PDU_SESSION_INFORMATION, ...): method 'ie_id'. Every use of those constants
and of the PDU Session Container members is a site: compared (==, !=, case) = handles,
assigned or passed = sends; members are sent when set or packed, handled when read or
unpacked. Rows go to ie_usage (protocol 'gtpu'); one quirk per implementation lists what it
neither sends nor handles. Heuristic, so every row is a finding to verify (sites carry
file:line).

Usage: python -m telco_kb.gtpu_support
"""

import json
import re
from collections import defaultdict

import psycopg
import yaml

from . import config
from .ie_usage import Functions, files_of
from .log_index import mask
from .sbi_bindings import ensure_code_version

SUPPORT_FILE = config.AI_ROOT / "gtpu_support.yaml"
HANDLES = re.compile(r"(case\s+|[=!]=\s*)$")
HANDLES_AFTER = re.compile(r"^\s*[=!]=")
SENDS = re.compile(r"(?<![=!<>])=\s*$|[(,]\s*$|return\s+$|:\s*$")
DECODE_FN = re.compile(r"(?i)unpack|decode|deserial|parse|read|_rx|rx_|recv|handle|extract|get_|process")
ENCODE_FN = re.compile(r"(?i)pack|encode|serial|build|write|_tx|tx_|send|push|fill|add|insert|create|encap")
DECODER = re.compile(r"(?i)unpack|decode|deserial|parse")      # what a member access does
ENCODER = re.compile(r"(?i)pack|encode|serial|build|fill|encap|push")
SET_AFTER = re.compile(r"^\s*(?:=(?!=)|\|=|&=|\+\+)")


def canonical(conn):
    """{kind: {value: (structure urn, field urn)}} and {frame: {field: field urn}}."""
    by_kind = defaultdict(dict)
    for surn, furn, tag, kind in conn.execute(
            """SELECT s.urn, f.urn, f.tag, s.kind FROM fapi_field f
               JOIN fapi_structure s ON s.id = f.structure_id
               WHERE s.urn LIKE 'gtpu:29.281/%%' AND f.tag ~ '^[0-9]+$'"""):
        k = {"gtpu:29.281/Message_Types": "msg",
             "gtpu:29.281/Extension_Header_Types": "ext"}.get(surn, "ie" if kind == "message_body" else None)
        if k == "ie":                   # an IE type stands for its message's IE when unique
            by_kind["ie"].setdefault(int(tag), []).append((surn, furn))
        elif k:
            by_kind[k][int(tag)] = (surn, furn)
    by_kind["ie"] = {v: l[0] for v, l in by_kind["ie"].items() if len(l) == 1}
    frames = defaultdict(dict)
    for surn, furn in conn.execute(
            """SELECT s.urn, f.urn FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id
               WHERE s.urn LIKE 'gtpu:38.415/%%PDU_SESSION_INFORMATION'"""):
        frames[surn.rsplit("/", 1)[1][:2].lower()][furn.rsplit("/", 1)[1]] = (surn, furn)
    return by_kind, frames


def constants(root, cfg):
    """[(name as the code spells it, kind, value, file, line)]."""
    out = []
    for c in cfg.get("consts", []):
        for path in sorted(root.glob(c["glob"])):
            text = path.read_text(errors="replace")
            spans = ([(m.start(1), m.group(1)) for m in re.finditer(c["block"], text, re.S)]
                     if c.get("block") else [(0, text)])
            for off, body in spans:
                for m in re.finditer(c["re"], body, re.M):
                    out.append((c.get("prefix", "") + m.group(1), c["kind"], int(m.group(2), 0),
                                str(path.relative_to(root)), text.count("\n", 0, off + m.start()) + 1))
    return out


def frame_of(line_prefix, signature, direction, role):
    """'dl' or 'ul': the nearest dl/ul token on the line before the member, else in the
    function signature, else by role (a UPF sends DL and handles UL; a gNB the reverse)."""
    for text in (line_prefix, signature):
        t = re.findall(r"(?i)(?<![a-z])(dl|ul)(?![a-z])", text)
        if t:
            return t[-1].lower()
    return "dl" if (direction == "sends") == (role == "upf") else "ul"


def scan(root, cfg, consts, by_kind, frames):
    hits = defaultdict(list)          # (structure urn, field urn, direction) -> sites
    names = {n: (k, v) for n, k, v, _, _ in consts}
    defined = {(f, l) for *_, f, l in consts}
    frame_files = {p for g in cfg.get("frames", []) for p in root.glob(g)}

    def record(target, direction, rel, line, fname):
        if re.search(r"(?i)(^|::|_)(to_string|format|print|dump)|_str$|_name$", fname):   # printers
            return
        if target:
            sites = hits[target[0], target[1], direction]
            if len(sites) < 8 and not any(s["file"] == rel and s["line"] == line for s in sites):
                sites.append({"file": rel, "line": line, "function": fname})

    def value_target(kind, value, direction, prefix, sig):
        if kind == "pdu_type":
            v = value >> 4 if value > 15 else value         # gtp5g keeps the PDU type shifted
            fr = {0: "dl", 1: "ul"}.get(v)
            return frames.get(fr, {}).get("PDU_Type")
        return by_kind[kind].get(value)

    names_re = (re.compile(r"(?<![\w:])(" + "|".join(sorted(map(re.escape, names), key=len, reverse=True))
                           + r")\b") if names else None)
    for path in files_of(root, {"exclude": r"_test\.\w+$|(^|/)test_|/tests?/|/unittests?/", **cfg}):
        rel = str(path.relative_to(root))
        text = path.read_text(errors="replace")
        masked = mask(text)
        funcs = Functions(masked, path.suffix == ".go")

        def ctx(pos):
            ls = masked.rfind("\n", 0, pos) + 1
            start, fname = funcs.at(pos)
            return masked[ls:pos], masked[start:masked.find("{", start, start + 600) + 1 or start + 300], \
                masked.count("\n", 0, pos) + 1, fname or ""

        def direction_of(pos, after):     # by the code before the site, across line breaks
            before = masked[max(0, pos - 200):pos].rstrip() + " "
            if HANDLES.search(before) or HANDLES_AFTER.match(after):
                return "handles"
            return "sends" if SENDS.search(before) else None

        if names_re:
            for m in names_re.finditer(masked):
                prefix, sig, line, fname = ctx(m.start())
                if (rel, line) in defined or re.search(r"#\s*define\s+$", prefix):
                    continue
                d = direction_of(m.start(), masked[m.end():m.end() + 6])
                if d == "handles" and ENCODE_FN.search(fname) and not DECODE_FN.search(fname):
                    continue          # a builder checking which message it builds
                if d:
                    kind, value = names[m.group(1)]
                    record(value_target(kind, value, d, prefix, sig), d, rel, line, fname)
        for lit in cfg.get("literals", []):
            for m in re.finditer(lit["re"], masked):
                prefix, sig, line, fname = ctx(m.start(1))
                d = "handles" if re.search(r"[=!]=|case", m.group(0)) else "sends"
                record(value_target(lit["kind"], int(m.group(1), 0), d, prefix, sig), d, rel, line, fname)
        if path not in frame_files:
            continue
        for pat, field in cfg.get("members", {}).items():
            for m in re.finditer(pat, masked):
                prefix, sig, line, fname = ctx(m.start(1))
                after = masked[m.end():m.end() + 8]
                if re.search(r"\b(?:struct|bool|u?int\w*|__u\d+|uint8_t|auto|const)\s+$", prefix) \
                        or re.search(r":\s*\d", after):            # a declaration, a bit-field
                    continue
                if re.search(r"\bunpack\s*\(", prefix) or DECODER.search(fname):
                    d = "handles"
                elif re.search(r"\bpack\s*\(", prefix) or ENCODER.search(fname):
                    d = "sends"
                else:
                    d = "sends" if SET_AFTER.match(after) else "handles"
                fr = frame_of(prefix, sig, d, cfg["role"])
                record(frames.get(fr, {}).get(field), d, rel, line, fname)
    return hits


def main():
    cfgs = yaml.safe_load(SUPPORT_FILE.read_text())
    with psycopg.connect(config.PG_DSN) as conn:
        by_kind, frames = canonical(conn)
        ids = {u: i for i, u in conn.execute("SELECT id, urn FROM fapi_field WHERE urn LIKE 'gtpu:%%'")}
        lists = {s: [u for u in ids if u.startswith(s + "/")] for s in
                 ("gtpu:29.281/Message_Types", "gtpu:29.281/Extension_Header_Types",
                  "gtpu:38.415/DL_PDU_SESSION_INFORMATION", "gtpu:38.415/UL_PDU_SESSION_INFORMATION")}
        conn.execute("""DELETE FROM quirk WHERE state = 'proposed'
                        AND evidence @> '[{"source": "gtpu_support"}]'""")
        for key, cfg in cfgs.items():
            root = config.SOURCES_DIR / key
            if not root.exists():
                print(f"[skip] {key}: not fetched")
                continue
            cv_id = ensure_code_version(conn, key)
            consts = constants(root, cfg)
            hits = scan(root, cfg, consts, by_kind, frames)
            conn.execute("""DELETE FROM vendor_binding WHERE code_version_id = %s AND method = 'ie_id'
                            AND state = 'proposed' AND evidence @> '[{"source": "gtpu_support"}]'""",
                         (cv_id,))
            rows = []
            for name, kind, value, rel, line in consts:       # what the code defines
                t = (frames.get({0: "dl", 1: "ul"}.get(value >> 4 if value > 15 else value), {}).get("PDU_Type")
                     if kind == "pdu_type" else by_kind[kind].get(value))
                if t:
                    rows.append((cv_id, name, ids[t[1]], json.dumps(
                        [{"source": "gtpu_support", "file": rel, "line": line, "value": value,
                          "confidence": 0.95}])))
            for (surn, furn, d), sites in hits.items():         # frame members the code uses
                if surn.startswith("gtpu:38.415/"):
                    rows.append((cv_id, f"{surn.rsplit('/', 1)[1]}.{furn.rsplit('/', 1)[1]}", ids[furn],
                                 json.dumps([{"source": "gtpu_support", **sites[0], "confidence": 0.8}])))
            with conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO vendor_binding (code_version_id, code_path, fapi_field_id, method,
                           deviations, state, confidence, evidence)
                       VALUES (%s, %s, %s, 'ie_id', '[]', 'proposed', 0.95, %s)
                       ON CONFLICT (code_version_id, code_path, fapi_field_id) DO NOTHING""", rows)
            conn.execute("DELETE FROM ie_usage WHERE code_version_id = %s AND protocol = 'gtpu'", (cv_id,))
            with conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO ie_usage (code_version_id, protocol, structure_urn, field_urn,
                           direction, sites) VALUES (%s, 'gtpu', %s, %s, %s, %s)
                       ON CONFLICT (code_version_id, field_urn, direction) DO NOTHING""",
                    [(cv_id, s, f, d, json.dumps(v)) for (s, f, d), v in hits.items()])
            used = defaultdict(set)
            for s, f, d in hits:
                used[f].add(d)
            summary = {s.rsplit("/", 1)[1]: {
                "sends": sorted(u.rsplit("/", 1)[1] for u in us if "sends" in used[u]),
                "handles": sorted(u.rsplit("/", 1)[1] for u in us if "handles" in used[u]),
                "neither": sorted(u.rsplit("/", 1)[1] for u in us if not used[u])}
                for s, us in lists.items()}
            stack, repo = key.split("/", 1)
            stack_id = conn.execute("SELECT id FROM stack WHERE name = %s", (stack,)).fetchone()[0]
            m, e = summary["Message_Types"], summary["Extension_Header_Types"]
            conn.execute(
                """INSERT INTO quirk (urn, stack_id, scope, subject_urn, observed, expected, state, evidence)
                   VALUES (%s, %s, 'message', NULL, %s, %s, 'proposed', %s)
                   ON CONFLICT (urn) DO UPDATE SET observed = EXCLUDED.observed,
                       evidence = EXCLUDED.evidence WHERE quirk.state = 'proposed'""",
                (f"quirk:{stack}/{repo}/gtpu-support", stack_id,
                 f"{key} ({cfg['role'].upper()}) GTP-U: handles messages {m['handles'] or 'none'}, sends "
                 f"{m['sends'] or 'none'}; never uses {m['neither']}. Extension headers handled "
                 f"{e['handles'] or 'none'}, sent {e['sends'] or 'none'}",
                 "a GTP-U endpoint supports the 29.281 messages and the 38.415 PDU Session Container",
                 json.dumps([{"source": "gtpu_support", "role": cfg["role"], **{
                     k: v for k, v in summary.items()}}])))
            n = defaultdict(int)
            for _, _, d in hits:
                n[d] += 1
            print(f"[ok] gtpu {key}: {len(consts)} constants, {len(rows)} bindings, sends {n['sends']} / "
                  f"handles {n['handles']}", flush=True)


if __name__ == "__main__":
    main()
