# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Canonical PFCP (TS 29.244) and GTP-U (TS 29.281), newest ingested version, from the ingested spec tables.

Both specs list message types in one table, IE types in another, and the IEs of each
message ("Information Elements in a PFCP Session Establishment Request") in a table per
message; PFCP grouped IEs (Create PDR, ...) have a table each, named by the IE type table.
Messages become fapi_message rows (interface PFCP / GTP-U, msg_id = message type) with a
'message_body' structure; grouped IEs become 'structure' rows. Fields: tag = IE type value,
type = IE type, required = presence M.

URNs: pfcp:29.244/msg/PFCP_Session_Establishment_Request, pfcp:29.244/Create_PDR/PDR_ID,
gtpu:29.281/msg/Echo_Request.

GTP-U also gets two lists, so per-implementation support can be bound like IEs (tag = value):
gtpu:29.281/Message_Types/<msg> and gtpu:29.281/Extension_Header_Types/<type> (Figure
5.2.1-3), and the NG-U PDU Session Container frames of TS 38.415 that ride in extension
header 0x85: gtpu:38.415/DL_PDU_SESSION_INFORMATION/QoS_Flow_Identifier, ... (required = in
an always-present octet, except 1-bit indications).

Usage: python -m telco_kb.tlv_canonical
"""

import difflib
import re

import psycopg

from . import config

SPECS = {
    "pfcp": {"spec": "29.244", "interface": "PFCP", "msg_types": "Table 7.3-1",
             "ie_types": ("Table 8.1.2-1", 0, 1, 2),     # table, value, name, reference columns
             "row": "pfcp"},
    "gtpu": {"spec": "29.281", "interface": "GTP-U", "msg_types": "Table 6.1-1",
             "ie_types": ("Table 8.1-1", 0, 2, 3), "row": "gtpu",
             "aliases": {"gtpupeeraddress": "gsnaddress"}},    # Table 8.1-1 NOTE 1
}


def slug(name):
    return re.sub(r"[^\w.-]+", "_", name.strip()).strip("_")


def norm(name, scheme=""):
    n = re.sub(r"[^a-z0-9]", "", name.lower())
    return n.removeprefix(scheme) if scheme else n


def clean(x):
    return " ".join((x or "").split())


def message_name(caption):
    """'Information Elements in a PFCP Session Establishment Request' -> its message name."""
    n = re.sub(r"^Information Elements in (?:an? |the )?", "", caption)
    return re.sub(r"\s+message$", "", n).strip()


def ie_tag(ie_types, ie_type, ie, context):
    """IE type value: exact name, else the context-specific entry ('Update BAR (PFCP Session
    Report Response)', 'Usage Report (Session Deletion Response)', 'APN/DNN')."""
    for n in (norm(ie_type), norm(ie)):
        if n in ie_types:
            return ie_types[n]
        cands = [k for k in ie_types if k.startswith(n) or k.endswith(n)]
        if len(cands) > 1:
            cands = [k for k in cands if k.replace(n, "", 1) in context]
        if len(cands) == 1:
            return ie_types[cands[0]]
    return None


def rows_of(table, style):
    """(IE name, presence, comment, IE type) for each IE row. PFCP presence 'M' counts as
    mandatory on N4 only when the row applies to N4 ("M" for N4mb only is not)."""
    n4 = None
    for r in table:
        r = [clean(x) for x in r]
        if "N4" in r:
            n4 = r.index("N4")
            continue
        if style == "pfcp" and n4 is not None and len(r) > n4 and r[1] == "M" and r[n4] != "X":
            r[1] = "M (not on N4)"
        if len(r) < 3 or not r[0] or r[0].lower().startswith(("information element", "octet")):
            continue
        if style == "pfcp":
            if len(r) < 4:
                continue
            yield r[0], r[1], r[2], r[-1] or r[0]
        else:
            yield r[0], r[1], f"clause {r[2]}" if r[2] else "", r[0]


def load(conn, scheme, cfg):
    spec = cfg["spec"]
    doc_id, version = conn.execute(
        """SELECT id, version FROM spec_doc WHERE org = '3gpp' AND number = %s
           ORDER BY version DESC LIMIT 1""", (spec,)).fetchone()
    tables = conn.execute("SELECT urn, label, coalesce(caption, '') AS caption, rows FROM spec_table "
                          "WHERE doc_id = %s ORDER BY id", (doc_id,)).fetchall()
    by_label = {t[1]: t for t in tables if t[1]}
    msg_types = {}
    for r in by_label[cfg["msg_types"]][3]:
        if r and r[0].strip().isdigit():
            msg_types[norm(r[1], scheme)] = (int(r[0]), clean(r[1]))
    t_label, vi, ni, ri = cfg["ie_types"]
    ie_types, grouped = {}, {}            # norm(IE name) -> value; table label -> IE name
    for r in by_label[t_label][3]:
        if len(r) > max(vi, ni, ri) and r[vi].strip().isdigit():
            ie_types[norm(re.sub(r"\.?\s*See NOTE.*", "", r[ni]))] = int(r[vi])
            g = re.search(r"Table\s+([\d.]+\d)(-\d+)?", r[ri])     # "Table 7.5.4.4" = 7.5.4.4-1
            if g:
                grouped[f"Table {g.group(1)}{g.group(2) or '-1'}"] = clean(r[ni])
    for a, b in cfg.get("aliases", {}).items():
        ie_types[a] = ie_types[b]
    conn.execute("DELETE FROM fapi_message WHERE urn LIKE %s", (f"{scheme}:%",))
    conn.execute("DELETE FROM fapi_structure WHERE urn LIKE %s", (f"{scheme}:%",))
    n_m = n_s = n_f = 0
    for t_urn, label, caption, rows in tables:
        if caption.startswith("Information Elements in"):
            name = message_name(caption)
            key = difflib.get_close_matches(norm(name, scheme), msg_types, 1, 0.95)  # "Modifcation"
            code, mname = msg_types[key[0]] if key else (None, None)
            if code is None and label not in grouped:
                continue
            name, kind = ((message_name(caption), "message_body") if code is not None
                          else (grouped[label], "structure"))
        elif label in grouped:
            name, kind, code = grouped[label], "structure", None
        else:
            continue
        urn = f"{scheme}:{spec}/{slug(name)}"
        if conn.execute("SELECT 1 FROM fapi_structure WHERE urn = %s", (urn,)).fetchone():
            urn = f"{urn}_{label.split()[-1]}"
        sid = conn.execute(
            """INSERT INTO fapi_structure (urn, spec_doc_id, table_urn, label, name, kind, notes)
               VALUES (%s, %s, %s, %s, %s, %s, '[]') RETURNING id""",
            (urn, doc_id, t_urn, name, caption or label, kind)).fetchone()[0]
        n_s += 1
        seen = set()
        for i, (ie, pres, comment, ie_type) in enumerate(rows_of(rows, cfg["row"])):
            fname = slug(ie)
            if fname in seen:
                fname = f"{fname}_{i}"
            seen.add(fname)
            tag = ie_tag(ie_types, ie_type, ie, norm(caption))
            conn.execute(
                """INSERT INTO fapi_field (urn, structure_id, ord, kind, name, base_name, tag, type,
                       base_type, refs, description, required)
                   VALUES (%s, %s, %s, 'field', %s, %s, %s, %s, %s, '[]', %s, %s)""",
                (f"{urn}/{fname}", sid, i, ie, fname, str(tag) if tag is not None else None,
                 ie_type, ie_type, f"presence {pres}; {comment}"[:1500],
                 pres.upper() == "M" or pres.lower() == "mandatory"))
            n_f += 1
        if code is not None:
            conn.execute(
                """INSERT INTO fapi_message (urn, spec_doc_id, name, msg_id_text, msg_id, interface,
                       body_section, body_structure_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (urn) DO NOTHING""",
                (f"{scheme}:{spec}/msg/{slug(name)}", doc_id, name, f"message type {code}", code,
                 cfg["interface"], label.split()[-1], sid))
            n_m += 1
    done = {r[0] for r in conn.execute("SELECT msg_id FROM fapi_message WHERE urn LIKE %s",
                                       (f"{scheme}:%",))}
    for code, mname in msg_types.values():          # no IE table (G-PDU carries a T-PDU)
        if code not in done and not mname.lower().startswith(("reserved", "spare")):
            urn = f"{scheme}:{spec}/{slug(mname)}"
            sid = conn.execute(
                """INSERT INTO fapi_structure (urn, spec_doc_id, table_urn, label, name, kind, notes)
                   VALUES (%s, %s, %s, %s, %s, 'message_body', '[]') RETURNING id""",
                (urn, doc_id, by_label[cfg["msg_types"]][0], mname, f"{mname} (no IEs)")).fetchone()[0]
            conn.execute(
                """INSERT INTO fapi_message (urn, spec_doc_id, name, msg_id_text, msg_id, interface,
                       body_section, body_structure_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                (f"{scheme}:{spec}/msg/{slug(mname)}", doc_id, mname, f"message type {code}", code,
                 cfg["interface"], cfg["msg_types"].split()[-1], sid))
            n_m += 1
    if scheme == "gtpu":
        lists(conn, scheme, spec, doc_id, tables, msg_types, by_label[cfg["msg_types"]][0])
    print(f"[ok] {cfg['interface']} {version}: {n_m} messages of {len(msg_types)} types, "
          f"{n_s} structures, {n_f} IEs, {len(ie_types)} IE types")


def structure(conn, urn, doc_id, table_urn, label, fields):
    """fields: [(name, tag, required, description)]."""
    sid = conn.execute(
        """INSERT INTO fapi_structure (urn, spec_doc_id, table_urn, label, name, kind, notes)
           VALUES (%s, %s, %s, %s, %s, 'structure', '[]') RETURNING id""",
        (urn, doc_id, table_urn, label, label)).fetchone()[0]
    seen = set()
    for i, (name, tag, req, desc) in enumerate(fields):
        f = slug(name)
        f = f if f not in seen else f"{f}_{tag:#04x}" if isinstance(tag, int) else f"{f}_{i}"
        seen.add(f)
        conn.execute(
            """INSERT INTO fapi_field (urn, structure_id, ord, kind, name, base_name, tag, type,
                   base_type, refs, description, required)
               VALUES (%s, %s, %s, 'field', %s, %s, %s, NULL, NULL, '[]', %s, %s)""",
            (f"{urn}/{f}", sid, i, name, f, None if tag is None else str(tag), desc[:1500], req))
    return len(fields)


def lists(conn, scheme, spec, doc_id, tables, msg_types, types_urn):
    """Message types and extension header types as lists, and the 38.415 frames."""
    n = structure(conn, f"{scheme}:{spec}/Message_Types", doc_id, types_urn, "GTP-U message types",
                  [(name, code, False, f"message type {code}")
                   for code, name in sorted(msg_types.values())
                   if not name.lower().startswith(("reserved", "spare"))])
    ext = next(t for t in tables if t[3] and re.fullmatch(r"[01]{4} [01]{4}", t[3][0][0].strip()))
    fields = []
    for r in ext[3]:
        bits, text = r[0].strip(), clean(r[1]) if len(r) > 1 else ""
        if re.fullmatch(r"[01]{4} [01]{4}", bits) and not text.lower().startswith("reserved"):
            name = re.sub(r"\s*(\[[^]]*\][-–]?)+|\.\s*(See|Provides).*", "", text).strip(" .")
            fields.append((name, int(bits.replace(" ", ""), 2), False, f"{bits}: {text}"))
    n += structure(conn, f"{scheme}:{spec}/Extension_Header_Types", doc_id, ext[0],
                   "GTP-U extension header types", fields)
    # TS 38.415 frames: one bit-layout table per frame clause; field descriptions in X.5.3.*
    doc = conn.execute("""SELECT id FROM spec_doc WHERE org = '3gpp' AND number = '38.415'
                          ORDER BY version DESC LIMIT 1""").fetchone()
    if not doc:
        print("[skip] 38.415 not ingested")
        return
    clauses = conn.execute("SELECT number, title, text FROM spec_clause WHERE doc_id = %s",
                           doc).fetchall()
    skip = re.compile(r"^(spare|padding|future extension|new ie flag|.*continue$)", re.I)
    for t_urn, number, title, rows in conn.execute(
            """SELECT t.urn, c.number, c.title, t.rows FROM spec_table t
               JOIN spec_clause c ON c.id = t.clause_id
               WHERE t.doc_id = %s AND c.title LIKE '%%INFORMATION (PDU Type%%'""", doc):
        coding = number.rsplit(".", 2)[0] + ".3."         # 5.5.2.1 -> 5.5.3.*
        desc = {}
        for cn, ct, text in clauses:
            if cn and cn.startswith(coding):
                for k in (ct, ct.split(" (")[0], *re.findall(r"\((\w+)\)", ct)):
                    desc[norm(k)] = (ct.split(" (")[0].rstrip("."), f"clause {cn} {ct}: {clean(text)}")
        fields = []
        for r in rows[1:]:
            fixed = not r[-1].strip().startswith("0")
            for cell in r[:-1]:
                cell = re.sub(r"\s*\(=\d\)|\s*\(\w+\)$", "", clean(cell))
                if not cell or cell.isdigit() or skip.match(cell):
                    continue
                d = desc.get(norm(cell)) or next(
                    (v for k, v in desc.items() if k.startswith(norm(cell))), (cell, ""))
                flag = re.search(r"Field length: 1 bit\b", d[1])     # an indication; 0 = off
                if d[0] not in {f[0] for f in fields}:      # PSSN spans two rows
                    fields.append((d[0], None, fixed and not flag, f"octets {r[-1]}; {d[1]}"))
        name = title.split(" (")[0]
        n += structure(conn, f"{scheme}:38.415/{slug(name)}", doc[0], t_urn, title, fields)
    print(f"[ok] GTP-U lists and 38.415 frames: {n} fields")


def main():
    with psycopg.connect(config.PG_DSN) as conn:
        for scheme, cfg in SPECS.items():
            load(conn, scheme, cfg)


if __name__ == "__main__":
    main()
