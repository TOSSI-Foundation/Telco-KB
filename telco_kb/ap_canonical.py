# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Canonical NGAP (TS 38.413), F1AP (TS 38.473) and E1AP (TS 37.483) from the ASN.1 in the
ingested spec clauses 9.4.x (the same layout in all three; only the class prefix differs).

Messages become fapi_message rows (interface 'NGAP'/'F1AP'/'E1AP', msg_id = procedure code), each with a
'message_body' structure whose fields are its protocol IEs: tag = IE id, type = the IE type,
required = PRESENCE mandatory. Transfer containers (PDUSessionResourceSetupRequestTransfer,
...) are message bodies too. SEQUENCE and CHOICE IE types become 'structure' rows with one
field per component (required = not OPTIONAL) plus their extension IEs (iE-Extensions).

URNs: ngap:38.413/msg/<Message>, ngap:38.413/<Type>, ngap:38.413/<Type>/<IE or component>;
likewise f1ap:38.473/... and e1ap:37.483/...

Usage: python -m telco_kb.ap_canonical [ngap|f1ap|e1ap ...]   (default: all)
"""

import json
import re
import sys

import psycopg

from . import config

PROTOCOLS = {"ngap": "38.413", "f1ap": "38.473", "e1ap": "37.483"}
CONST = re.compile(r"^(id-[\w-]+)\s+(ProtocolIE-ID|ProcedureCode)\s*::=\s*(\d+)", re.M)
IE = re.compile(r"\{\s*ID\s+(id-[\w-]+)\s+CRITICALITY\s+(\w+)\s+(?:TYPE|EXTENSION)\s+(.+?)"
                r"\s+PRESENCE\s+(\w+)\s*\}", re.S)     # TYPE OCTET STRING (CONTAINING X)
TYPE = re.compile(r"^([A-Z][\w-]*)\s*::=\s*(SEQUENCE|CHOICE)\s*\{", re.M)
CONTAINER = re.compile(r"\{\s*\{\s*([\w-]+)\s*\}\s*\}")


def body(text, start):
    """The text between the brace at `start` and its match."""
    depth = 0
    for i in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start + 1:i]
    return text[start + 1:]


def components(text):
    """Top-level comma-separated components of a SEQUENCE/CHOICE body."""
    out, depth, cur = [], 0, ""
    for ch in text:
        depth += {"{": 1, "(": 1, "}": -1, ")": -1}.get(ch, 0)
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return [c.strip() for c in out + [cur] if c.strip() and c.strip() != "..."]


def parse(text, prefix="NGAP"):
    proc_re = re.compile(rf"^(\w+)\s+{prefix}-ELEMENTARY-PROCEDURE\s*::=\s*\{{(.*?)^\}}", re.M | re.S)
    ieset_re = re.compile(rf"^([\w-]+)\s+{prefix}-PROTOCOL-(IES|EXTENSION)\s*::=\s*\{{(.*?)^\}}",
                          re.M | re.S)
    text = re.sub(r"--.*?(?:--|$)", "", text, flags=re.M)      # ASN.1 comments
    consts = {n: int(v) for n, _, v in CONST.findall(text)}
    procs = []
    for name, b in proc_re.findall(text):
        roles = dict(re.findall(r"(INITIATING MESSAGE|SUCCESSFUL OUTCOME|UNSUCCESSFUL OUTCOME)"
                                r"\s+([\w-]+)", b))
        code = re.search(r"PROCEDURE CODE\s+(id-[\w-]+)", b)
        crit = re.search(r"CRITICALITY\s+(\w+)", b)
        procs.append((name, roles, code and code.group(1), crit and crit.group(1)))
    iesets = {n: [(i, c, " ".join(t.split()), p) for i, c, t, p in (m.groups() for m in IE.finditer(b))]
              for n, _, b in ieset_re.findall(text)}
    types = {}
    for m in TYPE.finditer(text):
        types[m.group(1)] = (m.group(2), components(body(text, m.end() - 1)))
    return consts, procs, iesets, types


def build(conn, proto):
    spec, prefix = PROTOCOLS[proto], proto.upper()
    doc_id, version = conn.execute(
        """SELECT id, version FROM spec_doc WHERE org = '3gpp' AND number = %s
           ORDER BY version DESC LIMIT 1""", (spec,)).fetchone()
    text = "\n".join(t for (t,) in conn.execute(
        "SELECT text FROM spec_clause WHERE doc_id = %s AND number LIKE '9.4._' ORDER BY ord",
        (doc_id,)))
    consts, procs, iesets, types = parse(text, prefix)
    conn.execute("DELETE FROM fapi_message WHERE urn LIKE %s", (f"{proto}:%",))
    conn.execute("DELETE FROM fapi_structure WHERE urn LIKE %s", (f"{proto}:%",))
    clause = f"spec:3gpp/{spec}/{version}"
    ids, n_f = {}, 0

    def add_structure(name, kind, notes, fields):
        nonlocal n_f
        urn = f"{proto}:{spec}/{name}"
        sid = conn.execute(
            """INSERT INTO fapi_structure (urn, spec_doc_id, table_urn, clause_urn, label, name,
                   kind, notes) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (urn, doc_id, f"{clause}/9.4#{name}", f"{clause}/{'9.4.4' if kind == 'message_body' else '9.4.5'}",
             name, name, kind, json.dumps([notes]))).fetchone()[0]
        seen = set()
        for i, (fname, tag, ftype, required, desc) in enumerate(fields):
            if fname in seen:
                continue
            seen.add(fname)
            conn.execute(
                """INSERT INTO fapi_field (urn, structure_id, ord, kind, name, base_name, tag, type,
                       base_type, refs, description, required)
                   VALUES (%s, %s, %s, 'field', %s, %s, %s, %s, %s, %s, %s, %s)""",
                (f"{urn}/{fname}", sid, i, fname, fname, tag, ftype, ftype,
                 json.dumps([f"{proto}:{spec}/{ftype}"] if ftype in types else []), desc, required))
            n_f += 1
        ids[name] = sid
        return sid

    def ie_fields(setname):
        return [(ie[3:], str(consts.get(ie, "")) or None, t, pres == "mandatory",
                 f"IE id {ie} = {consts.get(ie)}, criticality {crit}, presence {pres}")
                for ie, crit, t, pres in iesets.get(setname, [])]

    for name, (kind, comps) in types.items():
        first = comps[0] if comps else ""
        if first.startswith("protocolIEs"):         # a message or a transfer container
            m = CONTAINER.search(first)
            add_structure(name, "message_body", {"asn1": kind}, ie_fields(m.group(1)) if m else [])
            continue
        fields = []
        for c in comps:
            m = re.match(r"([\w-]+)\s+(.*?)\s*(OPTIONAL|DEFAULT\s+\S+)?$", c, re.S)
            if not m:
                continue
            cname, ctype = m.group(1), " ".join(m.group(2).split())
            if cname in ("iE-Extensions", "choice-Extensions"):
                ext = CONTAINER.search(ctype)
                # a CHOICE extension is one more alternative: "mandatory" = when chosen
                fields += [(f, t, ty, req and kind == "SEQUENCE", f"extension: {d}")
                           for f, t, ty, req, d in
                           (ie_fields(ext.group(1)) if ext else [])]
                continue
            base = re.match(r"[\w-]+", ctype).group(0)
            fields.append((cname, None, base if base in types else ctype[:200],
                           kind == "SEQUENCE" and not m.group(3), ctype[:300]))
        add_structure(name, "structure", {"asn1": kind}, fields)
    n_m = 0
    for pname, roles, code, crit in procs:
        for role, msg in roles.items():
            conn.execute(
                """INSERT INTO fapi_message (urn, spec_doc_id, name, msg_id_text, msg_id, interface,
                       body_section, body_structure_id, note)
                   VALUES (%s, %s, %s, %s, %s, %s, '9.4.4', %s, %s)""",
                (f"{proto}:{spec}/msg/{msg}", doc_id, msg,
                 f"{role.title()} of {pname} (procedure code {consts.get(code)})",
                 consts.get(code), prefix, ids.get(msg),
                 f"elementary procedure {pname}, criticality {crit}"))
            n_m += 1
    print(f"[ok] {prefix} {version}: {len(consts)} constants, {n_m} messages of {len(procs)} "
          f"procedures, {len(ids)} structures, {n_f} fields")


def main():
    with psycopg.connect(config.PG_DSN) as conn:
        for proto in sys.argv[1:] or PROTOCOLS:
            build(conn, proto)


if __name__ == "__main__":
    main()
