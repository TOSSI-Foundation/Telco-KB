# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Canonical 5G NAS (TS 24.501, newest ingested version) from the ingested message content tables (clause 8).

Each "<MESSAGE> message content" table becomes a fapi_message row (interface 'NAS', msg_id =
message type from Tables 9.7.1/9.7.2) with a 'message_body' structure whose fields are its
IEs: tag = IEI, type = the IE type and its clause, required = presence M, description =
presence, format and length. Spaces in names become '_' in URNs.

URNs: nas:24.501/msg/REGISTRATION_REQUEST, nas:24.501/REGISTRATION_REQUEST/<IE>.

Usage: python -m telco_kb.nas_canonical
"""

import json
import re

import psycopg

from . import config

SPEC = "24.501"


def slug(name):
    return re.sub(r"[^\w.-]+", "_", name.strip()).strip("_")


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def message_types(conn, doc_id):
    """normalised message name -> (type value, 5GMM/5GSM) from the bit tables."""
    out = {}
    for caption, rows in conn.execute(
            """SELECT caption, rows FROM spec_table WHERE doc_id = %s
               AND caption ILIKE 'Message types for 5GS%%'""", (doc_id,)):
        family = "5GMM" if "mobility" in caption else "5GSM"
        for r in rows:
            bits = r[:8]
            if all(b in "01" and b for b in bits) and r[-1].strip():
                out[norm(r[-1])] = (int("".join(bits), 2), family)
                c = re.search(r"clause\s+(\d+(?:\.\d+)+)", r[-1])
                if c:             # "Deregistration request (UE originating) as specified in clause 8.2.12"
                    out[f"clause {c.group(1)}"] = out[norm(r[-1])]
    return out


def main():
    with psycopg.connect(config.PG_DSN) as conn:
        doc_id, version = conn.execute(
            """SELECT id, version FROM spec_doc WHERE org = '3gpp' AND number = %s
               ORDER BY version DESC LIMIT 1""", (SPEC,)).fetchone()
        types = message_types(conn, doc_id)
        conn.execute("DELETE FROM fapi_message WHERE urn LIKE 'nas:%'")
        conn.execute("DELETE FROM fapi_structure WHERE urn LIKE 'nas:%'")
        tables = conn.execute(
            """SELECT urn, label, caption, rows FROM spec_table WHERE doc_id = %s
               AND caption ILIKE '%% message content' ORDER BY id""", (doc_id,)).fetchall()
        names = [re.sub(r"\s+message content$", "", c, flags=re.I).strip() for _, _, c, _ in tables]
        n_m = n_f = 0
        for (t_urn, label, caption, rows), name in zip(tables, names):
            code, family = types.get(norm(name), (None, None))
            if names.count(name) > 1:      # DEREGISTRATION REQUEST: UE originating / terminated
                clause = ".".join(label.split()[-1].split(".")[:3])
                title = conn.execute("SELECT title FROM spec_clause WHERE doc_id = %s AND number = %s",
                                     (doc_id, clause)).fetchone()
                q = re.search(r"\((.*?)\)", title[0] if title else "")
                name = f"{name} ({q.group(1) if q else clause})"
                code, family = types.get(f"clause {clause}", (code, family))
            urn = f"nas:{SPEC}/{slug(name)}"
            sid = conn.execute(
                """INSERT INTO fapi_structure (urn, spec_doc_id, table_urn, label, name, kind, notes)
                   VALUES (%s, %s, %s, %s, %s, 'message_body', %s) RETURNING id""",
                (urn, doc_id, t_urn, name, caption, json.dumps([{"family": family}]))).fetchone()[0]
            seen = set()
            for i, r in enumerate(rows):
                if len(r) < 6 or not r[1].strip() or r[1].strip() == "Information Element":
                    continue
                iei, ie, ref, pres, fmt, length = (" ".join(x.split()) for x in r[:6])
                fname = slug(ie)
                if fname in seen:          # "Spare half octet" twice
                    fname = f"{fname}_{i}"
                seen.add(fname)
                m = re.match(r"(.*?)\s*(\d+(?:\.\d+)+)$", ref)
                conn.execute(
                    """INSERT INTO fapi_field (urn, structure_id, ord, kind, name, base_name, tag, type,
                           base_type, refs, description, required)
                       VALUES (%s, %s, %s, 'field', %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (f"{urn}/{fname}", sid, i, ie, fname, iei or None, ref,
                     m.group(1) if m else ref,
                     json.dumps([f"spec:3gpp/{SPEC}/{version}/{m.group(2)}"] if m else []),
                     f"IEI {iei or '-'}, presence {pres}, format {fmt}, length {length}",
                     pres == "M"))
                n_f += 1
            conn.execute(
                """INSERT INTO fapi_message (urn, spec_doc_id, name, msg_id_text, msg_id, interface,
                       body_section, body_structure_id, note)
                   VALUES (%s, %s, %s, %s, %s, 'NAS', %s, %s, %s)""",
                (f"nas:{SPEC}/msg/{slug(name)}", doc_id, name,
                 f"{family} message type 0x{code:02x}" if code is not None else None, code,
                 label.split()[-1] if label else None, sid, family))
            n_m += 1
        print(f"[ok] NAS {version}: {n_m} messages, {n_f} IEs, "
              f"{sum(1 for _ in types)} message types")


if __name__ == "__main__":
    main()
