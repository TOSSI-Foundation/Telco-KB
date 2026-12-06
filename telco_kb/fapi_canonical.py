# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Build the canonical FAPI schema from the stored SCF specification tables.

Every Field/Type table of an SCF document becomes a fapi_structure; its rows
become fapi_field rows, nested under loops exactly as the spec brackets them
("For num-PDUs {" ... "} // num-PDUs"). The message-type table (Message /
Value columns) gives fapi_message rows, each linked to the message-body
structure of the section it points to. Error-code tables give fapi_error_code.

P5/P7 for SCF222 messages follows the spec's own grouping: section 3.3
"Configuration Messages" and 3.4 "Slot Messages"; SCF225 clauses 2.1.2/2.1.3
define P5 as the configuration interface and P7 as the slot interface.

Usage: python -m telco_kb.fapi_canonical [--doc URN]
"""

import argparse
import json
import re
import sys
from difflib import SequenceMatcher

import psycopg

from . import config

EXTRACTOR_VERSION = "fapi_canonical/1"
VERSION_SUFFIX = re.compile(r"^(.*?)-v(\d+)$")
TABLE_REF = re.compile(r"Table\s+(\d[\dA-Za-z.]*-\d+)")
SECTION_REF = re.compile(r"[Ss]ections?\s+(\d+(?:\.\d+)*[a-z]?)")
HEX = re.compile(r"^0x[0-9A-Fa-f]+$")
INTERFACE_BY_SECTION = {  # SCF222 grouping, see module docstring
    "222": [("3.3", "P5"), ("3.4", "P7")],
}


def structure_kind(columns, caption):
    cap = (caption or "").lower()
    if "message body" in cap:
        return "message_body"
    if "Tag" in columns:
        return "tlv_group"
    if "extension" in cap:
        return "extension"
    if re.search(r"\bpdu\b", cap):
        return "pdu"
    return "structure"


def parse_type(t):
    if not t:
        return None, None
    base = t.split()[0].split("[")[0]
    dims = re.findall(r"\[([^\]]+)\]", t)
    return base, (dims or None)


def refs_of(text):
    if not text:
        return []
    out = [f"table:{m}" for m in TABLE_REF.findall(text)]
    out += [f"section:{m}" for m in SECTION_REF.findall(text)]
    return list(dict.fromkeys(out))


def close_name(text):
    """'} // num-PDUs' -> 'num-PDUs' ('' for a bare '}')."""
    return " ".join(text.split()).lstrip("}").strip().lstrip("/").strip()


def loop_header(text, closes):
    """A loop opener: 'For ...' ending in '{', or matched by a later '} // name'.

    The spec does not always print the '{' ("For each numPreambles"), and some
    closing comments misspell the loop name ("...RangeSiggAggTypes-v9"), so a
    near-exact name match counts. Other 'For ...' lines are prose notes.
    """
    t = " ".join(text.split())
    if not t.startswith("For "):
        return None
    if t.endswith("{"):
        return t
    tokens = t[4:].split()
    for name in closes:
        if not name:
            continue
        if name in t or any(SequenceMatcher(None, name, tok).ratio() >= 0.9 for tok in tokens):
            return t
    return None


def is_close(text):
    return " ".join(text.split()).startswith("}")


class StructureBuilder:
    def __init__(self, conn, sid, surn):
        self.conn, self.sid, self.surn = conn, sid, surn
        self.stack, self.paths, self.ord, self.notes, self.warnings = [], set(), 0, [], []
        self.tlv_at = None   # stack index of the open TLV node, in TLV tables

    def path(self, segment):
        parent = self.stack[-1][1] if self.stack else self.surn
        p, n = f"{parent}/{segment}", 2
        while p in self.paths:
            p, n = f"{parent}/{segment}~{n}", n + 1
        self.paths.add(p)
        return p

    def insert(self, kind, name, base, intro, tag, typ, base_type, dims, loop_expr, desc):
        segment = {"field": name, "tlv": f"tlv:{tag}"}.get(kind, f"for:{base.replace(' ', '_')}")
        urn = self.path(segment)
        fid = self.conn.execute(
            """INSERT INTO fapi_field (urn, structure_id, parent_id, ord, kind, name, base_name,
                   introduced_in, tag, type, base_type, array_dims, loop_expr, refs, description)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (urn, self.sid, self.stack[-1][0] if self.stack else None, self.ord, kind, name, base,
             intro, tag, typ, base_type, json.dumps(dims) if dims else None, loop_expr,
             json.dumps(refs_of(desc)), desc)).fetchone()[0]
        self.ord += 1
        return fid, urn

    def row(self, r, closes):
        span = r.get("_span")
        field = (r.get("Field") or "").strip()
        tag = (r.get("Tag") or "").strip()
        text = span or field
        if tag and not span:
            # A tagged row opens a TLV; untagged rows after it are its members (v10 groups
            # several fields in one TLV, e.g. carrier configuration in 0x102D).
            if self.tlv_at is not None:
                del self.stack[self.tlv_at:]
            m = VERSION_SUFFIX.match(field) if field else None
            base = (m.group(1) if m else field) or f"tlv-{tag}"
            fid, urn = self.insert("tlv", f"TLV {tag}", base, None, tag, None, None, None, None,
                                   r.get("Description") if not field else None)
            self.tlv_at = len(self.stack)
            self.stack.append((fid, urn))
            if not field:
                return
        if text and loop_header(text, closes):
            expr = loop_header(text, closes)
            inner = expr[4:].rstrip("{").strip()
            fid, urn = self.insert("loop", expr, inner, None, None, None, None, None, expr,
                                   r.get("Description"))
            self.stack.append((fid, urn))
            return
        if text and is_close(text):
            if self.stack and (self.tlv_at is None or len(self.stack) - 1 > self.tlv_at):
                self.stack.pop()          # closes a loop; a TLV container is never closed by '}'
            else:
                self.warnings.append(f"unmatched close: {text}")
            return
        if span or not field:
            note = span or r.get("Description")
            if note:
                self.notes.append(" ".join(note.split()))
            return
        m = VERSION_SUFFIX.match(field)
        base, intro = (m.group(1), int(m.group(2))) if m else (field, None)
        typ = r.get("Type")
        btype, dims = parse_type(typ)
        self.insert("field", field, base, intro, tag or None, typ, btype, dims, None,
                    r.get("Description"))

    def finish(self):
        open_loops = len(self.stack) - (1 if self.tlv_at is not None else 0) - (self.tlv_at or 0)
        if self.tlv_at is None and self.stack:
            self.warnings.append(f"{len(self.stack)} loop(s) not closed")
        elif open_loops > 0:
            self.warnings.append(f"{open_loops} loop(s) not closed")
        self.conn.execute("UPDATE fapi_structure SET notes = %s WHERE id = %s",
                          (json.dumps(self.notes), self.sid))


def build(conn, doc_id, doc_urn, number, version, run_id):
    for t in ("fapi_message", "fapi_error_code", "fapi_structure"):
        conn.execute(f"DELETE FROM {t} WHERE spec_doc_id = %s", (doc_id,))
    tables = conn.execute(
        """SELECT t.urn, t.label, t.caption, t.columns, t.rows, c.urn, c.number
           FROM spec_table t LEFT JOIN spec_clause c ON c.id = t.clause_id
           WHERE t.doc_id = %s ORDER BY t.id""", (doc_id,)).fetchall()
    clause_text = dict(conn.execute("SELECT number, text FROM spec_clause WHERE doc_id = %s "
                                    "AND number IS NOT NULL", (doc_id,)).fetchall())
    stats = {"structures": 0, "fields": 0, "loops": 0, "messages": 0, "errors": 0}
    warnings, by_section = [], {}
    for turn, label, caption, cols, rows, curn, cnum in tables:
        if "Field" in cols and "Type" in cols:
            key = label.split(None, 1)[1] if label else turn.rsplit(":", 1)[1]
            surn = f"fapi:{version}/{key}"
            kind = structure_kind(cols, caption)
            sid = conn.execute(
                """INSERT INTO fapi_structure (urn, spec_doc_id, table_urn, clause_urn, label, name,
                       kind, pipeline_run_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                (surn, doc_id, turn, curn, label, caption, kind, run_id)).fetchone()[0]
            b = StructureBuilder(conn, sid, surn)
            closes = [close_name(t) for t in ((r.get("_span") or r.get("Field") or "")
                                              for r in rows) if is_close(t)]
            for r in rows:
                b.row(r, closes)
            b.finish()
            warnings += [f"{surn}: {w}" for w in b.warnings]
            by_section.setdefault(cnum, []).append((sid, kind, caption))
            stats["structures"] += 1
        elif "Error code" in cols:
            for r in rows:
                if r.get("Error code"):
                    conn.execute(
                        """INSERT INTO fapi_error_code (spec_doc_id, table_urn, value, name, description)
                           VALUES (%s,%s,%s,%s,%s)""",
                        (doc_id, turn, r.get("Value"), " ".join(r["Error code"].split()),
                         r.get("Description")))
                    stats["errors"] += 1

    for turn, label, caption, cols, rows, curn, cnum in tables:
        if not ("Message" in cols and "Value" in cols):
            continue
        defcol = next((c for c in cols if c not in ("Message", "Value")), None)
        for r in rows:
            name = " ".join((r.get("Message") or "").split())
            if not name or name.upper().startswith("RESERVED"):
                continue
            value = " ".join((r.get("Value") or "").split())
            target = r.get(defcol) or ""
            m = SECTION_REF.search(target.replace("Section 0", "Section "))
            section = m.group(1) if m else None
            notes = []
            printed = re.search(r"Section\s+(0\d[\d.]*)", target)
            if printed:
                notes.append(f"section reference printed as '{printed.group(1)}'")
            body = None
            candidates = by_section.get(section, [])
            for sid, kind, cap in candidates:
                if kind == "message_body":
                    body = sid
                    break
            if body is None:  # caption without "body", e.g. "TX_DATA.request message"
                for sid, kind, cap in candidates:
                    if (cap or "").lower().startswith(name.lower() + " message"):
                        body = sid
                        conn.execute("UPDATE fapi_structure SET kind = 'message_body' WHERE id = %s",
                                     (sid,))
                        break
            if body is None and section in clause_text and \
                    re.search(r"No message body is defined", clause_text[section]):
                notes.append(f"no message body is defined (section {section})")
            note = "; ".join(notes) or None
            interface = None
            for prefix, iface in INTERFACE_BY_SECTION.get(number, []):
                if section and (section == prefix or section.startswith(prefix + ".")):
                    interface = iface
            urn = f"fapi:{version}/msg/{name}"
            if conn.execute("SELECT 1 FROM fapi_message WHERE urn = %s", (urn,)).fetchone():
                warnings.append(f"duplicate message row: {name}")
                continue
            conn.execute(
                """INSERT INTO fapi_message (urn, spec_doc_id, name, msg_id_text, msg_id, interface,
                       body_section, body_structure_id, note)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (urn, doc_id, name, value, int(value, 16) if HEX.match(value) else None,
                 interface, section, body, note))
            stats["messages"] += 1
    stats["fields"], stats["loops"] = conn.execute(
        """SELECT count(*) FILTER (WHERE f.kind = 'field'), count(*) FILTER (WHERE f.kind = 'loop')
           FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id
           WHERE s.spec_doc_id = %s""", (doc_id,)).fetchone()
    return stats, warnings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--doc", action="append", help="spec_doc URN (default: all SCF documents)")
    a = ap.parse_args()
    with psycopg.connect(config.PG_DSN) as conn:
        docs = conn.execute("SELECT id, urn, number, version FROM spec_doc WHERE org = 'scf' "
                            "ORDER BY number").fetchall()
        for doc_id, urn, number, version in docs:
            if a.doc and urn not in a.doc:
                continue
            with conn.transaction():
                run_id = conn.execute(
                    "INSERT INTO pipeline_run (pipeline, extractor_version, params) "
                    "VALUES ('fapi_canonical', %s, %s) RETURNING id",
                    (EXTRACTOR_VERSION, json.dumps({"doc": urn}))).fetchone()[0]
                stats, warnings = build(conn, doc_id, urn, number, version, run_id)
                conn.execute("UPDATE pipeline_run SET status = 'ok', finished_at = now(), "
                             "params = params || %s WHERE id = %s",
                             (json.dumps({"stats": stats, "warnings": warnings}), run_id))
            print(f"[ok] {urn}: {stats}")
            for w in warnings:
                print(f"     warning: {w}", file=sys.stderr)


if __name__ == "__main__":
    main()
