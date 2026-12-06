# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Knowledge API: the functions agents call (REST and MCP front ends share them).

Every result carries citations: URNs of stored facts (spec:..., fapi:..., code:...,
quirk:...) or repo:file:line for code. Nothing is generated here; results are
read from Postgres, Zoekt and Qdrant.
"""

import re
from collections import defaultdict

import psycopg
from psycopg.rows import dict_row

from . import code_search, config, log_index, semantic

DEFAULT_SPEC = "222.10.00"
IDENT_RE = re.compile(r"0x[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*(?:[_.\-][A-Za-z0-9]+)+|"
                      r"\b[A-Z][a-z0-9]+[A-Z]\w*|[a-z]+[A-Z]\w*")


def _conn():
    return psycopg.connect(config.PG_DSN, row_factory=dict_row)


def _bindings(conn, fapi_field_id):
    rows = conn.execute(
        """SELECT st.name AS stack, r.name AS repo, bp.name AS profile, b.code_path, b.method,
                  b.state, round(b.confidence::numeric, 2) AS confidence, b.deviations, b.evidence
           FROM vendor_binding b JOIN code_version cv ON cv.id = b.code_version_id
           JOIN source_version sv ON sv.id = cv.source_version_id JOIN repo r ON r.id = sv.repo_id
           JOIN stack st ON st.id = r.stack_id JOIN build_profile bp ON bp.id = cv.build_profile_id
           WHERE b.fapi_field_id = %s AND b.state <> 'rejected'
           ORDER BY r.name, bp.name, b.confidence DESC""", (fapi_field_id,)).fetchall()
    shared = _shared_repo_names(conn)
    out = []
    for r in rows:
        src = sorted({e["source"] for e in r["evidence"] if "source" in e})
        repo = f"{r['stack']}/{r['repo']}" if r["repo"] in shared else r["repo"]
        lines = sorted({f"{e['file']}:{e['line']}" for e in r["evidence"] if e.get("line")})[:3]
        out.append({"urn": f"bind:{repo}+{r['profile']}/{r['code_path']}",
                    "stack": r["stack"], "repo": r["repo"], "profile": r["profile"],
                    "code_path": r["code_path"], "method": r["method"], "state": r["state"],
                    "confidence": float(r["confidence"]), "deviations": r["deviations"],
                    "sources": src, "lines": lines})
    return out


def _usage(conn, column, urn):
    """NF code that sends / handles IEs (ie_usage.py), by structure or field urn."""
    return conn.execute(
        f"""SELECT st.name || '/' || r.name AS nf, u.direction, u.field_urn, u.sites
            FROM ie_usage u JOIN code_version cv ON cv.id = u.code_version_id
            JOIN source_version sv ON sv.id = cv.source_version_id JOIN repo r ON r.id = sv.repo_id
            JOIN stack st ON st.id = r.stack_id WHERE u.{column} = %s ORDER BY 1, 2, 3""", (urn,)).fetchall()


def _shared_repo_names(conn):
    """Repo names used by more than one stack (free5gc/openapi, sdcore/openapi): their bind:
    URNs carry the stack."""
    return {r["name"] for r in conn.execute(
        "SELECT name FROM repo GROUP BY name HAVING count(DISTINCT stack_id) > 1")}


# ------------------------------------------------------------------ lookups

LOCATION_RE = re.compile(r"^(?P<repo>[^:\s]+):(?P<path>[^:\s]+):(?P<start>\d+)(?:-(?P<end>\d+))?$")
MAX_CODE_LINES = 200
COMMENT_RE = re.compile(r"^\s*(//|/\*|\*|#)")
# canonical protocol schemas: FAPI, 5G core SBI, NGAP, NAS, PFCP, GTP-U
CANON = ("fapi:", "sbi:", "ngap:", "f1ap:", "e1ap:", "nas:", "pfcp:", "gtpu:")
URN_SCHEMES = ("spec:", *CANON, "code:", "quirk:", "bind:", "log:", "tlv:", "ver:")


def repo_root(name: str):
    """'aerial/aerial-cuda-accelerated-ran', 'openairinterface5g', 'openairinterface5g+aerial'
    (repo + build profile, as context packs print it) -> the source tree."""
    name = name.split("+", 1)[0]
    if "/" in name and (config.SOURCES_DIR / name).is_dir():
        return config.SOURCES_DIR / name
    last = name.split("/")[-1]              # e.g. 'openairinterface5g/openairinterface5g'
    hits = [p for p in config.SOURCES_DIR.glob(f"*/{last}") if p.is_dir()]
    return hits[0] if len(hits) == 1 else None


def read_code(location: str, before: int = 10, after: int = 30) -> dict:
    """Source lines around 'repo:path:line' (or 'repo:path:start-end'), numbered.
    Only files inside the indexed source trees can be read."""
    loc = location.strip().strip("[]()").replace("\u2013", "-")
    if loc.startswith(URN_SCHEMES):                    # a URN, not a code location
        return lookup(loc)
    if not re.search(r":\d+(?:-\d+)?$", loc):        # no line: the file from the top
        loc += f":1-{MAX_CODE_LINES}"
    m = LOCATION_RE.match(loc)
    if m and not repo_root(m["repo"]):
        m = None
    if not m:                                          # stack/repo/path:line, without the colon
        parts = loc.split("/")
        for i in (2, 1):
            if repo_root("/".join(parts[:i])) and ":" not in "/".join(parts[:i]):
                m = LOCATION_RE.match("/".join(parts[:i]) + ":" + "/".join(parts[i:]))
                if m:
                    break
    if not m:
        return {"error": f"expected repo:path:line or repo:path:start-end, got {location!r}"}
    root = repo_root(m["repo"])
    if root is None:
        return {"error": f"unknown or ambiguous repository {m['repo']!r}"}
    path = (root / m["path"]).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        return {"error": f"no file {m['path']} in {m['repo']}"}
    lines = path.read_text(errors="replace").splitlines()
    line = int(m["start"])
    if m["end"]:
        lo, hi = line, int(m["end"])
    else:
        lo, hi = line - max(0, before), line + max(0, after)
    lo = max(1, lo)
    while lo > 1 and line - lo < 40 and COMMENT_RE.match(lines[lo - 2]):   # the doc comment above
        lo -= 1
    hi = min(len(lines), hi, lo + MAX_CODE_LINES - 1)
    return {"location": f"{m['repo']}:{m['path']}:{lo}-{hi}", "file_lines": len(lines),
            "code": "\n".join(f"{i:6d}  {lines[i - 1]}" for i in range(lo, hi + 1))}


def binding(urn: str) -> dict:
    """bind:[<stack>/]<repo>+<profile>/<code path>: every binding of that member, with its
    fields (the stack only where two stacks share the repo name)."""
    m = re.match(r"^bind:(?:([^+/]+)/)?([^+/]+)\+([^/]+)/(.+)$", urn)
    if not m:
        return {"error": f"expected bind:[<stack>/]<repo>+<profile>/<code path>, got {urn}"}
    with _conn() as conn:
        rows = conn.execute(
            """SELECT f.urn AS field, b.method, b.state, round(b.confidence::numeric, 2) AS confidence,
                      b.deviations, b.evidence
               FROM vendor_binding b JOIN fapi_field f ON f.id = b.fapi_field_id
               JOIN code_version cv ON cv.id = b.code_version_id
               JOIN source_version sv ON sv.id = cv.source_version_id JOIN repo r ON r.id = sv.repo_id
               JOIN build_profile bp ON bp.id = cv.build_profile_id JOIN stack st ON st.id = r.stack_id
               WHERE (%s::text IS NULL OR st.name = %s) AND r.name = %s AND bp.name = %s
                 AND b.code_path = %s""",
            (m[1], m[1], m[2], m[3], m[4])).fetchall()
    if not rows:
        return {"error": f"unknown {urn}"}
    return {"kind": "binding", "urn": urn, "bindings": [
        {**{k: r[k] for k in ("field", "method", "state", "deviations")},
         "confidence": float(r["confidence"]),
         "evidence": r["evidence"]} for r in rows]}


TLV_COLUMNS = """urn, repo, profile, message, tag, constants, sends, send_sites, parses,
                 parse_sites, members, fapi_field_urn, note"""


MEANING = {
    "applied": "value stored into the receiver's configuration member",
    "handled": "value used through the receiver's own code (helper parser, buffer or setter); "
               "not ignored",
    "discarded": "accepted, value never read: the setting has no effect",
    "unknown tag": "receiver has no branch for this tag: its unknown-tag behaviour applies "
                   "(typically logged and skipped)",
    "not parsed": "receiver lists the tag but does not parse it here",
}


def _build(conn, build):
    """'openairinterface5g+aerial' / 'oai/openairinterface5g+aerial' -> (repo, profile)."""
    repo, _, profile = build.partition("+")
    repo = repo.split("/")[-1]
    profiles = [r["profile"] for r in conn.execute(
        "SELECT DISTINCT profile FROM tlv_support WHERE repo = %s ORDER BY 1", (repo,))]
    if not profiles:
        return None, f"no TLV support data for {repo!r}"
    if not profile:
        if len(profiles) > 1:
            return None, f"{repo} has build profiles {profiles}: name one as {repo}+<profile>"
        profile = profiles[0]
    if profile not in profiles:
        return None, f"{repo} has build profiles {profiles}, not {profile!r}"
    return (repo, profile), None


def _tlv(r):
    out = {k: r[k] for k in ("urn", "constants", "sends", "parses", "members", "fapi_field_urn",
                             "note", "send_sites", "parse_sites") if r[k] not in (None, [], False)}
    out["tag"] = f"{r['tag']:#06x}" if r["tag"] is not None else None
    return out


def tlv_support(sender: str, receiver: str | None = None, message: str = "CONFIG",
                tag: str | None = None) -> dict:
    """P5 TLVs of one build (what it sends, what its parser does with each tag), or, with a
    receiver, a per-tag table of what the receiver does with every tag the sender sends."""
    message = message.upper()
    want = int(tag, 16) if isinstance(tag, str) and tag else tag
    with _conn() as conn:
        s, err = _build(conn, sender)
        if err:
            return {"error": err}
        q = f"SELECT {TLV_COLUMNS} FROM tlv_support WHERE repo = %s AND profile = %s AND message = %s"
        srows = conn.execute(q + " ORDER BY tag NULLS LAST", (*s, message)).fetchall()
        if not receiver:
            return {"build": f"{s[0]}+{s[1]}", "message": message,
                    "tlvs": [_tlv(r) for r in srows if want is None or r["tag"] in (want, None)]}
        r_, err = _build(conn, receiver)
        if err:
            return {"error": err}
        rrows = {r["tag"]: r for r in conn.execute(q, (*r_, message)).fetchall()}
    unknown = rrows.get(None)
    table, sent = [], set()
    for r in srows:
        if r["tag"] is None or not r["sends"] or (want is not None and r["tag"] != want):
            continue
        sent.add(r["tag"])
        rr = rrows.get(r["tag"])
        table.append({"tag": f"{r['tag']:#06x}", "constant": r["constants"][0],
                      "receiver": (rr["parses"] or "not parsed") if rr else "unknown tag",
                      "member": rr["members"][0] if rr and rr["members"] else None,
                      "urn": rr["urn"] if rr else (unknown["urn"] if unknown else None)})
    never_sent = [{"tag": f"{t:#06x}", "parses": rr["parses"], "constants": rr["constants"],
                   "urn": rr["urn"]}
                  for t, rr in sorted(rrows.items(), key=lambda kv: kv[0] or -1)
                  if t is not None and t not in sent and rr["parses"] and (want is None or t == want)]

    def tags(what):
        return [f"{x['tag']} {x['constant']} [{x['urn']}]" for x in table if x["receiver"] == what]
    summary = {
        "sent_by_sender": len(table),
        "sent_but_unknown_to_receiver (its unknown-tag branch applies)": tags("unknown tag"),
        "sent_and_discarded_by_receiver (accepted, value never read)": tags("discarded"),
        "vendor_specific_tags_sent (0xA000-0xAFFF, SCF222 3.3.3) -> receiver handling": [
            f"{x['tag']} {x['constant']} -> {x['receiver']} [{x['urn']}]" for x in table
            if 0xA000 <= int(x["tag"], 16) <= 0xAFFF],
        "applied_by_receiver": len(tags("applied")),
        "used_by_receiver_through_its_own_code (value IS used: helper parser, buffer or setter)": tags("handled"),
        "NOT_SENT_by_sender (the receiver would parse these, but they never arrive)":
            [f"{x['tag']} {x['constants'][0] if x['constants'] else ''} {x['parses']}"
             for x in never_sent],
    }
    return {"sender": f"{s[0]}+{s[1]}", "receiver": f"{r_[0]}+{r_[1]}", "message": message,
            "summary": summary,
            "legend": MEANING,
            "receiver_unknown_tag_behaviour": {"urn": unknown["urn"], "note": unknown["note"]}
                                              if unknown else None,
            "sent_tags (tag constant -> receiver handling (member) [receiver urn])": [
                f"{x['tag']} {x['constant']} -> {x['receiver']}"
                + (f" ({x['member']})" if x["member"] else "") + f" [{x['urn']}]" for x in table],
            "not_sent_by_sender (tag constant parses [receiver urn])": [
                f"{x['tag']} {x['constants'][0] if x['constants'] else ''} {x['parses']} [{x['urn']}]"
                for x in never_sent],
            "sender_rows": f"tlv:{s[0]}+{s[1]}/{message}/<tag>, e.g. "
                           f"{table[0]['tag'] if table else '0x1001'}: lookup any urn for sites "
                           f"and notes"}


def tlv_lines(field_urn):
    """Context-pack lines: the P5 tags that carry a field, and what each build does."""
    with _conn() as conn:
        rows = conn.execute(
            f"SELECT {TLV_COLUMNS} FROM tlv_support WHERE fapi_field_urn = %s ORDER BY tag, repo, profile",
            (field_urn,)).fetchall()
    by_tag = {}
    for r in rows:
        by_tag.setdefault(r["tag"], []).append(r)
    out = []
    for tag, rs in by_tag.items():
        what = "; ".join(f"{r['repo']}+{r['profile']} " + ", ".join(
            x for x in (("sends" if r["sends"] else ""), (r["parses"] or "")) if x)
            + f" [{r['urn']}]" for r in rs)
        out.append(f"- P5 TLV {tag:#06x} ({', '.join(rs[0]['constants'])}) carries this field: {what}")
    return out[:3]


def explain_log(line: str, limit: int = 3) -> dict:
    """The code that printed a log line: statement, code location, captured argument
    values, FAPI messages/fields it refers to and the quirks recorded at that code."""
    with _conn() as conn:
        hits = log_index.match(conn, line, limit)
        for h in hits:
            key = h["statement"][len("log:"):].rsplit("/" + h["file"], 1)[0]
            h["code_location"] = f"{key}:{h['file']}:{h['line']}"
            h["quirks"] = [conn.execute("SELECT urn, state, observed, expected FROM quirk "
                                        "WHERE urn = %s", (u,)).fetchone() or {"urn": u}
                           for u in h["quirks"]]
    if not hits:
        return {"line": line, "matches": [], "note": "no indexed log statement matches this "
                "line (its code may not be indexed, or the format is built at run time); "
                "for a question rather than a runtime log line, use search or context_pack"}
    return {"line": line, "matches": hits}


def lookup(urn: str) -> dict:
    """Resolve any stored URN to its fact; a repo:path:line location returns the code."""
    if not urn.startswith(URN_SCHEMES) and LOCATION_RE.match(urn.strip().strip("[]()")):
        return read_code(urn)
    if urn.startswith("bind:"):
        return binding(urn)
    if urn.startswith("tlv:"):
        with _conn() as conn:
            row = conn.execute(f"SELECT {TLV_COLUMNS} FROM tlv_support WHERE urn = %s",
                               (urn,)).fetchone()
        return {"kind": "tlv_support", **_tlv(row)} if row else {"error": f"unknown {urn}"}
    if urn.startswith("log:"):
        with _conn() as conn:
            row = conn.execute(
                """SELECT urn, file_path, line, function, api, level, component, style, format,
                          args, fapi_refs, quirk_urns FROM log_statement WHERE urn = %s""",
                (urn,)).fetchone()
        return {"kind": "log_statement", **row} if row else {"error": f"unknown {urn}"}
    with _conn() as conn:
        if urn.startswith(CANON):
            if "/msg/" in urn or "/op/" in urn:
                row = conn.execute("SELECT * FROM fapi_message WHERE urn = %s", (urn,)).fetchone()
                return {"kind": "fapi_message", **row} if row else {"error": f"unknown {urn}"}
            row = conn.execute("SELECT * FROM fapi_field WHERE urn = %s", (urn,)).fetchone()
            if row:
                return field(urn)
            row = conn.execute("SELECT * FROM fapi_structure WHERE urn = %s", (urn,)).fetchone()
            return {"kind": "fapi_structure", **row} if row else {"error": f"unknown {urn}"}
        if urn.startswith("spec:"):
            return spec_lookup(conn, urn)
        if urn.startswith("quirk:"):
            row = conn.execute("SELECT * FROM quirk WHERE urn = %s", (urn,)).fetchone()
            return {"kind": "quirk", **row} if row else {"error": f"unknown {urn}"}
        if urn.startswith("code:"):
            row = conn.execute(
                """SELECT ct.urn, ct.name, ct.kind, ct.file_path, ct.line, ct.size_bytes, ct.align_bytes,
                          ct.is_packed, bp.name AS profile, ct.id
                   FROM code_type ct JOIN build_profile bp ON bp.id = ct.build_profile_id
                   WHERE ct.urn = %s ORDER BY ct.valid_to DESC LIMIT 1""", (urn,)).fetchone()
            if not row:
                return {"error": f"unknown {urn}"}
            members = conn.execute(
                "SELECT name, type_spelling, offset_bits, size_bits, array_dims, line FROM code_field "
                "WHERE type_id = %s ORDER BY ord", (row.pop("id"),)).fetchall()
            return {"kind": "code_type", **row, "members": members}
    return {"error": f"unsupported URN scheme: {urn}", "hint": LOOKUP_HINT}


LOOKUP_HINT = ("lookup takes a URN exactly as a tool printed it; to find a spec clause or table "
               "by content, use search or context_pack")
SPEC_URN_RE = re.compile(r"^spec:(?:(?P<org>3gpp|scf|oran|ietf|etsi)/)?(?P<number>[^/#]+)"
                         r"(?:/(?P<rest>[^#]*))?(?:#table:(?P<table>.+))?$", re.I)
VERSION_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?$")


def _vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def spec_lookup(conn, urn):
    """A spec document, clause or table. Exact URNs resolve directly; otherwise the URN is
    read loosely: the org may be missing, a missing or unknown version means the newest
    one, and a table may be named with or without 'Table'."""
    urn = urn.strip()
    if "#table:" in urn:
        row = conn.execute("SELECT urn, label, caption, columns, rows FROM spec_table WHERE urn = %s",
                           (urn,)).fetchone()
        if row:
            return {"kind": "spec_table", **row}
    else:
        row = conn.execute("SELECT urn, number, title, text FROM spec_clause WHERE urn = %s",
                           (urn,)).fetchone() or conn.execute(
            "SELECT urn, org, number, title, version, release FROM spec_doc WHERE urn = %s",
            (urn,)).fetchone()
        if row:
            return {"kind": "spec", **row}
    m = SPEC_URN_RE.match(urn)
    if not m:
        return {"error": f"unknown {urn}", "hint": LOOKUP_HINT}
    number = re.sub(r"(?i)^(ts|tr)\s*", "", m["number"].strip())
    docs = conn.execute("SELECT id, urn, org, number, title, version, release FROM spec_doc "
                        "WHERE lower(number) = lower(%s) AND (%s::text IS NULL OR org = lower(%s))",
                        (number, m["org"], m["org"])).fetchall()
    if not docs:
        return {"error": f"unknown {urn}: no specification {number} in the knowledge base",
                "hint": LOOKUP_HINT}
    docs.sort(key=lambda d: _vkey(d["version"]), reverse=True)
    parts = [x for x in (m["rest"] or "").split("/") if x]
    note = None
    doc = docs[0]
    if parts and VERSION_RE.match(parts[0]):
        want = parts.pop(0).lstrip("v")
        doc = next((d for d in docs if d["version"] == want), None) or docs[0]
        if doc["version"] != want:
            note = f"version {want} is not in the knowledge base; {doc['version']} is"
    clause, table = "/".join(parts), m["table"]
    resolved = {"resolved": doc["urn"], **({"note": note} if note else {})}
    label = re.sub(r"(?i)^table\s*", "", (table or clause).strip()).rstrip(".")
    if label:
        if not table:
            row = conn.execute("SELECT urn, number, title, text FROM spec_clause "
                               "WHERE doc_id = %s AND number = %s ORDER BY ord LIMIT 1",
                               (doc["id"], label)).fetchone()
            if row:
                return {"kind": "spec", **resolved, **row}
        row = conn.execute("SELECT urn, label, caption, columns, rows FROM spec_table "
                           "WHERE doc_id = %s AND (rtrim(lower(label), '.') = lower(%s) OR urn = %s) LIMIT 1",
                           (doc["id"], f"Table {label}", f"{doc['urn']}#table:{label}")).fetchone()
        if row:
            return {"kind": "spec_table", **resolved, **row}
        return {"error": f"no clause or table {label} in {doc['urn']}", "hint": LOOKUP_HINT,
                "versions": [d["version"] for d in docs]}
    doc.pop("id")
    return {"kind": "spec", **resolved, **doc, "versions": [d["version"] for d in docs]}


def message(name: str, spec_version: str = DEFAULT_SPEC) -> dict:
    """A FAPI message: ID, interface, body structure and its fields (nested)."""
    with _conn() as conn:
        m = conn.execute("SELECT * FROM fapi_message WHERE urn = %s OR urn = %s",
                         (f"fapi:{spec_version}/msg/{name}", name)).fetchone()
        if not m:      # an SBI operation (or a message of another spec) by its exact name
            rows = conn.execute("SELECT * FROM fapi_message WHERE name = %s", (name,)).fetchall()
            m = rows[0] if len(rows) == 1 else None
        if not m:
            cands = [r["name"] for r in conn.execute(
                "SELECT name FROM fapi_message WHERE name ILIKE %s LIMIT 10", (f"%{name}%",))]
            return {"error": f"no message {name}", "did_you_mean": cands}
        out = {"urn": m["urn"], "name": m["name"], "msg_id": m["msg_id_text"],
               "interface": m["interface"], "note": m["note"]}
        if m["body_structure_id"]:
            s = conn.execute("SELECT urn, label, name FROM fapi_structure WHERE id = %s",
                             (m["body_structure_id"],)).fetchone()
            out["body"] = {**s, "fields": structure_tree(conn, m["body_structure_id"])}
        return out


def structure_tree(conn, sid):
    rows = conn.execute("SELECT id, parent_id, kind, name, type, tag, introduced_in, urn, refs "
                        "FROM fapi_field WHERE structure_id = %s ORDER BY ord", (sid,)).fetchall()
    kids = {}
    for r in rows:
        kids.setdefault(r["parent_id"], []).append(r)

    def build(pid):
        return [{"name": r["name"], "kind": r["kind"], "type": r["type"], "tag": r["tag"],
                 "since": r["introduced_in"], "urn": r["urn"],
                 **({"refs": r["refs"]} if r["refs"] else {}),
                 **({"children": build(r["id"])} if r["id"] in kids else {})}
                for r in kids.get(pid, [])]
    return build(None)


def field(urn_or_name: str, table: str | None = None) -> dict:
    """A canonical field with every implementation binding and quirks."""
    with _conn() as conn:
        if urn_or_name.startswith(CANON):
            rows = conn.execute("SELECT * FROM fapi_field WHERE urn = %s", (urn_or_name,)).fetchall()
        else:
            q = "SELECT f.* FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id " \
                "WHERE (f.name = %s OR f.base_name = %s)"
            args = [urn_or_name, urn_or_name]
            if table:     # an SCF table (3.4.2.2-1) or a schema/message name, loosely
                st, _ = _structure(conn, table)
                q += " AND (s.label IN (%s, %s) OR s.id = %s)"
                args += [table, table if table.startswith("Table") else f"Table {table}",
                         st["id"] if st else -1]
            rows = conn.execute(q + " LIMIT 20", args).fetchall()
        if not rows:
            return {"error": f"no canonical field {urn_or_name}"}
        if len(rows) > 1:
            return {"ambiguous": [r["urn"] for r in rows]}
        f = rows[0]
        s = conn.execute("SELECT urn, label, name, clause_urn FROM fapi_structure WHERE id = %s",
                         (f["structure_id"],)).fetchone()
        quirks = conn.execute("SELECT urn, observed, state FROM quirk WHERE subject_urn = %s",
                              (f["urn"],)).fetchall()
        usage = [{"network_function": u["nf"], "direction": u["direction"],
                  "sites": [f"{x['file']}:{x['line']} {x.get('function') or ''}".strip() for x in u["sites"][:3]]}
                 for u in _usage(conn, "field_urn", f["urn"])]
        return {"urn": f["urn"], "name": f["name"], "type": f["type"], "tag": f["tag"],
                "required": f["required"], **({"usage": usage} if usage else {}),
                "since_fapi_release": f["introduced_in"], "description": f["description"],
                "structure": s, "bindings": _bindings(conn, f["id"]),
                "quirks": quirks}


def _norm(x):
    return re.sub(r"[^a-z0-9]", "", x.lower())


def _structure(conn, ref, spec_version=DEFAULT_SPEC):
    """A structure by URN, or loosely: any case, a bare name (InitialUEMessage, 'Create PDR'),
    an API-prefixed SBI name (Namf_Communication_UeContextTransferReqData) or a URN whose
    last part names it. Returns (row, None) or (None, error dict)."""
    q = "SELECT id, urn, label, name FROM fapi_structure WHERE "
    urn = ref if ref.startswith(CANON) else f"fapi:{spec_version}/{ref.replace('Table ', '')}"
    row = conn.execute(q + "urn = %s", (urn,)).fetchone() or \
        conn.execute(q + "lower(urn) = lower(%s)", (urn,)).fetchone()
    if row:
        return row, None
    scheme = ref.split(":", 1)[0] + ":" if ref.startswith(CANON) else None
    name = re.split(r"[/#:]", ref)[-1]
    cands = [_norm(name)]
    m = re.match(r"N[a-z]+_[A-Za-z]+_(\w+)$", name)      # Namf_Communication_<Schema>
    if m:
        cands.append(_norm(m.group(1)))
    rows = [r for r in conn.execute(q + "urn NOT LIKE 'fapi:%%'" + (" AND urn LIKE %s" if scheme else ""),
                                    ((f"{scheme}%",) if scheme else ())).fetchall()
            if _norm(r["label"]) in cands or re.sub(r"^(pfcp|gtpu)", "", _norm(r["label"])) in cands
            or _norm(r["urn"].rsplit("/", 1)[-1]) in cands]
    if len(rows) == 1:
        return rows[0], None
    if rows:
        return None, {"ambiguous": [r["urn"] for r in rows[:20]]}
    return None, {"error": f"no structure {ref}"}


def compare(structure: str, spec_version: str = DEFAULT_SPEC, repos: list | None = None) -> dict:
    """Side-by-side: each canonical field of a structure and how each implementation binds it."""
    with _conn() as conn:
        s, err = _structure(conn, structure, spec_version)
        if err:
            return err
        rows = []
        fields = conn.execute("SELECT id, urn, name, type, required, tag FROM fapi_field WHERE structure_id = %s "
                              "AND kind = 'field' ORDER BY ord", (s["id"],)).fetchall()
        for f in fields:
            per = {}
            for b in _bindings(conn, f["id"]):
                if repos and b["repo"] not in repos:
                    continue
                per.setdefault(f"{b['stack']}/{b['repo']}+{b['profile']}", []).append(
                    {k: b[k] for k in ("code_path", "method", "confidence", "deviations")})
            rows.append({"field": f["name"], "type": f["type"], "urn": f["urn"],
                         "required": f["required"], "implementations": per,
                         # NAS IEs without an IEI (header, mandatory V/LV IEs): codecs are not
                         # bound for them, so their absence says nothing
                         "measured": not (f["urn"].startswith("nas:") and not f["tag"])})
        impls = sorted({i for r in rows for i in r["implementations"]})
        summary = {i: {"carries": sum(1 for r in rows if i in r["implementations"]),
                       "missing": [r["field"] + (" (required)" if r["required"] else "")
                                   for r in rows if i not in r["implementations"] and r["measured"]]}
                   for i in impls}
        unmeasured = [r["field"] for r in rows if not r["measured"]]
        usage = {}
        for u in _usage(conn, "structure_urn", s["urn"]):
            usage.setdefault(u["nf"], {"sends": [], "handles": []})[u["direction"]].append(
                f"{u['field_urn'].rsplit('/', 1)[1]} ({u['sites'][0]['file']}:{u['sites'][0]['line']})")
        if usage:
            summary["usage_per_network_function"] = usage
        return {"structure": {k: s[k] for k in ("urn", "label", "name")}, "fields_total": len(rows),
                "summary_per_implementation": summary,
                **({"not_measured_no_IEI": unmeasured} if unmeasured else {}), "fields": rows}


def quirks(stack: str | None = None, state: str | None = None) -> list:
    with _conn() as conn:
        q = "SELECT q.urn, s.name AS stack, q.scope, q.subject_urn, q.observed, q.expected, q.state, " \
            "q.evidence FROM quirk q JOIN stack s ON s.id = q.stack_id WHERE true"
        args = []
        if stack:
            q += " AND s.name = %s"
            args.append(stack)
        if state:
            q += " AND q.state = %s"
            args.append(state)
        return conn.execute(q + " ORDER BY q.urn", args).fetchall()


def search_code(query: str, repo: str | None = None, max_hits: int = 20, raw: bool = False) -> list:
    return code_search.search(query, repo, max_hits, raw=raw)


def search(query: str, kinds: list | None = None, limit: int = 10) -> list:
    try:
        return semantic.search(query, kinds, limit)
    except Exception as e:   # embedding server or index unavailable: say so, don't guess
        return [{"error": f"semantic search unavailable: {e}"}]


# --------------------------------------------------------------- context pack

SOURCE_EXT = (".c", ".h", ".cc", ".cpp", ".hpp", ".cu", ".cuh")
SOURCE_FILTER = r"file:\.(c|h|cc|cpp|hpp|cu|cuh)$ -file:/asn1/"   # Zoekt: C/C++ sources, no ASN.1 codecs


def code_relevant(hit):
    """Source files only; generated ASN.1 codecs and documentation are left out."""
    f = hit["file"]
    return f.endswith(SOURCE_EXT) and "/asn1/" not in f and not f.startswith("doc")

def context_pack(question: str, budget_tokens: int = 6000) -> str:
    """Compact, cited context for a question: semantic hits, the canonical fields and
    messages named in the question with their implementation bindings, quirks, and
    exact code hits. Trimmed to roughly budget_tokens (4 characters per token)."""
    budget = budget_tokens * 4
    parts = [f"# Context for: {question}\n"
             "Every line cites its source: a URN (lookup it for detail) or repo:file:line.\n"]
    idents = list(dict.fromkeys(IDENT_RE.findall(question)))
    with _conn() as conn:
        msgs = [r for r in conn.execute("SELECT name FROM fapi_message WHERE urn LIKE %s",
                                        (f"fapi:{DEFAULT_SPEC}/msg/%",)) if r["name"] in question]
        for m in msgs[:3]:
            info = message(m["name"])
            parts.append(f"## Message {info['name']} ({info.get('msg_id')}, {info.get('interface')}) "
                         f"[{info['urn']}]")
            if info.get("body"):
                b = info["body"]
                names = ", ".join(f["name"] for f in b["fields"][:25])
                parts.append(f"body {b['label']} {b['name']} [{b['urn']}]: {names}")
        fields = []
        # SBI: schemas named in the question (within a named API, if any), their named
        # properties first; operations by operationId
        apis = [i for i in idents if re.fullmatch(r"N[a-z]+_\w+", i)]
        schemas = conn.execute(
            """SELECT urn, label FROM fapi_structure WHERE urn NOT LIKE 'fapi:%%' AND label = ANY(%s)
               AND (cardinality(%s::text[]) = 0 OR split_part(urn, '/', 2) = ANY(%s))
               ORDER BY urn LIMIT 4""", (idents, apis, apis)).fetchall()
        for sch in schemas:
            named = [r["urn"] for r in conn.execute(
                """SELECT f.urn FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id
                   WHERE s.urn = %s AND f.name = ANY(%s)""", (sch["urn"], idents))]
            fields += named
            if not named:
                props = [r["name"] for r in conn.execute(
                    """SELECT f.name, f.required FROM fapi_field f JOIN fapi_structure s
                       ON s.id = f.structure_id WHERE s.urn = %s ORDER BY f.ord""", (sch["urn"],))]
                parts.append(f"## Schema {sch['label']} [{sch['urn']}]: {', '.join(props[:40])}")
        for op in conn.execute(
                """SELECT urn, name, msg_id_text FROM fapi_message WHERE urn NOT LIKE 'fapi:%%'
                   AND name = ANY(%s) LIMIT 3""", (idents,)):
            parts.append(f"## Message {op['name']} ({op['msg_id_text']}) [{op['urn']}]")
        for ident in idents[:8]:
            for r in conn.execute(
                    """SELECT f.urn FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id
                       JOIN spec_doc d ON d.id = s.spec_doc_id
                       WHERE d.version = %s AND f.kind = 'field'
                         AND (f.name ILIKE %s OR f.base_name ILIKE %s) LIMIT 3""",
                    (DEFAULT_SPEC, ident, ident)):
                fields.append(r["urn"])
            for r in conn.execute(
                    """SELECT DISTINCT f.urn FROM vendor_binding b JOIN fapi_field f ON f.id = b.fapi_field_id
                       WHERE b.code_path ILIKE %s AND b.state <> 'rejected' LIMIT 3""",
                    (f"%.{ident}",)):
                fields.append(r["urn"])
    hits = search(question, limit=8)
    for h in hits:
        if h.get("kind") == "fapi_field":
            fields.append(h["urn"])
    for urn in list(dict.fromkeys(fields))[:6]:
        f = field(urn)
        if "error" in f or "ambiguous" in f:
            continue
        req = {True: ", required", False: ", optional"}.get(f.get("required"), "")
        parts.append(f"## Field {f['name']} ({f['type']}{req}) in {f['structure']['label']} "
                     f"{f['structure']['name']} [{f['urn']}]")
        if f["description"]:
            parts.append(" ".join(f["description"].split())[:400])
        for b in f["bindings"][:8]:
            dev = f"; deviations: {'; '.join(b['deviations'])}" if b["deviations"] else ""
            where = f" ({', '.join(b['lines'])})" if b["lines"] else ""
            parts.append(f"- [{b['urn']}] {b['stack']}: {b['state']} {b['method']} binding, confidence "
                         f"{b['confidence']}{dev}{where}")
        for line in tlv_lines(urn):
            parts.append(line)
        for q in f["quirks"]:
            parts.append(f"- QUIRK [{q['urn']}] ({q['state']}): {q['observed']}")
    spec_hits = [h for h in hits if h.get("kind") in ("spec_clause", "spec_table", "quirk")]
    if spec_hits:
        parts.append("## Specification and quirk text")
        for h in spec_hits[:5]:
            parts.append(f"[{h['urn']}] {' '.join(h['text'].split())[:700]}")
    elif hits and "error" in hits[0]:
        parts.append(f"(note: {hits[0]['error']})")
    code = []
    skip = {m["name"] for m in msgs}
    for ident in [i for i in idents if i not in skip][:4]:
        try:
            q = f"{code_search.phrase(ident)} {SOURCE_FILTER}"
            code += [c for c in search_code(q, max_hits=6, raw=True) if code_relevant(c)][:3]
        except Exception as e:
            parts.append(f"(note: code search unavailable: {e})")
            break
    if code:
        parts.append("## Code")
        for c in code[:10]:
            parts.append(f"- {c['repo']}:{c['file']}:{c['line']}  {c['text'].strip()[:160]}")
    text = "\n".join(parts)
    return text if len(text) <= budget else text[:budget] + "\n[truncated to budget]"

INTEROP_MEANING = {
    "handled": "the receiver's code reads this IE",
    "decoded_not_used": "the receiver's codec decodes it, but no receiver code reading it was found",
    "unknown_to_receiver_codec": "the receiver's codec has this message but not this IE: it is "
                                 "skipped or rejected according to the IE criticality",
    "message_not_in_receiver_codec": "the receiver's codec cannot decode this message at all",
    "expected_not_sent": "the receiver reads this IE but the sender never puts it in this message",
}


def _usage_nfs():
    import yaml
    cfg = yaml.safe_load((config.AI_ROOT / "ie_usage.yaml").read_text())
    out = {proto: {nf: (c.get("carries") or c.get("codec")) for nf, c in nfs.items()}
           for proto, nfs in cfg.items()}
    out["gtpu"] = {k: k for k in yaml.safe_load((config.AI_ROOT / "gtpu_support.yaml").read_text())}
    return out


def interop(sender: str, receiver: str, protocol: str | None = None, message: str | None = None) -> dict:
    """For every IE the sender NF puts into a message, what the receiver NF does with it
    (NGAP, NAS or PFCP; e.g. sender free5gc/smf, receiver eupf/eupf). GTP-U: UPFs and gNBs
    (sender open5gs/open5gs, receiver oai/openairinterface5g, message
    DL_PDU_SESSION_INFORMATION / Message_Types / Extension_Header_Types)."""
    nfs = _usage_nfs()
    protocol = protocol.lower().replace("-", "") if protocol else None
    protos = [protocol] if protocol else [p for p in nfs if sender in nfs[p] and receiver in nfs[p]]
    if not protos or any(sender not in nfs.get(p, {}) or receiver not in nfs.get(p, {}) for p in protos):
        return {"error": f"unknown sender/receiver {sender} / {receiver}",
                "network_functions": {p: sorted(v) for p, v in nfs.items()}}
    out = {"sender": sender, "receiver": receiver, "MEANING": INTEROP_MEANING, "protocols": {}}
    with _conn() as conn:
        msg_urn = None
        if message:          # "Session Establishment Request" within the protocol asked about
            st = err = None
            for ref in ([message] if message.startswith(CANON) else []) + [f"{p}:{message}" for p in protos]:
                st, err = _structure(conn, ref)
                if st:
                    break
            if not st:
                return err
            msg_urn = st["urn"]
        for proto in protos:
            def used(nf, direction):
                rows = defaultdict(dict)
                for u in conn.execute(
                        """SELECT u.structure_urn, u.field_urn, u.sites FROM ie_usage u
                           JOIN code_version cv ON cv.id = u.code_version_id
                           JOIN source_version sv ON sv.id = cv.source_version_id JOIN repo r ON r.id = sv.repo_id
                           JOIN stack st ON st.id = r.stack_id
                           WHERE st.name || '/' || r.name = %s AND u.protocol = %s AND u.direction = %s""",
                        (nf, proto, direction)):
                    rows[u["structure_urn"]][u["field_urn"]] = next(      # prefer a handler / builder site
                        (x for x in u["sites"] if re.search(r"(?i)handl|build|send|process",
                                                             x.get("function") or "")), u["sites"][0])
                return rows
            sent, handled = used(sender, "sends"), used(receiver, "handles")
            codec = nfs[proto][receiver]
            carried, codec_msgs = set(), set()
            if codec:
                cst, crepo = codec.split("/", 1)
                for r in conn.execute(
                        """SELECT f.urn AS f, s.urn AS s FROM vendor_binding b JOIN fapi_field f ON f.id = b.fapi_field_id
                           JOIN fapi_structure s ON s.id = f.structure_id
                           JOIN code_version cv ON cv.id = b.code_version_id JOIN source_version sv ON sv.id = cv.source_version_id
                           JOIN repo r ON r.id = sv.repo_id JOIN stack st ON st.id = r.stack_id
                           WHERE b.method = 'ie_id' AND st.name = %s AND r.name = %s""", (cst, crepo)):
                    carried.add(r["f"])
                    codec_msgs.add(r["s"])
            msgs = {}
            for surn in sorted(set(sent) | set(handled)):
                if msg_urn and surn != msg_urn:
                    continue
                name = lambda f: f.rsplit("/", 1)[1]
                where = lambda site: f"{site['file']}:{site['line']}"
                row = {"handled": [], "decoded_not_used": [], "unknown_to_receiver_codec": [],
                       "message_not_in_receiver_codec": []}
                for f, site in sorted(sent.get(surn, {}).items()):
                    if f in handled.get(surn, {}):
                        row["handled"].append(f"{name(f)} (sent {where(site)}, read {where(handled[surn][f])})")
                    elif not codec:
                        row.setdefault("receiver_codec_not_in_repo", []).append(name(f))
                    elif f in carried:
                        row["decoded_not_used"].append(f"{name(f)} (sent {where(site)})")
                    elif surn in codec_msgs:
                        row["unknown_to_receiver_codec"].append(f"{name(f)} (sent {where(site)})")
                    else:
                        row["message_not_in_receiver_codec"].append(name(f))
                exp = [f"{name(f)} (read {where(site)})" for f, site in sorted(handled.get(surn, {}).items())
                       if f not in sent.get(surn, {})]
                if sent.get(surn):
                    row["expected_not_sent"] = exp
                row = {k: v for k, v in row.items() if v}
                if row:
                    msgs[surn] = row
            out["protocols"][proto] = {"receiver_codec": codec, "messages": msgs}
    return out
