# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Canonical 5G core service APIs (SBI) from the 3GPP OpenAPI files.

Every TS 29.5xx / 32.291 archive ships the OpenAPI YAML of its services. Each schema in
components.schemas becomes a structure (kind 'sbi_schema'), each object property a field
(type, $ref target, array, required, description); allOf parts are merged, enumerations
and oneOf/anyOf alternatives are kept in the structure notes. Each operation becomes a
message row (interface 'SBI'): operationId, method and path, request body schema.

URNs: sbi:<spec>/<api>/<Schema>[/<property>]   e.g. sbi:29.518/Namf_Communication/UeContextCreateData/targetId
      sbi:<spec>/<api>/op/<operationId>

Usage: python -m telco_kb.sbi_canonical
"""

import json
import re
from pathlib import Path

import psycopg
import yaml

from . import config

REF_RE = re.compile(r"^(?:(?P<file>TS[\w-]+)\.yaml)?#/components/schemas/(?P<name>[\w.-]+)$")


def api_of(stem):
    """'TS29518_Namf_Communication' -> ('29.518', 'Namf_Communication')."""
    m = re.match(r"TS(\d\d)(\d{3})_(.+)$", stem)
    return f"{m.group(1)}.{m.group(2)}", m.group(3)


def target(ref, stem):
    """$ref -> structure URN of the schema it names."""
    m = REF_RE.match(ref)
    if not m:
        return None
    spec, api = api_of(m.group("file") or stem)
    return f"sbi:{spec}/{api}/{m.group('name')}"


def describe(prop, stem):
    """(type text, base type, array dims, refs) of a property schema."""
    if not isinstance(prop, dict):      # additionalProperties: true (any value)
        prop = {}
    if "$ref" in prop:
        t = target(prop["$ref"], stem)
        if t is None:                   # not a schema reference
            return "any", "any", None, []
        return t.rsplit("/", 1)[-1], t.rsplit("/", 1)[-1], None, [t]
    if prop.get("type") == "array":
        t, b, _, refs = describe(prop.get("items", {}), stem)
        return f"array of {t}", b, ["*"], refs
    if prop.get("type") == "object" and "additionalProperties" in prop:
        t, b, _, refs = describe(prop["additionalProperties"] or {}, stem)
        return f"map of {t}", b, ["key"], refs
    for alt in ("oneOf", "anyOf", "allOf"):
        if alt in prop:
            parts = [describe(p, stem) for p in prop[alt]]
            return (f"{alt}: " + " | ".join(p[0] for p in parts), "composite", None,
                    [r for p in parts for r in p[3]])
    t = prop.get("type", "any")
    if prop.get("format"):
        t = f"{t} ({prop['format']})"
    if "enum" in prop:
        t = f"enum {prop['enum']}"
    return t, prop.get("type", "any"), None, []


_DOCS = {}


def openapi_files():
    """Each fetched spec's OpenAPI documents (main versions only) (TS29571_CommonData.yaml -> path), as in the manifest."""
    manifest = json.loads((config.SPECS_DIR / "manifest.json").read_text())
    return {Path(f).name: config.DATA_ROOT / f for e in manifest.values() if not e.get("extra")
            for f in e.get("files", []) if re.search(r"/TS\d{5}_[^/]+\.yaml$", f)}


_FILES = None


def load(name):
    """A spec OpenAPI document by file name (TS29571_CommonData.yaml), cached."""
    if name not in _DOCS:
        global _FILES
        _FILES = _FILES or openapi_files()
        path = _FILES.get(name)
        _DOCS[name] = yaml.safe_load(path.read_text()) if path else {}
    return _DOCS[name]


def properties(schema, fname, depth=0):
    """Properties and required names of a schema, allOf parts merged: inline parts and
    referenced bases (PointUncertaintyEllipse inherits GADShape's 'shape')."""
    props, req = dict(schema.get("properties") or {}), set(schema.get("required") or [])
    for part in schema.get("allOf") or []:
        f = fname
        if "$ref" in part:
            m = REF_RE.match(part["$ref"])
            if not m or depth > 8:
                continue
            f = f"{m.group('file')}.yaml" if m.group("file") else fname
            part = ((load(f).get("components") or {}).get("schemas") or {}).get(m.group("name")) or {}
        p, r = properties(part, f, depth + 1)
        props = {**p, **props}
        req |= r
    return props, req


def main():
    files = sorted(openapi_files().values())
    with psycopg.connect(config.PG_DSN) as conn:
        docs = {n: i for i, n in conn.execute(
            """SELECT DISTINCT ON (number) id, number FROM spec_doc WHERE org = '3gpp'
               ORDER BY number, version DESC""").fetchall()}
        conn.execute("DELETE FROM fapi_message WHERE urn LIKE 'sbi:%'")
        conn.execute("DELETE FROM fapi_structure WHERE urn LIKE 'sbi:%'")
        n_s = n_f = n_m = 0
        for path in files:
            stem = path.stem
            spec, api = api_of(stem)
            doc_id = docs.get(spec)
            if doc_id is None:
                print(f"[skip] {path.name}: TS {spec} not ingested")
                continue
            d = load(path.name)
            title, version = d["info"].get("title"), d["info"].get("version")
            ids = {}
            for name, sch in ((d.get("components") or {}).get("schemas") or {}).items():
                urn = f"sbi:{spec}/{api}/{name}"
                notes = {k: sch[k] for k in ("type", "enum") if k in sch}
                for alt in ("allOf", "oneOf", "anyOf"):
                    if alt in sch:
                        notes[alt] = [target(p["$ref"], stem) if "$ref" in p
                                      else describe(p, stem)[0] for p in sch[alt]]
                notes["openapi"] = f"{title} {version}"
                ids[name] = conn.execute(
                    """INSERT INTO fapi_structure (urn, spec_doc_id, table_urn, label, name, kind, notes)
                       VALUES (%s, %s, %s, %s, %s, 'sbi_schema', %s) RETURNING id""",
                    (urn, doc_id, f"{path.parent.name}/{path.name}#/components/schemas/{name}", name,
                     (sch.get("description") or name)[:300], json.dumps([notes]))).fetchone()[0]
                n_s += 1
                props, req = properties(sch, path.name)
                for i, (pname, prop) in enumerate(props.items()):
                    t, base, dims, refs = describe(prop or {}, stem)
                    conn.execute(
                        """INSERT INTO fapi_field (urn, structure_id, ord, kind, name, base_name, type,
                               base_type, array_dims, refs, description, required)
                           VALUES (%s, %s, %s, 'field', %s, %s, %s, %s, %s, %s, %s, %s)""",
                        (f"{urn}/{pname}", ids[name], i, pname, pname, t[:300], base,
                         json.dumps(dims) if dims else None, json.dumps(refs),
                         (prop or {}).get("description"), pname in req))
                    n_f += 1
            for route, ops in (d.get("paths") or {}).items():
                for method, op in ops.items():
                    if not isinstance(op, dict) or "operationId" not in op:
                        continue
                    ref = ""     # application/json schema, or the jsonData part of multipart/related
                    for media in ((op.get("requestBody") or {}).get("content") or {}).values():
                        sch = (media or {}).get("schema") or {}
                        ref = sch.get("$ref") or (((sch.get("properties") or {}).get("jsonData") or {})
                                                  .get("$ref", ""))
                        if ref:
                            break
                    m = REF_RE.match(ref)
                    body_id = ids.get(m.group("name")) if m and not m.group("file") else None
                    conn.execute(
                        """INSERT INTO fapi_message (urn, spec_doc_id, name, msg_id_text, interface,
                               body_structure_id, note)
                           VALUES (%s, %s, %s, %s, 'SBI', %s, %s) ON CONFLICT (urn) DO NOTHING""",
                        (f"sbi:{spec}/{api}/op/{op['operationId']}", doc_id, op["operationId"],
                         f"{method.upper()} {route}", body_id, f"{title} {version}: {op.get('summary') or ''}"[:500]))
                    n_m += 1
        print(f"[ok] {len(files)} OpenAPI files: {n_s} schemas, {n_f} properties, {n_m} operations")


if __name__ == "__main__":
    main()
