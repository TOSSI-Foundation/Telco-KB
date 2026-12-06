# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Bind each 5G core's SBI models to the canonical OpenAPI schemas (sbi_canonical.py).

Generated models carry the exact JSON key of every property, so a binding is exact:
model type -> schema (same name, normalised; among same-named schemas the one whose
properties overlap the model's keys most), JSON key -> property (method 'json').
Per model the source release is recorded when the file names it (free5GC: "3GPP TS 29.518
V17.12.0"; SD-Core: "API version"). Required spec properties a model lacks become one
proposed quirk per core.

Usage: python -m telco_kb.sbi_bindings
"""

import json
import re
from collections import defaultdict

import psycopg
import yaml

from . import config

MODELS_FILE = config.AI_ROOT / "sbi_models.yaml"
GO_STRUCT = re.compile(r"^type (\w+) struct \{\n(.*?)^\}", re.M | re.S)
GO_EMBED = re.compile(r"^\s*\*?(\w+)\s*(?:`[^`]*`)?\s*$")     # an allOf base: `GADShape`
GO_FIELD = re.compile(r'^\s*(\w+)\s+[^\s`]+\s+`[^`]*json:"([^",-][^",]*)')
C_KEY = re.compile(r'(?:cJSON_GetObjectItemCaseSensitive|cJSON_Add\w*ToObject)\(\w+, "([^"]+)"')
CPP_TO_JSON = re.compile(r"void to_json\(nlohmann::json& \w+, const (\w+)& \w+\)")
CPP_KEY = re.compile(r'\bj\["([^"]+)"\]')
RELEASE = re.compile(r"(?:3GPP TS (\d\d\.\d{3}) V([\d.]+))|(?:API version: ([\w.\-]+))")


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def name_variants(name):
    """Amf_Comm_UeContextTransferReqData -> itself, Comm_UeContext..., UeContextTransferReqData."""
    parts = name.split("_")
    return [norm("_".join(parts[i:])) for i in range(min(3, len(parts)))]


def models(root, cfg):
    """[(type name, {json key: (member, line)}, file, release text)]."""
    out, embeds = [], {}
    globs = cfg["glob"] if isinstance(cfg["glob"], list) else [cfg["glob"]]
    for path in sorted({p for g in globs for p in root.glob(g)}):
        if path.name.endswith("_test.go"):
            continue
        text = path.read_text(errors="replace")
        rel = str(path.relative_to(root))
        m = RELEASE.search(text[:2000])
        release = (f"TS {m.group(1)} V{m.group(2)}" if m and m.group(1) else
                   f"API {m.group(3)}" if m else None)
        line_of = lambda pos: text.count("\n", 0, pos) + 1
        if cfg["lang"] == "go":
            for s in GO_STRUCT.finditer(text):
                keys, bases, pos = {}, [], s.start(2)
                for line in s.group(2).splitlines(keepends=True):
                    f, e = GO_FIELD.match(line), GO_EMBED.match(line)
                    if f:
                        keys[f.group(2)] = (f.group(1), line_of(pos))
                    elif e:
                        bases.append(e.group(1))
                    pos += len(line)
                if keys or bases:
                    out.append((s.group(1), keys, rel, release))
                    embeds[(rel, s.group(1))] = bases
        elif cfg["lang"] == "c":     # ue_context_create_data.c -> OpenAPI_ue_context_create_data
            keys = {}
            for k in C_KEY.finditer(text):
                keys.setdefault(k.group(1), (k.group(1), line_of(k.start())))
            if keys:
                out.append((path.stem, keys, rel, release))
        else:
            t = CPP_TO_JSON.search(text)
            if t:
                keys = {}
                for k in CPP_KEY.finditer(text):
                    n = k.group(1)
                    keys.setdefault(n, (f"m_{n[:1].upper()}{n[1:]}", line_of(k.start())))
                if keys:
                    out.append((t.group(1), keys, rel, release))
    if embeds:      # Go: merge embedded bases' keys, the base found in the same file first
        own = {(rel, t): keys for t, keys, rel, _ in out}
        anywhere = {t: (rel, t) for t, _, rel, _ in out}

        def merged(k, seen=()):
            keys = dict(own[k])
            for b in embeds.get(k, []):
                bk = (k[0], b) if (k[0], b) in own else anywhere.get(b)
                if bk and bk not in seen:
                    keys = {**merged(bk, seen + (k,)), **keys}
            return keys
        out = [(t, merged((rel, t)), rel, r) for t, _, rel, r in out]
        out = [m for m in out if m[1]]
    return out


def ensure_code_version(conn, key):
    stack, repo = key.split("/", 1)
    repo_id, sv_id, commit = conn.execute(
        """SELECT r.id, sv.id, sv.commit FROM source_version sv JOIN repo r ON r.id = sv.repo_id
           JOIN stack s ON s.id = r.stack_id WHERE s.name = %s AND r.name = %s
           ORDER BY sv.seq DESC LIMIT 1""", (stack, repo)).fetchone()
    bp_id = conn.execute(
        """INSERT INTO build_profile (repo_id, name, defines, args, evidence)
           VALUES (%s, 'default', '{}', '[]', 'SBI models, no build options')
           ON CONFLICT (repo_id, name) DO UPDATE SET name = EXCLUDED.name RETURNING id""",
        (repo_id,)).fetchone()[0]
    return conn.execute(
        """INSERT INTO code_version (urn, source_version_id, build_profile_id) VALUES (%s, %s, %s)
           ON CONFLICT (source_version_id, build_profile_id) DO UPDATE SET urn = code_version.urn
           RETURNING id""", (f"ver:{key}@{commit[:12]}+default", sv_id, bp_id)).fetchone()[0]


def main():
    cfgs = yaml.safe_load(MODELS_FILE.read_text())
    with psycopg.connect(config.PG_DSN) as conn:
        schemas = defaultdict(list)     # normalised name -> [(structure id, urn, {prop: (field id, required)})]
        props = defaultdict(dict)
        for sid, fid, pname, req in conn.execute(
                """SELECT s.id, f.id, f.name, f.required FROM fapi_structure s
                   JOIN fapi_field f ON f.structure_id = s.id WHERE s.kind = 'sbi_schema'"""):
            props[sid][pname] = (fid, req)
        by_urn, alias = {}, {}
        spec_rel = dict(conn.execute("SELECT number, release FROM spec_doc WHERE org = '3gpp' "
                                     "ORDER BY number, version").fetchall())   # newest wins
        rel_of = lambda urn: spec_rel.get(urn.split(":", 1)[1].split("/", 1)[0], "3GPP")   # sbi:29.571/... -> Rel-20
        for sid, urn, label, notes in conn.execute(
                "SELECT id, urn, label, notes FROM fapi_structure WHERE kind = 'sbi_schema'"):
            by_urn[urn] = (sid, urn, props.get(sid, {}))
            schemas[norm(label)].append(by_urn[urn])
            alts = [u for n in notes or [] for k in ("allOf", "oneOf", "anyOf") for u in n.get(k, [])
                    if not u.endswith("/NullValue")]
            if alts:
                alias[urn] = alts[0]

        def resolve(c, depth=0):    # TaiRm (anyOf Tai, NullValue) -> Tai
            while not c[2] and c[1] in alias and alias[c[1]] in by_urn and depth < 5:
                c, depth = by_urn[alias[c[1]]], depth + 1
            return c
        conn.execute("""DELETE FROM vendor_binding WHERE method = 'json' AND state = 'proposed'""")
        conn.execute("""DELETE FROM quirk WHERE state = 'proposed'
                        AND evidence @> '[{"source": "sbi_model"}]'""")
        for key, cfg in cfgs.items():
            root = config.SOURCES_DIR / key
            if not root.exists():
                print(f"[skip] {key}: not fetched")
                continue
            cv_id = ensure_code_version(conn, key)
            stats, missing, extra, releases = defaultdict(int), [], [], defaultdict(int)
            rows = []
            for tname, keys, rel, release in models(root, cfg):
                stats["models"] += 1
                cands = [resolve(c) for c in
                         next((schemas[v] for v in name_variants(tname) if v in schemas), [])]
                if not cands:
                    stats["no_schema"] += 1
                    continue

                def overlap(c):
                    p = set(c[2])
                    return len(p & set(keys)) / max(1, len(p | set(keys)))
                best = max(cands, key=overlap)
                # A model generated from the schema's own spec may differ by release; one from
                # another spec (free5GC copies referenced schemas into every API) or without a
                # header must carry mostly that schema's keys, else it is a same-named other type.
                spec = release.split()[1] if release and release.startswith("TS ") else None
                contained = len(set(best[2]) & set(keys)) / len(keys)
                if not best[2] or not overlap(best) or (
                        not (spec and best[1].startswith(f"sbi:{spec}/")) and contained < 0.7):
                    stats["no_overlap"] += 1
                    continue
                sid, surn, sprops = best
                stats["bound_models"] += 1
                if release:
                    releases[release] += 1
                for k, (member, line) in keys.items():
                    if k in sprops:
                        rows.append((cv_id, f"{tname}.{member}", sprops[k][0], json.dumps(
                            [{"source": "sbi_model", "file": rel, "line": line, "schema": surn,
                              "json_key": k, "release": release, "confidence": 0.98}])))
                    else:
                        extra.append({"schema": surn, "json_key": k, "file": rel, "line": line})
                for p, (fid, req) in sprops.items():     # (another spec's type may differ by design)
                    if req and p not in keys and (not spec or surn.startswith(f"sbi:{spec}/")):
                        missing.append((f"{surn}/{p}", tname, rel, release))
            with conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO vendor_binding (code_version_id, code_path, fapi_field_id, method,
                           deviations, state, confidence, evidence)
                       VALUES (%s, %s, %s, 'json', '[]', 'proposed', 0.98, %s)
                       ON CONFLICT (code_version_id, code_path, fapi_field_id) DO NOTHING""", rows)
            stats["bindings"] = len(rows)
            stack, repo = key.split("/", 1)
            stack_id = conn.execute("SELECT id FROM stack WHERE name = %s", (stack,)).fetchone()[0]
            top = ", ".join(f"{r} x{n}" for r, n in sorted(releases.items(), key=lambda kv: -kv[1])[:5])
            quirks = [(f"quirk:{stack}/{repo}/sbi-missing/{f.removeprefix('sbi:')}", "field", f,
                       f"{key} model {tname} has no '{f.rsplit('/', 1)[1]}', which the {rel_of(f)} "
                       f"OpenAPI marks required (model from {rel_ or 'an unstated release'})",
                       "every required property of the schema is (de)serialised",
                       [{"source": "sbi_model", "file": rel, "model": tname, "release": rel_}])
                      for f, tname, rel, rel_ in missing]
            if extra:
                quirks.append((f"quirk:{stack}/{repo}/sbi-keys-not-in-spec", "message", None,
                               f"{key}'s SBI models carry {len(extra)} JSON keys that the 3GPP "
                               f"OpenAPI schema they bind to does not define (other release or "
                               f"vendor extension; models from: {top or 'release not stated'})",
                               "model keys match the 3GPP OpenAPI",
                               [{"source": "sbi_model", "keys": extra[:500], "count": len(extra),
                                 "model_releases": releases}]))
            for urn, scope, subject, observed, expected, ev in quirks:
                conn.execute(
                    """INSERT INTO quirk (urn, stack_id, scope, subject_urn, observed, expected,
                           state, evidence) VALUES (%s, %s, %s, %s, %s, %s, 'proposed', %s)
                       ON CONFLICT (urn) DO UPDATE SET observed = EXCLUDED.observed,
                           evidence = EXCLUDED.evidence WHERE quirk.state = 'proposed'""",
                    (urn, stack_id, scope, subject, observed, expected, json.dumps(ev)))
            stats["keys_not_in_spec"] = len(extra)
            print(f"[ok] {key}: {dict(stats)}, required missing {len(missing)}, "
                  f"releases {dict(sorted(releases.items(), key=lambda kv: -kv[1])[:3])}", flush=True)


if __name__ == "__main__":
    main()
