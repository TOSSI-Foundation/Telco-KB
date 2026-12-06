# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Extract FAPI struct, union and enum layouts with libclang.

For every source and build profile in fapi_roots.yaml, the root headers are
parsed as the compiler would see them. Each record and enum defined inside the
source repo is stored with its exact layout (size, alignment, packing, field
offsets in bits, array dimensions, bitfield widths); object-like macros with a
literal value are stored too.

A fact whose layout is unchanged since the previous snapshot of the same repo
and profile has its validity interval extended instead of being copied.

Usage: python -m telco_kb.layouts [--source KEY] [--profile NAME] [--force]
"""

import argparse
import fnmatch
import glob
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

import clang.cindex as ci
import psycopg
import yaml

from . import config

EXTRACTOR_VERSION = "layouts/1"
ROOTS_FILE = config.AI_ROOT / "fapi_roots.yaml"
TOOLCHAIN_DIR = config.DATA_ROOT / "toolchain"
RESOURCE_DIR = TOOLCHAIN_DIR / "clang-resource-18"

RECORD_KINDS = {ci.CursorKind.STRUCT_DECL: "struct", ci.CursorKind.UNION_DECL: "union",
                ci.CursorKind.CLASS_DECL: "struct"}
SCOPE_KINDS = {ci.CursorKind.NAMESPACE, ci.CursorKind.STRUCT_DECL, ci.CursorKind.CLASS_DECL,
               ci.CursorKind.UNION_DECL}
LITERAL_PUNCT = set("()-+~|&<>*/")


class ParseError(Exception):
    pass


@dataclass
class TypeFact:
    name: str
    kind: str
    file_path: str
    line: int
    size_bytes: int | None
    align_bytes: int | None
    is_packed: bool
    fields: list = field(default_factory=list)
    enum_values: list = field(default_factory=list)
    c_ref: str = ""  # how C/C++ source names this type (not part of the layout)

    def layout_sha256(self):
        body = {"kind": self.kind, "size": self.size_bytes, "align": self.align_bytes,
                "packed": self.is_packed, "fields": self.fields, "enum": self.enum_values}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


@dataclass
class MacroFact:
    name: str
    value_text: str
    file_path: str
    line: int


def source_root(key: str) -> Path:
    return config.SOURCES_DIR / key


def system_includes(cfg: dict) -> list:
    """External headers a source needs that are not in its repo (fetched by
    scripts/setup_toolchain.sh), as paths under kb_data/toolchain."""
    out = []
    for d in cfg.get("system_include", []):
        p = TOOLCHAIN_DIR / d
        if not p.is_dir():
            raise ParseError(f"missing {p}; run scripts/setup_toolchain.sh")
        out.append(p)
    return out


def clang_args(cfg: dict, root: Path, defines: dict) -> list:
    lang = "c++" if cfg["language"] == "c++" else "c"
    args = ["-x", lang, f"-std={cfg['std']}", "-resource-dir", str(RESOURCE_DIR)]
    args += [f"-I{root / inc}" for inc in cfg.get("include", [])]
    args += [f"-isystem{d}" for d in system_includes(cfg)]
    args += [f"-D{k}={v}" if v != "" else f"-D{k}" for k, v in defines.items()]
    return args


def parse(cfg: dict, root: Path, args: list):
    headers = sorted({p for pattern in cfg["roots"]
                      for p in glob.glob(str(root / pattern), recursive=True)})
    if not headers:
        raise ParseError(f"no headers match {cfg['roots']} under {root}")
    main = "telco_kb_roots.cc" if cfg["language"] == "c++" else "telco_kb_roots.c"
    content = "".join(f'#include "{h}"\n' for h in headers)
    opts = (ci.TranslationUnit.PARSE_DETAILED_PROCESSING_RECORD
            | ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    tu = ci.Index.create().parse(main, args=args, unsaved_files=[(main, content)], options=opts)
    errors = [f"{d.location.file}:{d.location.line}: {d.spelling}"
              for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
    if errors:
        raise ParseError("\n".join(errors[:20]))
    return tu, headers


def in_repo(cursor, root: Path, exclude=()):
    f = cursor.location.file
    if f is None:
        return None
    try:
        rel = Path(f.name).resolve().relative_to(root)
    except ValueError:
        return None
    if any(fnmatch.fnmatch(str(rel), pattern) for pattern in exclude):
        return None
    return str(rel)


def qualified_name(cursor) -> str:
    parts, c = [cursor.spelling], cursor.semantic_parent
    while c is not None and c.kind in SCOPE_KINDS:
        parts.append(c.spelling or "(anonymous)")
        c = c.semantic_parent
    return "::".join(reversed(parts))


def is_anonymous(cursor) -> bool:
    return cursor.is_anonymous() or "(unnamed" in cursor.spelling or "(anonymous" in cursor.spelling


def array_dims(t):
    dims = []
    while t.kind in (ci.TypeKind.CONSTANTARRAY, ci.TypeKind.INCOMPLETEARRAY):
        dims.append(t.get_array_size() if t.kind == ci.TypeKind.CONSTANTARRAY else 0)
        t = t.element_type
    return dims or None


def record_fact(cursor, name: str, rel: str, out: dict, c_ref: str = ""):
    t = cursor.type
    size, align = t.get_size(), t.get_align()
    if size < 0:  # incomplete or dependent (templates)
        return
    fact = TypeFact(name=name, kind=RECORD_KINDS[cursor.kind], file_path=rel,
                    line=cursor.location.line, size_bytes=size, align_bytes=align,
                    is_packed=any(c.kind == ci.CursorKind.PACKED_ATTR for c in cursor.get_children()),
                    c_ref=c_ref)
    for ord_, f in enumerate(c for c in cursor.get_children() if c.kind == ci.CursorKind.FIELD_DECL):
        fsize = f.type.get_size()
        fact.fields.append({
            "ord": ord_, "name": f.spelling or "(anonymous)",
            "type": f.type.spelling, "canonical": f.type.get_canonical().spelling,
            "offset_bits": f.get_field_offsetof(),
            "size_bits": fsize * 8 if fsize >= 0 else None,
            "array_dims": array_dims(f.type.get_canonical()),
            "bitfield_width": f.get_bitfield_width() if f.is_bitfield() else None,
            "access": f.access_specifier.name.lower(),
            "line": f.location.line,
        })
        decl = f.type.get_canonical().get_declaration()
        if decl.kind in RECORD_KINDS and is_anonymous(decl) and decl.is_definition():
            record_fact(decl, f"{name}.{f.spelling or '(anonymous)'}", rel, out)
    out[name] = fact


def enum_fact(cursor, name: str, rel: str, out: dict):
    fact = TypeFact(name=name, kind="enum", file_path=rel, line=cursor.location.line,
                    size_bytes=cursor.type.get_size(), align_bytes=cursor.type.get_align(),
                    is_packed=False)
    fact.enum_values = [{"name": c.spelling, "value": c.enum_value, "line": c.location.line}
                        for c in cursor.get_children()
                        if c.kind == ci.CursorKind.ENUM_CONSTANT_DECL]
    out[name] = fact


def macro_fact(cursor, rel: str):
    toks = list(cursor.get_tokens())
    # Function-like: "(" directly follows the macro name, with no space.
    if len(toks) > 1 and toks[1].spelling == "(" and \
            toks[1].extent.start.offset == toks[0].extent.end.offset:
        return None
    toks = toks[1:]
    if not toks or not any(t.kind == ci.TokenKind.LITERAL for t in toks):
        return None
    if not all(t.kind == ci.TokenKind.LITERAL
               or (t.kind == ci.TokenKind.PUNCTUATION and set(t.spelling) <= LITERAL_PUNCT)
               for t in toks):
        return None
    return MacroFact(cursor.spelling, " ".join(t.spelling for t in toks), rel,
                     cursor.location.line)


def collect(tu, root: Path, exclude=()):
    """Records, enums and literal macros defined in the repo (minus `exclude` globs).

    C++ types are named by their full type spelling (namespaces and template
    arguments included); C types by their tag or typedef name.
    """
    cpp = tu.cursor.spelling.endswith(".cc")
    types, macros = {}, {}
    stack = list(tu.cursor.get_children())
    while stack:
        c = stack.pop()
        rel = in_repo(c, root, exclude)
        if rel is None:
            continue
        if c.kind == ci.CursorKind.MACRO_DEFINITION:
            m = macro_fact(c, rel)
            if m:
                macros[m.name] = m
            continue
        if c.kind in (ci.CursorKind.NAMESPACE, ci.CursorKind.LINKAGE_SPEC):
            stack.extend(c.get_children())
            continue
        if c.kind in RECORD_KINDS and c.is_definition():
            if not is_anonymous(c):
                name = c.type.spelling if cpp else qualified_name(c)
                record_fact(c, name, rel, types, c.type.spelling)
            stack.extend(ch for ch in c.get_children() if ch.kind in RECORD_KINDS
                         or ch.kind == ci.CursorKind.ENUM_DECL)
        elif c.kind == ci.CursorKind.ENUM_DECL and c.is_definition() and not is_anonymous(c):
            enum_fact(c, c.type.spelling if cpp else qualified_name(c), rel, types)
        elif c.kind == ci.CursorKind.TYPEDEF_DECL:
            decl = c.underlying_typedef_type.get_canonical().get_declaration()
            if decl.is_definition() and is_anonymous(decl) and in_repo(decl, root, exclude):
                name = c.type.spelling if cpp else qualified_name(c)
                if decl.kind in RECORD_KINDS:
                    record_fact(decl, name, rel, types, name)
                elif decl.kind == ci.CursorKind.ENUM_DECL:
                    enum_fact(decl, name, rel, types)
    return types, macros


# ------------------------------------------------------------------ storage

def ensure_version(conn, key: str, profile: str, pcfg: dict, args: list):
    stack, repo = key.split("/", 1)
    row = conn.execute(
        """SELECT r.id, sv.id, sv.commit, sv.seq FROM repo r JOIN stack s ON s.id = r.stack_id
           JOIN source_version sv ON sv.repo_id = r.id
           WHERE s.name = %s AND r.name = %s ORDER BY sv.seq DESC LIMIT 1""",
        (stack, repo)).fetchone()
    if row is None:
        raise SystemExit(f"{key} is not registered; run python -m telco_kb.register first")
    repo_id, sv_id, commit, seq = row
    bp_id = conn.execute(
        """INSERT INTO build_profile (repo_id, name, defines, args, evidence)
           VALUES (%s, %s, %s, %s, %s)
           ON CONFLICT (repo_id, name) DO UPDATE SET defines = EXCLUDED.defines,
               args = EXCLUDED.args, evidence = EXCLUDED.evidence RETURNING id""",
        (repo_id, profile, json.dumps(pcfg["defines"]), json.dumps(args),
         pcfg.get("evidence"))).fetchone()[0]
    urn = f"ver:{stack}/{repo}@{commit[:12]}+{profile}"
    cv_id = conn.execute(
        """INSERT INTO code_version (urn, source_version_id, build_profile_id) VALUES (%s, %s, %s)
           ON CONFLICT (urn) DO UPDATE SET urn = EXCLUDED.urn RETURNING id""",
        (urn, sv_id, bp_id)).fetchone()[0]
    prev = conn.execute(
        """SELECT cv.id FROM code_version cv JOIN source_version sv ON sv.id = cv.source_version_id
           WHERE sv.repo_id = %s AND cv.build_profile_id = %s AND sv.seq < %s
           ORDER BY sv.seq DESC LIMIT 1""", (repo_id, bp_id, seq)).fetchone()
    return repo_id, bp_id, cv_id, (prev[0] if prev else None), urn


def store(conn, key, repo_id, bp_id, cv_id, prev_cv, run_id, types, macros):
    stack, repo = key.split("/", 1)
    new = extended = 0
    for name, t in types.items():
        urn, sha = f"code:{stack}/{repo}/{name}", t.layout_sha256()
        row = conn.execute(
            "SELECT id, valid_to FROM code_type WHERE urn = %s AND build_profile_id = %s "
            "AND layout_sha256 = %s ORDER BY valid_to DESC LIMIT 1", (urn, bp_id, sha)).fetchone()
        if row and row[1] == cv_id:
            continue
        if row and prev_cv is not None and row[1] == prev_cv:
            conn.execute("UPDATE code_type SET valid_to = %s WHERE id = %s", (cv_id, row[0]))
            extended += 1
            continue
        tid = conn.execute(
            """INSERT INTO code_type (urn, repo_id, kind, name, file_path, line, size_bytes,
                   align_bytes, is_packed, layout_sha256, build_profile_id, valid_from, valid_to,
                   pipeline_run_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (urn, repo_id, t.kind, name, t.file_path, t.line, t.size_bytes, t.align_bytes,
             t.is_packed, sha, bp_id, cv_id, cv_id, run_id)).fetchone()[0]
        for f in t.fields:
            conn.execute(
                """INSERT INTO code_field (type_id, ord, name, type_spelling, canonical_type,
                       offset_bits, size_bits, array_dims, bitfield_width, line)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (tid, f["ord"], f["name"], f["type"], f["canonical"], f["offset_bits"],
                 f["size_bits"], f["array_dims"], f["bitfield_width"], f["line"]))
        for e in t.enum_values:
            conn.execute("INSERT INTO code_enum_value (type_id, name, value, line) "
                         "VALUES (%s, %s, %s, %s)", (tid, e["name"], e["value"], e["line"]))
        new += 1
    for name, m in macros.items():
        urn = f"code:{stack}/{repo}/macro/{name}"
        row = conn.execute(
            "SELECT id, valid_to FROM code_macro WHERE urn = %s AND build_profile_id = %s "
            "AND value_text = %s", (urn, bp_id, m.value_text)).fetchone()
        if row and row[1] == cv_id:
            continue
        if row and prev_cv is not None and row[1] == prev_cv:
            conn.execute("UPDATE code_macro SET valid_to = %s WHERE id = %s", (cv_id, row[0]))
            continue
        conn.execute(
            """INSERT INTO code_macro (urn, repo_id, name, value_text, file_path, line,
                   build_profile_id, valid_from, valid_to, pipeline_run_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (urn, repo_id, name, m.value_text, m.file_path, m.line, bp_id, cv_id, cv_id, run_id))
    return new, extended


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", action="append", help="limit to these source keys")
    ap.add_argument("--profile", action="append", help="limit to these profile names")
    args_ = ap.parse_args()
    if not (RESOURCE_DIR / "include" / "stddef.h").exists():
        sys.exit("clang resource headers missing; run scripts/setup_toolchain.sh")

    roots = yaml.safe_load(ROOTS_FILE.read_text())
    failed = False
    with psycopg.connect(config.PG_DSN) as conn:
        for key, cfg in roots.items():
            if args_.source and key not in args_.source:
                continue
            root = source_root(key)
            for profile, pcfg in cfg["profiles"].items():
                if args_.profile and profile not in args_.profile:
                    continue
                cargs = clang_args(cfg, root, pcfg["defines"])
                try:
                    tu, headers = parse(cfg, root, cargs)
                except ParseError as e:
                    failed = True
                    print(f"[error] {key} +{profile}: parse failed\n{e}", file=sys.stderr)
                    continue
                types, macros = collect(tu, root, cfg.get("exclude", ()))
                with conn.transaction():
                    repo_id, bp_id, cv_id, prev_cv, vurn = ensure_version(
                        conn, key, profile, pcfg, cargs)
                    run_id = conn.execute(
                        "INSERT INTO pipeline_run (pipeline, extractor_version, params) "
                        "VALUES ('layouts', %s, %s) RETURNING id",
                        (EXTRACTOR_VERSION, json.dumps({"source": key, "profile": profile,
                                                        "headers": len(headers)}))).fetchone()[0]
                    new, extended = store(conn, key, repo_id, bp_id, cv_id, prev_cv, run_id,
                                          types, macros)
                    conn.execute("UPDATE pipeline_run SET status = 'ok', finished_at = now() "
                                 "WHERE id = %s", (run_id,))
                print(f"[ok] {vurn}: {len(headers)} headers, {len(types)} types "
                      f"({new} new, {extended} unchanged), {len(macros)} macros")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
