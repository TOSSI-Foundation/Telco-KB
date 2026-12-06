# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Index the logging call sites of every source (log_sources.yaml) into log_statement.

Scanning is lexical: comments are blanked and string literals masked so that call
patterns, parentheses and braces are found in code only; arguments are split at
top-level commas. The format argument's adjacent string literals are joined, inttypes
macros ("%" PRIu64) are read as conversions, and the format is compiled into a regex
that matches the printed text (unanchored: log prefixes vary) with one group per
argument. A format with no literal piece of >= MIN_ANCHOR characters gets no regex
(it would match anything).

Links:
  messages  FAPI message names in the format text (DL_TTI.request, UL_TTI_REQ, UCI.ind ...)
  fields    an argument that is a member chain (a->b.c) whose tail is the code path of a
            binding in the same repo (any build profile)
  quirks    quirks whose evidence cites this file within QUIRK_LINE_SLACK lines

Usage: python -m telco_kb.log_index index [--source oai/openairinterface5g]
       python -m telco_kb.log_index match "<log line>"
"""

import argparse
import fnmatch
import json
import re
import sys
from collections import defaultdict

import psycopg
import yaml
from psycopg.rows import tuple_row

from . import config

EXTRACTOR_VERSION = "log_index/1"
SOURCES_FILE = config.AI_ROOT / "log_sources.yaml"
MIN_ANCHOR = 6
QUIRK_LINE_SLACK = 2
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


# ------------------------------------------------------------------ lexical scanning

def mask(src):
    """Same-length copy of src with comments blanked and literal contents replaced by
    'x' (quotes kept), so code structure can be searched safely."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out[i:j] = [ch if ch == "\n" else " " for ch in src[i:j]]
            i = j
        elif c == "R" and src.startswith('R"', i) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'R"([^(\s]{0,16})\(', src[i:])
            if not m:
                i += 1
                continue
            end = src.find(")" + m.group(1) + '"', i + m.end())
            end = n if end < 0 else end + len(m.group(1)) + 2
            out[i + 2:end - 1] = [ch if ch == "\n" else "x" for ch in src[i + 2:end - 1]]
            i = end
        elif c == "`":                                   # Go raw string, may span lines
            j = src.find("`", i + 1)
            j = n if j < 0 else j
            out[i + 1:j] = [ch if ch == "\n" else "x" for ch in src[i + 1:j]]
            i = j + 1
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out[i + 1:min(j, n)] = "x" * (min(j, n) - i - 1)
            i = j + 1
        else:
            i += 1
    return "".join(out)


def split_args(masked, open_paren):
    """Spans of the top-level arguments of the call whose '(' is at open_paren, and the
    index of the closing ')'; None if unbalanced."""
    depth, start, spans = 0, open_paren + 1, []
    for j in range(open_paren, len(masked)):
        ch = masked[j]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                if masked[start:j].strip():
                    spans.append((start, j))
                return spans, j
        elif ch == "," and depth == 1:
            spans.append((start, j))
            start = j + 1
    return None


CONTROL = {"if", "for", "while", "switch", "catch", "return", "sizeof", "do", "else"}


def function_ranges(masked):
    """[(open brace, close brace, function name)] for function bodies (heuristic: a '{'
    preceded by a ')' closing a parameter list after a name that is not a keyword)."""
    out, stack = [], []
    for i, ch in enumerate(masked):
        if ch == "{":
            name = None
            k = i - 1
            while k >= 0 and (masked[k].isspace() or masked[k:k + 1] in "&"):
                k -= 1
            # skip trailing qualifiers: const, noexcept, override, final, -> type
            m = re.search(r"\)\s*(?:(?:const|noexcept|override|final|volatile|mutable)\s*)*"
                          r"(?:->\s*[\w:<>,\s*&]+)?\s*$", masked[max(0, k - 200):k + 1])
            if m:
                close = max(0, k - 200) + m.start()
                depth, p = 0, close
                while p >= 0:
                    if masked[p] == ")":
                        depth += 1
                    elif masked[p] == "(":
                        depth -= 1
                        if depth == 0:
                            break
                    p -= 1
                nm = re.search(r"([~\w:]+|operator\s*\S+)\s*$", masked[max(0, p - 200):p])
                if nm and nm.group(1).split("::")[-1] not in CONTROL:
                    name = nm.group(1)
            stack.append((i, name))
        elif ch == "}" and stack:
            j, name = stack.pop()
            if name:
                out.append((j, i, name))
    return out


GO_FUNC_RE = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)", re.M)


def go_function(funcs, pos):
    name = None
    for start, fname in funcs:
        if start > pos:
            break
        name = fname
    return name


def enclosing(ranges, pos):
    best = None
    for a, b, name in ranges:
        if a < pos < b and (best is None or a > best[0]):
            best = (a, name)
    return best[1] if best else None


# ------------------------------------------------------------------ formats

MACRO = "\ue000"   # stands for a macro inside a format that cannot be expanded here
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "0": "\0", "a": "\a"}
PRI_RE = re.compile(r"^(?:PRI|SCN)([diouxX])(?:8|16|32|64|MAX|PTR|LEAST\d+|FAST\d+)$")
PRINTF_RE = re.compile(r"%(?P<flags>[-+ #0']*)(?P<width>\*|\d+)?(?:\.(?P<prec>\*|\d+))?"
                       r"(?P<len>hh|h|ll|l|j|z|t|L|q)?(?P<conv>[diouxXeEfFgGaAcspn%vqtTwb])")   # v q t T w b: Go verbs
FMT_RE = re.compile(r"\{\{|\}\}|\{(?P<arg>\d*)(?::(?P<spec>[^{}]*))?\}")
FMT_TYPES = {"d": "int", "x": "hex", "X": "hex", "e": "float", "E": "float", "f": "float",
             "F": "float", "g": "float", "G": "float", "b": "bin", "B": "bin", "c": "char",
             "p": "ptr", "o": "oct"}
CONV_REGEX = {
    "int": r"[-+]?\d+", "hex": r"(?:0[xX])?[0-9a-fA-F]+", "oct": r"[0-7]+",
    "float": r"[-+]?(?:\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+|nan|-?inf)", "char": r".",
    "ptr": r"(?:0x[0-9a-fA-F]+|\(nil\))", "bin": r"(?:0b)?[01]+", "any": r".*?"}


def unescape(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append(ESCAPES.get(s[i + 1], s[i + 1]))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def format_text(arg_src):
    """Joined literal text of a format argument, inttypes macros as conversions;
    None when the argument contains no string literal."""
    parts, has_literal = [], False
    for m in re.finditer(r'"((?:\\.|[^"\\])*)"|([A-Za-z_]\w*)', arg_src):
        if m.group(1) is not None:
            parts.append(unescape(m.group(1)))
            has_literal = True
        else:
            pm = PRI_RE.match(m.group(2))
            if pm:
                parts.append(pm.group(1))   # "%" "08" PRIx64 -> "%08" + "x"
            elif not has_literal:
                continue                    # e.g. a component id before the literal
            else:
                parts.append(MACRO)         # macro we cannot expand: matches anything
    # a C string ends at an embedded NUL
    return "".join(parts).split("\0", 1)[0] if has_literal else None


def compile_format(fmt, style):
    """(regex source, anchor, [conv kinds per consumed argument])."""
    fmt = fmt.rstrip()          # printed lines are read without their trailing newline
    pieces, convs, literal = [], [], []

    def lit(t):
        literal.append(t)
        pieces.append(re.escape(t).replace(re.escape(MACRO), ".*?").replace(MACRO, ".*?"))
    pos = 0
    if style == "printf":
        for m in PRINTF_RE.finditer(fmt):
            lit(fmt[pos:m.start()])
            pos = m.end()
            c = m.group("conv")
            if c == "%":
                lit("%")
                continue
            for star in (m.group("width"), m.group("prec")):
                if star == "*":
                    convs.append("int")
            kind = ("int" if c in "diu" else "hex" if c in "xX" else "oct" if c == "o" else
                    "float" if c in "eEfFgGaA" else "char" if c == "c" else
                    "ptr" if c == "p" else "bin" if c == "b" else "any")
            if c == "n":
                continue
            convs.append(kind)
            pad = r"\s*" if m.group("width") else ""
            pieces.append(f"{pad}(?P<a{len(convs) - 1}>{CONV_REGEX[kind]})")
    else:
        auto = 0
        for m in FMT_RE.finditer(fmt):
            lit(fmt[pos:m.start()])
            pos = m.end()
            if m.group(0) in ("{{", "}}"):
                lit(m.group(0)[0])
                continue
            spec = (m.group("spec") or "").strip()
            kind = FMT_TYPES.get(spec[-1:], "any")      # '{}' / '{:>5}' print any text
            idx = int(m.group("arg")) if m.group("arg") else auto
            auto = idx + 1
            while len(convs) <= idx:
                convs.append(None)
            name = f"a{idx}"
            if convs[idx] is not None:                    # same argument printed twice
                pieces.append(f"(?P={name})")
                continue
            convs[idx] = kind
            pad = r"\s*" if re.search(r"\d", spec) else ""
            pieces.append(f"{pad}(?P<{name}>{CONV_REGEX[kind]})")
    lit(fmt[pos:])
    # a trailing lazy group would match empty: let the last 'any' run to the end of line
    src = "".join(pieces)
    # unanchored search: a leading free-text group would swallow the log prefix
    src = re.sub(r"^\(\?P<a(\d+)>\.\*\?\)", r"(?P<a\1>\\S+)", src)
    src = re.sub(r"\.\*\?\)$", ".*)", src)
    pieces_text = [t.strip() for t in literal]
    anchor = max(pieces_text, key=len) if pieces_text else ""
    anchor = anchor if len(anchor) >= MIN_ANCHOR else None
    return (src.replace("\\\n", r"\s*").replace("\n", r"\s*") if anchor else None,
            anchor, convs)


# ------------------------------------------------------------------ extraction

def call_patterns(cfg):
    pats = []
    for name, spec in (cfg.get("calls") or {}).items():
        pats.append((re.compile(rf"(?<![\w.>])({re.escape(name)})\s*\("), name, spec))
    m = cfg.get("methods")
    if m:
        names = "|".join(map(re.escape, m["names"]))
        pats.append((re.compile(rf"\b({m['object']})\s*(?:\.|->)\s*({names})\s*\("), None, m))
    return pats


def scan_file(path, rel, cfg, pats):
    try:
        src = path.read_text(errors="replace")
    except OSError:
        return []
    masked = mask(src)
    if not any(p.search(masked) for p, _, _ in pats):
        return []
    ranges = function_ranges(masked)
    # Go: functions start at column 0 with `func`, receiver and return types around the name
    go_funcs = [(f.start(), f.group(1)) for f in GO_FUNC_RE.finditer(masked)] \
        if path.suffix == ".go" else None
    line_starts = [0] + [i + 1 for i, ch in enumerate(src) if ch == "\n"]

    def line_of(pos):
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1
    out = []
    for pat, name, spec in pats:
        for m in pat.finditer(masked):
            if name is None:                     # method call: obj.level(...)
                api = f"{m.group(1)}.{m.group(2)}"
                level = spec["names"][m.group(2)]
                for word, lv in (spec.get("object_levels") or {}).items():   # log.Warn().Msgf(
                    if word in m.group(1):
                        level = lv
            else:
                api, level = name, spec.get("level")
            if re.match(r"\s*#\s*define\b", masked[masked.rfind("\n", 0, m.start()) + 1:m.start()]):
                continue                         # the macro's own definition
            res = split_args(masked, m.end() - 1)
            if res is None:
                continue
            spans, _ = res
            args = [src[a:b].strip() for a, b in spans]
            fi = spec.get("fmt", 0)
            if fi >= len(args):
                continue
            fmt = format_text(args[fi])
            if fmt is None:                      # format not a literal (variable, wrapper)
                continue
            if "level_arg" in spec and spec["level_arg"] < len(args):
                level = spec["level_map"].get(args[spec["level_arg"]].strip(), level or "info")
            comp = args[spec["component"]] if "component" in spec and spec["component"] < len(args) else None
            out.append({"file": rel, "line": line_of(m.start()), "api": api,
                        "level": level or "info", "component": comp, "format": fmt,
                        "args": args[fi + 1:],
                        "function": go_function(go_funcs, m.start()) if go_funcs is not None
                        else enclosing(ranges, m.start())})
    return out


def files_of(root, cfg):
    inc, exc = cfg.get("include", ["**/*"]), cfg.get("exclude", [])
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix not in (".c", ".h", ".cc", ".cpp", ".hpp", ".hh", ".tpp", ".go"):
            continue
        rel = str(p.relative_to(root))
        if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.replace("**/", "")) for g in inc) \
                and not any(fnmatch.fnmatch(rel, g) for g in exc):
            yield p, rel


# ------------------------------------------------------------------ links

def message_patterns(conn):
    pats = []
    for urn, name in conn.execute("SELECT urn, name FROM fapi_message"):
        base, _, kind = name.partition(".")
        if not kind or not base:
            continue
        k = {"request": r"req(?:uest)?", "indication": r"ind(?:ication)?",
             "response": r"(?:resp(?:onse)?|rsp)"}.get(kind.lower(), re.escape(kind))
        pats.append((re.compile(rf"(?<![A-Za-z0-9]){re.escape(base)}[._ ]?{k}(?![A-Za-z])", re.I), urn))
    return pats


CHAIN_RE = re.compile(r"[A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])+")


def chain_tail(expr):
    """'pdu->pdsch.cws[i].mcs' -> 'pdsch.cws[].mcs' (the root variable dropped)."""
    m = CHAIN_RE.search(expr)
    if not m:
        return None
    s = re.sub(r"\[[^\]]*\]", "[]", re.sub(r"\s+", "", m.group(0))).replace("->", ".")
    parts = s.split(".")
    return ".".join(parts[1:]) if len(parts) > 2 else None   # at least two members


def field_index(conn, repo_name):
    """code path tail -> {field urn} for the bindings of a repo (all profiles)."""
    idx = defaultdict(set)
    for path, urn in conn.execute(
            """SELECT DISTINCT b.code_path, f.urn FROM vendor_binding b
               JOIN fapi_field f ON f.id = b.fapi_field_id
               JOIN code_version cv ON cv.id = b.code_version_id
               JOIN source_version sv ON sv.id = cv.source_version_id
               JOIN repo r ON r.id = sv.repo_id
               WHERE r.name = %s AND b.state <> 'rejected'""", (repo_name,)):
        member = path.split(".", 1)[1] if "." in path else path
        segs = member.replace("[]", "").split(".")
        for k in range(2, len(segs) + 1):       # every tail of >= 2 members
            idx[".".join(segs[-k:])].add(urn)
    return idx


def quirk_sites(conn, stack):
    """[(file, line, quirk urn)] cited by the quirks of a stack."""
    out = []
    for urn, ev in conn.execute(
            "SELECT q.urn, q.evidence::text FROM quirk q JOIN stack s ON s.id = q.stack_id "
            "WHERE s.name = %s AND q.state <> 'rejected'", (stack,)):
        for f, n in re.findall(r"([\w./+-]+\.(?:c|h|cc|cpp|hpp|hh)):(\d+)", ev):
            out.append((f, int(n), urn))
        for f, n in re.findall(r'"file":\s*"([^"]+)",\s*"line":\s*(\d+)', ev):
            out.append((f, int(n), urn))
    return out


# ------------------------------------------------------------------ index

def latest_source_version(conn, key):
    stack, repo = key.split("/", 1)
    return conn.execute(
        """SELECT sv.id FROM source_version sv JOIN repo r ON r.id = sv.repo_id
           JOIN stack s ON s.id = r.stack_id WHERE s.name = %s AND r.name = %s
           ORDER BY sv.seq DESC LIMIT 1""", (stack, repo)).fetchone()[0]


def index(only=None):
    from . import layouts      # libclang: not needed (nor installed) where logs are only matched
    cfgs = yaml.safe_load(SOURCES_FILE.read_text())
    with psycopg.connect(config.PG_DSN) as conn:
        run_id = conn.execute(
            "INSERT INTO pipeline_run (pipeline, extractor_version, params) VALUES "
            "('log_index', %s, %s) RETURNING id",
            (EXTRACTOR_VERSION, json.dumps({"sources": only or "all"}))).fetchone()[0]
        msg_pats = message_patterns(conn)
        manifest = json.loads((config.SOURCES_DIR / "manifest.json").read_text())
        expanded = []    # a key with a wildcard (free5gc/*) names every fetched repo it matches
        for pattern, cfg in cfgs.items():
            keys = sorted(k for k in manifest if fnmatch.fnmatch(k, pattern)) if "*" in pattern else [pattern]
            expanded += [(k, cfg) for k in keys]
        for key, cfg in expanded:
            if only and not any(fnmatch.fnmatch(key, o) for o in only):
                continue
            stack, repo = key.split("/", 1)
            root = layouts.source_root(key)
            sv_id = latest_source_version(conn, key)
            pats = call_patterns(cfg)
            stmts = []
            for path, rel in files_of(root, cfg):
                stmts += scan_file(path, rel, cfg, pats)
            fields = field_index(conn, repo)
            sites = quirk_sites(conn, stack)
            stats = defaultdict(int)
            rows, seen_urn = [], defaultdict(int)
            for s in stmts:
                regex, anchor, convs = compile_format(s["format"], cfg["style"])
                if regex:
                    try:
                        re.compile(regex)
                    except re.error:
                        regex, anchor = None, None
                        stats["regex_error"] += 1
                refs = [{"urn": u, "via": "message name in text"}
                        for p, u in msg_pats if p.search(s["format"])]
                args = []
                for i, e in enumerate(s["args"]):
                    tail = chain_tail(e)
                    arg = {"expr": e[:200], "conv": convs[i] if i < len(convs) else None}
                    hits = sorted(fields.get(tail, ())) if tail else []
                    if 0 < len(hits) <= 3:
                        arg["fields"] = hits
                        refs += [{"urn": h, "via": f"argument {e[:80]}"} for h in hits]
                    args.append(arg)
                near = [(abs(n - s["line"]), u) for f, n, u in sites
                        if (s["file"].endswith(f) or f.endswith(s["file"]))
                        and abs(n - s["line"]) <= QUIRK_LINE_SLACK]
                closest = min((d for d, _ in near), default=None)
                quirks = sorted({u for d, u in near if d == closest})   # adjacent cases differ
                base = f"log:{key}/{s['file']}:{s['line']}"
                seen_urn[base] += 1
                urn = base if seen_urn[base] == 1 else f"{base}#{seen_urn[base]}"
                rows.append((urn, sv_id, s["file"], s["line"], s["function"], s["api"], s["level"],
                             s["component"], cfg["style"], s["format"], regex, anchor,
                             json.dumps(args), json.dumps(refs), json.dumps(quirks), run_id))
                stats["statements"] += 1
                stats["matchable"] += bool(regex)
                stats["with_fapi_refs"] += bool(refs)
                stats["with_quirks"] += bool(quirks)
            with conn.transaction():
                conn.execute("DELETE FROM log_statement WHERE source_version_id = %s", (sv_id,))
                with conn.cursor() as cur:
                    cur.executemany(
                        """INSERT INTO log_statement (urn, source_version_id, file_path, line, function,
                               api, level, component, style, format, regex, anchor, args, fapi_refs,
                               quirk_urns, pipeline_run_id)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                           ON CONFLICT (urn) DO NOTHING""", rows)
            print(f"[ok] {key}: {dict(stats)}", flush=True)
        conn.execute("UPDATE pipeline_run SET status = 'ok', finished_at = now() WHERE id = %s",
                     (run_id,))


# ------------------------------------------------------------------ matching

_cache = {}


def _statements(conn):
    if "rows" not in _cache:
        rows = conn.cursor(row_factory=tuple_row).execute(
            """SELECT ls.id, ls.urn, ls.anchor, ls.regex, ls.format, ls.level, ls.api, ls.args,
                      ls.fapi_refs, ls.quirk_urns, ls.file_path, ls.line, ls.function
               FROM log_statement ls WHERE ls.regex IS NOT NULL""").fetchall()
        _cache["rows"] = [(r, re.compile(r[3])) for r in rows]
    return _cache["rows"]


def match(conn, line, limit=5):
    """Statements whose format matches a printed log line, most specific first."""
    text = ANSI_RE.sub("", line).rstrip("\n")
    out = []
    for r, rx in _statements(conn):
        if r[2] not in text:
            continue
        m = rx.search(text)
        if not m:
            continue
        args = r[7] or []
        caps = {}
        for k, v in m.groupdict().items():
            i = int(k[1:])
            caps[args[i]["expr"] if i < len(args) else k] = v
        literal = len(re.sub(r"\{[^{}]*\}|%[-+ #0]*\d*(?:\.\d+)?[a-zA-Z]+", "", r[4]))
        out.append({"statement": r[1], "file": r[10], "line": r[11], "function": r[12],
                    "api": r[6], "level": r[5], "format": r[4], "captures": caps,
                    "fapi_refs": r[8], "quirks": r[9], "_specificity": literal})
    out.sort(key=lambda x: -x["_specificity"])
    for x in out:
        x.pop("_specificity")
    return out[:limit]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["index", "match"])
    ap.add_argument("line", nargs="?")
    ap.add_argument("--source", action="append")
    a = ap.parse_args()
    if a.mode == "index":
        index(a.source)
    else:
        with psycopg.connect(config.PG_DSN) as conn:
            print(json.dumps(match(conn, a.line), indent=2))


if __name__ == "__main__":
    sys.exit(main())
