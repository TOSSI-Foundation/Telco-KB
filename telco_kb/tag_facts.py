# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""TLV tag facts: which struct member each P5 TLV tag is packed from or decoded into.

Two code shapes state a tag -> member association:
  pairing   a call or an initializer list holding a tag constant and a member address,
            e.g. pack_nr_tlv(NFAPI_NR_CONFIG_DL_BANDWIDTH_TAG, &(msg->carrier_config.dl_bandwidth), ..)
            or {NFAPI_NR_CONFIG_DL_BANDWIDTH_TAG, &(msg->carrier_config.dl_bandwidth), &unpack_fn}
  case      `case TAG:` in a switch, with the members assigned until the next case/break
The tag value comes from the constant itself (macro token -> code_macro value, or
enum constant value), never from its name.
"""

import re
from dataclasses import dataclass

import clang.cindex as ci

from . import layouts
from .wire_seq import strip, pointer_roots


def operator(c):
    """Spelling of a binary operator: the first token after the left operand."""
    kids = list(c.get_children())
    if not kids:
        return None
    end = kids[0].extent.end.offset
    for t in c.get_tokens():
        if t.extent.start.offset >= end:
            return t.spelling
    return None


@dataclass
class TagFact:
    tag: int
    constant: str
    root_type: str
    path: str
    shape: str        # pairing | case | ignored (case never reads the TLV value) |
                      # case_label (the tag has a case in a decoder switch)
    file: str
    line: int
    function: str = ""   # enclosing function: tells packing (sending) from parsing


def tag_value(c, macros):
    """(value, name) when expression c is a tag constant: enum constant or macro literal."""
    c = strip(c)
    if c.kind == ci.CursorKind.DECL_REF_EXPR and c.referenced is not None and \
            c.referenced.kind == ci.CursorKind.ENUM_CONSTANT_DECL:
        return c.referenced.enum_value, c.spelling
    if c.kind == ci.CursorKind.INTEGER_LITERAL:
        name = source_identifier(c)
        if name in macros:
            return macros[name], name
    return None


_lines = {}


def source_identifier(c):
    """Identifier written at the cursor's location: for a literal produced by a macro
    expansion this is the macro name (libclang gives no tokens for such literals)."""
    loc = c.location
    if loc.file is None:
        return None
    lines = _lines.get(loc.file.name)
    if lines is None:
        lines = _lines[loc.file.name] = open(loc.file.name, errors="replace").read().splitlines()
    text = lines[loc.line - 1] if 0 < loc.line <= len(lines) else ""
    m = re.match(r"[A-Za-z_]\w*", text[loc.column - 1:])
    return m.group(0) if m else None


def record_type(t):
    """Declaration spelling of a struct/class type (through references), or None."""
    t = t.get_canonical()
    if t.kind in (ci.TypeKind.LVALUEREFERENCE, ci.TypeKind.RVALUEREFERENCE):
        t = t.get_pointee()
    d = t.get_declaration()
    if d.kind in (ci.CursorKind.STRUCT_DECL, ci.CursorKind.CLASS_DECL):
        return d.type.spelling
    return None


def resolve(c, roots, aliases):
    """(root type, member path) of an lvalue, or None. Roots are the function's struct
    pointers/references/locals, data members of the enclosing class reached through an
    implicit `this` (phy_config.x in a method), and local references that alias a member
    path (auto& r = out.a[i]; r.b -> out.a[].b)."""
    c = strip(c)
    if c.kind == ci.CursorKind.MEMBER_REF_EXPR:
        kids = [k for k in c.get_children() if k.kind != ci.CursorKind.TYPE_REF]
        if not kids or strip(kids[0]).kind == ci.CursorKind.CXX_THIS_EXPR:
            ref = c.referenced
            if ref is not None and ref.kind == ci.CursorKind.FIELD_DECL:
                rt = record_type(ref.type)
                if rt:
                    return rt, ""
            return None
        base = resolve(kids[0], roots, aliases)
        if base is None:
            return None
        return base[0], (f"{base[1]}.{c.spelling}" if base[1] else c.spelling)
    if c.kind == ci.CursorKind.ARRAY_SUBSCRIPT_EXPR:
        base = resolve(list(c.get_children())[0], roots, aliases)
        return (base[0], base[1] + "[]") if base else None
    if c.kind == ci.CursorKind.DECL_REF_EXPR:
        if c.spelling in aliases:
            return aliases[c.spelling]
        if c.spelling in roots:
            return roots[c.spelling], ""
    return None


def member_paths(c, roots, aliases=None):
    """Member paths written or addressed in expression c: [(root type, path)]."""
    aliases = aliases or {}
    out = []

    def walk(x):
        # an array index (slotsperframe[msg->scs_common.value]) selects, it is not carried
        yield x
        kids = list(x.get_children())
        if x.kind == ci.CursorKind.ARRAY_SUBSCRIPT_EXPR:
            kids = kids[:1]
        for k in kids:
            yield from walk(k)
    for x in walk(c):
        if x.kind in (ci.CursorKind.MEMBER_REF_EXPR, ci.CursorKind.DECL_REF_EXPR):
            mp = resolve(x, roots, aliases)
            if mp and mp[1]:
                out.append(mp)
    # keep the longest paths (a.b.c, not a.b)
    paths = sorted(set(out), key=lambda m: -len(m[1]))
    keep = []
    for m in paths:
        if not any(k[0] == m[0] and k[1].startswith(m[1] + ".") for k in keep):
            keep.append(m)
    return keep


def reference_aliases(fn, roots):
    """Local references bound to a member path: name -> (root type, path)."""
    aliases = {}
    for v in fn.walk_preorder():
        if v.kind == ci.CursorKind.VAR_DECL and v.type.get_canonical().kind == ci.TypeKind.LVALUEREFERENCE:
            init = [k for k in v.get_children() if k.kind != ci.CursorKind.TYPE_REF]
            mp = resolve(init[-1], roots, aliases) if init else None
            if mp and mp[1]:
                aliases[v.spelling] = mp
    return aliases


KEEP_GOING = 0x200     # CXTranslationUnit_KeepGoing: fatal errors become ordinary errors
NOT_FOUND = re.compile(r"'(.+)' file not found")
ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "|=", "&=", "^=", "<<=", ">>="}
COPY_CALLS = {"memcpy": (0, 1), "memmove": (0, 1)}     # name -> (destination, source) argument


def reads_any(c, names):
    return any(x.kind == ci.CursorKind.DECL_REF_EXPR and x.spelling in names for x in c.walk_preorder())


HEADER_MEMBERS = {"tag", "length"}


def reads_value(node, names):
    """True when node uses one of the variables other than for its tag/length."""
    refs = sum(1 for x in node.walk_preorder()
               if x.kind == ci.CursorKind.DECL_REF_EXPR and x.spelling in names)
    header = 0
    for x in node.walk_preorder():
        if x.kind == ci.CursorKind.MEMBER_REF_EXPR and x.spelling in HEADER_MEMBERS:
            kids = list(x.get_children())
            if kids and strip(kids[0]).kind == ci.CursorKind.DECL_REF_EXPR and \
                    strip(kids[0]).spelling in names:
                header += 1
    return refs > header


def assigns(node):
    return any(x.kind in (ci.CursorKind.BINARY_OPERATOR, ci.CursorKind.COMPOUND_ASSIGNMENT_OPERATOR)
               and operator(x) in ASSIGN_OPS for x in node.walk_preorder())


def derived_vars(node, from_vars):
    """from_vars plus the locals under node initialised or assigned from them
    (uint16_t* tmp = hdr->As<uint16_t*>(); ... = tmp[0])."""
    names = set(from_vars)
    while True:
        before = len(names)
        for x in node.walk_preorder():
            if x.kind == ci.CursorKind.VAR_DECL and x.spelling not in names:
                init = [k for k in x.get_children() if k.kind != ci.CursorKind.TYPE_REF]
                if init and reads_any(init[-1], names):
                    names.add(x.spelling)
            elif x.kind == ci.CursorKind.BINARY_OPERATOR and operator(x) == "=":
                kids = list(x.get_children())
                lhs = strip(kids[0]) if len(kids) == 2 else None
                if lhs is not None and lhs.kind == ci.CursorKind.DECL_REF_EXPR and \
                        lhs.spelling not in names and reads_any(kids[1], names):
                    names.add(lhs.spelling)
        if len(names) == before:
            return names


def writes(node, from_vars):
    """(destination expression, line) of each assignment or memcpy under node. With
    from_vars, only writes whose value is read from one of those variables (or from a
    local derived from them) count."""
    out = []
    if from_vars is not None:
        from_vars = derived_vars(node, from_vars)
    for x in node.walk_preorder():
        if x.kind == ci.CursorKind.BINARY_OPERATOR or x.kind == ci.CursorKind.COMPOUND_ASSIGNMENT_OPERATOR:
            kids = list(x.get_children())
            if len(kids) == 2 and operator(x) in ASSIGN_OPS and \
                    (from_vars is None or reads_any(kids[1], from_vars)):
                out.append((kids[0], x.location.line))
        elif x.kind == ci.CursorKind.CALL_EXPR and x.spelling == "operator=":
            # class-typed assignment (a = __half2(re, im)) is an operator call: lhs, rhs
            args = [k for k in x.get_children() if not (k.kind == ci.CursorKind.UNEXPOSED_EXPR and
                    strip(k).kind == ci.CursorKind.DECL_REF_EXPR and strip(k).spelling == "operator=")]
            if len(args) >= 2 and (from_vars is None or reads_any(args[-1], from_vars)):
                out.append((args[0], x.location.line))
        elif x.kind == ci.CursorKind.CALL_EXPR and x.spelling in COPY_CALLS:
            args = list(x.get_arguments())
            d, sidx = COPY_CALLS[x.spelling]
            if len(args) > max(d, sidx) and (from_vars is None or reads_any(args[sidx], from_vars)):
                out.append((args[d], x.location.line))
    return out


STATEMENT_KINDS = (ci.CursorKind.BINARY_OPERATOR, ci.CursorKind.COMPOUND_ASSIGNMENT_OPERATOR,
                   ci.CursorKind.CALL_EXPR, ci.CursorKind.UNEXPOSED_EXPR)


def statements(fn):
    """Expression statements of a function body, nested blocks included."""
    def walk(block):
        for k in block.get_children():
            if k.kind in STATEMENT_KINDS:
                yield k
            elif k.kind in (ci.CursorKind.COMPOUND_STMT, ci.CursorKind.IF_STMT, ci.CursorKind.FOR_STMT,
                            ci.CursorKind.WHILE_STMT, ci.CursorKind.DO_STMT, ci.CursorKind.CASE_STMT,
                            ci.CursorKind.DEFAULT_STMT, ci.CursorKind.SWITCH_STMT):
                yield from walk(k)
    body = next((k for k in fn.get_children() if k.kind == ci.CursorKind.COMPOUND_STMT), None)
    return walk(body) if body is not None else iter(())


def extract(cfg, root, files, macros, tag_pattern, case_writes="any", switches=None):
    """case_writes: 'any' counts every member on the left of a binary operator inside a
    case block; 'from_subject' counts only assignments and memcpy whose value is read
    from the variable the switch reads its tag from (switch (hdr->tag) -> hdr).
    switches: when a list is given, one entry per tag switch is appended:
    {file, function, line, default_line (None when the switch has no default)}."""
    out = []
    pattern = re.compile(tag_pattern)
    missing_ok = set(cfg.get("missing_external", []))
    for rel, defines in files.items():
        args = layouts.clang_args(cfg, root, defines)
        if missing_ok:
            # keep going past the absent headers; every diagnostic stays reported
            tu = ci.Index.create().parse(str(root / rel), args=args + ["-ferror-limit=0"],
                                         options=KEEP_GOING)
        else:
            tu = ci.Index.create().parse(str(root / rel), args=args)
        errors = [d for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
        if not missing_ok and errors:
            raise layouts.ParseError(f"{rel}: " + "; ".join(d.spelling for d in errors[:8]))
        unexpected = [d.spelling for d in errors if (m := NOT_FOUND.match(d.spelling))
                      and m.group(1) not in missing_ok]
        if unexpected:
            raise layouts.ParseError(f"{rel}: " + "; ".join(unexpected[:8]))
        local_errors = [d.location.line for d in errors
                        if d.location.file and d.location.file.name.endswith(rel)]
        for fn in tu.cursor.walk_preorder():
            if fn.kind not in (ci.CursorKind.FUNCTION_DECL, ci.CursorKind.CXX_METHOD) or \
                    not fn.is_definition() or not fn.location.file or \
                    not fn.location.file.name.endswith(rel):
                continue
            first = len(out)
            roots = pointer_roots(fn)
            for p in fn.walk_preorder():   # references and locals of struct type count as roots
                if p.kind in (ci.CursorKind.PARM_DECL, ci.CursorKind.VAR_DECL) and p.spelling not in roots:
                    rt = record_type(p.type)
                    if rt:
                        roots[p.spelling] = rt
            aliases = reference_aliases(fn, roots)
            for st in statements(fn):
                # one statement writing a tag and then its value through separate calls:
                # push16(TAG, ..) && push16(len, ..) && push16(msg->a[0].value, ..)
                calls = [x for x in st.walk_preorder() if x.kind == ci.CursorKind.CALL_EXPR]
                if len(calls) < 2:
                    continue
                tags = {tv for x in calls for tv in (tag_value(k, macros) for k in x.get_arguments())
                        if tv and pattern.search(tv[1])}
                if len(tags) != 1:
                    continue
                tv = next(iter(tags))
                for x in calls:
                    if any(tag_value(k, macros) for k in x.get_arguments()):
                        continue
                    for k in x.get_arguments():
                        for rt, path in member_paths(k, roots, aliases):
                            out.append(TagFact(tv[0], tv[1], rt, path, "pairing", rel, st.location.line))
            for c in fn.walk_preorder():
                if c.kind in (ci.CursorKind.CALL_EXPR, ci.CursorKind.INIT_LIST_EXPR):
                    kids = list(c.get_arguments()) if c.kind == ci.CursorKind.CALL_EXPR \
                        else list(c.get_children())
                    tags = [tv for tv in (tag_value(k, macros) for k in kids) if tv]
                    tags = [tv for tv in tags if pattern.search(tv[1])]
                    if len(tags) != 1:
                        continue
                    for k in kids:
                        if tag_value(k, macros):
                            continue
                        for rt, path in member_paths(k, roots, aliases):
                            out.append(TagFact(tags[0][0], tags[0][1], rt, path, "pairing",
                                               rel, c.location.line))
                elif c.kind == ci.CursorKind.SWITCH_STMT:
                    kids = list(c.get_children())
                    body = next((k for k in kids if k.kind == ci.CursorKind.COMPOUND_STMT), None)
                    if body is None:
                        continue
                    subject = None
                    if case_writes == "from_subject":
                        subject = {x.spelling for x in kids[0].walk_preorder()
                                   if x.kind == ci.CursorKind.DECL_REF_EXPR}
                    current, used = [], False
                    tag_labels, default_line = 0, None

                    def close_group():
                        # a case group that never reads the TLV's value (only its tag or
                        # length, e.g. to log it) and sets nothing: accepted and discarded
                        if subject is not None and current and not used:
                            for tv in current:
                                out.append(TagFact(tv[0], tv[1], "", "", "ignored", rel,
                                                   group_line))
                    for stmt in body.get_children():
                        node = stmt
                        if stmt.kind in (ci.CursorKind.CASE_STMT, ci.CursorKind.DEFAULT_STMT):
                            close_group()
                            used, group_line = False, stmt.location.line
                            labels = []
                            while node.kind in (ci.CursorKind.CASE_STMT, ci.CursorKind.DEFAULT_STMT):
                                ck = list(node.get_children())
                                if node.kind == ci.CursorKind.DEFAULT_STMT:
                                    default_line = node.location.line
                                if node.kind == ci.CursorKind.CASE_STMT and ck:
                                    tv = tag_value(ck[0], macros)
                                    if tv and pattern.search(tv[1]):
                                        labels.append(tv)
                                        tag_labels += 1
                                        out.append(TagFact(tv[0], tv[1], "", "", "case_label", rel,
                                                           node.location.line))
                                node = ck[-1] if ck else node
                                if not ck:
                                    break
                            current = labels
                        if stmt.kind == ci.CursorKind.BREAK_STMT:
                            close_group()
                            current = []
                            continue
                        if not current:
                            continue
                        if node.kind == ci.CursorKind.BREAK_STMT:
                            close_group()
                            current = []
                            continue
                        if subject is not None and (reads_value(node, subject) or assigns(node)):
                            used = True
                        if subject is None:
                            targets = [(list(x.get_children())[0], x.location.line)
                                       for x in node.walk_preorder()
                                       if x.kind == ci.CursorKind.BINARY_OPERATOR
                                       and list(x.get_children())]
                        else:
                            targets = writes(node, subject)
                        for lhs, line in targets:
                            for rt, path in member_paths(lhs, roots, aliases):
                                for tv in current:
                                    out.append(TagFact(tv[0], tv[1], rt, path, "case", rel, line))
                    close_group()
                    if switches is not None and tag_labels:
                        switches.append({"file": rel, "function": fn.spelling,
                                         "line": c.location.line, "default_line": default_line})
            for f in out[first:]:
                f.function = fn.spelling
            bad = [n for n in local_errors if fn.extent.start.line <= n <= fn.extent.end.line]
            if bad and len(out) > first:
                raise layouts.ParseError(f"{rel}: {len(bad)} errors inside {fn.spelling} "
                                         f"(lines {bad[:5]}), facts from it would be unreliable")
    return out
