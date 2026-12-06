# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Extract wire sequences from C pack functions with libclang.

A pack function writes struct members to the wire one call at a time
(push16(value->rnti, ...)). Walking its body in source order gives the
implementation's own wire layout: member path, width, the loops and conditions
around each write, and the source line. Calls to other pack functions on a
member (pack_x(&value->member, ...)) are inlined with the member as prefix.
"""

from dataclasses import dataclass, field

import clang.cindex as ci

from . import layouts


@dataclass
class WireItem:
    path: str                  # member path from the root struct, "[]" marks an index
    width: int                 # bits per element
    signed: bool
    array_len: str | None      # length expression for array pushes
    loops: list = field(default_factory=list)   # enclosing for-conditions, outermost first
    conds: list = field(default_factory=list)   # enclosing if-conditions ("!(...)" for else)
    line: int = 0
    file: str = ""
    expr: str | None = None    # argument text when the member is wrapped (macro, shift, cast)


@dataclass
class PackFunction:
    name: str
    root_type: str             # type name of the struct being packed
    line: int
    items: list                # WireItem, own writes only
    calls: list                # (position, callee, member path prefix, loops, conds)


def src(cursor):
    return " ".join(t.spelling for t in cursor.get_tokens())


def strip(c):
    while c.kind in (ci.CursorKind.UNEXPOSED_EXPR, ci.CursorKind.PAREN_EXPR,
                     ci.CursorKind.CSTYLE_CAST_EXPR) or \
            (c.kind == ci.CursorKind.UNARY_OPERATOR and src(c).startswith("&")):
        kids = [k for k in c.get_children() if k.kind != ci.CursorKind.TYPE_REF]
        if not kids:
            break
        c = kids[-1]
    return c


def member_path(c):
    """(root variable name, member path) of value->a.b[i].c, or None."""
    c = strip(c)
    if c.kind == ci.CursorKind.MEMBER_REF_EXPR:
        kids = list(c.get_children())
        if not kids:
            return None
        base = member_path(kids[0])
        if base is None:
            return None
        root, path = base
        return root, (f"{path}.{c.spelling}" if path else c.spelling)
    if c.kind == ci.CursorKind.ARRAY_SUBSCRIPT_EXPR:
        base = member_path(list(c.get_children())[0])
        if base is None:
            return None
        return base[0], base[1] + "[]"
    if c.kind == ci.CursorKind.DECL_REF_EXPR:
        return c.spelling, ""
    return None


def find_member(arg, roots):
    """Member path inside an expression such as PARSE_BEAMID(value->x[i].beam_idx)."""
    direct = member_path(arg)
    if direct and direct[0] in roots and direct[1]:
        return direct, False
    best = None
    for c in arg.walk_preorder():
        if c.kind in (ci.CursorKind.MEMBER_REF_EXPR, ci.CursorKind.ARRAY_SUBSCRIPT_EXPR):
            mp = member_path(c)
            if mp and mp[0] in roots and mp[1] and (best is None or len(mp[1]) > len(best[1])):
                best = mp
    return (best, True) if best else (None, False)


def pointer_roots(fn):
    """Variables of the function that point to a struct: name -> struct type name."""
    roots = {}
    for c in fn.walk_preorder():
        if c.kind in (ci.CursorKind.PARM_DECL, ci.CursorKind.VAR_DECL) and \
                c.type.get_canonical().kind == ci.TypeKind.POINTER:
            pointee = c.type.get_canonical().get_pointee()
            if pointee.get_declaration().kind in (ci.CursorKind.STRUCT_DECL, ci.CursorKind.UNION_DECL):
                roots[c.spelling] = c.type.get_pointee().spelling.replace("const ", "").strip()
    return roots


def walk_function(fn, push_functions, rel):
    roots = pointer_roots(fn)
    items, calls = [], []
    root_counts = {}

    def visit(c, loops, conds):
        k = c.kind
        if k == ci.CursorKind.FOR_STMT or k == ci.CursorKind.WHILE_STMT:
            kids = list(c.get_children())
            cond = next((src(x) for x in kids if x.kind == ci.CursorKind.BINARY_OPERATOR), src(c)[:80])
            for x in kids:
                visit(x, loops + [cond], conds)
            return
        if k == ci.CursorKind.IF_STMT:
            kids = list(c.get_children())
            cond = src(kids[0]) if kids else ""
            for i, x in enumerate(kids):
                if i == 0:
                    visit(x, loops, conds)
                elif i == 1:
                    visit(x, loops, conds + [cond])
                else:
                    visit(x, loops, conds + [f"!({cond})"])
            return
        if k == ci.CursorKind.CALL_EXPR:
            name = c.spelling
            args = [a for a in c.get_arguments()]
            if name in push_functions and args:
                mp, wrapped = find_member(args[0], roots)
                if mp:
                    width, signed = push_functions[name]
                    alen = src(args[2]) if name.startswith("pusharray") and len(args) > 2 else None
                    items.append(WireItem(mp[1], width, signed, alen, list(loops), list(conds),
                                          c.location.line, rel, src(args[0]) if wrapped else None))
                    root_counts[mp[0]] = root_counts.get(mp[0], 0) + 1
                    return
            if name.startswith("pack_") and args:
                mp = member_path(args[0])
                if mp and mp[0] in roots:
                    calls.append((len(items), name, mp[1], list(loops), list(conds), c.location.line))
                    root_counts[mp[0]] = root_counts.get(mp[0], 0) + 1
                    return
        for x in c.get_children():
            visit(x, loops, conds)

    body = next((c for c in fn.get_children() if c.kind == ci.CursorKind.COMPOUND_STMT), None)
    if body is None:
        return None
    visit(body, [], [])
    if not root_counts:
        return None
    root_var = max(root_counts, key=root_counts.get)
    return PackFunction(fn.spelling, roots[root_var], fn.location.line, items, calls)


def extract(cfg, root, profile_cfg):
    """All pack functions of the configured files: name -> PackFunction."""
    push = {k: tuple(v) for k, v in cfg["push_functions"].items()}
    out = {}
    for rel, fcfg in profile_cfg["files"].items():
        args = layouts.clang_args({"language": cfg["language"], "std": cfg["std"],
                                   "include": cfg["include"]}, root, fcfg.get("defines", {}))
        tu = ci.Index.create().parse(str(root / rel), args=args)
        errors = [d.spelling for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
        if errors:
            raise layouts.ParseError(f"{rel}: " + "; ".join(errors[:10]))
        for c in tu.cursor.get_children():
            if c.kind == ci.CursorKind.FUNCTION_DECL and c.spelling.startswith("pack_") and \
                    c.is_definition() and c.location.file and c.location.file.name.endswith(rel):
                pf = walk_function(c, push, rel)
                if pf:
                    out[pf.name] = pf
    return out


def inline(functions, name, prefix="", loops=(), conds=(), depth=0):
    """Wire sequence of a pack function with sub-pack calls expanded in place."""
    pf = functions.get(name)
    if pf is None or depth > 6:
        return []
    seq, calls = [], sorted(pf.calls, key=lambda c: c[0])
    ci_ = 0
    for i in range(len(pf.items) + 1):
        while ci_ < len(calls) and calls[ci_][0] == i:
            _, callee, mpath, cl, cc, line = calls[ci_]
            seq += inline(functions, callee, f"{prefix}{mpath}." if mpath else prefix,
                          list(loops) + cl, list(conds) + cc, depth + 1)
            ci_ += 1
        if i < len(pf.items):
            it = pf.items[i]
            path = prefix + it.path if it.path else prefix.rstrip(".")  # write of the root itself
            seq.append(WireItem(path, it.width, it.signed, it.array_len,
                                list(loops) + it.loops, list(conds) + it.conds, it.line, it.file,
                                it.expr))
    return seq
