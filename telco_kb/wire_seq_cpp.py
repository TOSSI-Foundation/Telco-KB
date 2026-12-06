# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Wire sequences from C++ writer-style serializers (OCUDU fork lib/fapi/serialization).

  w.write_u16(pdu.pdu_index)          one write of a member, width from write_methods
  serialize(w, pdu.cws[i])            inlined: the overload clang resolves the call to
  serialize(w, pdu.bwp)               template helper (interval, bitset, ...): expanded
  serialize_optional(w, pdu.ctx)      by the helpers table in wire_sources.yaml, which
                                      describes what each helper body writes
Locals bound to members are followed (const auto& nr = std::get<X>(pdu.power_config);
uint16_t n = pdu.cws.size();). Functions are keyed by clang USR, so overloads
stay distinct. The result reuses wire_seq.PackFunction / wire_seq.inline.
"""

import clang.cindex as ci

from . import layouts
from .wire_seq import PackFunction, WireItem, src, strip

REF_KINDS = (ci.TypeKind.LVALUEREFERENCE, ci.TypeKind.RVALUEREFERENCE)


def value_type(t):
    t = t.get_canonical()
    if t.kind in REF_KINDS:
        t = t.get_pointee()
    return t.get_canonical()


def type_key(t):
    return value_type(t).spelling.replace("const ", "").strip()


class Walker:
    def __init__(self, cfg, functions_by_type, rel, known_usrs, style="writer"):
        self.style = style
        if style == "reader":
            self.write = {k: tuple(v) for k, v in cfg["read_methods"].items()}
            self.helpers = {cfg["reader_helper_names"].get(k, k): v for k, v in cfg["helpers"].items()}
            self.prefix = "deserialize"
            self.value_arg = 1
        else:
            self.write = {k: tuple(v) for k, v in cfg["write_methods"].items()}
            self.helpers = cfg["helpers"]
            self.prefix = "serialize"
            self.value_arg = 1
        self.by_type = functions_by_type
        self.known = known_usrs        # every non-template serialize* function, by USR
        self.rel = rel

    # ---------------------------------------------------------------- paths
    def path_of(self, c, roots, aliases):
        """(root, path, wrapped) for an expression built from a root or alias."""
        c = strip(c)
        if c.kind == ci.CursorKind.MEMBER_REF_EXPR:
            kids = list(c.get_children())
            if not kids:
                return None
            base = self.path_of(kids[0], roots, aliases)
            if base is None:
                return None
            root, path, wrapped = base
            return root, (f"{path}.{c.spelling}" if path else c.spelling), wrapped
        if c.kind == ci.CursorKind.ARRAY_SUBSCRIPT_EXPR or \
                (c.kind == ci.CursorKind.CALL_EXPR and c.spelling == "operator[]"):
            kids = [k for k in c.get_children()]
            base = self.path_of(kids[0], roots, aliases) if kids else None
            return (base[0], base[1] + "[]", base[2]) if base else None
        if c.kind == ci.CursorKind.CALL_EXPR:
            kids = list(c.get_children())
            if kids and strip(kids[0]).kind == ci.CursorKind.MEMBER_REF_EXPR:
                m = strip(kids[0])
                inner = list(m.get_children())
                base = self.path_of(inner[0], roots, aliases) if inner else None
                if base is None:
                    return None
                root, path, _ = base
                if m.spelling in ("size", "has_value"):
                    return root, f"{path}.{m.spelling}()", True
                if m.spelling in ("value", "data", "to_ullong", "count", "to_uint", "to_Tc"):
                    return root, path, True
                return root, (f"{path}.{m.spelling}" if path else m.spelling), True
            for k in c.walk_preorder():
                if k is not c and k.kind in (ci.CursorKind.MEMBER_REF_EXPR, ci.CursorKind.DECL_REF_EXPR):
                    found = self.path_of(k, roots, aliases)
                    if found:
                        return found[0], found[1], True
            return None
        if c.kind == ci.CursorKind.DECL_REF_EXPR:
            if c.spelling in roots:
                return c.spelling, "", False
            if c.spelling in aliases:
                root, path = aliases[c.spelling]
                return root, path, True
        return None

    def find(self, arg, roots, aliases):
        direct = self.path_of(arg, roots, aliases)
        if direct:
            return direct
        for k in arg.walk_preorder():
            if k.kind in (ci.CursorKind.MEMBER_REF_EXPR, ci.CursorKind.DECL_REF_EXPR):
                found = self.path_of(k, roots, aliases)
                if found:
                    return found[0], found[1], True
        return None

    # ---------------------------------------------------------------- walk
    def function(self, fn):
        params = [p for p in fn.get_children() if p.kind == ci.CursorKind.PARM_DECL]
        if len(params) < 2:
            return None
        root, rtype = params[1].spelling, type_key(params[1].type)
        roots, aliases = {root}, {}
        items, calls = [], []
        body = next((c for c in fn.get_children() if c.kind == ci.CursorKind.COMPOUND_STMT), None)
        if body is None:
            return None

        def emit(path, width, signed, loops, conds, line, expr=None, alen=None):
            items.append(WireItem(path, width, signed, alen, list(loops), list(conds), line,
                                  self.rel, expr))

        def call_inline(t, prefix, loops, conds, line):
            usr = self.by_type.get(t)
            if usr:
                calls.append((len(items), usr, prefix, list(loops), list(conds), line))
                return True
            return False

        def helper(name, arg, loops, conds, line):
            found = self.find(arg, roots, aliases)
            if not found:
                return
            _, p, _ = found
            h = self.helpers[name]
            t = value_type(arg.type)
            elem = t.get_template_argument_type(0) if t.get_num_template_arguments() > 0 else None
            for spec in h["writes"]:
                part, width = spec[0], spec[1]
                in_loop = len(spec) > 2 and spec[2] == "loop"
                if width == "sizeof_T":
                    size = elem.get_size() if elem is not None else -1
                    width = 8 if size == 1 else 16 if size == 2 else 32
                path = {"value": p, "elements": f"{p}[]", "size": f"{p}.size()",
                        "has_value": f"{p}.has_value()"}.get(part, f"{p}.{part}")
                emit(path, width, False, loops + ([f"{p} elements"] if in_loop else []), conds, line,
                     f"{name} ({h['lines']})")
            then = h.get("then")
            if then and elem is not None:
                key = elem.get_canonical().spelling.replace("const ", "").strip()
                if then == "value":
                    call_inline(key, p, loops, conds + [f"{p}.has_value()"], line)
                else:
                    call_inline(key, f"{p}[]", loops + [f"{p} elements"], conds, line)

        def read_target(expr):
            """For reader style: the member or local a read call's value is stored in."""
            return None

        def visit(c, loops, conds, target=None):
            k = c.kind
            if self.style == "reader" and k == ci.CursorKind.BINARY_OPERATOR:
                kids = list(c.get_children())
                toks = [t.spelling for t in c.get_tokens()]
                if len(kids) == 2 and kids[0].extent.end.offset <= kids[1].extent.start.offset:
                    op = next((t.spelling for t in c.get_tokens()
                               if t.extent.start.offset >= kids[0].extent.end.offset), None)
                    if op == "=":
                        found = self.find(kids[0], roots, aliases)
                        visit(kids[1], loops, conds, found[1] if found else "<discarded>")
                        return
                del toks
            if self.style == "reader" and k == ci.CursorKind.VAR_DECL and \
                    value_type(c.type).get_declaration().kind in (ci.CursorKind.STRUCT_DECL,
                                                                  ci.CursorKind.CLASS_DECL,
                                                                  ci.CursorKind.CLASS_TEMPLATE):
                # A local struct filled field by field (then copied into the message):
                # reads into it are on the wire, named <local:x>.
                aliases[c.spelling] = (root, f"<local:{c.spelling}>")
            if self.style == "reader" and k == ci.CursorKind.VAR_DECL:
                init = [x for x in c.get_children() if x.kind not in (ci.CursorKind.TYPE_REF,
                                                                      ci.CursorKind.NAMESPACE_REF)]
                before = len(items)
                for x in init:
                    visit(x, loops, conds, f"<local:{c.spelling}>")
                if len(items) == before and init and c.spelling not in aliases:
                    found = self.find(init[-1], roots, aliases)
                    if found:
                        aliases[c.spelling] = (found[0], found[1])
                return
            if k == ci.CursorKind.VAR_DECL:
                init = [x for x in c.get_children() if x.kind not in (ci.CursorKind.TYPE_REF,
                                                                      ci.CursorKind.NAMESPACE_REF)]
                if init:
                    found = self.find(init[-1], roots, aliases)
                    if found:
                        aliases[c.spelling] = (found[0], found[1])
                return
            if k in (ci.CursorKind.FOR_STMT, ci.CursorKind.WHILE_STMT):
                kids = list(c.get_children())
                cond = next((src(x) for x in kids if x.kind == ci.CursorKind.BINARY_OPERATOR), src(c)[:80])
                for x in kids:
                    visit(x, loops + [cond], conds)
                return
            if k == ci.CursorKind.IF_STMT:
                kids = list(c.get_children())
                cond = src(kids[0]) if kids else ""
                for i, x in enumerate(kids):
                    visit(x, loops, conds + ([cond] if i == 1 else [f"!({cond})"] if i > 1 else []),
                          target if i == 0 else None)
                return
            if k == ci.CursorKind.SWITCH_STMT:
                # Each case is an alternative branch (only one is on the wire).
                kids = list(c.get_children())
                subject = src(kids[0]) if kids else ""
                body = next((x for x in kids if x.kind == ci.CursorKind.COMPOUND_STMT), None)
                label = None
                for stmt in (body.get_children() if body is not None else []):
                    node = stmt
                    while node.kind in (ci.CursorKind.CASE_STMT, ci.CursorKind.DEFAULT_STMT):
                        ch = list(node.get_children())
                        label = (src(ch[0]) if node.kind == ci.CursorKind.CASE_STMT else "default")
                        node = ch[-1] if ch else node
                        if not ch:
                            break
                    if label is not None:
                        visit(node, loops, conds + [f"case {subject} == {label}"])
                return
            if k == ci.CursorKind.CALL_EXPR:
                name = c.spelling
                args = list(c.get_arguments())
                if self.style == "reader" and name in self.write:
                    w, sg = self.write[name]
                    if name == "read_bytes" and args:
                        found = self.find(args[0], roots, aliases)
                        emit(found[1] if found else "<discarded>", w, sg, loops, conds,
                             c.location.line, src(args[0]), src(args[1]) if len(args) > 1 else None)
                    else:   # target "" = the function's own (value) parameter
                        emit("<discarded>" if target is None else target, w, sg, loops, conds,
                             c.location.line)
                    return
                if name in self.write and args:
                    found = self.find(args[0], roots, aliases)
                    w, sg = self.write[name]
                    alen = src(args[1]) if name == "write_bytes" and len(args) > 1 else None
                    if found:
                        emit(found[1], w, sg, loops, conds, c.location.line,
                             src(args[0]) if found[2] else None, alen)
                    else:   # a literal or local-only value (presence flags, counts): still on the wire
                        emit(f"<{src(args[0])}>", w, sg, loops, conds, c.location.line,
                             src(args[0]), alen)
                    return
                if name.startswith(self.prefix) and len(args) >= 2:
                    arg = args[1]
                    if name in self.helpers:
                        helper(name, arg, loops, conds, c.location.line)
                        return
                    tkey = type_key(arg.type)
                    tmpl = value_type(arg.type)
                    if tkey.startswith("ocudu::interval<"):
                        helper("interval", arg, loops, conds, c.location.line)
                        return
                    if tkey.startswith("ocudu::bounded_bitset<"):
                        helper("bounded_bitset", arg, loops, conds, c.location.line)
                        return
                    if tkey.startswith("std::bitset<"):
                        helper("std_bitset", arg, loops, conds, c.location.line)
                        return
                    found = self.find(arg, roots, aliases)
                    ref = c.referenced
                    if found and ref is not None and ref.get_usr() in self.known:
                        p = found[1]
                        calls.append((len(items), ref.get_usr(), p,
                                      list(loops), list(conds), c.location.line))
                        return
                    if found and call_inline(tkey, found[1], loops, conds, c.location.line):
                        return
                    a = strip(arg)
                    if self.style == "reader" and a.kind == ci.CursorKind.DECL_REF_EXPR and \
                            call_inline(tkey, f"<local:{a.spelling}>", loops, conds, c.location.line):
                        return      # read into a local struct that is then copied into the message
                    del tmpl
            for x in c.get_children():
                visit(x, loops, conds, target if k in (ci.CursorKind.UNEXPOSED_EXPR,
                                                       ci.CursorKind.CSTYLE_CAST_EXPR,
                                                       ci.CursorKind.CXX_STATIC_CAST_EXPR,
                                                       ci.CursorKind.PAREN_EXPR,
                                                       ci.CursorKind.CALL_EXPR,
                                                       ci.CursorKind.CXX_FUNCTIONAL_CAST_EXPR)
                      else None)

        visit(body, [], [])
        return PackFunction(fn.get_usr(), rtype, fn.location.line, items, calls)


def extract(cfg, root, profile_cfg, style="writer"):
    """All non-template serialize() (or, style='reader', deserialize()) overloads:
    USR -> PackFunction (root_type = value type)."""
    fname = "deserialize" if style == "reader" else "serialize"
    defs = {}
    for rel, fcfg in profile_cfg["files"].items():
        args = layouts.clang_args({"language": "c++", "std": cfg["std"], "include": cfg["include"]},
                                  root, fcfg.get("defines", {}))
        tu = ci.Index.create().parse(str(root / rel), args=args)
        errors = [f"{d.location.file}:{d.location.line}: {d.spelling}" for d in tu.diagnostics
                  if d.severity >= ci.Diagnostic.Error]
        if errors:
            raise layouts.ParseError(f"{rel}: " + "; ".join(errors[:10]))
        for c in tu.cursor.walk_preorder():
            if c.kind == ci.CursorKind.FUNCTION_DECL and c.spelling.startswith(fname) and \
                    c.is_definition() and c.location.file and \
                    "/lib/fapi/serialization/" in c.location.file.name:
                params = [p for p in c.get_children() if p.kind == ci.CursorKind.PARM_DECL]
                if len(params) >= 2:      # (writer/reader, value[, extra buffers])
                    file_rel = c.location.file.name.split(str(root) + "/", 1)[-1]
                    defs[c.get_usr()] = (c, file_rel)
    by_type = {}
    for usr, (c, _) in defs.items():
        if c.spelling != fname:
            continue     # named helpers (serialize_pusch_data, ...) are inlined by USR only
        params = [p for p in c.get_children() if p.kind == ci.CursorKind.PARM_DECL]
        by_type[type_key(params[1].type)] = usr
    out = {}
    for usr, (c, file_rel) in defs.items():
        pf = Walker(cfg, by_type, file_rel, set(defs), style).function(c)
        if pf:
            out[usr] = pf
    return out
