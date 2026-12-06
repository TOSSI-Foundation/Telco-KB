# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Sequence alignment between canonical FAPI structures and implementation code.

Both sides are flattened to wire order:
  - canonical: fields of a fapi_structure, loops kept as nesting depth, and
    "See Table X" structure references expanded in place;
  - code: either a pack function's wire sequence (wire_seq) or a struct's
    declaration order, nested structs expanded, arrays of structs as loops.
They are aligned with a local (Smith-Waterman) alignment whose match score
combines field width, loop depth and name similarity; unmatched fields on
either side are gaps (optional, conditional or release-specific fields).
"""

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher

WIDTHS = {"uint8_t": (8, False), "int8_t": (8, True), "uint16_t": (16, False),
          "int16_t": (16, True), "uint32_t": (32, False), "int32_t": (32, True),
          "uint64_t": (64, False), "int64_t": (64, True),
          "uint16_u": (16, False)}  # SCF222 v10 prints this typo for uint16_t (PRB bitmap start)
STRUCT_TYPES = {"struct", "structure"}

SYNONYMS = {"nrof": "num", "nof": "num", "number": "num", "nr": "num", "n": "num",
            "idx": "index", "ind": "index", "cfg": "config", "configuration": "config",
            "symb": "symbol", "sym": "symbol", "pos": "position", "mod": "modulation",
            "cw": "codeword", "cws": "codewords", "bf": "beamforming", "pm": "precoding",
            "tb": "tb", "sz": "size", "len": "length", "ofs": "offset", "freq": "frequency",
            "scs": "subcarrier spacing", "cp": "cyclic prefix"}


def tokens(name: str):
    name = re.sub(r"-v\d+$", "", name)
    name = re.sub(r"\[\]", "", name)
    parts = re.split(r"[^A-Za-z0-9]+", name)
    out = []
    for p in parts:
        out += re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", p)
    return [w for t in out if t for w in SYNONYMS.get(t.lower(), t.lower()).split()]


def name_sim(a: str, b: str) -> float:
    ta, tb = tokens(a), tokens(b)
    if not ta or not tb:
        return 0.0
    ja = len(set(ta) & set(tb)) / len(set(ta) | set(tb))
    ca = SequenceMatcher(None, "".join(ta), "".join(tb)).ratio()
    return max(ja, ca)


@dataclass
class Item:
    key: object                 # fapi_field id, or code path
    name: str                   # last name component used for similarity
    width: int | None
    signed: bool | None
    depth: int                  # loop nesting depth
    count: int | None = None    # fixed array length, if any
    is_container: bool = False
    info: dict = field(default_factory=dict)


# ---------------------------------------------------------------- canonical

def canonical_items(conn, structure_id, depth=0, seen=None, max_ref_depth=4):
    seen = set(seen or ()) | {structure_id}
    rows = conn.execute(
        """SELECT f.id, f.parent_id, f.kind, f.name, f.base_name, f.base_type, f.array_dims, f.refs,
                  s.urn
           FROM fapi_field f JOIN fapi_structure s ON s.id = f.structure_id
           WHERE f.structure_id = %s ORDER BY f.ord""", (structure_id,)).fetchall()
    version = rows[0][8].split("/")[0] if rows else None
    children = {}
    for r in rows:
        children.setdefault(r[1], []).append(r)
    out = []

    def emit(parent, d):
        for fid, _, kind, name, base, btype, dims, refs, surn in children.get(parent, []):
            if kind == "loop":
                emit(fid, d + 1)
                continue
            if kind == "tlv":          # TLV container: its members follow at the same depth
                emit(fid, d)
                continue
            if btype in STRUCT_TYPES or (btype is None and refs):
                target = next((r[6:] for r in (refs or []) if r.startswith("table:")), None)
                out.append(Item(fid, base, None, None, d, is_container=True))
                if target and len(seen) <= max_ref_depth:
                    sid = conn.execute("SELECT id FROM fapi_structure WHERE urn = %s",
                                       (f"{version}/{target}",)).fetchone()
                    if sid and sid[0] not in seen:
                        out.extend(canonical_items(conn, sid[0], d, seen, max_ref_depth))
                continue
            w, sg = WIDTHS.get(btype, (None, None))
            count = None
            if dims and len(dims) == 1 and str(dims[0]).isdigit():
                count = int(dims[0])
            elif dims:
                d_extra = 1  # a variable-length array behaves like a loop over its elements
                out.append(Item(fid, base, w, sg, d + d_extra, None))
                continue
            out.append(Item(fid, base, w, sg, d, count))
    emit(None, depth)
    return out


# --------------------------------------------------------------------- code

class CodeTypes:
    """Struct layouts of one repo + build profile, from code_type / code_field."""

    def __init__(self, conn, repo_id, profile_id):
        self.types, self.fields, self.enum_bits = {}, {}, {}
        for tid, name in conn.execute(
                "SELECT DISTINCT ON (name) id, name FROM code_type WHERE repo_id = %s AND "
                "build_profile_id = %s AND kind <> 'enum' ORDER BY name, valid_to DESC",
                (repo_id, profile_id)):
            self.types[name] = tid
        for name, size in conn.execute(
                "SELECT DISTINCT ON (name) name, size_bytes FROM code_type WHERE repo_id = %s AND "
                "build_profile_id = %s AND kind = 'enum' ORDER BY name, valid_to DESC",
                (repo_id, profile_id)):
            if size:
                self.enum_bits[name] = size * 8
        for tid in self.types.values():
            self.fields[tid] = conn.execute(
                "SELECT id, name, canonical_type, type_spelling, size_bits, array_dims "
                "FROM code_field WHERE type_id = %s ORDER BY ord", (tid,)).fetchall()

    @staticmethod
    def element_name(type_spelling):
        t = re.sub(r"\[[^\]]*\]", "", type_spelling).replace("struct ", "").replace("const ", "")
        return t.replace("*", "").strip()

    @staticmethod
    def is_pointer(type_spelling):
        return type_spelling.strip().endswith("*")

    def record(self, type_spelling):
        return self.types.get(self.element_name(type_spelling))

    def scalar_bits(self, canon):
        """Width of a scalar canonical type (builtin or stored enum), else None."""
        c = canon.replace("const ", "").strip()
        return BUILTIN_BITS.get(c) or self.enum_bits.get(c)

    def resolve(self, root_type, path):
        """code_field id of the last member of path ('a.b[].c'), or None. Container parts
        (v<alt>, x.size, i.start / i.stop) resolve to the member that holds them."""
        tid = self.types.get(root_type)
        fid = None
        for part in re.sub(r"<[^.]*>", "", path).replace("[]", "").split("."):
            if tid is None:
                return fid if part in CONTAINER_PARTS else None
            row = next((f for f in self.fields.get(tid, []) if f[1] == part), None)
            if row is None:
                return fid if part in CONTAINER_PARTS else None
            fid = row[0]
            tid = self.record(row[3]) or self.record(row[2]) or self.element_record(row[2])
        return fid

    def element_record(self, canon):
        """The struct a template member holds (optional<T>, static_vector<T, N>, ...) when
        there is exactly one; variants hold several and are handled by items()."""
        t = template(canon)
        if t and t[0] in SEQUENCE_TEMPLATES | OPTIONAL_TEMPLATES and t[1]:
            return self.types.get(t[1][0])
        return None

    def items(self, root_type, prefix="", depth=0, guard=0):
        tid = self.types.get(root_type)
        out = []
        if tid is None or guard > 6:
            return out
        for fid, name, canon, spelling, size_bits, dims in self.fields[tid]:
            sub = self.record(spelling) or self.record(canon)
            pointer = self.is_pointer(spelling) or self.is_pointer(canon)
            n_elems = 1
            for d in dims or []:
                n_elems *= max(d, 1)
            listed = bool(dims) or pointer   # a pointer to a struct is used as a PDU list
            path = f"{prefix}{name}" + ("[]" if listed else "")
            if sub is not None and not self.fields.get(sub) and size_bits and \
                    size_bits // max(n_elems, 1) <= 64:
                sub = None   # a record without data members we know (units::bytes): its size
            if sub is not None:
                sub_name = next(k for k, v in self.types.items() if v == sub)
                out.append(Item(path, name, None, None, depth, is_container=True,
                                info={"pointer_as_list": True} if pointer else {}))
                out.extend(self.items(sub_name, path + ".", depth + (1 if listed else 0), guard + 1))
                continue
            if pointer:
                continue  # pointer to a scalar or unknown type: no wire layout to compare
            t = template(canon)
            if t and not dims:
                expanded = self.template_items(t, name, path, prefix, depth, guard)
                if expanded is not None:
                    out.extend(expanded)
                    continue
            width = (size_bits // n_elems) if size_bits and n_elems else size_bits
            if width and width > 64:
                # A class/template we have no layout for (std::variant, static_vector, ...):
                # opaque, so it can only stand for a structure, never a scalar field.
                out.append(Item(path, name, None, None, depth, is_container=True))
                continue
            signed = bool(re.match(r"^(signed |int|short|long|char)", canon)) and "unsigned" not in canon
            # TLV wrapper parts (x.value, x.length, ...) are named after their parent, so a
            # member called 'value' never matches an unrelated spec field called 'Value'.
            if name in GENERIC_MEMBERS and prefix:
                name = prefix.rstrip(".").split(".")[-1].replace("[]", "")
            out.append(Item(path, name, width, signed if width else None, depth,
                            dims[0] if dims and len(dims) == 1 and dims[0] > 1 else None))
        return out


    def template_items(self, t, name, path, prefix, depth, guard):
        """Items for a C++ container member, or None to fall back to the plain rules.
          static_vector<T, N>, span<T>, std::vector<T>
                         count item 'x.size', then the elements: a struct T one loop
                         level deeper, a scalar T as one item with a count (as a C array)
          std::array<T, N>                     the same without the count item
          std::optional<T>                     T itself, marked optional
          std::variant<A, B, ...>              'x.index()', then each struct alternative 'x<A>.' 
          interval<T, ...>                     'x.start', 'x.stop' of width T
          bounded_bitset<N>                    one bitmap item, width unknown
          bounded_integer<T, lo, hi>           a T"""
        kind, args = t
        if kind in SEQUENCE_TEMPLATES and args:
            elem = args[0]
            n = int(args[1]) if len(args) > 1 and args[1].isdigit() else None
            rec = self.types.get(elem)
            # a fixed std::array has no count of its own; variable sequences carry one
            out = [] if kind in FIXED_SEQUENCES else [
                Item(f"{prefix}{name}.size", name, None, None, depth,
                     info={"container": kind, "count_of": name})]
            if rec is not None:
                out.append(Item(f"{prefix}{name}[]", name, None, None, depth, is_container=True,
                                info={"container": kind}))
                out.extend(self.items(elem, f"{prefix}{name}[].", depth + 1, guard + 1))
            else:   # scalars: one item with a count, as for a C array
                bits = self.scalar_bits(elem)
                out.append(Item(f"{prefix}{name}[]", name, bits, None, depth,
                                n if n and n > 1 else None, info={"container": kind}))
            return out
        if kind in OPTIONAL_TEMPLATES and args:
            elem = args[0]
            if elem in self.types:
                return ([Item(path, name, None, None, depth, is_container=True,
                              info={"container": kind, "optional": True})]
                        + self.items(elem, path + ".", depth, guard + 1))
            bits = self.scalar_bits(elem)
            if bits is None:
                return None
            return [Item(path, name, bits, None, depth, info={"container": kind, "optional": True})]
        if kind in VARIANT_TEMPLATES:
            alts = [a for a in args if a in self.types]
            if not alts:
                return None
            # which alternative is held is itself a value (transformPrecoding, ...)
            out = [Item(f"{path}.index()", name, None, None, depth,
                        info={"container": kind, "alternatives": alts})]
            for a in alts:
                short = a.split("::")[-1]
                p = f"{path}<{short}>"
                out.append(Item(p, short, None, None, depth, is_container=True,
                                info={"container": kind, "alternative": a}))
                out.extend(self.items(a, p + ".", depth, guard + 1))
            return out
        if kind in INTERVAL_TEMPLATES and args:
            bits = self.scalar_bits(args[0])
            return [Item(f"{path}.start", name, bits, None, depth, info={"container": kind}),
                    Item(f"{path}.stop", name, bits, None, depth, info={"container": kind})]
        if kind in BITSET_TEMPLATES:
            return [Item(path, name, None, None, depth, info={"container": kind,
                                                              "bits": args[0] if args else None})]
        if kind in BOUNDED_INT_TEMPLATES and args:
            bits = self.scalar_bits(args[0])
            return [Item(path, name, bits, None, depth, info={"container": kind})] if bits else None
        return None


BUILTIN_BITS = {"bool": 8, "char": 8, "signed char": 8, "unsigned char": 8, "short": 16,
                "unsigned short": 16, "int": 32, "unsigned int": 32, "long": 64,
                "unsigned long": 64, "long long": 64, "unsigned long long": 64, "float": 32,
                "double": 64}
SEQUENCE_TEMPLATES = {"static_vector", "array", "span", "vector"}
FIXED_SEQUENCES = {"array"}
OPTIONAL_TEMPLATES = {"optional"}
VARIANT_TEMPLATES = {"variant"}
INTERVAL_TEMPLATES = {"interval"}
BITSET_TEMPLATES = {"bounded_bitset"}
BOUNDED_INT_TEMPLATES = {"bounded_integer"}
CONTAINER_PARTS = {"size", "start", "stop", "index()"}


def template(canon):
    """'ocudu::static_vector<ocudu::fapi::x, 2>' -> ('static_vector', ['ocudu::fapi::x', '2']),
    or None when canon is not a template instance."""
    m = re.match(r"^(?:const\s+)?([\w:]+)<(.*)>$", canon.strip())
    if not m:
        return None
    args, depth, cur = [], 0, ""
    for ch in m.group(2):
        if ch == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
            continue
        depth += ch == "<"
        depth -= ch == ">"
        cur += ch
    if cur.strip():
        args.append(cur.strip())
    return m.group(1).split("::")[-1], args


GENERIC_MEMBERS = {"value", "length", "tl", "tag"}
COMPOUND_PARTS = {"start", "stop", "index", "value", "size", "size()", "has_value()"}


def item_name(path):
    """Name used for similarity: the last member, qualified by its parent for parts of a
    compound value (bwp.start -> 'bwp start', cws.size() -> 'num cws')."""
    parts = [p for p in path.replace("[]", "").split(".") if p]
    if not parts:
        return path
    last = parts[-1]
    if last in COMPOUND_PARTS and len(parts) > 1:
        if last in ("size()", "size"):
            return f"num {parts[-2]}"
        if last == "value":          # accessor of a wrapped value (cp.value)
            return parts[-2]
        if last == "has_value()":
            return f"{parts[-2]} present"
        return f"{parts[-2]} {last}"
    return last


def wire_items(seq):
    out = []
    for it in seq:
        name = item_name(it.path)
        alen = it.array_len.replace(" ", "") if it.array_len else None
        count = int(alen) if alen and alen.isdigit() else None
        # A length given by a named constant (MAX_SIZE_RB_BITMAP, T::N) is a fixed-size
        # array, not a variable-length list.
        constant = bool(alen) and bool(re.match(r"^[\w:]+$", alen)) and \
            ("::" in alen or alen.isupper())
        depth = len(it.loops) + (1 if alen and count is None and not constant else 0)
        out.append(Item(it.path, name, it.width, it.signed, depth, count,
                        info={"line": it.line, "file": it.file, "conds": it.conds,
                              "expr": it.expr}))
    return out


# ------------------------------------------------------------------- align

GAP = -0.4


def score(c: Item, k: Item):
    """Match score and its parts for code item c against canonical item k."""
    if c.is_container != k.is_container:
        return -9.0, {}
    ns = name_sim(c.name, k.name)
    parts = {"name": round(ns, 3)}
    s = 2.0 * ns - 0.9
    if not c.is_container:
        if c.width and k.width:
            parts["width"] = "equal" if c.width == k.width else f"code {c.width} vs spec {k.width}"
            s += 0.6 if c.width == k.width else -0.3
        if c.count and k.count:
            parts["count"] = "equal" if c.count == k.count else f"code {c.count} vs spec {k.count}"
            s += 0.3 if c.count == k.count else -0.2
    parts["depth"] = "equal" if c.depth == k.depth else f"code {c.depth} vs spec {k.depth}"
    s += 0.3 if c.depth == k.depth else -0.3
    return s, parts


def local_align(code, canon):
    """Smith-Waterman: best-scoring ordered matching of code[i] to canon[j]."""
    n, m = len(code), len(canon)
    H = [[0.0] * (m + 1) for _ in range(n + 1)]
    P = [[0] * (m + 1) for _ in range(n + 1)]  # 1 diag, 2 up, 3 left
    best, bi, bj = 0.0, 0, 0
    cache = {}
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            s, _ = cache.setdefault((i, j), score(code[i - 1], canon[j - 1]))
            options = (0.0, H[i - 1][j - 1] + s, H[i - 1][j] + GAP, H[i][j - 1] + GAP)
            v = max(options)
            H[i][j], P[i][j] = v, options.index(v)
            if v > best:
                best, bi, bj = v, i, j
    pairs, i, j = [], bi, bj
    while i > 0 and j > 0 and H[i][j] > 0:
        p = P[i][j]
        if p == 1:
            s, parts = score(code[i - 1], canon[j - 1])
            pairs.append((i - 1, j - 1, s, parts))
            i, j = i - 1, j - 1
        elif p == 2:
            i -= 1
        elif p == 3:
            j -= 1
        else:
            break
    return best, list(reversed(pairs))
