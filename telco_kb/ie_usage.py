# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Where each core's network functions, and each gNB's CU/DU, send and handle each canonical IE
(NGAP/NAS/PFCP, F1AP/E1AP).

The codec (ie_codecs.py) says which IEs a core can carry; this says which ones its AMF, SMF
or UPF code actually puts into a message ('sends') or reads from one ('handles'). Styles:
  ids      IE id constants: an assignment sends (ie->id = ..._id_X), a case label or a
           find-by-id handles; the message is the nearest message type named before the
           site in the same function (NGAP_InitialUEMessage_IEs_t, initialUEMessage, ...)
  members  typed message structs (free5GC, Ella, go-pfcp): a member set (Member: x,
           .Member = x) sends, a member read handles; members map to IEs through the
           codec's bindings
  methods  OAI C++ message classes: setX() sends, getX() handles; each method's IE ids come
           from the class implementation
  flags    presence flags (Open5GS NAS/PFCP): |= X_PRESENT / .presence = 1 sends,
           & X_PRESENT / .presence read handles
  cpp      OCUDU's generated ASN.1 C++ (cpp_members): msg->member = x / ->member_present = true
           sends, any other ->member read handles; members map to IEs through the codec
Heuristic, so every row is a finding to verify; sites carry file:line.

Usage: python -m telco_kb.ie_usage [--only KEY]
"""

import argparse
import json
import re
from collections import defaultdict

import psycopg
import yaml

from . import config
from .ie_codecs import container, norm, ocudu_names
from .log_index import GO_FUNC_RE, function_ranges, mask
from .sbi_bindings import ensure_code_version

USAGE_FILE = config.AI_ROOT / "ie_usage.yaml"
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
METHOD_CALL = re.compile(r"(?:->|\.)\s*((?:[Ss]et|[Gg]et)[A-Z]\w*)\s*\(")
GO_MEMBER = re.compile(r"(\.)?\b([A-Z]\w*)\b(\s*:(?!=)|\s*=(?![=]))?")


def files_of(root, cfg):
    globs = cfg["glob"] if isinstance(cfg["glob"], list) else [cfg["glob"]]
    skip = re.compile(cfg.get("exclude", r"_test\.go$|/test/|/tests/"))
    return sorted({p for g in globs for p in root.glob(g)
                   if p.is_file() and not skip.search(str(p.relative_to(root)))})


class Functions:
    """Enclosing function (start, name) of a position, Go or C/C++."""

    def __init__(self, masked, go):
        if go:
            starts = [(m.start(), m.group(1)) for m in GO_FUNC_RE.finditer(masked)]
            ends = [s for s, _ in starts[1:]] + [len(masked)]
            self.ranges = [(s, e, n) for (s, n), e in zip(starts, ends)]
        else:              # from the end of the previous statement, so the signature counts
            self.ranges = [(max(masked.rfind("}", 0, a), masked.rfind(";", 0, a)) + 1, b, n)
                           for a, b, n in function_ranges(masked)]

    def at(self, pos):
        best = None
        for a, b, name in self.ranges:
            if a <= pos <= b and (best is None or a > best[0]):
                best = (a, name)
        return best or (0, None)


def load_structs(conn, proto):
    """norm(label) -> (urn, kind, {norm(IE name): field urn}) for message bodies, plus all."""
    structs = {}
    for sid, urn, label, kind in conn.execute(
            "SELECT id, urn, label, kind FROM fapi_structure WHERE urn LIKE %s", (f"{proto}:%",)).fetchall():
        fields = {norm(n): u for u, n in conn.execute(
            "SELECT urn, name FROM fapi_field WHERE structure_id = %s", (sid,))}
        structs[norm(label)] = (urn, kind, fields)
    return structs


def member_map(conn, codec_key):
    """structure urn -> {member: field urn} from the codec's ie_id bindings."""
    out = defaultdict(dict)
    stack, repo = codec_key.split("/", 1)
    for path, furn, surn in conn.execute(
            """SELECT b.code_path, f.urn, s.urn FROM vendor_binding b
               JOIN fapi_field f ON f.id = b.fapi_field_id JOIN fapi_structure s ON s.id = f.structure_id
               JOIN code_version cv ON cv.id = b.code_version_id JOIN source_version sv ON sv.id = cv.source_version_id
               JOIN repo r ON r.id = sv.repo_id JOIN stack st ON st.id = r.stack_id
               WHERE b.method = 'ie_id' AND st.name = %s AND r.name = %s""", (stack, repo)):
        if "." in path:            # Container.member (GTP-U message-type bindings have no member)
            out[surn][path.split(".", 1)[1]] = furn
    return out


def method_map(root, cfg, strip):
    """(norm(class), method) -> [IE id names] from OAI's message class implementations."""
    out = defaultdict(set)
    member = re.compile(cfg.get("member_re", r"\bm_\w+"))
    for path in files_of(root, {"glob": cfg["lib"]}):
        text = path.read_text(errors="replace")
        masked = mask(text)
        by_class = defaultdict(list)
        for a, b, name in function_ranges(masked):
            if "::" in name:
                cls, meth = name.rsplit("::", 1)
                by_class[norm(re.sub(strip, "", cls.split("::")[-1]))].append((meth, text[a:b]))
        for cls, funcs in by_class.items():
            # encode/decode bodies: each IE id with the m_ members of its segment
            owner = defaultdict(set)              # m_member -> IE ids
            for meth, body in funcs:
                marks = list(re.finditer(cfg["id_re"], body))
                for i, m in enumerate(marks):
                    seg = body[m.start(): marks[i + 1].start() if i + 1 < len(marks) else len(body)]
                    for mem in set(member.findall(seg)):
                        owner[mem].add(m.group(1))
            for meth, body in funcs:
                if not re.match(r"(?:set|get)", meth, re.I):
                    continue
                ids = set(re.findall(cfg["id_re"], body))
                for mem in set(member.findall(body)):
                    if len(owner.get(mem, ())) == 1:          # a member that stands for one IE
                        ids |= owner[mem]
                if ids:
                    out[cls, meth] |= ids
    return out


def ie_field(fields, ie, loose):
    """Field urn for a normalised IE name: exact; loosely, the IE name ends with the field
    name (OGS_..._UE_SECURITY_CAPABILITY) or the field name ends with it (NewFSEID -> CP F-SEID)."""
    if ie in fields:
        return fields[ie]
    if not loose:
        return None
    a = [k for k in fields if len(k) > 3 and ie.endswith(k)]
    if a:
        return fields[max(a, key=len)]
    b = [k for k in fields if len(ie) > 3 and k.endswith(ie)]
    return fields[min(b, key=len)] if len(b) == 1 else None


BUILDER = re.compile(r"(?i)build|send|encode|^new|make|fill|create|prepare")


def literal_type(masked, pos):
    """Type name of the composite literal enclosing pos (&message.InitialContextSetupRequest{ ...)."""
    depth = 0
    for i in range(pos - 1, max(0, pos - 6000), -1):
        c = masked[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                m = re.search(r"([A-Za-z_]\w*)\s*$", masked[max(0, i - 120):i])
                return m.group(1) if m else None
            depth -= 1
    return None


C_PRESENCE = re.compile(r"(?:\.|->)(\w+)(?:\[[^\]]*\])?\.presence\b(\s*=(?!=))?")
CPP_MEMBER = re.compile(r"->(\w+?)(?:_present)?\b")
CPP_CHAIN = re.compile(r"(?:\s*(?:\.\s*\w+|\[[^\]]*\]|\(\)))*")
CPP_MUTATOR = re.compile(r"\.\s*(?:push_back|emplace_back|resize|append|assign|from_\w+|set_\w+|set)\s*\(")


def cpp_write(masked, m):
    """msg->ie = x, msg->ie.sub[i].x = y, msg->ie.push_back(..), msg->ie.set_x(), auto& v = msg->ie."""
    chain = CPP_CHAIN.match(masked, m.end())
    rest = masked[chain.end():chain.end() + 40]
    if re.match(r"\s*=(?!=)", rest) or re.match(r"\s*[-+*/|&]=", rest):
        return True
    if CPP_MUTATOR.search(masked[m.end():chain.end() + 40].split(";")[0]):
        return True
    return bool(re.search(r"(?<!const )\bauto\s*&\s*\w+\s*=\s*[\w.]*$", masked[max(0, m.start() - 80):m.start()]))


def cpp_direction(masked, m, ctx):
    """'sends' / 'handles' / None (a builder reading back its own message) for var->ie. The
    declaration of var in ctx (function so far + class header) decides: a received message is
    const (const ue_context_setup_request_s& msg), one being built is not."""
    v = re.search(r"(\w+)\s*$", masked[max(0, m.start() - 60):m.start()])
    var, vstart = (v.group(1), max(0, m.start() - 60) + v.start()) if v else (None, m.start())
    if var and re.search(rf"\bconst\s+[\w:<>]+\s*&?\s*\b{var}\b", ctx):
        return "handles"
    if var and re.search(rf"(?<!const )\b[\w:]+_s\s*&?\s+{var}\b", ctx):
        call = re.search(r"\b(\w+)\s*\((?:[^();]*,)?\s*$", masked[max(0, vstart - 200):vstart])
        arg = call and call.group(1) not in ("if", "while", "switch", "return", "for", "sizeof")
        return "sends" if cpp_write(masked, m) or arg else None
    return "sends" if cpp_write(masked, m) else "handles"


def member_names(conn, cfg):
    """structure urn -> {member as the NF code spells it: field urn}."""
    out = {}
    for surn, mm in member_map(conn, cfg["codec"]).items():
        label = surn.rsplit("/", 1)[1]
        names = {}
        for mem, furn in mm.items():
            if cfg.get("member_from"):             # free5GC NAS: RegReqIEIUESecCapability -> UESecCapability
                m = re.search(cfg["member_from"], mem)
                mem = m.group(1) if m else mem
            if cfg.get("member_strip"):            # SD-Core NAS: RegistrationRequestUESecurityCapability
                mem = re.sub(cfg["member_strip"], "", mem)
                if norm(mem).startswith(norm(label).replace("_", "")):
                    mem = mem[len(re.sub(r"[^A-Za-z0-9]", "", label)):] or mem
            names[mem] = furn
        out[surn] = names
    return out


def codec_types(cfg, proto, msgs):
    """norm(Go type) -> structure, from the codec's files (free5GC NAS: RegReq in registration_request.go)."""
    out = {}
    if cfg.get("names"):          # OCUDU: gnb_du_cfg_upd_s -> GNBDUConfigurationUpdate
        root = config.SOURCES_DIR / cfg["codec"]
        for short, full in ocudu_names(root, cfg["names"]).items():
            if norm(full) in msgs:
                out[norm(short)] = msgs[norm(full)]
    ct = cfg.get("codec_types")
    if not ct:
        return out
    root = config.SOURCES_DIR / cfg["codec"]
    for path in sorted(root.glob(ct["glob"])):
        t = re.search(r"^type (\w+) struct", path.read_text(errors="replace"), re.M)
        s = container(proto, path.stem, msgs, cfg.get("containers"))
        if t and s:
            out[norm(t.group(1))] = s
    return out


def scan(conn, proto, key, cfg, structs):
    root = config.SOURCES_DIR / key
    strip = cfg.get("strip", r"$^")
    msgs = structs
    aliases = codec_types(cfg, proto, msgs)
    cache = {}

    def resolve(name):            # identifier -> message structure, cached (the loose match is slow)
        if name not in cache:
            n = re.sub(strip, "", name)
            cache[name] = aliases.get(norm(n)) or (
                container(proto, n, msgs, cfg.get("containers")) if len(n) >= 6 else None)
        return cache[name]
    members = member_names(conn, cfg) if cfg.get("codec") else None
    methods = method_map(root, cfg, strip) if cfg.get("lib") else None
    hits = defaultdict(list)          # (structure urn, field urn, direction) -> sites
    unresolved = 0
    for path in files_of(root, cfg):
        text = path.read_text(errors="replace")
        masked = mask(text)
        go = path.suffix == ".go"
        funcs = Functions(masked, go)
        rel = str(path.relative_to(root))
        tokens = []                   # (pos, structure) of message types/variables named
        for m in IDENT.finditer(masked):
            s = resolve(m.group(0))
            if s and s[1] == "message_body":
                tokens.append((m.start(), s))
        line_of = lambda pos: masked.count("\n", 0, pos) + 1
        hdr = path.with_suffix(".h")      # OCUDU procedures keep the message as a class member (msg)
        hdr_masked = mask(hdr.read_text(errors="replace")) if cfg.get("cpp_members") and hdr.exists() else ""
        members_of_class = list({s[0]: s for s in map(resolve, IDENT.findall(hdr_masked))
                                 if s and s[1] == "message_body"}.values())

        def candidates(pos):
            start, fname = funcs.at(pos)
            out = [s for p, s in reversed(tokens) if start <= p < pos]
            if fname:              # handleInitialUEMessage, ngap_build_ng_setup_response
                s = resolve(re.sub(r"^(?:[Hh]andle|[Bb]uild|[Ss]end|ngap_(?:handle|build)_|"
                                   r"nas_5gs_(?:handle|build)_|gmm_(?:handle|build)_|"
                                   r"gsm_(?:handle|build)_)", "", fname.split("::")[-1]))
                if s:
                    out.append(s)
            if fname and "::" in fname:
                out += members_of_class
            return out, fname

        def record(s, furn, direction, pos, fname):
            sites = hits[s[0], furn, direction]
            if len(sites) < 8:
                sites.append({"file": rel, "line": line_of(pos), "function": fname})

        # IE names in the code: ids (ie->id = X, case X:) or constructors (ie.NewNodeID)
        for direction in ("sends", "handles"):
            for pat in cfg.get(direction, []):
                for m in re.finditer(pat, text if "(?P<cont>" in pat else masked):
                    ie = norm(m.group("ie"))
                    cands, fname = candidates(m.start())
                    if m.groupdict().get("cont"):
                        c = resolve(m.group("cont"))
                        cands = [c] + cands if c else cands
                    if cfg.get("ie_in_name"):          # OGS_NAS_5GS_<MESSAGE>_<IE>_PRESENT
                        c = resolve(m.group("ie"))
                        cands = [c] + cands if c else cands
                    loose = cfg.get("suffix_match") or cfg.get("ie_in_name")
                    s = furn = None
                    for c in filter(None, cands):
                        furn = ie_field(c[2], ie, loose)
                        if furn:
                            s = c
                            break
                    if not s:
                        unresolved += 1
                        continue
                    record(s, furn, direction, m.start(), fname)
        # typed members: Go Member: x / .Member = x / .Member; C .member.presence (= 1)
        if members is not None:
            pat = GO_MEMBER if go else CPP_MEMBER if cfg.get("cpp_members") else C_PRESENCE
            for m in pat.finditer(masked):
                if go:
                    dot, member, assign = m.groups()
                    if not dot and not (assign and ":" in assign):
                        continue
                elif cfg.get("cpp_members"):
                    fstart = funcs.at(m.start())[0]
                    d = cpp_direction(masked, m, masked[fstart:m.start()] + hdr_masked)
                    if d is None:
                        continue
                    member, assign = m.group(1), d == "sends"
                else:
                    member, assign = m.groups()
                cands, fname = candidates(m.start())
                if go and assign and not dot:       # Member: x counts inside a message literal only
                    lit = literal_type(masked, m.start())
                    s = resolve(lit) if lit else None
                    cands = [s] if s else []
                elif go and assign and not BUILDER.search(fname or ""):
                    continue                        # .Member = x in a handler copies into its own state
                elif not assign and BUILDER.search(fname or "") and not re.search(r"(?i)handle", fname or ""):
                    continue                        # a read in a builder reads the NF's own state
                s = next((c for c in cands if member in members.get(c[0], {})), None)
                if s:
                    record(s, members[s[0]][member], "sends" if assign else "handles", m.start(), fname)
        # OAI message classes: setX() / getX()
        if methods is not None:
            for m in METHOD_CALL.finditer(masked):
                cands, fname = candidates(m.start())
                owners = [c for c, meth in methods if meth == m.group(1)]
                if len(owners) == 1 and owners[0] in msgs:    # a method only one message class has
                    cands = cands + [msgs[owners[0]]]
                for s in cands:
                    ies = methods.get((norm(s[0].rsplit("/", 1)[1]), m.group(1)))
                    if ies:
                        for ie in ies:
                            k = norm(ie)
                            furn = s[2].get(k) or next((u for n, u in s[2].items() if k.endswith(n) and len(n) > 4), None)
                            if furn:
                                record(s, furn, "sends" if m.group(1).lower().startswith("set") else "handles",
                                       m.start(), fname)
                        break
    return hits, unresolved


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="limit to this stack/repo")
    a = ap.parse_args()
    cfgs = yaml.safe_load(USAGE_FILE.read_text())
    with psycopg.connect(config.PG_DSN) as conn:
        for proto, nfs in cfgs.items():
            structs = load_structs(conn, proto)
            for key, cfg in nfs.items():
                if a.only and key != a.only:
                    continue
                if not (config.SOURCES_DIR / key).exists():
                    print(f"[skip] {key}: not fetched")
                    continue
                cv_id = ensure_code_version(conn, key)
                hits, unresolved = scan(conn, proto, key, cfg, structs)
                conn.execute("DELETE FROM ie_usage WHERE code_version_id = %s AND protocol = %s",
                             (cv_id, proto))
                with conn.cursor() as cur:
                    cur.executemany(
                        """INSERT INTO ie_usage (code_version_id, protocol, structure_urn, field_urn,
                               direction, sites) VALUES (%s, %s, %s, %s, %s, %s)
                           ON CONFLICT (code_version_id, field_urn, direction) DO NOTHING""",
                        [(cv_id, proto, s, f, d, json.dumps(sites)) for (s, f, d), sites in hits.items()])
                n = defaultdict(int)
                for (_, _, d) in hits:
                    n[d] += 1
                msgs = len({s for s, _, _ in hits})
                print(f"[ok] {proto} {key}: {msgs} messages, sends {n['sends']} / handles "
                      f"{n['handles']} IEs, {unresolved} sites unresolved", flush=True)


if __name__ == "__main__":
    main()
