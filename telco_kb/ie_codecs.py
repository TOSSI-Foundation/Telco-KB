# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Bind each core's (and gNB's) protocol codec to the canonical IEs (ap_canonical.py) by IE id.

For every message (and IE extension set) the codec knows, each IE it can encode/decode is
bound to the canonical IE with the same id (method 'ie_id', exact). Canonical IEs a core's
codec lacks are what that core cannot carry: one proposed quirk per mandatory IE missing
from a message the codec has, and one summary quirk per core with every missing IE and
message.

Usage: python -m telco_kb.ie_codecs
"""

import json
import re
from collections import defaultdict
from pathlib import Path

import psycopg
import yaml

from . import ap_canonical, config
from .sbi_bindings import ensure_code_version

CODECS_FILE = config.AI_ROOT / "ie_codecs.yaml"
ASN1C_IOS = re.compile(r"asn_IOS_(?:NGAP|Ngap)_(\w+?)_?(Ext)?IEs_\d+_rows\[\]\s*=\s*\{(.*?)\};", re.S)
ASN1C_ID = re.compile(r"_(?:NGAP|Ngap)_id_(\w+)\s*\}")
ASN1C_DEF = re.compile(r"#define\s+(?:NGAP|Ngap)_ProtocolIE_ID_id_(\w+)[\s\\]+\(\(\w+\)\s*(\d+)\)")
GO_APER = re.compile(r"^type (\w+?)(IEsValue|ExtIEsExtensionValue) struct \{\n(.*?)^\}", re.M | re.S)
GO_REF = re.compile(r"^\s*(\w+)\s+\S+\s+`aper:\"referenceFieldValue:(\d+)", re.M)
GO_TYPE = re.compile(r"^type (\w+) struct", re.M)


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def tag_key(proto, tag):
    if proto != "nas":
        return int(tag) if tag and tag.isdigit() else None
    if not tag:
        return None
    t = tag.strip().upper()
    if re.fullmatch(r"[0-9A-F]-", t):
        return ("h", int(t[0], 16))
    return ("f", int(t, 16)) if re.fullmatch(r"[0-9A-F]{1,2}", t) else None


def code_keys(proto, v):
    """Canonical keys a codec IE value may stand for (0xB0 / 0x0B / 0xB = type-1 IEI 'B-')."""
    if proto != "nas":
        return [v]
    keys = [("f", v)]
    if v & 0x0F == 0:
        keys.append(("h", v >> 4))
    if v < 0x10:
        keys.append(("h", v))
    return keys


def line_at(text, pos):
    return text.count("\n", 0, pos) + 1


def ocudu_names(root, cfg):
    """OCUDU's generated ASN.1 C++ spells messages short (gnb_du_cfg_upd); the type's to_string
    table gives the ASN.1 name in the same order (GNBDUConfigurationUpdate)."""
    h, cpp, out = (root / cfg["h"]).read_text(), (root / cfg["cpp"]).read_text(), {}
    for kind in ("init_msg_c", "successful_outcome_c", "unsuccessful_outcome_c"):
        s = re.search(rf"struct {kind} \{{.*?enum options \{{(.*?)\}}", h, re.S)
        n = re.search(rf"{cfg['cls']}::{kind}::types_opts::to_string\(\) const\s*\{{\s*static const char\* "
                      r"names\[\] = \{(.*?)\};", cpp, re.S)
        if s and n:
            out.update(zip(re.findall(r"\w+", s.group(1)), re.findall(r'"([^"]+)"', n.group(1))))
    return out


def extract(root, cfg):
    """[(container, ext, ie id, code name, file, line)]."""
    if cfg.get("also"):      # extra sources only for containers the primary one does not define
        primary = extract(root, {k: v for k, v in cfg.items() if k != "also"})
        have = {norm(c) for c, *_ in primary}
        return primary + [x for extra in cfg["also"] for x in extract(root, extra) if norm(x[0]) not in have]
    out = []
    files = sorted(root.glob(cfg["glob"]))
    if cfg["style"] == "asn1_grammar":      # OAI RAN: asn1c generates the codec from this grammar at build
        for path in files:
            text = path.read_text(errors="replace")
            consts, _, iesets, _ = ap_canonical.parse(text, cfg["prefix"])
            for name, ies in iesets.items():
                cont, ext = re.subn(r"-?ExtIEs$", "", name)
                cont = re.sub(r"-?IEs$", "", cont)
                start = text.find(name)
                for ie, *_ in ies:
                    if ie in consts:
                        out.append((cont, bool(ext), consts[ie], ie[3:], str(path.relative_to(root)),
                                    line_at(text, text.find(ie, start))))
    elif cfg["style"] == "ocudu_asn1":      # OCUDU: <msg>_ies_container::pack writes each IE id
        names = ocudu_names(root, cfg)
        # ponytail: message containers only; the *_ext_ies of IE types are skipped (no name table)
        for path in files:
            text = path.read_text(errors="replace")
            for m in re.finditer(r"^OCUDUASN_CODE (\w+)_ies_container::pack\(bit_ref& bref\) const\n\{(.*?)^\}",
                                 text, re.M | re.S):
                if m.group(1) not in names:
                    continue
                for i in re.finditer(r"pack_integer\(bref, \(uint32_t\)(\d+), \(uint32_t\)0u, \(uint32_t\)65535u"
                                     r".*?varlen_scope\(bref, true\);\s*HANDLE_CODE\((?:\w+\(bref,\s*)?(\w+)",
                                     m.group(2), re.S):
                    out.append((names[m.group(1)], False, int(i.group(1)), i.group(2),
                                str(path.relative_to(root)), line_at(text, m.start(2) + i.start())))
    elif cfg["style"] == "asn1c":
        ids = {n: int(v) for n, v in ASN1C_DEF.findall((root / cfg["ids"]).read_text())}
        for path in files:
            text = path.read_text(errors="replace")
            for m in ASN1C_IOS.finditer(text):
                for i in ASN1C_ID.finditer(m.group(3)):
                    if i.group(1) in ids:
                        out.append((m.group(1), bool(m.group(2)), ids[i.group(1)], i.group(1),
                                    str(path.relative_to(root)), line_at(text, m.start(3) + i.start())))
    elif cfg["style"] == "go_ref_comment":     # free5GC ngap/ie: <X>IEs structs, // refFieldVal:139
        for path in files:
            text = path.read_text(errors="replace")
            for m in re.finditer(r"^type (\w+?)(Ext)?IEs struct \{\n(.*?)^\}", text, re.M | re.S):
                for r in re.finditer(r"^\s*(\w+)\s+\S+\s*//.*?(?:referenceFieldValue|refFieldVal):(\d+)",
                                     m.group(3), re.M):
                    out.append((m.group(1), bool(m.group(2)), int(r.group(2)), r.group(1),
                                str(path.relative_to(root)), line_at(text, m.start(3) + r.start())))
    elif cfg["style"] == "go_aper":
        for path in files:
            text = path.read_text(errors="replace")
            for m in GO_APER.finditer(text):
                for r in GO_REF.finditer(m.group(3)):
                    out.append((m.group(1), m.group(2) != "IEsValue", int(r.group(2)), r.group(1),
                                str(path.relative_to(root)), line_at(text, m.start(3) + r.start())))
    elif cfg["style"] == "go_iespec":      # Ella: var <x>IEs = []ieSpec[Msg]{...} or helper[M](...)
        pre = cfg["prefix"]
        ids = {n: int(v) for n, v in re.findall(rf"^\s*{pre}(\w+)\s+(?:\w+\s+)?=\s*(\d+)",
                                                 (root / cfg["ids"]).read_text(), re.M)}
        ref = re.compile(rf"\bid:\s*{pre}(\w+)")
        texts = {p: p.read_text(errors="replace") for p in files if not p.name.endswith("_test.go")}
        helpers = {}
        for text in texts.values():
            for h in re.finditer(r"^func (\w+)\[M any\]\(.*?^\}", text, re.M | re.S):
                helpers[h.group(1)] = [r.group(1) for r in ref.finditer(h.group(0))]
        for path, text in texts.items():
            for v in re.finditer(r"^var \w+IEs = (?:\[\]ieSpec\[(\w+)\]\{|(\w+)\()(.*?)^[})]", text,
                                 re.M | re.S):
                msg = v.group(1) or next(iter(re.findall(r"func\(m \*(\w+)\)", v.group(3))), None)
                names = [(r.group(1), v.start(3) + r.start()) for r in ref.finditer(v.group(3))]
                names += [(n, v.start()) for n in helpers.get(v.group(2), [])]
                for n, pos in names:
                    if msg and n in ids:
                        out.append((msg, False, ids[n], n, str(path.relative_to(root)), line_at(text, pos)))
    elif cfg["style"] == "nas_prefix":     # Open5GS: OGS_NAS_5GS_<MESSAGE>_<IE>_TYPE 0x2E, one header
        for path in files:
            text = path.read_text(errors="replace")
            for m in re.finditer(cfg["iei_re"], text, re.M):
                out.append((m.group(1), False, int(m.group(2), 16), m.group(1),
                            str(path.relative_to(root)), line_at(text, m.start())))
    elif cfg["style"] == "nas_struct":     # Ella: struct fields commented // IEI 0x2E
        for path in files:
            if path.name.endswith("_test.go"):
                continue
            text = path.read_text(errors="replace")
            for t in re.finditer(r"^type (\w+) struct \{\n(.*?)^\}", text, re.M | re.S):
                for f in re.finditer(r"^\s*(\w+)\s.*//.*?\bIEI 0x([0-9A-Fa-f]+)", t.group(2), re.M):
                    out.append((t.group(1), False, int(f.group(2), 16), f.group(1),
                                str(path.relative_to(root)), line_at(text, t.start(2) + f.start())))
    elif cfg["style"] == "nas_file":       # one message per file: IEI constants or references
        values = {}
        for src in cfg.get("ids", []):    # IEI values by constant name (OAI kIei<Name> = 0x2e)
            for f in sorted(root.glob(src["glob"])):
                values.update({n: int(v, 16) for n, v in re.findall(src["re"], f.read_text(errors="replace"))})
        for path in files:
            if path.name.endswith("_test.go"):
                continue
            text = path.read_text(errors="replace")
            cont = re.sub(cfg.get("strip", "^$"), "", path.stem)
            seen = set()
            for m in re.finditer(cfg["iei_re"], text, re.M):
                v = values.get(m.group(1)) if values else int(m.group(2), 16)
                if v is not None and m.group(1) not in seen:
                    seen.add(m.group(1))
                    out.append((cont, False, v, m.group(1), str(path.relative_to(root)),
                                line_at(text, m.start())))
    elif cfg["style"] == "go_tlv":         # free5GC PFCP: struct fields tagged tlv:"56"
        for path in files:
            text = path.read_text(errors="replace")
            for t in re.finditer(r"^type (\w+) struct \{\n(.*?)^\}", text, re.M | re.S):
                for f in re.finditer(r'^\s*(\w+)\s.*`tlv:"(\d+)"', t.group(2), re.M):
                    out.append((t.group(1), False, int(f.group(2)), f.group(1),
                                str(path.relative_to(root)), line_at(text, t.start(2) + f.start())))
    elif cfg["style"] == "c_members":      # C/C++ structs whose member types name the IE type
        values = {}
        for src in cfg["ids"]:
            for f in sorted(root.glob(src["glob"])):
                values.update({norm(n): int(v) for n, v in re.findall(src["re"], f.read_text(errors="replace"))})
        for src in cfg.get("type_ids", []):   # OAI: pdr_id_t is PFCP_IE_PACKET_DETECTION_RULE_ID
            for f in sorted(root.glob(src["glob"])):
                for t, c in re.findall(src["re"], f.read_text(errors="replace")):
                    if norm(c) in values:
                        values[norm(t)] = values[norm(c)]
        for path in files:
            text = path.read_text(errors="replace")
            for t in re.finditer(cfg["struct_re"], text, re.M | re.S):
                for f in re.finditer(cfg["member_re"], t.group(2)):
                    v = values.get(norm(f.group(1)))
                    if v is not None:
                        out.append((t.group(1), False, v, f.group(2), str(path.relative_to(root)),
                                    line_at(text, t.start(2) + f.start())))
    elif cfg["style"] == "go_case_assign":     # go-pfcp: case ie.CreatePDR: m.CreatePDR = ...
        ids = {n: int(v) for n, v in re.findall(r"^\s*(\w+)\s+(?:uint16|IEType)\s*=\s*(\d+)",
                                                 (root / cfg["ids"]).read_text(), re.M)}
        for path in files:
            if path.name.endswith("_test.go"):
                continue
            text = path.read_text(errors="replace")
            t = GO_TYPE.search(text)
            if not t:
                continue
            for c in re.finditer(r"case ie\.(\w+):\s*\n\s*m\.(\w+)\s*=", text):
                if c.group(1) in ids:
                    out.append((t.group(1), False, ids[c.group(1)], c.group(2),
                                str(path.relative_to(root)), line_at(text, c.start())))
    else:        # go_ids: the file's first struct is the message, its IE ids by constant name
        pre = cfg["prefix"]
        ids = {n: int(v) for n, v in re.findall(rf"^\s*{pre}(\w+)\s+(?:\w+\s+)?=\s*(\d+)",
                                                 (root / cfg["ids"]).read_text(), re.M)}
        ref = re.compile(rf"\b{pre}([A-Z]\w*)\b")
        for path in files:
            if path.name.endswith("_test.go") or path.name == Path(cfg["ids"]).name:
                continue
            text = path.read_text(errors="replace")
            for t in GO_TYPE.finditer(text):      # every message struct, its IEs up to the next type
                end = next((x.start() for x in GO_TYPE.finditer(text, t.end())), len(text))
                seen = set()
                for r in ref.finditer(text, t.end(), end):
                    if r.group(1) in ids and r.group(1) not in seen:
                        seen.add(r.group(1))
                        out.append((t.group(1), False, ids[r.group(1)], r.group(1),
                                    str(path.relative_to(root)), line_at(text, r.start())))
    return out


def container(proto, name, structs, aliases=None):
    """The canonical structure a codec container stands for. NAS names differ in form
    (RegistrationRequest, REGISTRATION_REQUEST_UE_..., deregistration_request_ue_originating)."""
    for prefix, label in (aliases or {}).items():      # names a core spells its own way
        if name.startswith(prefix):
            return structs.get(norm(label))
    n = norm(name)
    if n in structs or f"{proto}{n}" in structs:      # session_establishment_request -> PFCP ...
        return structs.get(n) or structs[f"{proto}{n}"]
    if proto != "nas":       # PFCP spellings: UsageReportPFCPSessionReportRequest, ForwardingParametersIEInFAR
        loose = lambda x: re.sub(r"pfcp|iewithin|iein|within|3gpp", "", x)
        n2, keys = loose(n), {loose(k): k for k in structs}
        if n2 in keys:
            return structs[keys[n2]]
        pref = [k for k in keys if len(k) >= 8 and n2.startswith(k)]
        return structs[keys[max(pref, key=len)]] if pref else None
    # Open5GS constants carry the IE after the message: the longest message name that prefixes
    pref = [k for k in structs if n.startswith(k)]
    if pref:
        return structs[max(pref, key=len)]
    # deregistration_request_ue_originating -> DEREGISTRATION REQUEST (UE originating ...)
    pref = [k for k in structs if k.startswith(n)]
    return structs[pref[0]] if len(pref) == 1 else None


def main():
    cfgs = yaml.safe_load(CODECS_FILE.read_text())
    with psycopg.connect(config.PG_DSN) as conn:
        conn.execute("""DELETE FROM vendor_binding WHERE method = 'ie_id' AND state = 'proposed'
                        AND evidence @> '[{"source": "ie_codec"}]'""")
        conn.execute("""DELETE FROM quirk WHERE state = 'proposed'
                        AND evidence @> '[{"source": "ie_codec"}]'""")
        for proto, cores in cfgs.items():
            structs = {}          # norm(label) -> (urn, kind, {ie id: (field id, urn, required)})
            for sid, urn, label, kind in conn.execute(
                    "SELECT id, urn, label, kind FROM fapi_structure WHERE urn LIKE %s",
                    (f"{proto}:%",)).fetchall():
                fields = {}
                for fid, furn, t, req in conn.execute(
                        "SELECT id, urn, tag, required FROM fapi_field WHERE structure_id = %s",
                        (sid,)):
                    k = tag_key(proto, t)
                    if k is not None:
                        fields[k] = (fid, furn, req)
                structs[norm(label)] = (urn, kind, fields)
            messages = {u for u, k, f in structs.values() if k == "message_body" and f}   # IE-less messages cannot be bound
            spec_rel = (conn.execute(
                """SELECT d.release FROM fapi_structure s JOIN spec_doc d ON d.id = s.spec_doc_id
                   WHERE s.urn LIKE %s LIMIT 1""", (f"{proto}:%",)).fetchone() or ["the spec"])[0]
            for key, cfg in cores.items():
                root = config.SOURCES_DIR / key
                if not root.exists():
                    print(f"[skip] {key}: not fetched")
                    continue
                cv_id = ensure_code_version(conn, key)
                known = defaultdict(set)          # structure urn -> IE ids the codec has
                rows, stats, extra = [], defaultdict(int), []
                for cont, ext, value, cname, rel, line in extract(root, cfg):
                    s = container(proto, cont, structs, cfg.get("containers"))
                    if not s:
                        stats["unknown_container"] += 1
                        continue
                    surn, _, fields = s
                    ie_id = next((k for k in code_keys(proto, value) if k in fields), value)
                    known[surn].add(ie_id)
                    if ie_id not in fields:
                        stats["ie_not_in_spec"] += 1
                        extra.append(f"{cont}.{cname}")
                        continue
                    rows.append((cv_id, f"{cont}.{cname}", fields[ie_id][0], json.dumps(
                        [{"source": "ie_codec", "protocol": proto, "file": rel, "line": line,
                          "ie_id": value, "confidence": 0.99}])))
                with conn.cursor() as cur:
                    cur.executemany(
                        """INSERT INTO vendor_binding (code_version_id, code_path, fapi_field_id, method,
                               deviations, state, confidence, evidence)
                           VALUES (%s, %s, %s, 'ie_id', '[]', 'proposed', 0.99, %s)
                           ON CONFLICT (code_version_id, code_path, fapi_field_id) DO NOTHING""", rows)
                missing_msgs = sorted(messages - set(known))
                missing = []                      # (structure urn, field urn, required)
                for surn, ids in known.items():
                    s = next(v for v in structs.values() if v[0] == surn)
                    missing += [(surn, furn, req) for i, (_, furn, req) in s[2].items() if i not in ids]
                stack, repo = key.split("/", 1)
                stack_id = conn.execute("SELECT id FROM stack WHERE name = %s", (stack,)).fetchone()[0]
                quirks = [(f"quirk:{stack}/{repo}/{proto}-missing/{furn.split(':', 1)[1]}", "field", furn,
                           f"{key}'s {proto.upper()} codec has {surn.rsplit('/', 1)[1]} but not its "
                           f"mandatory IE {furn.rsplit('/', 1)[1]} ({spec_rel})",
                           "every mandatory IE of a supported message is encodable and decodable",
                           [{"source": "ie_codec", "protocol": proto}])
                          for surn, furn, req in missing if req and proto != "nas"]
                quirks.append((f"quirk:{stack}/{repo}/{proto}-codec-coverage", "message", None,
                               f"{key}'s {proto.upper()} codec lacks {len(missing_msgs)} of "
                               f"{len(messages)} {spec_rel} messages/containers and {len(missing)} IEs of "
                               f"the ones it has (other release); IEs it lacks cannot be carried",
                               f"the codec covers the {spec_rel} messages and IEs",
                               [{"source": "ie_codec", "protocol": proto,
                                 "missing_messages": missing_msgs,
                                 "missing_ies": sorted(f for _, f, _ in missing)[:600],
                                 "missing_ie_count": len(missing),
                                 "ies_not_in_spec_container": extra[:300]}]))
                for urn, scope, subject, observed, expected, ev in quirks:
                    conn.execute(
                        """INSERT INTO quirk (urn, stack_id, scope, subject_urn, observed, expected,
                               state, evidence) VALUES (%s, %s, %s, %s, %s, %s, 'proposed', %s)
                           ON CONFLICT (urn) DO UPDATE SET observed = EXCLUDED.observed,
                               evidence = EXCLUDED.evidence WHERE quirk.state = 'proposed'""",
                        (urn, stack_id, scope, subject, observed, expected, json.dumps(ev)))
                print(f"[ok] {proto} {key}: {len(rows)} IE bindings, {len(known)} containers, "
                      f"missing {len(missing_msgs)} containers / {len(missing)} IEs "
                      f"({sum(1 for *_, r in missing if r)} mandatory), {dict(stats)}", flush=True)


if __name__ == "__main__":
    main()
