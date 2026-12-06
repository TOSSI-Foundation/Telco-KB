# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""GTP-U site classification. Run: .venv/bin/python tests/test_gtpu_support.py"""

import tempfile
from pathlib import Path

from telco_kb.gtpu_support import constants, frame_of, scan

H = '''#define GTPU_ECHO_REQUEST (1)
#define GTPU_ECHO_RESPONSE (2)
#define GTPU_G_PDU (255)
#define GTPU_EXT_TYPE_PDU_SESSION_CONTAINER (0x85)
'''
C = '''static int handle_gtpu(struct gtpuhdr *gtp) {
    switch (gtp->message_type) {
    case GTPU_ECHO_REQUEST:
        return reply(GTPU_ECHO_RESPONSE);
    }
    if (gtp->message_type == GTPU_G_PDU)
        return 1;
}
static void fill_psc(struct psc *ext, int qfi) {
    ext->next = GTPU_EXT_TYPE_PDU_SESSION_CONTAINER;
    ext->qfi = qfi;
}
static int parse_ul(struct psc *ext) {
    return ext->qfi;
}
'''
MSG = "gtpu:29.281/Message_Types/"
EXT = "gtpu:29.281/Extension_Header_Types/"
by_kind = {"msg": {1: (MSG[:-1], MSG + "Echo_Request"), 2: (MSG[:-1], MSG + "Echo_Response"),
                   255: (MSG[:-1], MSG + "G-PDU")},
           "ext": {0x85: (EXT[:-1], EXT + "PDU_Session_Container")}, "ie": {}}
frames = {d: {"QoS_Flow_Identifier": (f"gtpu:38.415/{d.upper()}", f"gtpu:38.415/{d.upper()}/QFI")}
          for d in ("dl", "ul")}

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "gtpu.h").write_text(H)
    (root / "upf.c").write_text(C)
    cfg = {"role": "upf", "glob": ["upf.c"], "frames": ["upf.c"], "members": {r"->(qfi)\b": "QoS_Flow_Identifier"},
           "consts": [{"glob": "gtpu.h", "re": r"#define (GTPU_(?!EXT)\w+) \((\d+)\)", "kind": "msg"},
                      {"glob": "gtpu.h", "re": r"#define (GTPU_EXT_TYPE_\w+) \((0x\w+)\)", "kind": "ext"}]}
    consts = constants(root, cfg)
    assert {(n, v) for n, _, v, _, _ in consts} == {("GTPU_ECHO_REQUEST", 1), ("GTPU_ECHO_RESPONSE", 2),
                                                    ("GTPU_G_PDU", 255), ("GTPU_EXT_TYPE_PDU_SESSION_CONTAINER", 0x85)}
    got = {(f.rsplit("/", 1)[1], d) for (_, f, d) in scan(root, cfg, consts, by_kind, frames)}
    assert got == {("Echo_Request", "handles"), ("Echo_Response", "sends"), ("G-PDU", "handles"),
                   ("PDU_Session_Container", "sends"), ("QFI", "sends"), ("QFI", "handles")}, got
    hits = scan(root, cfg, consts, by_kind, frames)
    assert ("gtpu:38.415/DL", "gtpu:38.415/DL/QFI", "sends") in hits      # a UPF sends DL ...
    assert ("gtpu:38.415/UL", "gtpu:38.415/UL/QFI", "handles") in hits    # ... and reads UL

assert frame_of("x.u.ul.", "", "sends", "upf") == "ul"          # an explicit ul wins over the role
assert frame_of("", "void pack(dl_pdu_info &x)", "handles", "ran") == "dl"
assert frame_of("", "", "sends", "ran") == "ul"
print("ok")
