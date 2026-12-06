# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""ie_codecs: OAI's ASN.1 grammar and OCUDU's generated C++ give (message, IE id, member)."""
import tempfile
from pathlib import Path

from telco_kb.ie_codecs import extract

root = Path(tempfile.mkdtemp())
(root / "g.asn").write_text("""
id-gNB-CU-UE-F1AP-ID ProtocolIE-ID ::= 40
id-SpCell-ID ProtocolIE-ID ::= 63
UEContextSetupRequestIEs F1AP-PROTOCOL-IES ::= {
    { ID id-gNB-CU-UE-F1AP-ID CRITICALITY reject TYPE GNB-CU-UE-F1AP-ID PRESENCE mandatory }|
    { ID id-SpCell-ID CRITICALITY reject TYPE NRCGI PRESENCE mandatory },
    ...
}
""")
got = extract(root, {"style": "asn1_grammar", "prefix": "F1AP", "glob": "*.asn"})
assert [(c, e, i, n) for c, e, i, n, *_ in got] == [
    ("UEContextSetupRequest", False, 40, "gNB-CU-UE-F1AP-ID"), ("UEContextSetupRequest", False, 63, "SpCell-ID")], got

(root / "f1ap.h").write_text("struct init_msg_c {\n struct types_opts {\n enum options { reset, ue_context_setup_request, nulltype } value;")
(root / "f1ap.cpp").write_text('const char* f1ap_elem_procs_o::init_msg_c::types_opts::to_string() const\n{\n'
                               '  static const char* names[] = {"Reset", "UEContextSetupRequest"};\n')
(root / "pdu.cpp").write_text("""OCUDUASN_CODE ue_context_setup_request_ies_container::pack(bit_ref& bref) const
{
  {
    HANDLE_CODE(pack_integer(bref, (uint32_t)40, (uint32_t)0u, (uint32_t)65535u, false, true));
    HANDLE_CODE(crit_e{crit_e::reject}.pack(bref));
    varlength_field_pack_guard varlen_scope(bref, true);
    HANDLE_CODE(pack_integer(bref, gnb_cu_ue_f1ap_id, (uint64_t)0u, (uint64_t)4294967295u, false, true));
  }
  if (sp_cell_id_present) {
    HANDLE_CODE(pack_integer(bref, (uint32_t)63, (uint32_t)0u, (uint32_t)65535u, false, true));
    HANDLE_CODE(crit_e{crit_e::reject}.pack(bref));
    varlength_field_pack_guard varlen_scope(bref, true);
    HANDLE_CODE(sp_cell_id.pack(bref));
  }
}
""")
got = extract(root, {"style": "ocudu_asn1", "glob": "pdu.cpp", "h": "f1ap.h", "cpp": "f1ap.cpp",
                     "cls": "f1ap_elem_procs_o"})
assert [(c, i, n) for c, _, i, n, *_ in got] == [
    ("UEContextSetupRequest", 40, "gnb_cu_ue_f1ap_id"), ("UEContextSetupRequest", 63, "sp_cell_id")], got
print("ok")
