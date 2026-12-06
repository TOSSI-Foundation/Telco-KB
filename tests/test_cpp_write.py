# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""ie_usage.cpp_write: which OCUDU ASN.1 member accesses write the IE (sends) and which read it."""
from telco_kb.ie_usage import CPP_MEMBER, cpp_write


def write(code):
    return cpp_write(code, CPP_MEMBER.search(code))


assert write("req->gnb_du_ue_f1ap_id = 5;")
assert write("req->drbs_to_be_setup_list_present = true;")
assert write("req->cu_to_du_rrc_info.meas_cfg = x;")
assert write("req->sp_cell_id.nr_cell_id.from_number(3);")
assert write("req->cause.set_radio_network() = y;")
assert write("req->drbs_to_be_setup_list.push_back(item);")
assert write("auto& drbs = req->drbs_to_be_setup_list;")
assert not write("const auto& drbs = msg->drbs_to_be_setup_list;")
assert not write("if (msg->sp_cell_id_present) {")
assert not write("x = msg->gnb_cu_ue_f1ap_id;")
assert not write("auto p = plmn(msg->sp_cell_id.plmn_id.to_bytes());")
assert not write("if (msg->rrc_container == y) {")
print("ok")

from telco_kb.ie_usage import cpp_direction


def direction(code, ctx):
    return cpp_direction(code, CPP_MEMBER.search(code), ctx)


built = "void fill(asn1::e1ap::bearer_context_setup_request_s& asn1_request, const e1ap_req& request) {"
got = "bool fill(e1ap_req& request, const asn1::e1ap::bearer_context_setup_request_s& asn1_request) {"
assert direction("asn1_request->security_info.security_algorithm.x = y;", built) == "sends"
assert direction("to_asn1(asn1_request->cu_to_du_rrc_info, request.x);", built) == "sends"
assert direction("if (asn1_request->gnb_du_ue_f1ap_id_present) {", built) is None    # own message
assert direction("x = asn1_request->security_info.security_algorithm.y;", got) == "handles"
assert direction("to_internal(asn1_request->cu_to_du_rrc_info, out);", got) == "handles"
print("ok")
assert direction("fill_list(x, asn1_request->drbs_to_be_setup_list);", built) == "sends"
assert direction("while (asn1_request->gnb_du_ue_f1ap_id_present) {", built) is None
print("ok")
pad = "x" * 300 + ";\n"           # the call check must look before the variable, wherever it is
assert direction(pad + "  to_asn1(asn1_request->cu_to_du_rrc_info, request.x);", built) == "sends"
print("ok")
