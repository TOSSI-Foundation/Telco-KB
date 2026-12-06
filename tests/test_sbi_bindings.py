# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Model extraction for the three model formats. Run: .venv/bin/python tests/test_sbi_bindings.py"""

import tempfile
from pathlib import Path

from telco_kb.sbi_bindings import models, name_variants, norm

GO = '''/* Source file: 3GPP TS 29.572 V17.1.0 */
type GADShape struct {
\tShape SupportedGADShapes `json:"shape" yaml:"shape"`
}

type Point struct {
\tGADShape
\tPoint GeographicalCoordinates `json:"point,omitempty"`
\tSkip string `json:"-"`
}
'''
C = '''cJSON *OpenAPI_tai_convertToJSON(OpenAPI_tai_t *tai) {
    if (cJSON_AddStringToObject(item, "tac", tai->tac) == NULL) {
    cJSON *plmn_id = cJSON_GetObjectItemCaseSensitive(taiJSON, "plmnId");
'''
CPP = '''void to_json(nlohmann::json& j, const Tai& o) {
  j["plmnId"] = o.m_PlmnId;
  j["tac"] = o.m_Tac;
}
'''

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    for name, text in (("m.go", GO), ("tai.c", C), ("Tai.cpp", CPP)):
        (root / name).write_text(text)
    go = {t: (k, r) for t, k, _, r in models(root, {"lang": "go", "glob": "*.go"})}
    assert go["Point"][0] == {"shape": ("Shape", 3), "point": ("Point", 8)}, go["Point"]
    assert go["Point"][1] == "TS 29.572 V17.1.0"
    [(t, keys, _, _)] = models(root, {"lang": "c", "glob": "*.c"})
    assert t == "tai" and keys == {"tac": ("tac", 2), "plmnId": ("plmnId", 3)}, keys
    [(t, keys, _, _)] = models(root, {"lang": "cpp", "glob": "*.cpp"})
    assert t == "Tai" and keys == {"plmnId": ("m_PlmnId", 2), "tac": ("m_Tac", 3)}, keys
assert norm("ue_context_transfer_req_data") == norm("UeContextTransferReqData")
assert norm("UeContextTransferReqData") in name_variants("Amf_Comm_UeContextTransferReqData")
print("ok")
