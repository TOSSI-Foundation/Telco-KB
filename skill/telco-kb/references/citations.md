<!--
SPDX-FileCopyrightText: 2026 TOSSI Foundation
SPDX-License-Identifier: Apache-2.0
-->

# Citations

| Scheme | Identifies | Example |
|---|---|---|
| `spec:` | Spec document, clause or table (SCF, 3GPP incl. older Rel-17/18 versions, O-RAN, IETF, ETSI) | `spec:scf/222/222.10.00/3.3.3`, `spec:3gpp/38.212/19.4.0/6.3.2.1.5`, `spec:oran/WG4.CUS/22.00/7.5.2`, `spec:ietf/RFC791/1/3.1` |
| `fapi:` | Canonical FAPI message, structure or field | `fapi:222.10.00/msg/CONFIG.request`, `fapi:222.10.00/3.4.2.2-1/bwp-Size` |
| `sbi:` | A 5G core SBI schema, property or operation (newest 3GPP OpenAPI) | `sbi:29.518/Namf_Communication/UeContextTransferReqData/accessType`, `sbi:29.518/Namf_Communication/op/UEContextTransfer` |
| `ngap:` `f1ap:` `e1ap:` `nas:` `pfcp:` `gtpu:` | NGAP (38.413), F1AP (38.473), E1AP (37.483), 5G NAS (24.501), PFCP (29.244), GTP-U (29.281) message, IE or IE type; `gtpu:29.281/Message_Types/*`, `gtpu:29.281/Extension_Header_Types/*` and the 38.415 PDU Session Container frames | `gtpu:38.415/DL_PDU_SESSION_INFORMATION/QoS_Flow_Identifier`, `ngap:38.413/msg/InitialUEMessage`, `ngap:38.413/InitialUEMessage/RAN-UE-NGAP-ID`, `f1ap:38.473/UEContextSetupRequest/SpCell-ID`, `e1ap:37.483/msg/BearerContextSetupRequest`, `nas:24.501/REGISTRATION_REQUEST/UE_security_capability`, `pfcp:29.244/Create_PDR/PDR_ID` |
| `bind:` | How one build carries a field (repo + profile + code path; `stack/repo` where two stacks share a repo name) | `bind:OCUDU-RAN__fapi_split+default/ocudu::fapi::dl_pdsch_pdu.bwp.stop`, `bind:free5gc/openapi+default/Amf_Comm_UeContextTransferReqData.AccessType` |
| `tlv:` | What one build does with one P5 tag, or its unknown-tag behaviour | `tlv:aerial-cuda-accelerated-ran+default/CONFIG/0xa010` |
| `quirk:` | A recorded deviation with its evidence | `quirk:aerial/config-tlv-0x1023-value-not-read` |
| `code:` | A struct as laid out in one implementation | `code:aerial/aerial-cuda-accelerated-ran/scf_fapi_digBeam_t` |
| `log:` | A logging call site | `log:oai/openairinterface5g/openair2/LAYER2/NR_MAC_gNB/config.c:1202` |
| `repo:path:line` | Source location (range: `repo:path:start-end`) | `oai/openairinterface5g:openair2/LAYER2/NR_MAC_gNB/config.c:1202` |

`lookup` resolves every scheme. A field URN names its SCF table (`3.4.2.2-1` = PDSCH PDU)
and, for P5 fields, its TLV tag. An SBI URN names the TS, the API and the schema (`op/` = an
operation); `field` on an SBI property lists every core that (de)serialises it.
