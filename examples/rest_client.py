# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""telco-kb from plain Python: pip install ./client, then
   TELCO_KB_URL=http://127.0.0.1:16080 TELCO_KB_TOKEN=... python rest_client.py"""

from telco_kb_client import TelcoKB

kb = TelcoKB()
print(kb.context_pack("How is the PDSCH BWP size carried by each stack?", budget_tokens=2000))
print(kb.explain_log("[L1->L2 P7] UCI.ind unsupported pdu_type=0 (PUSCH UCI not translated); "
                     "dropping indication.", mode="OAI_OCUDU")["matches"][0]["code_location"])
print(kb.tlv_support("openairinterface5g+aerial", "aerial-cuda-accelerated-ran+default")["summary"])
