---
name: telco-kb
description: Answer 5G FAPI questions from the telco-kb knowledge base - SCF FAPI specs (SCF222 v10 and companions), the 3GPP specs they cite, and how OAI, NVIDIA Aerial, OCUDU and xFAPI implement each field, P5 TLV and message, plus their quirks and runtime log lines; and the 5G cores (free5GC, SD-Core, Open5GS, OAI CN5G, Magma, Ella Core, eUPF): the newest SBI OpenAPI schemas with which core models carry each property, their code, logs and core 3GPP specs (23.501/502, 24.501, 38.413, 29.244, 29.281, 38.415, 29.5xx), with each core's NGAP/NAS/PFCP codec and per-NF IE usage, and GTP-U / PDU Session Container (QFI, RQI, ...) support of each UPF and gNB; F1AP (CU-DU) and E1AP (CU-CP - CU-UP) messages and IEs with the OAI and OCUDU code that sets and reads each; and every other 3GPP spec (newest version, Rel-20/21 included, plus the Rel-17 and Rel-18 versions), IETF RFCs, ETSI NFV Release 5 and the O-RAN Alliance specs (A1, E2, O1, O2, fronthaul CUS/M-plane, R1, security, ...) as citable clauses and tables. Use for L1/L2 integration and interoperability questions, "what does this log line mean" in an OAI/Aerial/OCUDU/xFAPI deployment, which TLVs one stack sends and another applies, or where a FAPI field lives in code. Requires the telco-kb MCP server (or REST API) and a bearer token.
---

<!--
SPDX-FileCopyrightText: 2026 TOSSI Foundation
SPDX-License-Identifier: Apache-2.0
-->

# telco-kb: cited answers about FAPI, RAN stacks and 5G cores

The knowledge base holds facts, not opinions: every tool result carries a citation (a URN
or a `repo:path:line` location). You do the reasoning; you cite what the tools returned.

## Connect

MCP server `telco-kb`, streamable HTTP, every request with `Authorization: Bearer <token>`:

```json
{"mcpServers": {"telco-kb": {"type": "http", "url": "http://<host>:16081/mcp",
                          "headers": {"Authorization": "Bearer <token>"}}}}
```

`<host>` is the address the operator gives you (LAN, Tailscale, or `127.0.0.1` through an
SSH tunnel). Without MCP, the same functions are GET endpoints on port 16080 (REST).

## Which tool first

| The question | First call |
|---|---|
| Quotes a runtime log line | `explain_log(line)` |
| Which PARAM/CONFIG TLVs one stack sends and what another does with them | `tlv_support(sender, receiver)`; read its `summary` first |
| Anything else | `context_pack(question)` |

Then check details: `lookup` (any URN; a `repo:path:line` returns the code), `field`,
`compare`, `message`, `quirks`, `code_search`, `read_code`, `search`. To see code, call
`read_code` on a location a tool printed instead of searching again. Stop once the evidence
answers the question; about 12 tool rounds is enough for hard questions.

Tool parameters and outputs: [references/tools.md](references/tools.md).

## Cite

- Cite every factual statement in square brackets exactly as a tool printed it:
  `[fapi:222.10.00/3.4.2.2-1/bwp-Size]`, `[tlv:aerial-cuda-accelerated-ran+default/CONFIG/0xa010]`,
  `[oai/openairinterface5g:openair2/LAYER2/NR_MAC_gNB/config.c:1202]`.
- Cite only identifiers that appear in tool results. Never compose, guess or shorten one.
- URN schemes and what each identifies: [references/citations.md](references/citations.md).

## Trust

- Spec text and code are quoted from source.
- Bindings, quirks and TLV rows are machine-derived; state `proposed` means not yet reviewed
  by an engineer. Say so when an answer rests on one.
- A quirk records a difference, not necessarily a bug.
- If the tools do not contain the answer, say what is missing; do not fill it in from memory.

## Check your answer

Before showing an answer, confirm each citation appears in a tool result of this
conversation. A citation that does not, but resolves with `lookup`, is real but unverified
here; one that does not resolve was invented: remove the claim or find the real source. The
`telco-kb-client` package does this check (`check_citations`).
