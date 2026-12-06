<!--
SPDX-FileCopyrightText: 2026 TOSSI Foundation
SPDX-License-Identifier: Apache-2.0
-->

# telco-kb tools

All tools are read-only. MCP tools return text: `context_pack` returns Markdown, the others a
JSON document. A failed lookup returns `{"error": "..."}` instead of raising.

| Tool | Parameters | Returns |
|---|---|---|
| `context_pack` | `question`, `budget_tokens` = 6000 | Markdown briefing: messages, fields with each stack's bindings, P5 TLV support per field, quirks, spec text, code hits; every line cited |
| `explain_log` | `line` | Up to 3 matches: statement, code location and function, value printed per argument, FAPI messages and fields, linked quirks |
| `tlv_support` | `sender`, `receiver` (optional), `message` = `CONFIG` or `PARAM`, `tag` (optional) | One build: each P5 tag it sends and what its parser does. With a receiver: `summary` (unknown to receiver, discarded, vendor tags, used through own code, not sent by sender), `legend`, then one line per sent tag with the receiver URN |
| `interop` | `sender`, `receiver` (5G core NFs as `stack/repo`: `free5gc/smf`, `eupf/eupf`, `open5gs/open5gs`, ...; for `gtpu` a UPF and a gNB: `free5gc/gtp5g`, `sdcore/upf`, `oai/oai-cn5g-upf`, `ella/core`, `oai/openairinterface5g`, `ocudu/ocudu`; for `f1ap`/`e1ap` two gNB CU/DU implementations: `oai/openairinterface5g`, `ocudu/ocudu`, `ocudu/OCUDU-RAN__fapi_split`, `ocudu/OCUDU-RAN__xFAPI_Aerial_support`), `protocol` (`ngap`, `f1ap`, `e1ap`, `nas`, `pfcp`, `gtpu`, optional), `message` (optional) | Per message, each IE the sender's code sends: `handled` / `decoded_not_used` / `unknown_to_receiver_codec` / `message_not_in_receiver_codec`, plus `expected_not_sent`; code locations for both sides |
| `lookup` | `urn` | The stored fact for any URN; a `repo:path:line` location returns the code |
| `message` | `name` (e.g. `DL_TTI.request`) | Message ID, P5/P7, body fields |
| `field` | `name_or_urn`, `table` (e.g. `3.4.2.2-1`, or an SBI schema / core message name) | Canonical field with every implementation binding, quirks; for 5G core IEs the NFs that send / handle it (`usage`) |
| `compare` | `structure` (e.g. `3.4.2.2-1`, `ngap:38.413/InitialUEMessage`, or a bare name), `repos` | A structure side by side across implementations; `summary_per_implementation` lists what each lacks and, for core messages, which IEs each NF sends / handles |
| `quirks` | `stack` (`oai`, `aerial`, `ocudu`, `xfapi`), `state` | Recorded deviations with evidence |
| `code_search` | `query`, `repo`, `max_hits` = 20, `raw` = false | Hits `{repo, file, line, text}`; `raw` takes Zoekt syntax |
| `read_code` | `location` (`repo:path:line` or `repo:path:start-end`), `before` = 10, `after` = 30 | Numbered lines, 200 at most |
| `search` | `query`, `kinds` (`spec_clause`, `spec_table`, `fapi_field`, `code_type`, `quirk`), `limit` = 10 | Semantic plus keyword hits with URNs |

Builds for `tlv_support` are `repository+profile`: `openairinterface5g+aerial`,
`openairinterface5g+default`, `aerial-cuda-accelerated-ran+default`,
`aerial-cuda-accelerated-ran+fapi_10_04`, `aerial-cuda-accelerated-ran+fapi_10_04_srs`.
In its rows: `applied` = stored into a member; `handled` = used through the receiver's own
code (helper parser, buffer, setter); `discarded` = accepted, value never read;
`unknown tag` = no branch for it, the receiver's unknown-tag behaviour applies.

Repository names for `code_search` / `read_code`: `aerial/aerial-cuda-accelerated-ran`,
`oai/openairinterface5g`, `ocudu/ocudu`, `ocudu/OCUDU-RAN__fapi_split`,
`ocudu/OCUDU-RAN__xFAPI_Aerial_support`, `srsran/srsRAN_Project` (archived; now OCUDU),
`xfapi/xFAPI`. `code_search`'s `repo` is a
pattern on names: use full names.

REST: the same functions as GET endpoints (`/context_pack?q=`, `/lookup?urn=`,
`/message/{name}`, `/field`, `/compare/{structure}`, `/quirks`, `/code_search?q=`,
`/read_code`, `/explain_log`, `/tlv_support`, `/interop`, `/search?q=`); OpenAPI at `/docs`.
