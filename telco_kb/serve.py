# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Serve the knowledge API to agents.

  rest   FastAPI on 127.0.0.1:16080 (OpenAPI docs at /docs)
  mcp    MCP server, streamable HTTP on 127.0.0.1:16081/mcp, or stdio (--stdio) for a
         local agent that launches it as a subprocess
Over HTTP every request needs `Authorization: Bearer <token>` (auth.py issues tokens).

Both expose the same functions as kb_api; every result cites its sources.

Usage: python -m telco_kb.serve rest
       python -m telco_kb.serve mcp [--stdio]
"""

import argparse
import json
import os

from . import kb_api

INSTRUCTIONS = (
    "Telco knowledge base: the SCF FAPI specifications (SCF222 v10 and companions), every 3GPP "
    "specification at its newest version, Rel-20/21 included where one exists, plus the Rel-17 and Rel-18 versions (spec:3gpp/<number>/<version>; search lists the versions a text also appears in as also_in), IETF RFCs (spec:ietf/RFC<n>/1), ETSI NFV Release 5 (spec:etsi/GS NFV-IFA 011/<version>), and the O-RAN Alliance specifications (WG1-WG11, newest version of each; spec:oran/<WG>.<name>/<version> URNs) (clauses and tables; spec: URNs), and how OAI, NVIDIA Aerial, OCUDU (upstream and the FAPI-split "
    "fork) and xFAPI implement each FAPI field; and the 5G cores (free5GC, SD-Core, Open5GS, OAI "
    "CN5G, Magma, Ella Core, eUPF): the newest SBI OpenAPI schemas (sbi: URNs) with the core models "
    "that carry each property, NGAP/NAS/PFCP/GTP-U codecs and per-NF IE usage, and the "
    "38.415 PDU Session Container each UPF and gNB writes/reads; their code and logs. F1AP "
    "(38.473, f1ap: URNs) and E1AP (37.483, e1ap: URNs) messages and IEs, with the OAI and OCUDU "
    "CU/DU code that sets and reads each IE. The srsRAN Project code (srsran/srsRAN_Project, the "
    "archived predecessor of OCUDU) is searchable with code_search. Start with context_pack for a question; use "
    "lookup on any cited URN for detail. Bindings are 'proposed' unless an engineer reviewed "
    "them. Never present a proposed binding or quirk as confirmed.")


def mcp_server():
    from mcp.server.mcpserver import MCPServer
    server = MCPServer(name="telco-kb", instructions=INSTRUCTIONS, version="0.1.0")

    @server.tool(description="Compact, cited context for a question about FAPI, a 5G core's SBI, "
                             "the specs or an implementation. Start here.")
    def context_pack(question: str, budget_tokens: int = 6000) -> str:
        return kb_api.context_pack(question, budget_tokens)

    @server.tool(description="Resolve a URN (spec:, fapi:, sbi:, ngap:, f1ap:, e1ap:, code:, quirk:, bind:, log:, tlv:) to the stored fact; "
                             "a code location repo:path:line returns the code there. Spec URNs may be partial: "
                             "spec:38.211/18.6.0/5.2.2, spec:38.104#table:A.2-1 (a missing org or "
                             "version means the newest).")
    def lookup(urn: str) -> str:
        return json.dumps(kb_api.lookup(urn), default=str)

    @server.tool(description="A FAPI message by name (e.g. DL_TTI.request): ID, P5/P7, body fields.")
    def message(name: str) -> str:
        return json.dumps(kb_api.message(name), default=str)

    @server.tool(description="A canonical FAPI or SBI field (URN, or name plus optional table such as "
                             "'3.4.2.2-1' or an SBI schema name such as 'UeContextTransferReqData') "
                             "with every implementation binding and quirk.")
    def field(name_or_urn: str, table: str | None = None) -> str:
        return json.dumps(kb_api.field(name_or_urn, table), default=str)

    @server.tool(description="Side-by-side view of a spec structure (e.g. '3.4.2.2-1' PDSCH PDU, or a "
                             "core protocol message URN such as ngap:38.413/InitialUEMessage) across "
                             "implementations, with a per-implementation summary of what each lacks; "
                             "optional repos filter.")
    def compare(structure: str, repos: list[str] | None = None) -> str:
        return json.dumps(kb_api.compare(structure, repos=repos), default=str)

    @server.tool(description="Known quirks (vendor or translator deviations), optionally by stack "
                             "(oai, aerial, ocudu, xfapi, ...) and state (proposed, reviewed, ...).")
    def quirks(stack: str | None = None, state: str | None = None) -> str:
        return json.dumps(kb_api.quirks(stack, state), default=str)

    @server.tool(description="Exact code search over every indexed repository. The query is an "
                             "exact phrase unless raw=true (Zoekt syntax: regex /../, file:, repo:). For an "
                             "identifier its class/struct definitions come first; the same line in "
                             "forks of one codebase is one hit (other repos in also_in).")
    def code_search(query: str, repo: str | None = None, max_hits: int = 20, raw: bool = False) -> str:
        return json.dumps(kb_api.search_code(query, repo, max_hits, raw), default=str)

    @server.tool(description="Read source code around a location 'repo:path:line' (as code_search "
                             "and context_pack print it), or a range 'repo:path:start-end'. "
                             "Without a line, the file from the top. before/after: lines of context (max 200 lines).")
    def read_code(location: str, before: int = 10, after: int = 30) -> str:
        return json.dumps(kb_api.read_code(location, before, after), default=str)

    @server.tool(description="P5 TLV support (PARAM/CONFIG): which tags a build sends and what "
                             "its parser does with each (applied, handled, discarded, unknown). "
                             "With a receiver: for every tag the sender sends, what the receiver "
                             "does with it. Builds are repo+profile, e.g. sender "
                             "'openairinterface5g+aerial', receiver 'aerial-cuda-accelerated-ran+default'.")
    def tlv_support(sender: str, receiver: str | None = None, message: str = "CONFIG",
                    tag: str | None = None) -> str:
        return json.dumps(kb_api.tlv_support(sender, receiver, message, tag), default=str)

    @server.tool(description="5G interop between two network functions (NGAP, NAS, PFCP or GTP-U), "
                             "or two gNB CU/DU implementations (F1AP, E1AP; e.g. sender "
                             "'ocudu/OCUDU-RAN__fapi_split', receiver 'oai/openairinterface5g'): "
                             "for every IE the sender's code puts into a message, whether the "
                             "receiver's code reads it, only decodes it, or cannot decode it; and "
                             "IEs the receiver reads that the sender never sends. NFs are stack/repo, "
                             "e.g. sender 'free5gc/smf', receiver 'eupf/eupf'; optional protocol and "
                             "message (e.g. 'PFCP Session Establishment Request'). GTP-U (N3) "
                             "pairs a UPF and a gNB, e.g. sender 'open5gs/open5gs', receiver "
                             "'oai/openairinterface5g' or 'ocudu/ocudu', message "
                             "DL_PDU_SESSION_INFORMATION, Message_Types or Extension_Header_Types.")
    def interop(sender: str, receiver: str, protocol: str | None = None,
                message: str | None = None) -> str:
        return json.dumps(kb_api.interop(sender, receiver, protocol, message), default=str)

    @server.tool(description="Explain a runtime log line (OAI, Aerial, OCUDU, xFAPI or a 5G core): "
                             "the statement that printed it, its code location, the values it "
                             "printed per argument, FAPI messages/fields involved and quirks "
                             "recorded at that code.")
    def explain_log(line: str) -> str:
        return json.dumps(kb_api.explain_log(line), default=str)

    @server.tool(description="Semantic search over spec clauses and tables, canonical fields, code "
                             "types and quirks. kinds: spec_clause, spec_table, fapi_field, "
                             "code_type, quirk.")
    def search(query: str, kinds: list[str] | None = None, limit: int = 10) -> str:
        return json.dumps(kb_api.search(query, kinds, limit), default=str)

    return server


def rest_app():
    from fastapi import Depends, FastAPI, Query
    from fastapi.security import HTTPBearer
    # BearerAuth enforces the token; the scheme here only documents it (Authorize button at /docs)
    app = FastAPI(title="Telco knowledge API", version="0.1.0", description=INSTRUCTIONS,
                  dependencies=[Depends(HTTPBearer(auto_error=False))])

    @app.get("/context_pack")
    def context_pack(q: str, budget_tokens: int = 6000):
        return {"context": kb_api.context_pack(q, budget_tokens)}

    @app.get("/lookup")
    def lookup(urn: str):
        return kb_api.lookup(urn)

    @app.get("/message/{name}")
    def message(name: str):
        return kb_api.message(name)

    @app.get("/field")
    def field(name_or_urn: str, table: str | None = None):
        return kb_api.field(name_or_urn, table)

    @app.get("/compare/{structure}")
    def compare(structure: str, repo: list[str] | None = Query(None)):
        return kb_api.compare(structure, repos=repo)

    @app.get("/quirks")
    def quirks(stack: str | None = None, state: str | None = None):
        return kb_api.quirks(stack, state)

    @app.get("/code_search")
    def code_search(q: str, repo: str | None = None, max_hits: int = 20, raw: bool = False):
        return kb_api.search_code(q, repo, max_hits, raw)

    @app.get("/read_code")
    def read_code(location: str, before: int = 10, after: int = 30):
        return kb_api.read_code(location, before, after)

    @app.get("/tlv_support")
    def tlv_support(sender: str, receiver: str | None = None, message: str = "CONFIG",
                    tag: str | None = None):
        return kb_api.tlv_support(sender, receiver, message, tag)

    @app.get("/interop")
    def interop(sender: str, receiver: str, protocol: str | None = None, message: str | None = None):
        return kb_api.interop(sender, receiver, protocol, message)

    @app.get("/explain_log")
    def explain_log(line: str):
        return kb_api.explain_log(line)

    @app.get("/search")
    def search(q: str, kind: list[str] | None = Query(None), limit: int = 10):
        return kb_api.search(q, kind, limit)

    return app


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["rest", "mcp"])
    ap.add_argument("--stdio", action="store_true")
    ap.add_argument("--port", type=int)
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (0.0.0.0 inside the container; compose publishes on localhost)")
    a = ap.parse_args()
    if a.stdio:      # a local subprocess: no network, no token
        mcp_server().run("stdio")
        return
    import uvicorn
    from .auth import BearerAuth
    if a.mode == "rest":
        uvicorn.run(BearerAuth(rest_app(), "rest"), host=a.host, port=a.port or 16080)
        return
    # DNS-rebinding protection stays on when bound to 0.0.0.0 in the container: the Host
    # header must name localhost or an address compose publishes (TELCO_KB_ALLOWED_HOSTS,
    # comma-separated, e.g. "10.0.0.5:*").
    from mcp.server.transport_security import TransportSecuritySettings
    extra = [h.strip() for h in os.environ.get("TELCO_KB_ALLOWED_HOSTS", "").split(",") if h.strip()]
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"] + extra,
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
                        + [f"http://{h}" for h in extra])
    app = mcp_server().streamable_http_app(transport_security=security, host=a.host)
    uvicorn.run(BearerAuth(app, "mcp"), host=a.host, port=a.port or 16081)


if __name__ == "__main__":
    main()
