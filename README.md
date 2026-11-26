# telco-kb

**A telecom knowledge base for AI agents.** telco-kb gives an agent the telecom specifications
and the code of the open-source RAN stacks and 5G cores. It serves them over **MCP** and
**REST**, with a citation on every result: a spec clause, a table or a `repo:file:line`.

Answers stay grounded in the source and can be checked, instead of being recalled from model
memory.

---

## What's inside

| | Coverage |
|---|---|
| **3GPP** | Every specification at its newest version, up to Rel-21. Rel-17 and Rel-18 versions are also kept. |
| **O-RAN Alliance** | Specifications of WG1–WG11 |
| **SCF FAPI** | SCF222 and companion specs, with a canonical FAPI schema |
| **IETF / ETSI** | Core Internet RFCs (TCP/IP, DNS, SIP, SNMP, ...) and ETSI NFV Release 5 |
| **RAN code** | OAI, NVIDIA Aerial, OCUDU, srsRAN Project, xFAPI |
| **5G core code** | free5GC, SD-Core, Open5GS, OAI CN5G, Magma, Ella Core, eUPF |

On top of the raw text and code, telco-kb extracts facts an agent can query directly:
- how each stack carries each FAPI field
- which P5 TLVs each build sends and parses
- NGAP, NAS, PFCP, GTP-U, F1AP and E1AP interop, per IE, between implementations
- recorded quirks
- the code location behind a runtime log line

## Tools

| Tool | Purpose |
|---|---|
| `context_pack` | Cited briefing for a question. Start here. |
| `search` | Semantic search over spec clauses, tables, fields and quirks |
| `lookup` | Resolve any cited URN to its full text or record |
| `code_search` · `read_code` | Exact code search across every repository, then read the code around a hit |
| `message` · `field` · `compare` | FAPI and protocol structures, and how implementations differ |
| `tlv_support` · `interop` | Compatibility between two builds, network functions or CU/DUs |
| `explain_log` | The code that printed a log line, with each printed value |
| `quirks` | Known implementation deviations, with evidence |

Full reference: [skill/telco-kb/references/tools.md](skill/telco-kb/references/tools.md)

## Connect an agent

You need the URL of a running telco-kb and an access token.

**MCP** (Claude Code, Cline, Continue, Open WebUI, LangGraph, ...)

```json
{
  "mcpServers": {
    "telco-kb": {
      "type": "http",
      "url": "http://<host>:16081/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

Give the agent the [telco-kb skill](skill/telco-kb). It explains which tool to use when and
how to cite.

**Python**

```bash
pip install "./client[agent]"
```

```python
from telco_kb_client import Agent
print(Agent().ask("Does NVIDIA Aerial apply the BEAM_ID TLV from CONFIG.request?")["answer"])
```

The `Agent` loop works with any OpenAI-compatible model that supports tool calling.

**HTTP**: send `GET` requests with `Authorization: Bearer <token>`. The OpenAPI docs are at
`http://<host>:16080/docs`.

## Run your own

**Requirements**
- Docker
- Python ≥ 3.10
- About 100 GB of disk
- An OpenAI-compatible embeddings endpoint serving `qwen3-embedding:8b`, for example Ollama on
  a GPU

```bash
git clone <repo-url> telco-kb && cd telco-kb
python3 -m venv .venv && .venv/bin/pip install -e . -e "./client[agent]"

scripts/setup_toolchain.sh && scripts/setup_search.sh   # parser headers, Zoekt
cp deploy/.env.example deploy/.env                       # set the embeddings endpoint
(cd deploy && docker compose up -d postgres zoekt qdrant)

scripts/run_pipeline.sh                                  # fetch, parse, index, embed
scripts/serve.sh                                         # REST :16080 · MCP :16081
.venv/bin/python -m telco_kb.auth add <client-name>      # issue a token (shown once)
```

The pipeline is incremental. A re-run only processes what changed. The first full build
embeds about 1.4M chunks, which takes a few days on a single GPU.

**Documents you supply**

3GPP, IETF and ETSI documents and all source code are downloaded automatically. Two sets need
an account with the publisher, so you download them yourself:

| Source | Why | Place the files in |
|---|---|---|
| SCF FAPI | Downloads need registration | `kb_data/specs/scf/` |
| O-RAN | Downloads need a licence click-through | `kb_data/specs/oran/` |

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `TELCO_KB_DATA` | `../kb_data` | Data directory: sources, specs, database and indexes |
| `TELCO_KB_EMBED_URL` | `http://127.0.0.1:11434/v1` | Embeddings endpoint. Inside Docker the default is Ollama on the host. |
| `TELCO_KB_EMBED_MODEL` | `qwen3-embedding:8b` | Embedding model |
| `TELCO_KB_RERANK_URL` | — | Optional cross-encoder reranker (`POST /rerank`) |
| `TELCO_KB_ALLOWED_HOSTS` | — | Extra hosts the MCP server accepts when exposed beyond localhost |

All services bind to localhost by default. To expose the API on another address, add the
ports in `deploy/docker-compose.override.yml` and set `TELCO_KB_ALLOWED_HOSTS`.

## Project layout

```
telco_kb/      pipelines (fetch, parse, bind, index), knowledge API, MCP/REST servers, auth
client/        Python client: REST, MCP agent loop, citation checker
skill/         Agent Skill: tool guide and citation rules
deploy/        docker compose: Postgres, Zoekt, Qdrant, API servers
migrations/    Postgres schema
scripts/       toolchain setup, pipeline, serve
examples/      MCP config, Python and curl examples
tests/         pytest tests
*.yaml         sources, specs and extraction settings
```

## License

The code is licensed under the [Apache License 2.0](LICENSE).

Specifications and third-party source code are not part of this repository. The pipeline
fetches them from their publishers, and each stays under its own licence.
