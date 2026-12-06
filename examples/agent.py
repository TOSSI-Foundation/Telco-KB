# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""An LLM agent over telco-kb: pip install "./client[agent]", then
   TELCO_KB_MCP_URL=http://127.0.0.1:16081/mcp TELCO_KB_URL=http://127.0.0.1:16080 \
   TELCO_KB_TOKEN=... TELCO_KB_LLM_URL=http://<model-host>/v1 TELCO_KB_LLM_MODEL=<model> python agent.py
Any OpenAI-compatible model with tool calling works."""

from telco_kb_client import Agent

record = Agent().ask("Does NVIDIA Aerial apply the BEAM_ID TLV (0x1023) from CONFIG.request?")
print(record["answer"])
print("citations:", record["grounding"])
