# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Tool-calling agent over the telco-kb MCP server, with any OpenAI-compatible chat model.

The model gets the tools the MCP server lists, calls them in a loop (at most max_steps
rounds; at the cap it must answer from what it gathered), and every citation in the
answer is then checked against the tool results of the run (grounding.py).

Settings (arguments override environment):
  TELCO_KB_MCP_URL     MCP endpoint, default http://127.0.0.1:16081/mcp
  TELCO_KB_URL         REST endpoint (resolves URNs for the citation check), default http://127.0.0.1:16080
  TELCO_KB_TOKEN       bearer token issued by the knowledge-base operator
  TELCO_KB_LLM_URL     OpenAI-compatible base URL of the model, e.g. http://host:8084/v1
  TELCO_KB_LLM_MODEL   model id
  TELCO_KB_LLM_KEY     API key for the model, if it needs one

Usage: telco-kb-agent "Does Aerial apply the BEAM_ID CONFIG TLV?"
   or: from telco_kb_client import Agent; record = Agent().ask("...")
"""

import argparse
import asyncio
import json
import os
import time
import urllib.request
from datetime import datetime, timezone

from .grounding import check_citations
from .prompt import SYSTEM_PROMPT
from .rest import TelcoKB, TelcoKBError

MAX_RESULT_CHARS = 16000


class Agent:
    def __init__(self, llm_url=None, llm_model=None, llm_key=None, mcp_url=None, rest_url=None,
                 token=None, system_prompt=SYSTEM_PROMPT, max_steps=12, temperature=0.2):
        self.llm_url = (llm_url or os.environ.get("TELCO_KB_LLM_URL") or "").rstrip("/")
        self.llm_model = llm_model or os.environ.get("TELCO_KB_LLM_MODEL")
        self.llm_key = llm_key or os.environ.get("TELCO_KB_LLM_KEY")
        if not self.llm_url or not self.llm_model:
            raise TelcoKBError("set the model: llm_url= and llm_model= or TELCO_KB_LLM_URL / TELCO_KB_LLM_MODEL")
        self.mcp_url = mcp_url or os.environ.get("TELCO_KB_MCP_URL") or "http://127.0.0.1:16081/mcp"
        self.kb = TelcoKB(url=rest_url, token=token)
        self.system_prompt, self.max_steps, self.temperature = system_prompt, max_steps, temperature

    # -------------------------------------------------------------- model
    def chat(self, messages, tools=None):
        body = {"model": self.llm_model, "messages": messages, "temperature": self.temperature,
                "max_tokens": 4096}
        if tools:
            body["tools"] = tools
        headers = {"Content-Type": "application/json"}
        if self.llm_key:
            headers["Authorization"] = f"Bearer {self.llm_key}"
        req = urllib.request.Request(f"{self.llm_url}/chat/completions",
                                     data=json.dumps(body).encode(), headers=headers)
        with urllib.request.urlopen(req, timeout=1800) as r:
            return json.load(r)

    def resolves(self, urn):
        try:
            return "error" not in self.kb.lookup(urn)
        except TelcoKBError:
            return False

    # -------------------------------------------------------------- loop
    def ask(self, question):
        return asyncio.run(self.run(question))

    async def run(self, question):
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client
        from mcp.shared._httpx_utils import create_mcp_http_client

        t0 = time.time()
        record = {"question": question, "model": self.llm_model, "llm_url": self.llm_url,
                  "mcp_url": self.mcp_url, "started": datetime.now(timezone.utc).isoformat(),
                  "steps": [], "usage": {"prompt_tokens": 0, "completion_tokens": 0}}
        seen, done = [], {}
        http = create_mcp_http_client(headers={"Authorization": f"Bearer {self.kb.token}"})
        async with http, streamable_http_client(self.mcp_url, http_client=http) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = [{"type": "function", "function": {
                    "name": t.name, "description": t.description or "",
                    "parameters": t.input_schema or {"type": "object", "properties": {}}}}
                    for t in (await session.list_tools()).tools]
                messages = [{"role": "system", "content": self.system_prompt},
                            {"role": "user", "content": question}]
                answer = None
                for step in range(self.max_steps):
                    d = self.chat(messages, tools)
                    for k in record["usage"]:
                        record["usage"][k] += (d.get("usage") or {}).get(k, 0) or 0
                    msg = d["choices"][0]["message"]
                    calls = msg.get("tool_calls") or []
                    messages.append({"role": "assistant", "content": msg.get("content") or "",
                                     **({"tool_calls": calls} if calls else {})})
                    if not calls:
                        answer = msg.get("content") or ""
                        break
                    for c in calls:
                        name = c["function"]["name"]
                        try:
                            args = json.loads(c["function"].get("arguments") or "{}")
                        except json.JSONDecodeError as e:
                            args, text = {}, f"ERROR: arguments are not JSON: {e}"
                        else:
                            t1 = time.time()
                            key = (name, json.dumps(args, sort_keys=True))
                            if key in done:     # the same call again: point back, do not loop
                                text = (f"(same call as in step {done[key]}; its result is above. "
                                        f"Use other tools or arguments, or answer.)")
                            else:
                                done[key] = step
                                try:
                                    res = await session.call_tool(name, args)
                                    text = "\n".join(getattr(x, "text", "") or "" for x in res.content or [])
                                    if getattr(res, "is_error", False):
                                        text = "ERROR: " + text
                                except Exception as e:      # report tool failures to the model
                                    text = f"ERROR: {type(e).__name__}: {e}"
                            record["steps"].append({"step": step, "tool": name, "args": args,
                                                    "seconds": round(time.time() - t1, 1),
                                                    "result_chars": len(text),
                                                    "result": text[:MAX_RESULT_CHARS]})
                        seen.append(text)
                        messages.append({"role": "tool", "tool_call_id": c.get("id", name),
                                         "content": text[:MAX_RESULT_CHARS]})
                if answer is None:     # step limit: answer from what was gathered
                    messages.append({"role": "user", "content":
                                     "Step limit reached. Answer now from the tool results above, "
                                     "citing them; say what remains unverified."})
                    answer = self.chat(messages)["choices"][0]["message"].get("content") or ""
                    record["forced_answer"] = True
        record["answer"] = answer
        record["seconds"] = round(time.time() - t0, 1)
        record["grounding"] = check_citations(answer, seen, self.resolves)
        return record


def main():
    ap = argparse.ArgumentParser(description="Ask the telco-kb knowledge base through an LLM agent.")
    ap.add_argument("question")
    ap.add_argument("--json", action="store_true", help="print the whole run record")
    a = ap.parse_args()
    rec = Agent().ask(a.question)
    if a.json:
        print(json.dumps(rec, indent=2))
        return
    g = rec["grounding"]
    print(rec["answer"])
    print(f"\n[{rec['seconds']}s, {len(rec['steps'])} tool calls, grounding {g['rate']}"
          + (f", ungrounded {g['ungrounded']}" if g["ungrounded"] else "") + "]")


if __name__ == "__main__":
    main()
