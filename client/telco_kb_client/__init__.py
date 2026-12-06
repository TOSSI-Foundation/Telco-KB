# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Client kit for the telco-kb knowledge base.

  TelcoKB            REST client (no dependencies)
  SYSTEM_PROMPT    the system prompt the agent loop uses; reuse it in your own agent
  check_citations  verify an answer's citations against the tool results of its run
  Agent            tool-calling loop over the MCP server with any OpenAI-compatible model
                   (pip install telco-kb-client[agent])
"""

from .grounding import check_citations, citations
from .prompt import SYSTEM_PROMPT
from .rest import TelcoKB, TelcoKBError

__all__ = ["TelcoKB", "TelcoKBError", "SYSTEM_PROMPT", "check_citations", "citations", "Agent"]


def __getattr__(name):            # Agent needs the optional 'mcp' dependency
    if name == "Agent":
        from .agent import Agent
        return Agent
    raise AttributeError(name)
