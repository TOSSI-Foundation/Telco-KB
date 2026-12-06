# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Citation check: every citation in an answer must appear in the tool results of the
same run.

  grounded     the cited URN / file:line appears in a tool result of this run
  real_unseen  a URN that resolves in the knowledge base but was not retrieved in this
               run (composed by the model; a warning, the fact itself is real)
  ungrounded   neither (invented, truncated or malformed): reject the answer or retry
"""

import re

URN_RE = re.compile(r"(?<![\w:])(?:spec|fapi|sbi|ngap|nas|pfcp|gtpu|code|quirk|map|ver|bind|log|tlv):(?!:)[^\s\[\]()\"'`,;|]+")
LOC_RE = re.compile(r"([\w.+-]+(?:/[\w.+-]+)*\.(?:c|h|cc|cpp|hpp|hh|tpp|py|go)):(\d+)")
RANGE_RE = re.compile(r"([\w.+-]+(?:/[\w.+-]+)*\.(?:c|h|cc|cpp|hpp|hh|tpp|py|go)):(\d+)-(\d+)")


def citations(answer):
    """(URNs, (file, line) locations) cited in an answer."""
    urns = {u.rstrip(".:*_") for u in URN_RE.findall(answer)}   # '**' / '_' = markdown emphasis
    locs = {(f, int(n)) for f, n in LOC_RE.findall(answer)}
    return urns, locs


def check_citations(answer, tool_results, resolve=None):
    """tool_results: the text of every tool result of the run (a list or one string).
    resolve: optional callable(urn) -> bool telling whether a URN exists (e.g. via
    TelcoKB.lookup), to separate real_unseen from ungrounded."""
    seen = tool_results if isinstance(tool_results, str) else "\n".join(tool_results)
    urns, locs = citations(answer)
    out = {"grounded": [], "ungrounded": [], "real_unseen": []}
    for u in sorted(urns):
        if u in seen:
            out["grounded"].append(u)
        elif resolve is not None and resolve(u):
            out["real_unseen"].append(u)
        else:
            out["ungrounded"].append(u)
    # file:line forms the tools print: "path:line", read_code ranges "path:lo-hi", and JSON
    # code_search hits {"file": path, "line": n}; a citation may add the repo to the path
    points = {(g, int(n)) for g, n in LOC_RE.findall(seen)}
    points |= {(g, int(n)) for g, n in re.findall(r'"file":\s*"([^"]+)",\s*"line":\s*(\d+)', seen)}
    ranges = [(g, int(lo), int(hi)) for g, lo, hi in RANGE_RE.findall(seen)]

    def same(f, g):
        return f == g or f.endswith("/" + g) or g.endswith("/" + f)
    for f, n in sorted(locs):
        ok = any(same(f, g) and n == m for g, m in points) or \
            any(same(f, g) and lo <= n <= hi for g, lo, hi in ranges)
        out["grounded" if ok else "ungrounded"].append(f"{f}:{n}")
    total = len(out["grounded"]) + len(out["ungrounded"]) + len(out["real_unseen"])
    out["rate"] = round(len(out["grounded"]) / total, 3) if total else None
    return out
