# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Exact code search over every indexed repository (Zoekt).

  index    builds Zoekt shards for each fetched source and this xFAPI checkout. Each
           repository is named <stack>/<repo> and carries its branch and commit, so a
           hit always says which version it came from.
  search   queries the zoekt-webserver JSON API (deploy/docker-compose.yml, port 16070).

The query is matched as an exact phrase; --raw passes Zoekt query syntax instead
(regex /.../, file:, repo:, lang:, case:yes).

Usage: python -m telco_kb.code_search index [--repo srsran]
       python -m telco_kb.code_search search 'push16(value->rnti' [--repo oai] [--max 20]
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

from . import config

ZOEKT_BIN = config.DATA_ROOT / "toolchain" / "bin"
INDEX_DIR = config.DATA_ROOT / "zoekt"
ZOEKT_URL = os.environ.get("TELCO_KB_ZOEKT_URL", "http://127.0.0.1:16070")


def repos():
    manifest = json.loads((config.SOURCES_DIR / "manifest.json").read_text())
    for key, e in sorted(manifest.items()):
        yield key, config.DATA_ROOT / e["path"], e


def index(only=None):
    INDEX_DIR.mkdir(parents=True, exist_ok=True)
    meta_dir = INDEX_DIR / "meta"
    meta_dir.mkdir(exist_ok=True)
    failed = 0
    for key, path, e in repos():
        if only and only not in key:
            continue
        meta = meta_dir / (key.replace("/", "__") + ".meta.json")
        meta.write_text(json.dumps({
            "Name": key, "URL": e["url"],
            "Branches": [{"Name": e["branch"], "Version": e["commit"]}],
            "RawConfig": {"stack": key.split("/")[0], "commit": e["commit"],
                          "branch": e["branch"], "url": e["url"]}}))
        # sources are plain files (fetch strips .git); branch and commit come from the meta.
        # The path is given relative to the data root, so no machine path lands in the shard.
        r = subprocess.run([str(ZOEKT_BIN / "zoekt-index"), "-index", str(INDEX_DIR),
                            "-disable_ctags", "-meta", str(meta), e["path"]],
                           cwd=config.DATA_ROOT, capture_output=True, text=True)
        if r.returncode:
            failed += 1
            print(f"[error] {key}: {r.stderr.strip()[-400:]}", file=sys.stderr)
        else:
            print(f"[ok] {key} @ {e['commit'][:12]}", flush=True)
    sys.exit(1 if failed else 0)


REGEX_SPECIAL = set("\\.^$|?*+()[]{}")


def phrase(text):
    """Zoekt query matching text literally.

    Zoekt reads a quoted string as a regex after removing one level of backslash
    escaping, so each regex metacharacter gets a doubled backslash and quotes are escaped.
    """
    out = []
    for ch in text:
        if ch in REGEX_SPECIAL:
            out.append("\\\\" + ch if ch == "\\" else "\\\\" + ch)
        elif ch == '"':
            out.append('\\"')
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


IDENT = re.compile(r"^[A-Za-z_]\w*$")


def _zoekt(q, num, context):
    params = urllib.parse.urlencode({"q": q, "num": num, "ctx": context, "format": "json"})
    with urllib.request.urlopen(f"{ZOEKT_URL}/search?{params}", timeout=60) as r:
        data = json.load(r)
    for fm in (data.get("result") or {}).get("FileMatches") or []:
        for m in fm.get("Matches") or []:
            yield {"repo": fm["Repo"], "file": fm["FileName"], "line": m["LineNum"],
                   "text": "".join(f.get("Pre", "") + f.get("Match", "") + f.get("Post", "")
                                   for f in m.get("Fragments", [])),
                   "branch": (fm.get("Branches") or [None])[0], "version": fm.get("Version")}


def search(query, repo=None, max_hits=20, context=1, raw=False):
    """Exact phrase search by default; raw=True passes Zoekt query syntax through.

    For a bare identifier, its class/struct/enum definitions come first (marked
    definition). The same line in the same file of several repositories (forks and
    clones) is one hit, the other repositories listed in also_in."""
    scope = f" repo:{repo}" if repo else ""
    found = []
    if not raw and IDENT.match(query.strip()):
        found += [dict(h, definition=True) for h in _zoekt(
            f"regex:(class|struct|union|enum)[[:space:]]+{query.strip()}([^[:alnum:]_]|$){scope}", max_hits, context)]
    found += _zoekt((query if raw else phrase(query)) + scope, max_hits * 3, context)
    hits, seen = [], {}
    for h in found:
        key = (h["file"], h["text"].strip())
        if key in seen:
            if h["repo"] != seen[key]["repo"] and h["repo"] not in seen[key].setdefault("also_in", []):
                seen[key]["also_in"].append(h["repo"])
            continue
        seen[key] = h
        hits.append(h)
    return hits[:max_hits]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["index", "search"])
    ap.add_argument("query", nargs="?")
    ap.add_argument("--repo")
    ap.add_argument("--max", type=int, default=20)
    ap.add_argument("--raw", action="store_true", help="query is Zoekt syntax, not a phrase")
    a = ap.parse_args()
    if a.mode == "index":
        index(a.repo)
    else:
        for h in search(a.query, a.repo, a.max, raw=a.raw):
            print(f"{h['repo']}:{h['file']}:{h['line']}  {h['text'].strip()[:160]}")


if __name__ == "__main__":
    main()
