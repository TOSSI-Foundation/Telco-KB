# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Protocol libraries each Go network function actually builds with.

A core NF pins its NGAP/NAS/PFCP/OpenAPI library in go.mod (free5GC's AMF: nas v1.3.0;
SD-Core's AMF: omec-project/ngap v2.1.10), which is often not the library's latest commit.
For every fetched Go repo of the core stacks this resolves each watched module's version
to a commit (tag via ls-remote, pseudo-version via its commit prefix), fetches that commit
once at depth 1 as <stack>/<repo>@<version> when it differs from the fetched default branch,
adds it to the manifest, and records the pin in code_dependency.

Usage: python -m telco_kb.go_deps [--no-fetch]
"""

import argparse
import datetime as dt
import json
import re
import shutil
import subprocess
import urllib.request

import psycopg

from . import config
from .fetch import dir_size, run, strip_git

# module -> (stack, repo) of the fetched source it corresponds to
WATCH = {
    "github.com/free5gc/ngap": ("free5gc", "ngap"),
    "github.com/free5gc/nas": ("free5gc", "nas"),
    "github.com/free5gc/pfcp": ("free5gc", "pfcp"),
    "github.com/free5gc/openapi": ("free5gc", "openapi"),
    "github.com/omec-project/ngap": ("sdcore", "ngap"),
    "github.com/omec-project/nas": ("sdcore", "nas"),
    "github.com/omec-project/openapi": ("sdcore", "openapi"),
    "github.com/wmnsk/go-pfcp": ("wmnsk", "go-pfcp"),
    "github.com/wmnsk/go-gtp": ("wmnsk", "go-gtp"),
}
CORE_STACKS = ("free5gc", "sdcore", "eupf", "ella")
REQ = re.compile(r"^\s*(?:require\s+)?(github\.com/[\w.-]+/[\w.-]+)(?:/v\d+)?\s+(v\S+)", re.M)
REPLACE = re.compile(r"^\s*(?:replace\s+)?(github\.com/[\w.-]+/[\w.-]+)(?:/v\d+)?(?:\s+v\S+)?\s+=>\s+(\S+)(?:\s+(v\S+))?", re.M)
PSEUDO = re.compile(r"-(?:0\.)?\d{14}-([0-9a-f]{12})(?:\+incompatible)?$")


def resolve(owner_repo, version):
    """Full commit of a module version."""
    m = PSEUDO.search(version)
    if m:
        req = urllib.request.Request(f"https://api.github.com/repos/{owner_repo}/commits/{m.group(1)}",
                                     headers={"Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)["sha"]
    tag = version.removesuffix("+incompatible")
    out = run(["git", "ls-remote", f"https://github.com/{owner_repo}.git",
               f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"])
    refs = dict(reversed(l.split("\t")) for l in out.splitlines() if l)
    return refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}")


def fetch_commit(dest, url, commit):
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    run(["git", "init", "-q"], cwd=dest)
    run(["git", "remote", "add", "origin", url], cwd=dest)
    run(["git", "fetch", "-q", "--depth", "1", "--no-tags", "origin", commit], cwd=dest)
    run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=dest)
    date = run(["git", "log", "-1", "--format=%cI"], cwd=dest)
    strip_git(dest)
    return date


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-fetch", action="store_true")
    a = ap.parse_args()
    mpath = config.SOURCES_DIR / "manifest.json"
    manifest = json.loads(mpath.read_text())
    commits = {}                       # (module, version) -> commit
    pins = []
    for key, e in sorted(manifest.items()):
        gomod = config.SOURCES_DIR / key / "go.mod"
        if e["stack"] not in CORE_STACKS or "@" in key or not gomod.exists():
            continue
        text = gomod.read_text()
        replaces = {m.group(1): m.group(2) + (f" {m.group(3)}" if m.group(3) else "")
                    for m in REPLACE.finditer(text)}
        for mod, ver in REQ.findall(text):
            if mod not in WATCH:
                continue
            if (mod, ver) not in commits:
                commits[mod, ver] = resolve(mod.removeprefix("github.com/"), ver)
            pins.append((key, e["commit"], mod, ver, commits[mod, ver], replaces.get(mod)))
    fetched = 0
    for (mod, ver), commit in sorted(commits.items()):
        stack, repo = WATCH[mod]
        main_key = f"{stack}/{repo}"
        if manifest.get(main_key, {}).get("commit") == commit or not commit:
            continue
        key = f"{stack}/{repo}@{ver}"
        if manifest.get(key, {}).get("commit") == commit or a.no_fetch:
            continue
        dest = config.SOURCES_DIR / key
        url = f"https://{mod}.git"
        print(f"[fetch] {key} {commit[:12]}", flush=True)
        try:
            date = fetch_commit(dest, url, commit)
        except subprocess.CalledProcessError as err:
            print(f"[error] {key}: {err.stderr.strip()}")
            continue
        manifest[key] = {"stack": stack, "repo": f"{repo}@{ver}", "url": url, "commit": commit,
                         "branch": ver, "commit_date": date, "module": mod,
                         "path": str(dest.relative_to(config.DATA_ROOT)), "size_bytes": dir_size(dest),
                         "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
        mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True))
        fetched += 1
    with psycopg.connect(config.PG_DSN) as conn:
        conn.execute("DELETE FROM code_dependency")
        for key, ucommit, mod, ver, commit, repl in pins:
            stack, repo = WATCH[mod]
            src = next((k for k in (f"{stack}/{repo}@{ver}", f"{stack}/{repo}")
                        if manifest.get(k, {}).get("commit") == commit), None)
            conn.execute(
                """INSERT INTO code_dependency (user_key, user_commit, module, version, commit,
                       source_key, replaced_by) VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (key, ucommit, mod, ver, commit, src, repl))
    print(f"[ok] {len(pins)} pins of {len(commits)} module versions, {fetched} fetched")


if __name__ == "__main__":
    main()
