# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Fetch the latest code of every upstream source listed in sources.yaml.

Each repo is cloned at depth 1 from its default branch (no history, no tags,
Git LFS objects skipped). The resolved commit of every repo is written to
<data_root>/sources/manifest.json, which later stages use as the version key.

Usage: python -m telco_kb.fetch [--stack NAME] [--dry-run]
"""

import argparse
import datetime as dt
import json
import re
import os
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

from . import config


def run(cmd, cwd=None):
    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0")
    return subprocess.run(cmd, cwd=cwd, env=env, check=True, text=True,
                          capture_output=True).stdout.strip()


def dir_size(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            fp = os.path.join(root, f)
            if not os.path.islink(fp):
                total += os.path.getsize(fp)
    return total


def gitlab_group_repos(api: str, group: str):
    repos, page = [], 1
    while True:
        q = urllib.parse.urlencode({"per_page": 100, "page": page,
                                    "include_subgroups": "true", "archived": "false"})
        url = f"{api}/groups/{urllib.parse.quote(group, safe='')}/projects?{q}"
        with urllib.request.urlopen(url, timeout=60) as r:
            batch = json.load(r)
        if not batch:
            break
        for p in batch:
            if not p.get("default_branch"):
                continue  # empty project
            rel = p["path_with_namespace"][len(group) + 1:]
            repos.append({"name": rel.replace("/", "__"),
                          "url": p["http_url_to_repo"],
                          "branch": p["default_branch"]})
        page += 1
    return sorted(repos, key=lambda r: r["name"])


def github_org_repos(org: str, exclude=()):
    """Non-archived, non-fork, non-empty repos of a GitHub org, minus `exclude` (regexes)."""
    repos, page = [], 1
    while True:
        url = f"https://api.github.com/orgs/{org}/repos?per_page=100&page={page}&type=public"
        with urllib.request.urlopen(url, timeout=60) as r:
            batch = json.load(r)
        if not batch:
            break
        for p in batch:
            if p["archived"] or p["fork"] or not p["size"] or \
                    any(re.fullmatch(x, p["name"]) for x in exclude):
                continue
            # every repo of the org is fetched on its own: submodules would fetch them twice
            repos.append({"name": p["name"], "url": p["clone_url"], "branch": p["default_branch"],
                          "submodules": False})
        page += 1
    return sorted(repos, key=lambda r: r["name"])


def resolve_repos(spec: dict):
    repos = list(spec.get("repos", []))
    if "gitlab_group" in spec:
        g = spec["gitlab_group"]
        repos += gitlab_group_repos(g["api"], g["group"])
    if "github_org" in spec:
        g = spec["github_org"]
        repos += github_org_repos(g["org"], g.get("exclude", ()))
    return repos


def strip_git(dest: Path):
    """Drop the clone's git metadata (and its submodules'): the sources are kept as plain
    files in the parent repository; the commit is recorded in manifest.json."""
    for g in sorted(dest.rglob(".git"), key=lambda p: len(p.parts), reverse=True):
        shutil.rmtree(g) if g.is_dir() else g.unlink()


def fetch_repo(dest: Path, url: str, branch: str | None, submodules: bool = True):
    if dest.exists():
        shutil.rmtree(dest)
    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags"]
    if branch:
        cmd += ["--branch", branch]
    run(cmd + [url, str(dest)])
    if submodules and (dest / ".gitmodules").exists():
        run(["git", "submodule", "update", "--init", "--recursive", "--depth", "1"], cwd=dest)
    info = {
        "commit": run(["git", "rev-parse", "HEAD"], cwd=dest),
        "branch": run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=dest),
        "commit_date": run(["git", "log", "-1", "--format=%cI"], cwd=dest),
    }
    strip_git(dest)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stack", action="append", help="limit to these stacks")
    ap.add_argument("--repo", help="limit to repos whose stack/name matches this regex")
    ap.add_argument("--dry-run", action="store_true", help="list repos only")
    args = ap.parse_args()

    stacks = yaml.safe_load(config.SOURCES_FILE.read_text())["stacks"]
    manifest_path = config.SOURCES_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    budget = config.DISK_BUDGET_GIB * 2**30
    failures = 0

    for stack, spec in stacks.items():
        if args.stack and stack not in args.stack:
            continue
        for repo in resolve_repos(spec):
            key = f"{stack}/{repo['name']}"
            if args.repo and not re.search(args.repo, key):
                continue
            if args.dry_run:
                print(key, repo["url"], repo.get("branch") or "(default)")
                continue
            used = dir_size(config.DATA_ROOT) if config.DATA_ROOT.exists() else 0
            if used > budget:
                sys.exit(f"disk budget of {config.DISK_BUDGET_GIB} GiB reached, stopping before {key}")
            dest = config.SOURCES_DIR / stack / repo["name"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            print(f"[fetch] {key}", flush=True)
            try:
                info = fetch_repo(dest, repo["url"], repo.get("branch"), repo.get("submodules", True))
            except subprocess.CalledProcessError as e:
                failures += 1
                print(f"[error] {key}: {e.stderr.strip()}", file=sys.stderr, flush=True)
                continue
            manifest[key] = {
                "stack": stack, "repo": repo["name"], "url": repo["url"], **info,
                "path": str(dest.relative_to(config.DATA_ROOT)),
                "size_bytes": dir_size(dest),
                "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            }
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
            print(f"[ok]    {key} {info['commit'][:12]} {manifest[key]['size_bytes'] / 2**20:.0f} MiB",
                  flush=True)

    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
