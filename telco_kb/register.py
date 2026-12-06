# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Register fetched sources in the version registry.

Reads <data_root>/sources/manifest.json and upserts stack, repo and
source_version rows. A new commit of a repo gets the next seq number.

Usage: python -m telco_kb.register
"""

import json

import psycopg

from . import config


def register(conn, e):
    stack_id = conn.execute(
        "INSERT INTO stack (name) VALUES (%s) ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name "
        "RETURNING id", (e["stack"],)).fetchone()[0]
    repo_id = conn.execute(
        "INSERT INTO repo (stack_id, name, url) VALUES (%s, %s, %s) "
        "ON CONFLICT (stack_id, name) DO UPDATE SET url = EXCLUDED.url RETURNING id",
        (stack_id, e["repo"], e["url"])).fetchone()[0]
    row = conn.execute("SELECT id FROM source_version WHERE repo_id = %s AND commit = %s",
                       (repo_id, e["commit"])).fetchone()
    if row:
        return False
    seq = conn.execute("SELECT coalesce(max(seq), 0) + 1 FROM source_version WHERE repo_id = %s",
                       (repo_id,)).fetchone()[0]
    conn.execute(
        "INSERT INTO source_version (repo_id, seq, commit, branch, commit_date, fetched_at) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (repo_id, seq, e["commit"], e["branch"], e["commit_date"], e["fetched_at"]))
    return True


def main():
    entries = list(json.loads((config.SOURCES_DIR / "manifest.json").read_text()).values())
    new = 0
    with psycopg.connect(config.PG_DSN) as conn:
        for e in entries:
            new += register(conn, e)
    print(f"{len(entries)} sources, {new} new versions registered")


if __name__ == "__main__":
    main()
