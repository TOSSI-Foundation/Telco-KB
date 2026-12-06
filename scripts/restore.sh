#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Restore the prebuilt telco-kb data (the Hugging Face release) instead of running the pipeline:
# Postgres from data/telco_kb.dump, Qdrant from data/kb.snapshot, and the source code and
# Zoekt index from data/*.tar.zst into the data directory. Run scripts/setup_search.sh first
# (the Zoekt server binaries). Usage: scripts/restore.sh [release-dir, default data]
set -euo pipefail
cd "$(dirname "$0")/.."
REL=$(realpath "${1:-data}")
DATA=$(realpath -m "${TELCO_KB_DATA:-../kb_data}")
mkdir -p "$DATA"

echo "[1/4] source code and Zoekt index -> $DATA"
for f in sources zoekt; do tar -C "$DATA" -I zstd -xf "$REL/$f.tar.zst"; done

echo "[2/4] starting Postgres, Qdrant, Zoekt"
(cd deploy && docker compose up -d --wait postgres qdrant zoekt)

echo "[3/4] Postgres"
(cd deploy && docker compose exec -T postgres pg_restore -U telco_kb -d telco_kb \
    --no-owner --clean --if-exists) < "$REL/telco_kb.dump"

echo "[4/4] Qdrant (about 22 GB, takes a while)"
curl -sf -X POST "http://127.0.0.1:16333/collections/kb/snapshots/upload?priority=snapshot&wait=true" \
    -F "snapshot=@$REL/kb.snapshot" > /dev/null

echo "done. Next: scripts/serve.sh, then .venv/bin/python -m telco_kb.auth add <client-name>"
