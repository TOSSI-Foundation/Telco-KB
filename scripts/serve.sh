#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Start (or rebuild and restart) the knowledge API front ends as compose services:
# REST :16080 (OpenAPI at /docs) and MCP streamable HTTP :16081/mcp, localhost only.
# They restart with Docker; Postgres, Zoekt and Qdrant run from the same compose file.
set -euo pipefail
cd "$(dirname "$0")/../deploy"
docker compose up -d --build kb-rest kb-mcp
echo "REST http://127.0.0.1:16080/docs   MCP http://127.0.0.1:16081/mcp"
