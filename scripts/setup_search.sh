#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Build the Zoekt code-search tools at a pinned upstream commit (Zoekt has no release tags).
set -euo pipefail
ZOEKT_COMMIT="27517a30ae6df16c6e768623847fdab8f6a3bbcf"
DATA="${TELCO_KB_DATA:-$(cd "$(dirname "$0")/../.." && pwd)/kb_data}"
BIN="$DATA/toolchain/bin"
mkdir -p "$BIN"
for cmd in zoekt-git-index zoekt-index zoekt-webserver zoekt; do
  if [ ! -x "$BIN/$cmd" ]; then
    GOBIN="$BIN" go install "github.com/sourcegraph/zoekt/cmd/$cmd@$ZOEKT_COMMIT"
  fi
done
echo "zoekt tools in $BIN (commit $ZOEKT_COMMIT)"
