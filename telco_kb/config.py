# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Paths and settings shared by the telco-kb pipelines and servers."""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
AI_ROOT = PROJECT_ROOT          # where the *.yaml configs and migrations live

# Data lives outside the git tree. Override with TELCO_KB_DATA.
DATA_ROOT = Path(os.environ.get("TELCO_KB_DATA", PROJECT_ROOT.parent / "kb_data")).resolve()
SOURCES_DIR = DATA_ROOT / "sources"
SPECS_DIR = DATA_ROOT / "specs"

SOURCES_FILE = AI_ROOT / "sources.yaml"

# Hard cap on disk used under DATA_ROOT, in GiB.
DISK_BUDGET_GIB = float(os.environ.get("TELCO_KB_DISK_BUDGET_GIB", "100"))

PG_DSN = os.environ.get(
    "TELCO_KB_PG_DSN", "postgresql://telco_kb:telco_kb@127.0.0.1:15432/telco_kb"
)
