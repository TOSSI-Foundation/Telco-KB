#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Rebuild the knowledge base end to end, in dependency order.
# Each step is incremental/idempotent; reviewed knowledge is never overwritten.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python

scripts/setup_toolchain.sh
$PY -m telco_kb.migrate
$PY -m telco_kb.fetch            # upstream sources, depth 1
$PY -m telco_kb.register         # version registry
$PY -m telco_kb.go_deps          # protocol library versions Go NFs pin in go.mod, fetched
$PY -m telco_kb.register
$PY -m telco_kb.layouts          # struct layouts per build profile
$PY -m telco_kb.verify_layouts   # cross-check layouts against gcc/g++
$PY -m telco_kb.fetch_specs      # 3GPP specs, SCF file check
$PY -m telco_kb.ingest_specs     # clauses and tables
$PY -m telco_kb.fapi_canonical   # canonical FAPI schema
$PY -m telco_kb.bindings         # vendor bindings
$PY -m telco_kb.tlv_bindings     # P5 TLV bindings by tag
$PY -m telco_kb.eval_bindings --write-quirks
$PY -m telco_kb.sbi_canonical    # 5G core SBI: OpenAPI schemas and operations
$PY -m telco_kb.sbi_bindings     # each core's SBI models bound by JSON key
$PY -m telco_kb.ap_canonical     # NGAP, F1AP, E1AP messages, IEs and IE types from the ASN.1
$PY -m telco_kb.nas_canonical    # 5G NAS messages and IEs (24.501)
$PY -m telco_kb.tlv_canonical    # PFCP (29.244) and GTP-U (29.281) messages and IEs
$PY -m telco_kb.ie_codecs        # each core's NGAP/NAS/PFCP codec bound to the canonical IEs by IE id
$PY -m telco_kb.ie_usage         # where each core's NFs send / handle each IE
$PY -m telco_kb.gtpu_support     # GTP-U / PDU Session Container support per UPF and gNB
$PY -m telco_kb.log_index index    # logging call sites, linked to FAPI fields and quirks
$PY -m telco_kb.semantic index     # embeddings for search (unchanged chunks are skipped)
