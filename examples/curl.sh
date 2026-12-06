#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# telco-kb over REST. TELCO_KB_TOKEN must be set.
KB=${TELCO_KB_URL:-http://127.0.0.1:16080}
AUTH="Authorization: Bearer $TELCO_KB_TOKEN"
curl -s -H "$AUTH" "$KB/message/CONFIG.request"; echo
curl -s -G -H "$AUTH" "$KB/lookup" --data-urlencode "urn=quirk:aerial/config-tlv-0x1023-value-not-read"; echo
curl -s -G -H "$AUTH" "$KB/tlv_support" --data-urlencode "sender=openairinterface5g+aerial" \
  --data-urlencode "receiver=aerial-cuda-accelerated-ran+default"; echo
