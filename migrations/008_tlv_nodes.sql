-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- TLV containers in the canonical schema: a tagged row starts a TLV whose untagged
-- following fields are its members (SCF222 v10 groups several fields in one TLV).
ALTER TABLE fapi_field DROP CONSTRAINT fapi_field_kind_check;
ALTER TABLE fapi_field ADD CONSTRAINT fapi_field_kind_check CHECK (kind IN ('field', 'loop', 'tlv'));
