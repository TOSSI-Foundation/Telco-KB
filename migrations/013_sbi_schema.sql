-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- 5G core service APIs (SBI): OpenAPI schemas from the 3GPP TS 29.5xx YAML files are
-- stored in the canonical tables (structure kind 'sbi_schema', one field per property),
-- operations as fapi_message rows with interface 'SBI'.
ALTER TABLE fapi_structure DROP CONSTRAINT fapi_structure_kind_check;
ALTER TABLE fapi_structure ADD CONSTRAINT fapi_structure_kind_check CHECK (kind IN
    ('message_body', 'pdu', 'tlv_group', 'extension', 'structure', 'sbi_schema'));
ALTER TABLE fapi_field ADD COLUMN required boolean;
