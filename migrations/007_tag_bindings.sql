-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Bindings established by an exact TLV tag match (code pairs a tag constant with a member).
ALTER TABLE vendor_binding DROP CONSTRAINT vendor_binding_method_check;
ALTER TABLE vendor_binding ADD CONSTRAINT vendor_binding_method_check
    CHECK (method IN ('aligned', 'positional', 'name_only', 'manual', 'tag'));
