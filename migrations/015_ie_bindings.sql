-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Protocol codec bindings: a core's NGAP/NAS/PFCP codec member bound to a canonical IE by its IE id.
ALTER TABLE vendor_binding DROP CONSTRAINT vendor_binding_method_check;
ALTER TABLE vendor_binding ADD CONSTRAINT vendor_binding_method_check
    CHECK (method IN ('aligned', 'positional', 'name_only', 'manual', 'tag', 'json', 'ie_id'));
