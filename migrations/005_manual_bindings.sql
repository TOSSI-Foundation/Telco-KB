-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Bindings entered by a reviewer (a 'fix' verdict) are method 'manual'.
ALTER TABLE vendor_binding DROP CONSTRAINT vendor_binding_method_check;
ALTER TABLE vendor_binding ADD CONSTRAINT vendor_binding_method_check
    CHECK (method IN ('aligned', 'positional', 'name_only', 'manual'));
