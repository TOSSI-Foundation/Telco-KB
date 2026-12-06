-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Some C++ FAPI types (large fixed-capacity containers) exceed 2^31 bytes.
ALTER TABLE code_type ALTER COLUMN size_bytes TYPE bigint;
ALTER TABLE code_type ALTER COLUMN align_bytes TYPE bigint;
