-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Review outcomes: engineers can reject a proposed fact; reviews are kept per fact.
ALTER TYPE knowledge_state ADD VALUE IF NOT EXISTS 'rejected';

CREATE TABLE review (
    id           bigserial PRIMARY KEY,
    subject      text   NOT NULL,            -- 'vendor_binding' | 'quirk' | ...
    subject_id   bigint NOT NULL,
    verdict      text   NOT NULL CHECK (verdict IN ('accept', 'reject', 'fix')),
    correct_ref  text,                       -- for 'fix': the right canonical field/urn
    note         text,
    reviewer     text,
    source_file  text,
    reviewed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON review (subject, subject_id);
