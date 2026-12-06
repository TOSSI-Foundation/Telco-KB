-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Canonical FAPI schema, built from the SCF specification tables.
--
-- Every Field/Type/Description table of an SCF document is a structure
-- (message body, PDU, TLV group, extension, ...). Fields nest under loops as
-- the spec writes them ("For num-PDUs { ... }"). Messages come from the
-- document's message-type table and point at their body structure.
-- Replaces the placeholder fapi_* tables of 001 (they held no data).

ALTER TABLE vendor_binding DROP CONSTRAINT IF EXISTS vendor_binding_fapi_field_id_fkey;
DROP TABLE fapi_tlv;
DROP TABLE fapi_field;
DROP TABLE fapi_message;

CREATE TABLE fapi_structure (
    id            serial PRIMARY KEY,
    urn           text NOT NULL UNIQUE,      -- fapi:<doc version>/<table number>
    spec_doc_id   int  NOT NULL REFERENCES spec_doc(id) ON DELETE CASCADE,
    table_urn     text NOT NULL,             -- spec_table it was built from
    clause_urn    text,
    label         text,                      -- Table 3.4.2.2-1
    name          text,                      -- caption: PDSCH PDU
    kind          text NOT NULL CHECK (kind IN
                  ('message_body', 'pdu', 'tlv_group', 'extension', 'structure')),
    notes         jsonb NOT NULL DEFAULT '[]'::jsonb,   -- comment rows ("// ...") in order
    pipeline_run_id bigint REFERENCES pipeline_run(id)
);

CREATE TABLE fapi_field (
    id              serial PRIMARY KEY,
    urn             text NOT NULL UNIQUE,    -- <structure urn>/<path>
    structure_id    int  NOT NULL REFERENCES fapi_structure(id) ON DELETE CASCADE,
    parent_id       int  REFERENCES fapi_field(id) ON DELETE CASCADE,  -- enclosing loop
    ord             int  NOT NULL,
    kind            text NOT NULL CHECK (kind IN ('field', 'loop')),
    name            text NOT NULL,           -- as printed, e.g. num-PDUs-OfEachType-v3
    base_name       text NOT NULL,           -- without the -vN release suffix
    introduced_in   int,                     -- N of a -vN suffix (FAPI release), if any
    tag             text,                    -- TLV tag, for TLV groups
    type            text,                    -- as printed, e.g. uint16_t [num-DL-Types]
    base_type       text,                    -- uint16_t, struct, ...
    array_dims      jsonb,                   -- ["num-DL-Types"], ["36"]
    loop_expr       text,                    -- for loops: the For ... { header
    refs            jsonb NOT NULL DEFAULT '[]'::jsonb,  -- tables/sections the description cites
    description     text
);

CREATE TABLE fapi_message (
    id               serial PRIMARY KEY,
    urn              text NOT NULL UNIQUE,   -- fapi:<doc version>/msg/<name>
    spec_doc_id      int  NOT NULL REFERENCES spec_doc(id) ON DELETE CASCADE,
    name             text NOT NULL,
    msg_id_text      text,                   -- as printed (0x80, "See section ...")
    msg_id           int,                    -- parsed when the value is a single number
    interface        text,                   -- P5, P7, or NULL when not derivable
    body_section     text,                   -- section number the table points to
    body_structure_id int REFERENCES fapi_structure(id) ON DELETE SET NULL,
    note             text
);

CREATE TABLE fapi_error_code (
    id           serial PRIMARY KEY,
    spec_doc_id  int  NOT NULL REFERENCES spec_doc(id) ON DELETE CASCADE,
    table_urn    text NOT NULL,
    value        text,
    name         text NOT NULL,
    description  text
);

ALTER TABLE vendor_binding ADD CONSTRAINT vendor_binding_fapi_field_id_fkey
    FOREIGN KEY (fapi_field_id) REFERENCES fapi_field(id);

CREATE INDEX ON fapi_field (structure_id, ord);
CREATE INDEX ON fapi_field (base_name);
CREATE INDEX ON fapi_message (msg_id);
