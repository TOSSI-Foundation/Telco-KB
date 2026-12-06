-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- P5 TLV support per implementation build: for every PARAM/CONFIG tag, whether the build
-- sends it (its pack code writes the tag) and what its parser does with it:
--   applied    the value is stored into a member
--   handled    the tag has its own branch that does not store into a member we track
--              (a helper, a buffer, a setter)
--   discarded  the tag is accepted and its value never read
--   unknown    (tag NULL) what the parser does with a tag it has no branch for
-- Built by tlv_bindings from tag facts; one row per (code version, message, tag).

CREATE TABLE tlv_support (
    id               bigserial PRIMARY KEY,
    urn              text   NOT NULL UNIQUE,   -- tlv:<repo>+<profile>/<message>/<0xTAG | unknown>
    code_version_id  int    NOT NULL REFERENCES code_version(id),
    repo             text   NOT NULL,
    profile          text   NOT NULL,
    message          text   NOT NULL CHECK (message IN ('PARAM', 'CONFIG')),
    tag              int,                      -- NULL: the unknown-tag behaviour row
    constants        jsonb  NOT NULL DEFAULT '[]'::jsonb,
    sends            boolean NOT NULL DEFAULT false,
    send_sites       jsonb  NOT NULL DEFAULT '[]'::jsonb,   -- ["file:line (function)"]
    parses           text   CHECK (parses IN ('applied', 'handled', 'discarded', 'unknown')),
    parse_sites      jsonb  NOT NULL DEFAULT '[]'::jsonb,
    members          jsonb  NOT NULL DEFAULT '[]'::jsonb,   -- code paths written / read
    fapi_field_urn   text,
    note             text,
    pipeline_run_id  bigint REFERENCES pipeline_run(id)
);
CREATE INDEX tlv_support_lookup_idx ON tlv_support (repo, profile, message, tag);
