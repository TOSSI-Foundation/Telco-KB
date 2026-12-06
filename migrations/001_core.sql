-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Knowledge core: version registry, provenance, specs, code layouts,
-- canonical FAPI schema and interop knowledge.

-- ---------------------------------------------------------------- registry

CREATE TABLE stack (
    id    serial PRIMARY KEY,
    name  text NOT NULL UNIQUE               -- oai, ocudu, aerial, xfapi
);

CREATE TABLE repo (
    id        serial PRIMARY KEY,
    stack_id  int  NOT NULL REFERENCES stack(id),
    name      text NOT NULL,
    url       text NOT NULL,
    UNIQUE (stack_id, name)
);

-- One fetched snapshot of a repo (latest code only, no history).
CREATE TABLE source_version (
    id           serial PRIMARY KEY,
    repo_id      int  NOT NULL REFERENCES repo(id),
    seq          int  NOT NULL,              -- order of snapshots within the repo
    commit       text NOT NULL,
    branch       text NOT NULL,
    commit_date  timestamptz NOT NULL,
    fetched_at   timestamptz NOT NULL,
    UNIQUE (repo_id, commit),
    UNIQUE (repo_id, seq)
);

-- Preprocessor/CMake settings that change what the compiler sees.
CREATE TABLE build_profile (
    id        serial PRIMARY KEY,
    repo_id   int  NOT NULL REFERENCES repo(id),
    name      text NOT NULL,
    defines   jsonb NOT NULL DEFAULT '{}'::jsonb,
    args      jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence  text,                          -- build-system line the profile comes from
    UNIQUE (repo_id, name)
);

-- A snapshot seen through one build profile: ver:<stack>@<commit>+<profile>.
CREATE TABLE code_version (
    id                 serial PRIMARY KEY,
    urn                text NOT NULL UNIQUE,
    source_version_id  int  NOT NULL REFERENCES source_version(id),
    build_profile_id   int  NOT NULL REFERENCES build_profile(id),
    UNIQUE (source_version_id, build_profile_id)
);

-- --------------------------------------------------------------- provenance

CREATE TABLE pipeline_run (
    id                 bigserial PRIMARY KEY,
    pipeline           text NOT NULL,
    extractor_version  text NOT NULL,
    params             jsonb NOT NULL DEFAULT '{}'::jsonb,
    started_at         timestamptz NOT NULL DEFAULT now(),
    finished_at        timestamptz,
    status             text NOT NULL DEFAULT 'running'
                       CHECK (status IN ('running', 'ok', 'failed'))
);

CREATE TYPE knowledge_state AS ENUM
    ('extracted', 'proposed', 'reviewed', 'validated', 'superseded', 'deprecated');

-- -------------------------------------------------------------------- specs

CREATE TABLE spec_doc (
    id             serial PRIMARY KEY,
    urn            text NOT NULL UNIQUE,     -- spec:<org>/<number>/<version>
    org            text NOT NULL,            -- scf, 3gpp
    number         text NOT NULL,            -- 222, 38.212
    title          text,
    version        text NOT NULL,
    release        text,
    published      date,
    source_path    text NOT NULL,
    source_sha256  text NOT NULL,
    pipeline_run_id bigint REFERENCES pipeline_run(id)
);

CREATE TABLE spec_clause (
    id          serial PRIMARY KEY,
    urn         text NOT NULL UNIQUE,
    doc_id      int  NOT NULL REFERENCES spec_doc(id) ON DELETE CASCADE,
    number      text,
    title       text,
    parent_id   int  REFERENCES spec_clause(id) ON DELETE CASCADE,
    ord         int  NOT NULL,
    text        text NOT NULL,
    text_sha256 text NOT NULL
);

CREATE TABLE spec_table (
    id         serial PRIMARY KEY,
    urn        text NOT NULL UNIQUE,
    doc_id     int  NOT NULL REFERENCES spec_doc(id) ON DELETE CASCADE,
    clause_id  int  REFERENCES spec_clause(id) ON DELETE CASCADE,
    label      text,                         -- e.g. Table 5.1.3.1-2
    caption    text,
    columns    jsonb NOT NULL,
    rows       jsonb NOT NULL
);

CREATE TABLE spec_term (
    id          serial PRIMARY KEY,
    doc_id      int  NOT NULL REFERENCES spec_doc(id) ON DELETE CASCADE,
    term        text NOT NULL,
    definition  text NOT NULL
);

CREATE TABLE spec_xref (
    id         serial PRIMARY KEY,
    from_urn   text NOT NULL,
    to_text    text NOT NULL,                -- reference as written
    to_urn     text                          -- resolved target, when known
);

-- --------------------------------------------------------------- code facts

-- A record or enum type as the compiler lays it out for one code version range.
CREATE TABLE code_type (
    id                bigserial PRIMARY KEY,
    urn               text NOT NULL,         -- code:<stack>/<repo>/<qualified name>
    repo_id           int  NOT NULL REFERENCES repo(id),
    kind              text NOT NULL CHECK (kind IN ('struct', 'union', 'enum')),
    name              text NOT NULL,
    file_path         text NOT NULL,
    line              int  NOT NULL,
    size_bytes        int,
    align_bytes       int,
    is_packed         boolean NOT NULL DEFAULT false,
    layout_sha256     text NOT NULL,         -- hash of the full layout below
    build_profile_id  int  NOT NULL REFERENCES build_profile(id),
    valid_from        int  NOT NULL REFERENCES code_version(id),
    valid_to          int  NOT NULL REFERENCES code_version(id),
    pipeline_run_id   bigint REFERENCES pipeline_run(id),
    UNIQUE (urn, build_profile_id, layout_sha256)
);

CREATE TABLE code_field (
    id              bigserial PRIMARY KEY,
    type_id         bigint NOT NULL REFERENCES code_type(id) ON DELETE CASCADE,
    ord             int  NOT NULL,
    name            text NOT NULL,
    type_spelling   text NOT NULL,
    canonical_type  text NOT NULL,
    offset_bits     bigint,
    size_bits       bigint,
    array_dims      int[],
    bitfield_width  int,
    line            int  NOT NULL,
    UNIQUE (type_id, ord)
);

CREATE TABLE code_enum_value (
    id       bigserial PRIMARY KEY,
    type_id  bigint NOT NULL REFERENCES code_type(id) ON DELETE CASCADE,
    name     text   NOT NULL,
    value    bigint NOT NULL,
    line     int    NOT NULL
);

-- Object-like macros with a literal value (message IDs, TLV tags, limits).
CREATE TABLE code_macro (
    id               bigserial PRIMARY KEY,
    urn              text NOT NULL,
    repo_id          int  NOT NULL REFERENCES repo(id),
    name             text NOT NULL,
    value_text       text NOT NULL,
    file_path        text NOT NULL,
    line             int  NOT NULL,
    build_profile_id int  NOT NULL REFERENCES build_profile(id),
    valid_from       int  NOT NULL REFERENCES code_version(id),
    valid_to         int  NOT NULL REFERENCES code_version(id),
    pipeline_run_id  bigint REFERENCES pipeline_run(id),
    UNIQUE (urn, build_profile_id, value_text)
);

-- Version-to-version layout changes, written by the schema diff engine.
CREATE TABLE schema_change (
    id               bigserial PRIMARY KEY,
    repo_id          int  NOT NULL REFERENCES repo(id),
    from_version     int  NOT NULL REFERENCES code_version(id),
    to_version       int  NOT NULL REFERENCES code_version(id),
    subject_urn      text NOT NULL,
    change           text NOT NULL,          -- added, removed, retyped, moved, resized, value_changed
    before           jsonb,
    after            jsonb,
    pipeline_run_id  bigint REFERENCES pipeline_run(id)
);

-- ------------------------------------------------------ canonical FAPI schema

CREATE TABLE fapi_message (
    id          serial PRIMARY KEY,
    urn         text NOT NULL UNIQUE,        -- fapi:<scf version>/<message>
    spec_doc_id int  NOT NULL REFERENCES spec_doc(id),
    name        text NOT NULL,
    msg_id      int,
    interface   text CHECK (interface IN ('P5', 'P7', 'P19', 'other')),
    direction   text,                        -- L2->L1, L1->L2
    clause_urn  text
);

CREATE TABLE fapi_field (
    id              serial PRIMARY KEY,
    urn             text NOT NULL UNIQUE,    -- fapi:<scf version>/<message>/<path>
    message_id      int  NOT NULL REFERENCES fapi_message(id) ON DELETE CASCADE,
    parent_id       int  REFERENCES fapi_field(id) ON DELETE CASCADE,
    ord             int  NOT NULL,
    name            text NOT NULL,
    type            text,
    size_bytes      int,
    value_range     text,
    conditionality  text,
    description     text,
    clause_urn      text
);

CREATE TABLE fapi_tlv (
    id           serial PRIMARY KEY,
    urn          text NOT NULL UNIQUE,
    spec_doc_id  int  NOT NULL REFERENCES spec_doc(id),
    tag          int  NOT NULL,
    name         text NOT NULL,
    type         text,
    length       text,
    description  text,
    clause_urn   text
);

-- ------------------------------------------------------- interop knowledge

-- One stack field bound to one canonical field over a version interval.
CREATE TABLE vendor_binding (
    id              bigserial PRIMARY KEY,
    urn             text NOT NULL UNIQUE,
    code_field_id   bigint REFERENCES code_field(id),
    fapi_field_id   int    REFERENCES fapi_field(id),
    encoding        text,                    -- struct, tlv, bitmap
    byte_order      text CHECK (byte_order IN ('le', 'be')),
    units           text,
    state           knowledge_state NOT NULL,
    confidence      real NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    evidence        jsonb NOT NULL DEFAULT '[]'::jsonb,
    pipeline_run_id bigint REFERENCES pipeline_run(id)
);

CREATE TABLE mapping (
    id              bigserial PRIMARY KEY,
    urn             text NOT NULL UNIQUE,
    src_binding_id  bigint NOT NULL REFERENCES vendor_binding(id),
    dst_binding_id  bigint NOT NULL REFERENCES vendor_binding(id),
    transform       jsonb NOT NULL,          -- one operation of the transform language
    condition       jsonb,
    state           knowledge_state NOT NULL,
    confidence      real NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    evidence        jsonb NOT NULL DEFAULT '[]'::jsonb,
    pipeline_run_id bigint REFERENCES pipeline_run(id)
);

CREATE TABLE quirk (
    id              bigserial PRIMARY KEY,
    urn             text NOT NULL UNIQUE,    -- quirk:<stack>/<slug>
    stack_id        int  NOT NULL REFERENCES stack(id),
    scope           text NOT NULL CHECK (scope IN
                    ('field', 'message', 'procedure', 'transport', 'timing', 'build')),
    subject_urn     text,
    observed        text NOT NULL,
    expected        text,
    workaround      text,
    xfapi_code_urn  text,
    severity        text CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    valid_from      int  REFERENCES code_version(id),
    valid_to        int  REFERENCES code_version(id),
    state           knowledge_state NOT NULL,
    evidence        jsonb NOT NULL DEFAULT '[]'::jsonb,
    pipeline_run_id bigint REFERENCES pipeline_run(id)
);

CREATE TABLE translator_impl (
    id            bigserial PRIMARY KEY,
    mapping_id    bigint NOT NULL REFERENCES mapping(id) ON DELETE CASCADE,
    function_urn  text   NOT NULL,
    file_path     text   NOT NULL,
    line_start    int    NOT NULL,
    line_end      int    NOT NULL,
    code_version  int    NOT NULL REFERENCES code_version(id)
);

CREATE INDEX ON code_type (repo_id, name);
CREATE INDEX ON code_macro (repo_id, name);
CREATE INDEX ON spec_clause (doc_id, ord);
CREATE INDEX ON fapi_field (message_id, ord);
