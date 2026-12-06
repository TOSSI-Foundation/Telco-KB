-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Vendor bindings: implementation struct members bound to canonical FAPI fields.
--
-- A structure_binding records which implementation sequence (a pack function's
-- wire order, a packed struct, or a struct's declaration order) was aligned to
-- which canonical structure. Each vendor_binding is one code member bound to
-- one canonical field, with how it was found, its deviations from the spec,
-- and the evidence of every source that produced it.
-- Replaces the placeholder vendor_binding/mapping tables of 001 (no data).

DROP TABLE translator_impl;
DROP TABLE mapping;
DROP TABLE vendor_binding;

CREATE TABLE structure_binding (
    id                bigserial PRIMARY KEY,
    repo_id           int  NOT NULL REFERENCES repo(id),
    build_profile_id  int  NOT NULL REFERENCES build_profile(id),
    code_version_id   int  NOT NULL REFERENCES code_version(id),
    source_kind       text NOT NULL CHECK (source_kind IN
                      ('pack_function', 'packed_struct', 'struct_decl')),
    source_ref        text NOT NULL,         -- function name or root type name
    root_type         text NOT NULL,         -- struct the code paths start from
    fapi_structure_id int  NOT NULL REFERENCES fapi_structure(id) ON DELETE CASCADE,
    score             real NOT NULL,         -- alignment score
    runner_up         jsonb,                 -- next best structure and its score
    matched           int  NOT NULL,
    code_items        int  NOT NULL,
    canonical_items   int  NOT NULL,
    pipeline_run_id   bigint REFERENCES pipeline_run(id),
    UNIQUE (code_version_id, source_kind, source_ref, fapi_structure_id)
);

CREATE TABLE vendor_binding (
    id               bigserial PRIMARY KEY,
    code_version_id  int    NOT NULL REFERENCES code_version(id),
    code_field_id    bigint REFERENCES code_field(id),      -- leaf member, when resolvable
    code_path        text   NOT NULL,                       -- <root type>.<member path>
    fapi_field_id    int    NOT NULL REFERENCES fapi_field(id) ON DELETE CASCADE,
    method           text   NOT NULL CHECK (method IN ('aligned', 'positional', 'name_only')),
    deviations       jsonb  NOT NULL DEFAULT '[]'::jsonb,   -- width, depth, count, order
    state            knowledge_state NOT NULL,
    confidence       real   NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    evidence         jsonb  NOT NULL DEFAULT '[]'::jsonb,   -- one entry per source
    pipeline_run_id  bigint REFERENCES pipeline_run(id),
    UNIQUE (code_version_id, code_path, fapi_field_id)
);

CREATE TABLE mapping (
    id              bigserial PRIMARY KEY,
    urn             text NOT NULL UNIQUE,
    src_binding_id  bigint NOT NULL REFERENCES vendor_binding(id) ON DELETE CASCADE,
    dst_binding_id  bigint NOT NULL REFERENCES vendor_binding(id) ON DELETE CASCADE,
    transform       jsonb NOT NULL,
    condition       jsonb,
    state           knowledge_state NOT NULL,
    confidence      real NOT NULL CHECK (confidence BETWEEN 0 AND 1),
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

CREATE INDEX ON vendor_binding (fapi_field_id);
CREATE INDEX ON vendor_binding (code_field_id);
CREATE INDEX ON structure_binding (fapi_structure_id);
