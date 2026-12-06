-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Which protocol library version each Go network function builds with (go.mod), and where
-- each core's NF code sends or handles a canonical IE (ie_usage.py).
CREATE TABLE code_dependency (
    id            bigserial PRIMARY KEY,
    user_key      text NOT NULL,           -- stack/repo of the NF (free5gc/amf)
    user_commit   text NOT NULL,
    module        text NOT NULL,           -- github.com/free5gc/nas
    version       text NOT NULL,           -- v1.3.0 / pseudo-version
    commit        text,                    -- resolved commit
    source_key    text,                    -- fetched source holding that commit (free5gc/nas@v1.3.0)
    replaced_by   text,                    -- go.mod replace target, if any
    UNIQUE (user_key, user_commit, module)
);

CREATE TABLE ie_usage (
    id              bigserial PRIMARY KEY,
    code_version_id int  NOT NULL REFERENCES code_version(id) ON DELETE CASCADE,
    protocol        text NOT NULL,         -- ngap / nas / pfcp
    structure_urn   text NOT NULL,         -- the message (container) the IE is in
    field_urn       text NOT NULL,
    direction       text NOT NULL CHECK (direction IN ('sends', 'handles')),
    sites           jsonb NOT NULL DEFAULT '[]'::jsonb,   -- [{file, line, function}]
    UNIQUE (code_version_id, field_urn, direction)
);
CREATE INDEX ie_usage_structure ON ie_usage (structure_urn);
CREATE INDEX ie_usage_field ON ie_usage (field_urn);
