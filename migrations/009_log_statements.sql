-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Log statements: every logging call site in the indexed code (OAI LOG_*, Aerial NVLOG*,
-- OCUDU logger.* / report_* / asserts, xFAPI SM_Logs), so a runtime log line can be traced
-- to the code that printed it, the FAPI fields its arguments carry and the known quirks.
--
-- format     the format string as written (adjacent literals joined; printf or fmt style)
-- regex      Python regex matching a printed line (unanchored), one group per argument
-- anchor     longest literal piece of the format, used to preselect candidates; NULL when
--            the format has no literal text worth matching (e.g. "%s")
-- args       argument expressions in order: [{"expr", "conv"}]
-- fapi_refs  [{"urn", "via"}]: messages named in the text, fields carried by arguments
-- quirk_urns quirks whose evidence points at this statement

CREATE TABLE log_statement (
    id                bigserial PRIMARY KEY,
    urn               text   NOT NULL UNIQUE,     -- log:<stack>/<repo>/<file>:<line>[#n]
    source_version_id int    NOT NULL REFERENCES source_version(id),
    file_path         text   NOT NULL,
    line              int    NOT NULL,
    function          text,
    api               text   NOT NULL,            -- LOG_E, NVLOGW_FMT, logger.warning, ...
    level             text   NOT NULL,            -- fatal | error | warning | info | debug | trace
    component         text,                       -- OAI comp, Aerial tag, xFAPI module, ...
    style             text   NOT NULL CHECK (style IN ('printf', 'fmt')),
    format            text   NOT NULL,
    regex             text,
    anchor            text,
    args              jsonb  NOT NULL DEFAULT '[]'::jsonb,
    fapi_refs         jsonb  NOT NULL DEFAULT '[]'::jsonb,
    quirk_urns        jsonb  NOT NULL DEFAULT '[]'::jsonb,
    pipeline_run_id   bigint REFERENCES pipeline_run(id)
);
CREATE INDEX log_statement_source_idx ON log_statement (source_version_id);
CREATE INDEX log_statement_anchor_idx ON log_statement (anchor);
