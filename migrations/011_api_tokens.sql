-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Bearer tokens for the knowledge API (REST and MCP). Only the SHA-256 of a token is
-- stored; the token itself is shown once when it is created (python -m telco_kb.auth add).
CREATE TABLE api_token (
    id            serial PRIMARY KEY,
    name          text NOT NULL UNIQUE,         -- who holds it, e.g. the agent or team
    token_sha256  text NOT NULL UNIQUE,
    note          text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    revoked_at    timestamptz,
    last_used_at  timestamptz
);
