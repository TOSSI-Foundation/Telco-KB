-- SPDX-FileCopyrightText: 2026 TOSSI Foundation
-- SPDX-License-Identifier: Apache-2.0

-- Indexes on the foreign keys that cascading deletes follow: replacing a spec version
-- (DELETE FROM spec_doc) otherwise scans every clause and table once per deleted row.
CREATE INDEX IF NOT EXISTS spec_clause_parent_id_idx ON spec_clause (parent_id);
CREATE INDEX IF NOT EXISTS spec_table_clause_id_idx ON spec_table (clause_id);
CREATE INDEX IF NOT EXISTS spec_table_doc_id_idx ON spec_table (doc_id);
CREATE INDEX IF NOT EXISTS spec_term_doc_id_idx ON spec_term (doc_id);
CREATE INDEX IF NOT EXISTS fapi_structure_spec_doc_id_idx ON fapi_structure (spec_doc_id);
CREATE INDEX IF NOT EXISTS fapi_field_structure_id_idx ON fapi_field (structure_id);
CREATE INDEX IF NOT EXISTS fapi_field_parent_id_idx ON fapi_field (parent_id);
CREATE INDEX IF NOT EXISTS vendor_binding_fapi_field_id_idx ON vendor_binding (fapi_field_id);
CREATE INDEX IF NOT EXISTS structure_binding_fapi_structure_id_idx ON structure_binding (fapi_structure_id);
