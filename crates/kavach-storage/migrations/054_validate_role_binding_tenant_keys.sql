-- P1.5 follow-up: enforce the role-binding tenant keys for every row.
--
-- 052 added role_bindings_{granted,ended}_by_tenant_fk NOT VALID and
-- validated them in place, except on a database holding bindings written
-- before P0.8 that cite a change request stored under another tenant. There
-- it warned and left the keys checking new and changed rows only. This
-- migration validates both keys everywhere. On a fresh install, or wherever
-- 052 already validated them, it changes nothing.
--
-- Where such bindings remain it refuses, and the upgrade stops until they are
-- removed: docs/MIGRATIONS.md ("052 on a database from before P0.8") has the
-- query that lists them. The check runs first so the error names that query
-- rather than a bare foreign-key violation.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM role_bindings rb
        WHERE (rb.granted_by_change_request IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM change_requests cr
                WHERE cr.tenant_id = rb.tenant_id AND cr.id = rb.granted_by_change_request))
           OR (rb.ended_by_change_request IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM change_requests cr
                WHERE cr.tenant_id = rb.tenant_id AND cr.id = rb.ended_by_change_request))
    ) THEN
        RAISE EXCEPTION 'migration 054 refused: role_bindings holds rows written before P0.8 '
            'that cite another tenant''s change request; list them with the query under '
            '"052 on a database from before P0.8" in docs/MIGRATIONS.md, remove or re-file '
            'them, then restart';
    END IF;
END
$$;

ALTER TABLE role_bindings VALIDATE CONSTRAINT role_bindings_granted_by_tenant_fk;
ALTER TABLE role_bindings VALIDATE CONSTRAINT role_bindings_ended_by_tenant_fk;
