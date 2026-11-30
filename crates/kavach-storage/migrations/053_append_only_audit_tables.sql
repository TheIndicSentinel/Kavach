-- P1.5 (DATA-07): the credit-track evidence and audit tables are
-- append-only for every role, the owner included, as the agent evidence
-- tables have been since 010. The runtime role already has only SELECT and
-- INSERT on them; this is defence in depth. No code path updates or deletes
-- these rows: retention and erasure add tombstones.
--
-- A later migration that must rewrite one of these tables has to drop and
-- recreate the trigger inside that migration, in the open.

CREATE OR REPLACE TRIGGER decision_events_append_only
    BEFORE UPDATE OR DELETE ON decision_events
    FOR EACH ROW EXECUTE FUNCTION kavach_append_only();
CREATE OR REPLACE TRIGGER decision_events_no_truncate
    BEFORE TRUNCATE ON decision_events
    FOR EACH STATEMENT EXECUTE FUNCTION kavach_append_only();

CREATE OR REPLACE TRIGGER admin_audit_log_append_only
    BEFORE UPDATE OR DELETE ON admin_audit_log
    FOR EACH ROW EXECUTE FUNCTION kavach_append_only();
CREATE OR REPLACE TRIGGER admin_audit_log_no_truncate
    BEFORE TRUNCATE ON admin_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION kavach_append_only();

CREATE OR REPLACE TRIGGER evaluate_incidents_append_only
    BEFORE UPDATE OR DELETE ON evaluate_incidents
    FOR EACH ROW EXECUTE FUNCTION kavach_append_only();
CREATE OR REPLACE TRIGGER evaluate_incidents_no_truncate
    BEFORE TRUNCATE ON evaluate_incidents
    FOR EACH STATEMENT EXECUTE FUNCTION kavach_append_only();

CREATE OR REPLACE TRIGGER evidence_tombstones_append_only
    BEFORE UPDATE OR DELETE ON evidence_tombstones
    FOR EACH ROW EXECUTE FUNCTION kavach_append_only();
CREATE OR REPLACE TRIGGER evidence_tombstones_no_truncate
    BEFORE TRUNCATE ON evidence_tombstones
    FOR EACH STATEMENT EXECUTE FUNCTION kavach_append_only();
