-- P1.5 (SEC-STATE): the database itself holds the mandate and contact-cap
-- invariants, for every role, the owner included. Role separation stays the
-- primary control; these triggers are defence in depth.

-- A mandate changes in one way only: active -> revoked, with its reason.
-- Revocation is final, and nothing else about a mandate is ever rewritten
-- (columns added later are covered too: they are immutable until a migration
-- says otherwise).
CREATE OR REPLACE FUNCTION kavach_mandate_guard() RETURNS trigger AS $$
BEGIN
    IF OLD.status = 'revoked' AND (NEW.status IS DISTINCT FROM OLD.status
            OR NEW.revoked_reason IS DISTINCT FROM OLD.revoked_reason) THEN
        RAISE EXCEPTION 'mandate %/% is revoked: revocation is final',
            OLD.tenant_id, OLD.id;
    END IF;
    IF (to_jsonb(NEW) - 'status' - 'revoked_reason')
            IS DISTINCT FROM (to_jsonb(OLD) - 'status' - 'revoked_reason') THEN
        RAISE EXCEPTION 'mandate %/%: only status and revoked_reason may change',
            OLD.tenant_id, OLD.id;
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER mandates_guard
    BEFORE UPDATE ON mandates
    FOR EACH ROW EXECUTE FUNCTION kavach_mandate_guard();

-- A day's contact count only rises, and a live day's row cannot be removed:
-- lowering or deleting it would reopen the subject's daily cap. Rows for
-- days before yesterday (IST) may be deleted, by the owner role only (the
-- runtime role has no DELETE); yesterday is kept because a request near
-- midnight with clock error may still count against it.
CREATE OR REPLACE FUNCTION kavach_contact_counter_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'contact_counters cannot be truncated: it holds live daily caps';
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF OLD.ist_date >= (now() AT TIME ZONE 'Asia/Kolkata')::date - 1 THEN
            RAISE EXCEPTION 'contact counter for % is still live and cannot be deleted',
                OLD.ist_date;
        END IF;
        RETURN OLD;
    END IF;
    IF (NEW.tenant_id, NEW.subject_pseudonym, NEW.ist_date)
            IS DISTINCT FROM (OLD.tenant_id, OLD.subject_pseudonym, OLD.ist_date) THEN
        RAISE EXCEPTION 'contact counter keys are immutable';
    END IF;
    IF NEW.count < OLD.count THEN
        RAISE EXCEPTION 'contact counter for % cannot go down (% -> %)',
            OLD.ist_date, OLD.count, NEW.count;
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER contact_counters_guard
    BEFORE UPDATE OR DELETE ON contact_counters
    FOR EACH ROW EXECUTE FUNCTION kavach_contact_counter_guard();
CREATE OR REPLACE TRIGGER contact_counters_no_truncate
    BEFORE TRUNCATE ON contact_counters
    FOR EACH STATEMENT EXECUTE FUNCTION kavach_contact_counter_guard();

-- Column grants in place of table-wide UPDATE on these two tables: the
-- runtime revokes a mandate (status, revoked_reason) and increments a
-- counter (count), nothing more.
CREATE OR REPLACE FUNCTION kavach_grant_runtime() RETURNS void AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kavach_runtime') THEN
        RETURN;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO kavach_runtime', current_schema());
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM kavach_runtime', current_schema());

    GRANT SELECT, INSERT ON admin_audit_log, decision_events, evaluate_incidents,
        evidence_tombstones, agent_decisions, agent_outcomes, evidence_checkpoints,
        mandate_revocations, agent_state_changes, agent_outcome_resolutions,
        human_review_releases TO kavach_runtime;
    GRANT SELECT ON evidence_chain_meta TO kavach_runtime;
    GRANT SELECT, INSERT, UPDATE ON evidence_chains, tenant_settings,
        batch_jobs, change_requests, model_state, runtime_pointers,
        agent_evidence_chains, agent_states, principals TO kavach_runtime;
    GRANT SELECT, INSERT ON mandates, contact_counters TO kavach_runtime;
    GRANT UPDATE (status, revoked_reason) ON mandates TO kavach_runtime;
    GRANT UPDATE (count) ON contact_counters TO kavach_runtime;
    GRANT SELECT, INSERT ON role_bindings TO kavach_runtime;
    GRANT UPDATE (ended_at, ended_by_change_request) ON role_bindings TO kavach_runtime;
    GRANT SELECT, INSERT ON human_review_approvals TO kavach_runtime;
    GRANT UPDATE (consumed_at) ON human_review_approvals TO kavach_runtime;
    GRANT SELECT, INSERT, DELETE ON human_review_step_up_challenges,
        human_review_snapshots TO kavach_runtime;
    GRANT UPDATE (consumed_at) ON human_review_step_up_challenges TO kavach_runtime;
    GRANT SELECT, INSERT, UPDATE, DELETE ON replay_guard TO kavach_runtime;
    GRANT SELECT, INSERT ON authority_updates TO kavach_runtime;
    GRANT SELECT, INSERT, UPDATE ON consent_current TO kavach_runtime;
    GRANT SELECT, INSERT, UPDATE ON contact_preference_current TO kavach_runtime;
    -- 038's signed destination updates: insert plus column-scoped updates.
    GRANT SELECT, INSERT ON reference_destinations TO kavach_runtime;
    GRANT UPDATE (version, format_version, key_id, nonce, ciphertext, update_id,
        source_occurred_at, updated_at) ON reference_destinations TO kavach_runtime;
    GRANT SELECT, INSERT ON agent_task_taint TO kavach_runtime;

    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %I TO kavach_runtime',
        current_schema());
END
$$ LANGUAGE plpgsql;

SELECT kavach_grant_runtime();

-- role_bindings name the change requests that granted and ended them by id
-- alone (024). Bind the tenant too, so a binding can only cite a change
-- request of its own tenant. change_requests.id is already unique, so the
-- new key cannot fail.
CREATE UNIQUE INDEX IF NOT EXISTS change_requests_tenant_id_key
    ON change_requests (tenant_id, id);

ALTER TABLE role_bindings DROP CONSTRAINT IF EXISTS role_bindings_granted_by_tenant_fk;
ALTER TABLE role_bindings
    ADD CONSTRAINT role_bindings_granted_by_tenant_fk
    FOREIGN KEY (tenant_id, granted_by_change_request)
    REFERENCES change_requests (tenant_id, id) NOT VALID;
ALTER TABLE role_bindings DROP CONSTRAINT IF EXISTS role_bindings_ended_by_tenant_fk;
ALTER TABLE role_bindings
    ADD CONSTRAINT role_bindings_ended_by_tenant_fk
    FOREIGN KEY (tenant_id, ended_by_change_request)
    REFERENCES change_requests (tenant_id, id) NOT VALID;

-- New and changed rows are checked from here on. Existing rows are validated
-- unless a deployment holds bindings written before P0.8, when change
-- requests were stored under 'default' whatever the configured tenant: those
-- rows are history and cannot be rewritten (role_bindings and decided change
-- requests are immutable), so the constraints stay NOT VALID there and the
-- migration says so. docs/MIGRATIONS.md has the query that lists them.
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
        RAISE WARNING 'role_bindings holds rows that cite another tenant''s change request '
            '(written before P0.8); the tenant foreign keys enforce new rows only';
    ELSE
        ALTER TABLE role_bindings VALIDATE CONSTRAINT role_bindings_granted_by_tenant_fk;
        ALTER TABLE role_bindings VALIDATE CONSTRAINT role_bindings_ended_by_tenant_fk;
    END IF;
END
$$;
