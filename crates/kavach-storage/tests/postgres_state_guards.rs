//! P1.5 (SEC-STATE, DATA-07): the database holds the mandate, contact-cap
//! and audit invariants itself, for the runtime role and for the owner.

use kavach_storage::testing::isolated_database_urls;
use kavach_storage::StoragePool;
use sqlx::PgPool;

/// Migrates as the owner; returns (runtime pool, owner pool).
async fn pools() -> Option<(PgPool, PgPool)> {
    let (owner, runtime) = isolated_database_urls().await?;
    let pool = StoragePool::connect_with_roles(
        &runtime,
        Some(&owner),
        &kavach_storage::DatabaseTls::development(),
    )
    .await
    .expect("migrate as owner, connect as runtime");
    let owner_pool = PgPool::connect(&owner).await.expect("connect as owner");
    Some((pool.pool, owner_pool))
}

async fn ok(pool: &PgPool, statement: &str) {
    sqlx::query(statement)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{statement}: {e}"));
}

async fn refused(pool: &PgPool, statement: &str, expected: &str) {
    let err = sqlx::query(statement)
        .execute(pool)
        .await
        .expect_err(statement);
    let message = err.to_string();
    assert!(message.contains(expected), "{statement}: {message}");
}

async fn insert_mandate(owner: &PgPool, id: &str) {
    ok(
        owner,
        &format!(
            "INSERT INTO mandates (tenant_id, id, parent_id, depth, status, revoked_reason, \
                token, mandate, source_system, source_event_id) \
             VALUES ('guards', '{id}', NULL, 0, 'active', NULL, 'tok-{id}', '{{}}', 'lms', 'ev-{id}')"
        ),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_mandate_stays_revoked_and_a_mandate_is_never_rewritten() {
    let Some((runtime, owner)) = pools().await else {
        return;
    };
    insert_mandate(&owner, "m-1").await;
    insert_mandate(&owner, "m-2").await;

    // The normal flow: the runtime revokes, with a reason.
    ok(
        &runtime,
        "UPDATE mandates SET status = 'revoked', revoked_reason = 'operator' \
         WHERE tenant_id = 'guards' AND id = 'm-1' AND status = 'active'",
    )
    .await;

    // Revocation is final, for both roles.
    for pool in [&runtime, &owner] {
        refused(
            pool,
            "UPDATE mandates SET status = 'active' WHERE id = 'm-1'",
            "revocation is final",
        )
        .await;
        refused(
            pool,
            "UPDATE mandates SET revoked_reason = 'other' WHERE id = 'm-1'",
            "revocation is final",
        )
        .await;
    }

    // The runtime may change only status and revoked_reason (column grant)...
    for statement in [
        "UPDATE mandates SET token = 'forged' WHERE id = 'm-2'",
        "UPDATE mandates SET mandate = '{\"actions\":[\"any\"]}' WHERE id = 'm-2'",
        "UPDATE mandates SET depth = 0, source_event_id = 'x' WHERE id = 'm-2'",
    ] {
        refused(&runtime, statement, "permission denied").await;
    }
    // ...and the trigger stops the owner too.
    for statement in [
        "UPDATE mandates SET token = 'forged' WHERE id = 'm-2'",
        "UPDATE mandates SET mandate = '{\"actions\":[\"any\"]}' WHERE id = 'm-2'",
        "UPDATE mandates SET tenant_id = 'other' WHERE id = 'm-2'",
        "UPDATE mandates SET source_occurred_at = now() WHERE id = 'm-2'",
        "UPDATE mandates SET created_at = now() WHERE id = 'm-2'",
    ] {
        refused(
            &owner,
            statement,
            "only status and revoked_reason may change",
        )
        .await;
    }
    // The untouched mandate is still active and can still be revoked.
    ok(
        &runtime,
        "UPDATE mandates SET status = 'revoked', revoked_reason = 'parent_revoked' \
         WHERE tenant_id = 'guards' AND id = 'm-2'",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contact_count_only_rises_and_a_live_day_cannot_be_removed() {
    let Some((runtime, owner)) = pools().await else {
        return;
    };
    // The normal flow: the runtime's reservation upsert, twice.
    let reserve = "INSERT INTO contact_counters (tenant_id, subject_pseudonym, ist_date, count) \
        VALUES ('guards', 'psn:1', (now() AT TIME ZONE 'Asia/Kolkata')::date, 1) \
        ON CONFLICT (tenant_id, subject_pseudonym, ist_date) \
        DO UPDATE SET count = contact_counters.count + 1 \
        WHERE contact_counters.count < 3 RETURNING count";
    ok(&runtime, reserve).await;
    ok(&runtime, reserve).await;
    let count: i32 = sqlx::query_scalar(
        "SELECT count FROM contact_counters WHERE tenant_id = 'guards' AND subject_pseudonym = 'psn:1'",
    )
    .fetch_one(&runtime)
    .await
    .unwrap();
    assert_eq!(count, 2);

    for pool in [&runtime, &owner] {
        refused(
            pool,
            "UPDATE contact_counters SET count = 0",
            "cannot go down",
        )
        .await;
    }
    // The runtime may only change the count, and may not delete or truncate.
    for statement in [
        "UPDATE contact_counters SET ist_date = ist_date + 1",
        "UPDATE contact_counters SET subject_pseudonym = 'psn:2'",
        "DELETE FROM contact_counters",
        "TRUNCATE contact_counters",
    ] {
        refused(&runtime, statement, "permission denied").await;
    }
    // The owner cannot move a row to another key, remove a live day, or
    // truncate the table.
    refused(
        &owner,
        "UPDATE contact_counters SET subject_pseudonym = 'psn:2'",
        "keys are immutable",
    )
    .await;
    refused(&owner, "DELETE FROM contact_counters", "still live").await;
    refused(&owner, "TRUNCATE contact_counters", "cannot be truncated").await;

    // A past day may be purged by the owner (retention).
    ok(
        &owner,
        "INSERT INTO contact_counters (tenant_id, subject_pseudonym, ist_date, count) \
         VALUES ('guards', 'psn:old', DATE '2020-01-01', 3)",
    )
    .await;
    ok(
        &owner,
        "DELETE FROM contact_counters WHERE ist_date < DATE '2021-01-01'",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn credit_evidence_and_audit_tables_are_append_only_even_for_their_owner() {
    let Some((runtime, owner)) = pools().await else {
        return;
    };
    // One row in each, so that row triggers have something to fire on.
    ok(
        &owner,
        "INSERT INTO decision_events (tenant_id, partition_id, seq, evidence_id, event_id, \
            schema_version, prev_hash, hash, pack_id, pack_version, sector, model_id, \
            model_version, model_origin, governance_mode, policy_decision, returned_decision, \
            input_digest, latency_ms, decision_time, evaluated_at, service_identity_id, \
            correlation_id) \
         VALUES ('guards', 0, 1, 'guards-ev-1', 'guards-e-1', 'v1', repeat('0', 64), \
            'guards-h-1', 'pack', '1', 'credit', 'model', '1', 'internal', 'enforce', \
            'ALLOW', 'ALLOW', 'digest', 1, now(), now(), 'svc', 'guards-c-1')",
    )
    .await;
    ok(
        &owner,
        "INSERT INTO evidence_tombstones (tenant_id, evidence_id, reason, actor_principal, \
            approver_principal) VALUES ('guards', 'guards-ev-1', 'retention', 'a', 'b')",
    )
    .await;
    ok(
        &owner,
        "INSERT INTO admin_audit_log (tenant_id, action, resource_type, resource_id, \
            actor_principal, approver_principal, payload) \
         VALUES ('guards', 'probe', 't', 'r', 'a', 'b', '{}')",
    )
    .await;
    ok(
        &owner,
        "INSERT INTO evaluate_incidents (tenant_id, correlation_id, model_id, reason) \
         VALUES ('guards', 'c', 'm', 'timeout')",
    )
    .await;

    let statements = [
        "UPDATE decision_events SET returned_decision = 'BLOCK'",
        "DELETE FROM decision_events",
        "TRUNCATE decision_events CASCADE",
        "UPDATE evidence_tombstones SET reason = 'x'",
        "DELETE FROM evidence_tombstones",
        "TRUNCATE evidence_tombstones",
        "UPDATE admin_audit_log SET action = 'x'",
        "DELETE FROM admin_audit_log",
        "TRUNCATE admin_audit_log",
        "UPDATE evaluate_incidents SET reason = 'x'",
        "DELETE FROM evaluate_incidents",
        "TRUNCATE evaluate_incidents",
    ];
    for statement in statements {
        refused(&runtime, statement, "permission denied").await;
        refused(&owner, statement, "append-only").await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_binding_cites_only_its_own_tenants_change_requests() {
    let Some((_runtime, owner)) = pools().await else {
        return;
    };
    ok(
        &owner,
        "INSERT INTO change_requests (id, tenant_id, kind, params, binding, change_digest, \
            proposer, proposer_key, created_at, expires_at) \
         VALUES ('cr-a', 'tenant-a', 'grant_role', '{}', '{}', 'd', 'p', 'pk', now(), \
            now() + interval '1 day')",
    )
    .await;
    let binding = |id: &str, tenant: &str| {
        format!(
            "INSERT INTO role_bindings (id, tenant_id, role, subject_kind, issuer, subject, \
                granted_by_change_request, granted_at) \
             VALUES ('{id}', '{tenant}', 'viewer', 'principal', 'iss', 'sub-{id}', 'cr-a', now())"
        )
    };
    ok(&owner, &binding("rb-a", "tenant-a")).await;
    refused(
        &owner,
        &binding("rb-b", "tenant-b"),
        "role_bindings_granted_by_tenant_fk",
    )
    .await;
    // Ending a binding with another tenant's change request is refused too.
    ok(
        &owner,
        "INSERT INTO change_requests (id, tenant_id, kind, params, binding, change_digest, \
            proposer, proposer_key, created_at, expires_at) \
         VALUES ('cr-b', 'tenant-b', 'revoke_role', '{}', '{}', 'd', 'p', 'pk', now(), \
            now() + interval '1 day')",
    )
    .await;
    refused(
        &owner,
        "UPDATE role_bindings SET ended_at = now(), ended_by_change_request = 'cr-b' \
         WHERE id = 'rb-a'",
        "role_bindings_ended_by_tenant_fk",
    )
    .await;
}
