//! The expand half of an expand-then-contract upgrade (rollout rehearsal):
//! a database at migration 019 holds rows written by the previous version;
//! after migrations 020–022 (additive, nullable) those rows read back with
//! the new columns unknown, the previous version's INSERT statements still
//! work, and the new code scopes and revokes the old rows as it did.
//!
//! What this does **not** show: an old binary starting against the new
//! schema. `sqlx` refuses a database whose applied migrations it does not
//! know, so rollback needs the migrations reverted first (they are additive
//! and nullable; dropping the three columns and two indexes is safe once no
//! new binary runs).

use std::borrow::Cow;
use std::path::Path;

use chrono::{Duration, TimeZone, Utc};
use kavach_ports::{MandateStore, RevocationApply};
use kavach_storage::testing::isolated_database_url;
use kavach_storage::StoragePool;
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;

const LAST_OLD_MIGRATION: i64 = 19;

/// Rows written by the previous version, with its statements (no
/// `source_occurred_at`, `clock_synced` or `idempotency_key`).
async fn insert_previous_version_rows(
    raw: &sqlx::PgPool,
    root: &kavach_ports::StoredMandate,
    issued_at: chrono::DateTime<Utc>,
) {
    sqlx::query(
        "INSERT INTO mandates (tenant_id, id, parent_id, depth, status, revoked_reason, token, \
            mandate, source_system, source_event_id) \
        VALUES ($1, $2, NULL, 0, 'active', NULL, $3, $4, $5, $6)",
    )
    .bind(&root.mandate.tenant_id)
    .bind(&root.mandate.id)
    .bind(&root.token)
    .bind(serde_json::to_value(&root.mandate).unwrap())
    .bind(&root.mandate.source.system)
    .bind(&root.mandate.source.event_id)
    .execute(raw)
    .await
    .expect("old mandate insert");
    sqlx::query(
        "INSERT INTO admin_audit_log (action, resource_type, resource_id, actor_principal, \
            approver_principal, payload) VALUES ('old', 'loan', 'l', 'a', '', '{}')",
    )
    .execute(raw)
    .await
    .expect("old audit insert");
    sqlx::query(
        "INSERT INTO mandate_revocations (tenant_id, source_system, event_id, content_sha256, \
            event_type, record_ref, occurred_at, revoked, created_at) \
        VALUES ('compat', 'lms', 'pay-old', $1, 'loan.paid', 'other-loan', $2, '[]', $2)",
    )
    .bind("ab".repeat(32))
    .bind(issued_at)
    .execute(raw)
    .await
    .expect("old revocation insert");
}

#[tokio::test(flavor = "multi_thread")]
async fn rows_and_statements_from_the_previous_version_survive_migrations_020_to_022() {
    let Some(url) = isolated_database_url().await else {
        return;
    };
    let raw = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect");

    // The database as the previous version left it: migrations up to 019.
    let full = Migrator::new(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations"
    )))
    .await
    .expect("migrations");
    let old = Migrator {
        migrations: Cow::Owned(
            full.migrations
                .iter()
                .filter(|m| m.version <= LAST_OLD_MIGRATION)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    };
    old.run(&raw).await.expect("migrate to 019");

    let issued_at = Utc.with_ymd_and_hms(2026, 10, 1, 5, 30, 0).unwrap();
    let mut root = kavach_ports_testkit::mandate_store::sample("old-root", None, 0);
    root.mandate.tenant_id = "compat".into();
    root.mandate.nbf = issued_at;
    root.mandate.exp = issued_at + Duration::days(1);
    root.mandate.source.record_ref = "compat-loan".into();
    root.mandate.source.event_id = "evt-old".into();
    insert_previous_version_rows(&raw, &root, issued_at).await;

    // Expand: the new migrations on top, through the real pool.
    let pool = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
        .await
        .expect("migrate to the current version");
    let store = pool.mandate_store();

    // The old revocation reads back with the new fields unknown.
    let old_revocation = store
        .revocation_for_event("compat", "lms", "pay-old")
        .await
        .expect("read")
        .expect("kept");
    assert_eq!(old_revocation.clock_synced, None);

    // The old statements still work against the new schema (what a
    // not-yet-upgraded replica does while the upgrade rolls).
    let mut second = kavach_ports_testkit::mandate_store::sample("old-root-2", None, 0);
    second.mandate.tenant_id = "compat".into();
    second.mandate.source.record_ref = "compat-loan".into();
    second.mandate.source.event_id = "evt-old-2".into();
    store
        .insert(second)
        .await
        .expect("plain insert still works");

    // The new code scopes an old root (no source time) by `nbf`, as before.
    let applied = store
        .apply_revocation(RevocationApply {
            tenant_id: "compat".into(),
            system: "lms".into(),
            event_id: "pay-new".into(),
            event_digest: format!("sha256-jcs-v1:{}", "cd".repeat(32)),
            legacy_digest: "ef".repeat(32),
            event_type: "loan.paid".into(),
            record_ref: "compat-loan".into(),
            occurred_at: issued_at + Duration::seconds(60),
            reason: kavach_domain::mandate::RevocationReason::Payment,
            revoked_at: issued_at + Duration::seconds(90),
            clock_synced: true,
            reach_until: issued_at + Duration::seconds(90),
        })
        .await
        .expect("applied");
    assert!(
        applied.stored.revoked.contains(&"old-root".to_string()),
        "an old root is reached through nbf: {:?}",
        applied.stored.revoked
    );
}

/// Migration 030 adds `idempotency_key` to `agent_decisions`, which is
/// append-only (`kavach_append_only()`, migration 010). A database that
/// already holds agent evidence must still upgrade, and a request recorded
/// before the upgrade keeps its one-record-per-request key.
#[tokio::test(flavor = "multi_thread")]
async fn agent_evidence_recorded_before_migration_030_survives_the_upgrade() {
    let Some(url) = isolated_database_url().await else {
        return;
    };
    let raw = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect");
    let full = Migrator::new(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations"
    )))
    .await
    .expect("migrations");
    let old = Migrator {
        migrations: Cow::Owned(
            full.migrations
                .iter()
                .filter(|m| m.version < 30)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    };
    old.run(&raw).await.expect("migrate to 029");

    // An agent decision as the previous version wrote it (no idempotency_key).
    sqlx::query(
        "INSERT INTO agent_decisions (tenant_id, partition_id, seq, record_id, prev_hash, hash, \
            sig, key_id, payload, agent_id, request_id, binding, credential_id, returned_decision) \
        VALUES ('compat', 0, 1, 'rec-old', 'p', 'h', 's', 'k', '{\"kind\":\"agent_decision\"}', \
            'agent-old', 'req-old', '{}', NULL, 'BLOCK')",
    )
    .execute(&raw)
    .await
    .expect("old agent decision insert");

    // Expand: the new migrations on top, through the real pool.
    let pool = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
        .await
        .expect("an upgrade over existing agent evidence must succeed");

    let insert =
        |seq: i64, record_id: &'static str, request_id: &'static str, key: &'static str| {
            sqlx::query(
                "INSERT INTO agent_decisions (tenant_id, partition_id, seq, record_id, prev_hash, \
                hash, sig, key_id, payload, agent_id, request_id, idempotency_key, binding, \
                credential_id, returned_decision) \
            VALUES ('compat', 0, $1, $2, 'p', 'h', 's', 'k', '{\"kind\":\"agent_decision\"}', \
                'agent-old', $3, $4, '{}', NULL, 'BLOCK')",
            )
            .bind(seq)
            .bind(record_id)
            .bind(request_id)
            .bind(key)
        };

    // A new record with a fresh key is accepted, so the refusal below is the key's.
    insert(2, "rec-fresh", "req-fresh", "req-fresh")
        .execute(&pool.pool)
        .await
        .expect("a new agent decision with a fresh key");

    // The old record keeps its one-per-request uniqueness under the new key.
    let duplicate = insert(3, "rec-new", "req-other", "req-old")
        .execute(&pool.pool)
        .await
        .expect_err("a new record must not reuse the request key of a record from before 030");
    assert_eq!(
        duplicate
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::constraint),
        Some("agent_decisions_one_per_idempotency_key"),
        "{duplicate}"
    );
}

/// A raw pool at the schema just before `first_new` (exclusive).
async fn migrated_before(url: &str, first_new: i64) -> sqlx::PgPool {
    let raw = PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .expect("connect");
    let full = Migrator::new(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations"
    )))
    .await
    .expect("migrations");
    let old = Migrator {
        migrations: Cow::Owned(
            full.migrations
                .iter()
                .filter(|m| m.version < first_new)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    };
    old.run(&raw)
        .await
        .expect("migrate to the previous version");
    raw
}

/// A v1 credit chain of `len` events for `tenant`, inserted newest first so
/// that any numbering by insertion order, not chain order, is caught. Event
/// `i` has hash `{tenant}-h-{i}` and links to event `i - 1`.
async fn insert_credit_chain(raw: &sqlx::PgPool, tenant: &str, len: i64) {
    sqlx::query(
        "INSERT INTO decision_events (tenant_id, evidence_id, event_id, schema_version, \
            prev_hash, hash, pack_id, pack_version, sector, model_id, model_version, \
            model_origin, governance_mode, policy_decision, returned_decision, input_digest, \
            latency_ms, decision_time, evaluated_at, service_identity_id, correlation_id) \
         SELECT $1, $1 || '-ev-' || i, $1 || '-e-' || i, 'v1', \
            CASE WHEN i = 1 THEN repeat('0', 64) ELSE $1 || '-h-' || (i - 1) END, \
            $1 || '-h-' || i, 'pack', '1', 'credit', 'model', '1', 'internal', 'enforce', \
            'ALLOW', 'ALLOW', 'digest', 1, now(), now(), 'svc', $1 || '-c-' || i \
         FROM generate_series($2::BIGINT, 1, -1) AS i",
    )
    .bind(tenant)
    .bind(len)
    .execute(raw)
    .await
    .expect("insert a v1 credit chain");
}

async fn set_credit_head(raw: &sqlx::PgPool, tenant: &str, head_hash: &str) {
    sqlx::query(
        "INSERT INTO evidence_chain_meta (tenant_id, id, head_hash) VALUES ($1, 1, $2) \
         ON CONFLICT (tenant_id, id) DO UPDATE SET head_hash = EXCLUDED.head_hash",
    )
    .bind(tenant)
    .bind(head_hash)
    .execute(raw)
    .await
    .expect("set the v1 chain head");
}

/// DATA-06 / ADR-005 §3: migration 046 numbers existing v1 credit events in
/// chain order per tenant, in partition 0, and seeds one head per tenant.
#[tokio::test(flavor = "multi_thread")]
async fn credit_events_recorded_before_046_are_numbered_in_chain_order() {
    let Some(url) = isolated_database_url().await else {
        return;
    };
    let raw = migrated_before(&url, 46).await;
    insert_credit_chain(&raw, "default", 3).await;
    set_credit_head(&raw, "default", "default-h-3").await;
    insert_credit_chain(&raw, "compat-b", 2).await;
    set_credit_head(&raw, "compat-b", "compat-b-h-2").await;

    let pool = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
        .await
        .expect("an upgrade over existing credit chains must succeed");

    let numbered: Vec<(String, String, i32, i64)> = sqlx::query_as(
        "SELECT tenant_id, evidence_id, partition_id, seq FROM decision_events \
         ORDER BY tenant_id, seq",
    )
    .fetch_all(&pool.pool)
    .await
    .unwrap();
    let expected = [
        ("compat-b", "compat-b-ev-1", 1),
        ("compat-b", "compat-b-ev-2", 2),
        ("default", "default-ev-1", 1),
        ("default", "default-ev-2", 2),
        ("default", "default-ev-3", 3),
    ];
    assert_eq!(numbered.len(), expected.len());
    for ((tenant, evidence, partition, seq), (want_tenant, want_evidence, want_seq)) in
        numbered.iter().zip(expected)
    {
        assert_eq!(
            (tenant.as_str(), evidence.as_str()),
            (want_tenant, want_evidence)
        );
        assert_eq!((*partition, *seq), (0, want_seq));
    }

    let heads: Vec<(String, i32, String, i64)> = sqlx::query_as(
        "SELECT tenant_id, partition_id, head_hash, head_seq FROM evidence_chains \
         ORDER BY tenant_id",
    )
    .fetch_all(&pool.pool)
    .await
    .unwrap();
    assert_eq!(
        heads,
        [
            ("compat-b".into(), 0, "compat-b-h-2".into(), 2),
            ("default".into(), 0, "default-h-3".into(), 3),
        ]
    );
}

/// Migration 046 refuses, and leaves the schema at 045, when a v1 chain is
/// forked, has an event it cannot reach, or disagrees with its head.
#[tokio::test(flavor = "multi_thread")]
async fn migration_046_refuses_a_broken_credit_chain() {
    for case in ["fork", "unreachable", "head"] {
        let Some(url) = isolated_database_url().await else {
            return;
        };
        let raw = migrated_before(&url, 46).await;
        insert_credit_chain(&raw, "default", 3).await;
        set_credit_head(&raw, "default", "default-h-3").await;
        if case == "head" {
            // The recorded head is an earlier event, not the chain's tip.
            sqlx::query("UPDATE evidence_chain_meta SET head_hash = 'default-h-2'")
                .execute(&raw)
                .await
                .unwrap();
        } else {
            // "fork": a second event extends event 1 (copying event 2's link);
            // "unreachable": an event whose predecessor does not exist.
            let prev = if case == "fork" {
                "prev_hash"
            } else {
                "'missing-h'"
            };
            sqlx::query(&format!(
                "INSERT INTO decision_events (tenant_id, evidence_id, event_id, schema_version, \
                    prev_hash, hash, pack_id, pack_version, sector, model_id, model_version, \
                    model_origin, governance_mode, policy_decision, returned_decision, \
                    input_digest, latency_ms, decision_time, evaluated_at, \
                    service_identity_id, correlation_id) \
                 SELECT tenant_id, 'extra-ev', 'extra-e', schema_version, {prev}, 'extra-h', \
                    pack_id, pack_version, sector, model_id, model_version, model_origin, \
                    governance_mode, policy_decision, returned_decision, input_digest, \
                    latency_ms, decision_time, evaluated_at, service_identity_id, 'extra-c' \
                 FROM decision_events WHERE evidence_id = 'default-ev-2'"
            ))
            .execute(&raw)
            .await
            .unwrap();
        }

        let refused = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
            .await
            .err()
            .unwrap_or_else(|| panic!("{case}: migration 046 must refuse"));
        assert!(
            format!("{refused:?}").contains("partition migration refused"),
            "{case}: {refused:?}"
        );
        let applied: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success",
        )
        .fetch_one(&raw)
        .await
        .unwrap();
        assert_eq!(applied, 45, "{case}: the refused migration rolls back");
    }
}

/// DATA-06: the 046 backfill walks each chain once. The first draft carried
/// every visited hash in an array, so its cost grew with the square of the
/// chain length. Local timing bound, deliberately loose.
#[tokio::test(flavor = "multi_thread")]
async fn migration_046_numbers_a_long_credit_chain_in_linear_time() {
    const LEN: i64 = 20_000;
    let Some(url) = isolated_database_url().await else {
        return;
    };
    let raw = migrated_before(&url, 46).await;
    insert_credit_chain(&raw, "default", LEN).await;
    set_credit_head(&raw, "default", &format!("default-h-{LEN}")).await;

    let started = std::time::Instant::now();
    let pool = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
        .await
        .expect("upgrade a long chain");
    let took = started.elapsed();

    let (max_seq, head_seq): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT MAX(seq) FROM decision_events), \
                (SELECT head_seq FROM evidence_chains WHERE tenant_id = 'default')",
    )
    .fetch_one(&pool.pool)
    .await
    .unwrap();
    assert_eq!((max_seq, head_seq), (LEN, LEN));
    assert!(
        took < std::time::Duration::from_secs(30),
        "migrations 046+ took {took:?} for {LEN} events"
    );
}

/// Whether each role-binding tenant key is validated (`convalidated`), for
/// this test's own schema (test databases share one catalog).
async fn role_binding_keys_validated(pool: &sqlx::PgPool) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT conname::text, convalidated FROM pg_constraint \
         WHERE conrelid = 'role_bindings'::regclass \
           AND conname IN ('role_bindings_granted_by_tenant_fk', \
                           'role_bindings_ended_by_tenant_fk') \
         ORDER BY conname",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// P1.5 follow-up: 052 left the role-binding tenant keys `NOT VALID` on a
/// database holding bindings written before P0.8 that cite another tenant's
/// change request. 054 validates them: it refuses the upgrade, naming the
/// cleanup query in docs/MIGRATIONS.md, until those rows are gone, and then
/// both keys are enforced for every row.
#[tokio::test(flavor = "multi_thread")]
async fn migration_054_validates_the_role_binding_tenant_keys_after_cleanup() {
    let Some(url) = isolated_database_url().await else {
        return;
    };
    // Before P0.8 a change request was stored under 'default' whatever the
    // configured tenant, so a binding in 'acme' cites a 'default' request.
    let raw = migrated_before(&url, 52).await;
    for statement in [
        "INSERT INTO change_requests (id, tenant_id, kind, params, binding, change_digest, \
            proposer, proposer_key, created_at, expires_at) \
         VALUES ('cr-old', 'default', 'grant_role', '{}', '{}', 'd', 'p', 'pk', now(), \
            now() + interval '1 day')",
        "INSERT INTO role_bindings (id, tenant_id, role, subject_kind, issuer, subject, \
            granted_by_change_request, granted_at) \
         VALUES ('rb-old', 'acme', 'viewer', 'principal', 'iss', 'sub-old', 'cr-old', now())",
    ] {
        sqlx::query(statement).execute(&raw).await.expect(statement);
    }
    // 052 and 053 apply with a warning and leave the keys NOT VALID.
    let through_053 = migrated_before(&url, 54).await;
    assert_eq!(
        role_binding_keys_validated(&through_053).await,
        vec![
            ("role_bindings_ended_by_tenant_fk".to_string(), false),
            ("role_bindings_granted_by_tenant_fk".to_string(), false),
        ]
    );

    // 054 refuses the upgrade and says where the cleanup query is.
    let refused = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
        .await
        .err()
        .expect("migration 054 must refuse while the old binding is there");
    let message = format!("{refused:?}");
    assert!(
        message.contains("docs/MIGRATIONS.md"),
        "{message}"
    );
    assert!(message.contains("role_bindings"), "{message}");
    let applied: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations WHERE success")
            .fetch_one(&raw)
            .await
            .unwrap();
    assert_eq!(applied, 53, "the refused migration rolls back");

    // The cleanup the doc describes, then the upgrade goes through.
    sqlx::query("DELETE FROM role_bindings WHERE id = 'rb-old'")
        .execute(&raw)
        .await
        .unwrap();
    let pool = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
        .await
        .expect("054 applies once the old binding is gone");
    assert_eq!(
        role_binding_keys_validated(&pool.pool).await,
        vec![
            ("role_bindings_ended_by_tenant_fk".to_string(), true),
            ("role_bindings_granted_by_tenant_fk".to_string(), true),
        ]
    );
}

/// A fresh install has no old bindings: both keys end up validated.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_install_has_the_role_binding_tenant_keys_validated() {
    let Some(url) = isolated_database_url().await else {
        return;
    };
    let pool = StoragePool::connect(&url, &kavach_storage::DatabaseTls::development())
        .await
        .expect("migrate");
    assert_eq!(
        role_binding_keys_validated(&pool.pool).await,
        vec![
            ("role_bindings_ended_by_tenant_fk".to_string(), true),
            ("role_bindings_granted_by_tenant_fk".to_string(), true),
        ]
    );
}
