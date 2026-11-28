use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};

use super::admin::{insert_audit, upsert_model_state, upsert_pointers};
use super::PostgresRoleStore;
use crate::change_requests::{
    decision_audit, granted_binding, Applying, ApprovalCommit, ChangeKind, ChangeRequest,
    ChangeStatus, ChangeStoreError, CloseRequest, GovernanceEffect,
};

const COLUMNS: &str = "id, tenant_id, kind, params, binding, change_digest, reason, proposer, \
    proposer_key, status, decided_by, decided_by_key, outcome, created_at, expires_at, decided_at";

#[derive(Clone)]
pub struct PostgresChangeStore {
    pool: PgPool,
}

fn io<E: std::fmt::Display>(err: E) -> ChangeStoreError {
    ChangeStoreError::Io(err.to_string())
}

impl PostgresChangeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(
        &self,
        request: &ChangeRequest,
        audit: &crate::admin::AuditInsert,
    ) -> Result<(), ChangeStoreError> {
        let mut tx = self.pool.begin().await.map_err(io)?;
        sqlx::query(
            "INSERT INTO change_requests (id, tenant_id, kind, params, binding, change_digest, \
                reason, proposer, proposer_key, status, created_at, expires_at) \
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', $10, $11)",
        )
        .bind(&request.id)
        .bind(&request.tenant_id)
        .bind(request.kind.as_str())
        .bind(&request.params)
        .bind(&request.binding)
        .bind(&request.change_digest)
        .bind(&request.reason)
        .bind(&request.proposer)
        .bind(&request.proposer_key)
        .bind(request.created_at)
        .bind(request.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(io)?;
        insert_audit(&mut *tx, audit).await.map_err(io)?;
        tx.commit().await.map_err(io)
    }

    pub async fn get(&self, tenant_id: &str, id: &str) -> Result<ChangeRequest, ChangeStoreError> {
        let row = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLUMNS} FROM change_requests WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(io)?;
        row.ok_or_else(|| ChangeStoreError::NotFound(id.into()))?
            .into_request()
    }

    pub async fn list(
        &self,
        tenant_id: &str,
        status: Option<ChangeStatus>,
        limit: i64,
    ) -> Result<Vec<ChangeRequest>, ChangeStoreError> {
        let rows = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLUMNS} FROM change_requests \
            WHERE tenant_id = $1 AND ($2::TEXT IS NULL OR status = $2) \
            ORDER BY created_at DESC LIMIT $3"
        ))
        .bind(tenant_id)
        .bind(status.map(ChangeStatus::as_str))
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(io)?;
        rows.into_iter().map(Row::into_request).collect()
    }

    pub async fn close(&self, close: &CloseRequest) -> Result<ChangeRequest, ChangeStoreError> {
        let mut tx = self.pool.begin().await.map_err(io)?;
        let request = lock_pending(&mut tx, &close.audit.tenant_id, &close.request_id).await?;
        let closed = decide(
            &mut tx,
            &close.audit.tenant_id,
            &request.id,
            Decision {
                status: close.status,
                by: &close.by,
                by_key: &close.by_key,
                outcome: &close.outcome,
                now: close.now,
            },
        )
        .await?;
        insert_audit(&mut *tx, &close.audit).await.map_err(io)?;
        tx.commit().await.map_err(io)?;
        Ok(closed)
    }

    pub async fn commit_approval(
        &self,
        commit: ApprovalCommit,
    ) -> Result<ChangeRequest, ChangeStoreError> {
        let mut tx = self.pool.begin().await.map_err(io)?;
        let request = lock_pending(&mut tx, &commit.audit.tenant_id, &commit.request_id).await?;
        if request.change_digest != commit.change_digest {
            return Err(ChangeStoreError::DigestMismatch);
        }
        if request.expires_at <= commit.now {
            let expired = self
                .terminate(tx, &request, &commit, ChangeStatus::Expired, "expired")
                .await?;
            return Err(ChangeStoreError::Expired(Box::new(expired)));
        }

        // Lock order: change request row, then the pointer row.
        let version: i64 = sqlx::query_scalar(
            "SELECT version FROM runtime_pointers WHERE tenant_id = $1 AND id = 1 FOR UPDATE",
        )
        .bind(&request.tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(io)?
        .unwrap_or(0);
        let stale = match commit.expected_pointer_version {
            Some(expected) if expected != version => Some(format!(
                "stale_baseline: runtime pointer version {version}, request bound to {expected}"
            )),
            _ => {
                let mut reason = None;
                for effect in &commit.effects {
                    reason = check_effect(&mut tx, &request.tenant_id, effect).await?;
                    if reason.is_some() {
                        break;
                    }
                }
                reason
            }
        };
        if let Some(reason) = stale {
            let failed = self
                .terminate(tx, &request, &commit, ChangeStatus::Failed, &reason)
                .await?;
            return Err(ChangeStoreError::Stale {
                reason,
                request: Box::new(failed),
            });
        }

        let applying = Applying {
            tenant_id: &request.tenant_id,
            request_id: &request.id,
            proposer: &request.proposer,
            approver: &commit.approver,
            now: commit.now,
        };
        for effect in &commit.effects {
            apply_effect(&mut tx, effect, applying).await?;
        }
        insert_audit(&mut *tx, &commit.audit).await.map_err(io)?;
        let applied = decide(
            &mut tx,
            &commit.audit.tenant_id,
            &request.id,
            Decision {
                status: ChangeStatus::Applied,
                by: &commit.approver,
                by_key: &commit.approver_key,
                outcome: &commit.outcome,
                now: commit.now,
            },
        )
        .await?;
        tx.commit().await.map_err(io)?;
        Ok(applied)
    }

    /// Records a terminal non-applied outcome and commits it.
    async fn terminate(
        &self,
        mut tx: Transaction<'_, Postgres>,
        request: &ChangeRequest,
        commit: &ApprovalCommit,
        status: ChangeStatus,
        reason: &str,
    ) -> Result<ChangeRequest, ChangeStoreError> {
        let closed = decide(
            &mut tx,
            &commit.audit.tenant_id,
            &request.id,
            Decision {
                status: status,
                by: &commit.approver,
                by_key: &commit.approver_key,
                outcome: &serde_json::json!({ "reason": reason }),
                now: commit.now,
            },
        )
        .await?;
        let action = format!("change_request_{}", status.as_str());
        insert_audit(
            &mut *tx,
            &decision_audit(request, &action, &commit.approver, Some(reason)),
        )
        .await
        .map_err(io)?;
        tx.commit().await.map_err(io)?;
        Ok(closed)
    }
}

async fn lock_pending(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: &str,
) -> Result<ChangeRequest, ChangeStoreError> {
    let request = sqlx::query_as::<_, Row>(&format!(
        "SELECT {COLUMNS} FROM change_requests WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(io)?
    .ok_or_else(|| ChangeStoreError::NotFound(id.into()))?
    .into_request()?;
    if request.status == ChangeStatus::Pending {
        Ok(request)
    } else {
        Err(ChangeStoreError::NotPending(Box::new(request)))
    }
}

/// The closing state written onto a pending request.
struct Decision<'a> {
    status: ChangeStatus,
    by: &'a str,
    by_key: &'a str,
    outcome: &'a Value,
    now: DateTime<Utc>,
}

async fn decide(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: &str,
    decision: Decision<'_>,
) -> Result<ChangeRequest, ChangeStoreError> {
    sqlx::query_as::<_, Row>(&format!(
        "UPDATE change_requests SET status = $3, decided_by = $4, decided_by_key = $5, \
            outcome = $6, decided_at = $7 \
        WHERE tenant_id = $1 AND id = $2 AND status = 'pending' RETURNING {COLUMNS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(decision.status.as_str())
    .bind(decision.by)
    .bind(decision.by_key)
    .bind(decision.outcome)
    .bind(decision.now)
    .fetch_one(&mut **tx)
    .await
    .map_err(io)?
    .into_request()
}

/// Reads only; returns a reason when the effect can no longer apply as bound.
async fn check_effect(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    effect: &GovernanceEffect,
) -> Result<Option<String>, ChangeStoreError> {
    match effect {
        GovernanceEffect::SetRetentionDays {
            expected_current, ..
        } => {
            let current: Option<i32> = sqlx::query_scalar(
                "SELECT evidence_retention_days FROM tenant_settings WHERE tenant_id = $1 AND id = 1 FOR UPDATE",
            )
            .bind(tenant_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(io)?;
            let current = current.unwrap_or(365);
            Ok((i64::from(current) != i64::from(*expected_current)).then(|| {
                format!("retention changed: now {current} days, request bound to {expected_current}")
            }))
        }
        GovernanceEffect::Tombstone { evidence_id, .. } => {
            let (exists, tombstoned): (bool, bool) = sqlx::query_as(
                "SELECT EXISTS(SELECT 1 FROM decision_events WHERE tenant_id = $1 AND evidence_id = $2), \
                    EXISTS(SELECT 1 FROM evidence_tombstones WHERE tenant_id = $1 AND evidence_id = $2)",
            )
            .bind(tenant_id)
            .bind(evidence_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(io)?;
            Ok(match (exists, tombstoned) {
                (false, _) => Some(format!("evidence not found: {evidence_id}")),
                (true, true) => Some(format!("evidence already tombstoned: {evidence_id}")),
                (true, false) => None,
            })
        }
        GovernanceEffect::TombstoneSet {
            cutoff,
            evidence_ids,
        } => {
            let current = retention_candidates(&mut **tx, tenant_id, *cutoff).await?;
            let mut expected = evidence_ids.clone();
            expected.sort();
            Ok((current != expected).then(|| {
                format!(
                    "retention set changed: {} candidates now, {} approved",
                    current.len(),
                    expected.len()
                )
            }))
        }
        GovernanceEffect::GrantRole {
            tenant_id,
            role,
            subject,
            ..
        } => PostgresRoleStore::check_grant(tx, tenant_id, *role, subject)
            .await
            .map_err(io),
        GovernanceEffect::EndRoleBinding {
            tenant_id,
            binding_id,
        } => PostgresRoleStore::check_end(tx, tenant_id, binding_id)
            .await
            .map_err(io),
        _ => Ok(None),
    }
}

async fn apply_effect(
    tx: &mut Transaction<'_, Postgres>,
    effect: &GovernanceEffect,
    applying: Applying<'_>,
) -> Result<(), ChangeStoreError> {
    let Applying {
        tenant_id,
        proposer,
        approver,
        ..
    } = applying;
    match effect {
        GovernanceEffect::None => {}
        GovernanceEffect::SetPointers(pointers) => {
            upsert_pointers(&mut **tx, tenant_id, pointers)
                .await
                .map_err(io)?;
        }
        GovernanceEffect::SetModelState(state) => {
            upsert_model_state(&mut **tx, tenant_id, state)
                .await
                .map_err(io)?;
        }
        GovernanceEffect::SetRetentionDays { days, .. } => {
            sqlx::query(
                "INSERT INTO tenant_settings (tenant_id, id, evidence_retention_days, updated_at, updated_by, approved_by) \
                 VALUES ($1, 1, $2, NOW(), $3, $4) ON CONFLICT (tenant_id, id) DO UPDATE \
                 SET evidence_retention_days = EXCLUDED.evidence_retention_days, updated_at = NOW(), \
                     updated_by = EXCLUDED.updated_by, approved_by = EXCLUDED.approved_by",
            )
            .bind(tenant_id)
            .bind(i32::try_from(*days).unwrap_or(i32::MAX))
            .bind(proposer)
            .bind(approver)
            .execute(&mut **tx)
            .await
            .map_err(io)?;
        }
        GovernanceEffect::Tombstone {
            evidence_id,
            reason,
        } => {
            insert_tombstones(
                tx,
                tenant_id,
                std::slice::from_ref(evidence_id),
                reason.as_str(),
                proposer,
                approver,
            )
            .await?;
        }
        GovernanceEffect::TombstoneSet { evidence_ids, .. } => {
            insert_tombstones(tx, tenant_id, evidence_ids, "retention", proposer, approver).await?;
        }
        GovernanceEffect::GrantRole {
            binding_id,
            tenant_id,
            role,
            subject,
        } => {
            let binding = granted_binding(binding_id, tenant_id, *role, subject, &applying);
            PostgresRoleStore::insert_binding(tx, &binding)
                .await
                .map_err(io)?;
        }
        GovernanceEffect::EndRoleBinding {
            tenant_id,
            binding_id,
        } => {
            PostgresRoleStore::end_binding(
                tx,
                tenant_id,
                binding_id,
                applying.request_id,
                applying.now,
            )
            .await
            .map_err(io)?;
        }
    }
    Ok(())
}

async fn insert_tombstones(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    evidence_ids: &[String],
    reason: &str,
    proposer: &str,
    approver: &str,
) -> Result<(), ChangeStoreError> {
    sqlx::query(
        "INSERT INTO evidence_tombstones (tenant_id, evidence_id, reason, actor_principal, approver_principal) \
        SELECT $1, id, $3, $4, $5 FROM UNNEST($2::TEXT[]) AS id",
    )
    .bind(tenant_id)
    .bind(evidence_ids)
    .bind(reason)
    .bind(proposer)
    .bind(approver)
    .execute(&mut **tx)
    .await
    .map_err(io)?;
    Ok(())
}

/// Untombstoned evidence evaluated before `cutoff`, sorted by id.
pub(crate) async fn retention_candidates<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    tenant_id: &str,
    cutoff: DateTime<Utc>,
) -> Result<Vec<String>, ChangeStoreError> {
    sqlx::query_scalar(
        "SELECT de.evidence_id FROM decision_events de \
        WHERE de.tenant_id = $1 AND de.evaluated_at < $2 \
          AND NOT EXISTS (SELECT 1 FROM evidence_tombstones t WHERE t.tenant_id = de.tenant_id AND t.evidence_id = de.evidence_id) \
        ORDER BY de.evidence_id",
    )
    .bind(tenant_id)
    .bind(cutoff)
    .fetch_all(executor)
    .await
    .map_err(io)
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    kind: String,
    params: Value,
    binding: Value,
    change_digest: String,
    reason: Option<String>,
    proposer: String,
    proposer_key: String,
    status: String,
    decided_by: Option<String>,
    decided_by_key: Option<String>,
    outcome: Option<Value>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    decided_at: Option<DateTime<Utc>>,
}

impl Row {
    fn into_request(self) -> Result<ChangeRequest, ChangeStoreError> {
        Ok(ChangeRequest {
            kind: ChangeKind::parse(&self.kind)
                .ok_or_else(|| io(format!("unknown change kind {}", self.kind)))?,
            status: ChangeStatus::parse(&self.status)
                .ok_or_else(|| io(format!("unknown change status {}", self.status)))?,
            id: self.id,
            tenant_id: self.tenant_id,
            params: self.params,
            binding: self.binding,
            change_digest: self.change_digest,
            reason: self.reason,
            proposer: self.proposer,
            proposer_key: self.proposer_key,
            decided_by: self.decided_by,
            decided_by_key: self.decided_by_key,
            outcome: self.outcome,
            created_at: self.created_at,
            expires_at: self.expires_at,
            decided_at: self.decided_at,
        })
    }
}
