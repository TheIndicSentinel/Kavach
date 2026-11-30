//! `/v1/change-requests`: maker-checker governance changes (ADR-009).

use crate::strict_json::{StrictJson, StrictJsonRejection};
use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use kavach_auth::KavachAction;
use kavach_storage::{ChangeKind, ChangeRequest, ChangeStatus, Role};
use serde::Deserialize;
use serde_json::Value;

use crate::auth::{
    authenticate, authorized_principal, authorized_role_change, Authorized, Credentials,
};
use crate::error::ApiError;
use crate::state::{AppState, ChangeProposal};

#[must_use]
pub fn propose_action(kind: ChangeKind) -> KavachAction {
    match kind {
        ChangeKind::ActivatePack => KavachAction::ProposeActivatePack,
        ChangeKind::RollbackPack => KavachAction::ProposeRollbackPack,
        ChangeKind::UpdateModel => KavachAction::ProposeUpdateModel,
        ChangeKind::UpdateRetention => KavachAction::ProposeUpdateRetention,
        ChangeKind::EraseEvidence => KavachAction::ProposeEraseEvidence,
        ChangeKind::ApplyRetention => KavachAction::ProposeApplyRetention,
        ChangeKind::ActivateModel => KavachAction::ProposeActivateModel,
        ChangeKind::ReinstateAgent => KavachAction::ProposeReinstateAgent,
        ChangeKind::GrantRole => KavachAction::ProposeGrantRole,
        ChangeKind::RevokeRole => KavachAction::ProposeRevokeRole,
        ChangeKind::AttestOutcomeDelivered => KavachAction::AttestOutcomeDelivered,
        ChangeKind::AttestOutcomeNotDelivered => KavachAction::AttestOutcomeNotDelivered,
        ChangeKind::ResolveOutcomeConflict => KavachAction::ResolveOutcomeConflict,
    }
}

#[must_use]
pub fn approve_action(kind: ChangeKind) -> KavachAction {
    match kind {
        ChangeKind::ActivatePack => KavachAction::ApproveActivatePack,
        ChangeKind::RollbackPack => KavachAction::ApproveRollbackPack,
        ChangeKind::UpdateModel => KavachAction::ApproveUpdateModel,
        ChangeKind::UpdateRetention => KavachAction::ApproveUpdateRetention,
        ChangeKind::EraseEvidence => KavachAction::ApproveEraseEvidence,
        ChangeKind::ApplyRetention => KavachAction::ApproveApplyRetention,
        ChangeKind::ActivateModel => KavachAction::ApproveActivateModel,
        ChangeKind::ReinstateAgent => KavachAction::ApproveReinstateAgent,
        ChangeKind::GrantRole => KavachAction::ApproveGrantRole,
        ChangeKind::RevokeRole => KavachAction::ApproveRevokeRole,
        ChangeKind::AttestOutcomeDelivered => KavachAction::AttestOutcomeDelivered,
        ChangeKind::AttestOutcomeNotDelivered => KavachAction::AttestOutcomeNotDelivered,
        ChangeKind::ResolveOutcomeConflict => KavachAction::ResolveOutcomeConflict,
    }
}

/// Whether the kind changes operator access, which every deployment has,
/// rather than the credit track (packs, models, retention, erasure).
fn serves_agent_only(kind: ChangeKind) -> bool {
    matches!(
        kind,
        ChangeKind::ReinstateAgent
            | ChangeKind::GrantRole
            | ChangeKind::RevokeRole
            | ChangeKind::AttestOutcomeDelivered
            | ChangeKind::AttestOutcomeNotDelivered
            | ChangeKind::ResolveOutcomeConflict
    )
}

async fn ensure_runtime_pointer_for_kind(
    state: &AppState,
    kind: ChangeKind,
) -> Result<(), ApiError> {
    if !serves_agent_only(kind) {
        state.ensure_runtime_pointer_current().await?;
    }
    Ok(())
}

/// The role a pending or decided role-change request changes: a grant's
/// from its parameters, a revoke's from the binding frozen at proposal.
/// `None` for every other kind.
fn role_of_request(request: &ChangeRequest) -> Result<Option<Role>, ApiError> {
    let source = match request.kind {
        ChangeKind::GrantRole => &request.params,
        ChangeKind::RevokeRole => &request.binding,
        _ => return Ok(None),
    };
    source
        .get("role")
        .and_then(Value::as_str)
        .and_then(Role::parse)
        .map(Some)
        .ok_or_else(|| ApiError::Internal(format!("change request {} names no role", request.id)))
}

/// Authorizes `action` for a request of `role` (or of no role).
async fn authorize_for(
    state: &AppState,
    credentials: &Credentials,
    action: KavachAction,
    role: Option<Role>,
) -> Result<Authorized, ApiError> {
    match role {
        Some(role) => authorized_role_change(state, credentials, action, role).await,
        None => authorized_principal(state, credentials, action).await,
    }
}

/// The role a role-change proposal changes. A revoke's comes from the
/// binding it names; the caller must first be allowed to propose a revoke
/// of the least role, so whether a binding id exists is not told to
/// someone who may revoke nothing.
async fn role_of_proposal(
    state: &AppState,
    credentials: &Credentials,
    proposal: &ChangeProposal,
) -> Result<Option<Role>, ApiError> {
    match proposal.kind {
        ChangeKind::GrantRole => proposal
            .params
            .get("role")
            .and_then(Value::as_str)
            .and_then(Role::parse)
            .map(Some)
            .ok_or_else(|| {
                ApiError::BadRequest("invalid params: role must be one of the seven roles".into())
            }),
        ChangeKind::RevokeRole => {
            authorized_role_change(
                state,
                credentials,
                KavachAction::ProposeRevokeRole,
                Role::Viewer,
            )
            .await?;
            let binding_id = proposal
                .params
                .get("binding_id")
                .and_then(Value::as_str)
                .ok_or_else(|| ApiError::BadRequest("invalid params: binding_id".into()))?;
            state
                .active_binding(binding_id)
                .await
                .map(|binding| Some(binding.role))
        }
        _ => Ok(None),
    }
}

/// Pending requests past their expiry are reported as expired; the stored
/// status changes when someone next acts on them.
fn with_display_status(mut request: ChangeRequest) -> ChangeRequest {
    if request.status == ChangeStatus::Pending && request.expires_at <= Utc::now() {
        request.status = ChangeStatus::Expired;
    }
    request
}

pub async fn propose(
    State(state): State<Arc<AppState>>,
    credentials: Credentials,
    body: Result<StrictJson<ChangeProposal>, StrictJsonRejection>,
) -> Response {
    // An oversized body is refused first; then the caller is identified
    // before the body is read: the proposal's kind decides which action is
    // authorized, so that comes after.
    let body = match body {
        Err(rejection) if rejection.is_too_large() => return rejection.into_response(),
        body => body,
    };
    if let Err(err) = authenticate(&state, &credentials) {
        return err.into_response();
    }
    let proposal = match body {
        Ok(StrictJson(proposal)) => proposal,
        Err(rejection) => return rejection.into_response(),
    };
    propose_checked(&state, &credentials, proposal)
        .await
        .into_response()
}

async fn propose_checked(
    state: &Arc<AppState>,
    credentials: &Credentials,
    proposal: ChangeProposal,
) -> Result<(StatusCode, Json<ChangeRequest>), ApiError> {
    // The credit track's kinds (packs, models, retention, erasure) are not
    // served by an agent-only build; agent reinstatement and operator roles
    // are.
    if !serves_agent_only(proposal.kind)
        && state
            .dataplane()
            .is_some_and(crate::dataplane::Dataplane::agent_only)
    {
        return Err(ApiError::NotFound(
            "this kind of change request is not available in agent-only mode".into(),
        ));
    }
    let role = role_of_proposal(state, credentials, &proposal).await?;
    let proposer = authorize_for(state, credentials, propose_action(proposal.kind), role).await?;
    ensure_runtime_pointer_for_kind(state, proposal.kind).await?;
    let request = state.propose_change(&proposer, proposal).await?;
    Ok((StatusCode::CREATED, Json(request)))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    status: Option<String>,
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    50
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    credentials: Credentials,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<ChangeRequest>>, ApiError> {
    authorized_principal(&state, &credentials, KavachAction::ReadChangeRequests).await?;
    if !state
        .dataplane()
        .is_some_and(crate::dataplane::Dataplane::agent_only)
    {
        state.ensure_runtime_pointer_current().await?;
    }
    let status = match query.status.as_deref() {
        None => None,
        Some(value) => Some(
            ChangeStatus::parse(value)
                .ok_or_else(|| ApiError::BadRequest(format!("unknown status: {value}")))?,
        ),
    };
    let requests = state
        .changes()
        .list(state.tenant_id(), status, query.limit.clamp(1, 200))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(
        requests.into_iter().map(with_display_status).collect(),
    ))
}

pub async fn get(
    State(state): State<Arc<AppState>>,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Json<ChangeRequest>, ApiError> {
    authorized_principal(&state, &credentials, KavachAction::ReadChangeRequests).await?;
    let request = state
        .changes()
        .get(state.tenant_id(), &id)
        .await
        .map_err(|_| ApiError::NotFound(format!("change request {id}")))?;
    ensure_runtime_pointer_for_kind(&state, request.kind).await?;
    Ok(Json(with_display_status(request)))
}

/// The kind of the request and, for a role change, the role it changes:
/// they decide which action is authorized, so the request is read first.
/// The caller is identified before that, and an id that does not exist is
/// a 404 only to someone who may read the queue; to anyone else it is the
/// same 403 an existing request gets, so the answer does not tell them
/// which ids exist.
async fn kind_of(
    state: &AppState,
    credentials: &Credentials,
    id: &str,
) -> Result<(ChangeKind, Option<Role>), ApiError> {
    authenticate(state, credentials)?;
    if let Ok(request) = state.changes().get(state.tenant_id(), id).await {
        return Ok((request.kind, role_of_request(&request)?));
    }
    authorized_principal(state, credentials, KavachAction::ReadChangeRequests).await?;
    Err(ApiError::NotFound(format!("change request {id}")))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveBody {
    /// The digest shown to the approver; approval fails if it differs.
    change_digest: String,
}

pub async fn approve(
    State(state): State<Arc<AppState>>,
    credentials: Credentials,
    Path(id): Path<String>,
    body: Result<Json<ApproveBody>, JsonRejection>,
) -> Response {
    // An oversized body is refused before the caller is checked.
    let body = match body {
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return rejection.into_response()
        }
        body => body,
    };
    let checked = async {
        let (kind, role) = kind_of(&state, &credentials, &id).await?;
        let approver = authorize_for(&state, &credentials, approve_action(kind), role).await?;
        Ok::<_, ApiError>((kind, approver))
    };
    let (kind, approver) = match checked.await {
        Ok(checked) => checked,
        Err(err) => return err.into_response(),
    };
    // The body is read only once the caller may approve.
    let Json(body) = match body {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
    };
    async {
        ensure_runtime_pointer_for_kind(&state, kind).await?;
        Ok::<_, ApiError>(Json(
            state
                .approve_change(&approver, &id, &body.change_digest)
                .await?,
        ))
    }
    .await
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectBody {
    reason: Option<String>,
}

pub async fn reject(
    State(state): State<Arc<AppState>>,
    credentials: Credentials,
    Path(id): Path<String>,
    body: Option<Json<RejectBody>>,
) -> Result<Json<ChangeRequest>, ApiError> {
    let (kind, role) = kind_of(&state, &credentials, &id).await?;
    let checker = authorize_for(&state, &credentials, approve_action(kind), role).await?;
    ensure_runtime_pointer_for_kind(&state, kind).await?;
    let reason = body.and_then(|Json(body)| body.reason);
    Ok(Json(state.reject_change(&checker, &id, reason).await?))
}

pub async fn cancel(
    State(state): State<Arc<AppState>>,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Json<ChangeRequest>, ApiError> {
    let (kind, role) = kind_of(&state, &credentials, &id).await?;
    let proposer = authorize_for(&state, &credentials, propose_action(kind), role).await?;
    ensure_runtime_pointer_for_kind(&state, kind).await?;
    Ok(Json(state.cancel_change(&proposer, &id).await?))
}
