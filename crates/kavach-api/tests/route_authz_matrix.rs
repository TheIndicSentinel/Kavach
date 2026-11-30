//! P1.6 (TEST-01): every route refuses a caller it cannot identify and a
//! caller Cedar does not permit, on every listener. The route list is the
//! routers' own (`support/routes.rs`), checked equal to `docs/openapi.yaml`
//! first, so a route added to either alone fails here too. A handler that
//! forgets its `authorize_credentials` call answers something other than
//! 401 or 403, and this test names it.
//!
//! The operator routes that answer otherwise are listed below, each with
//! its reason: [`PUBLIC`] (no credential at all), [`SESSION`] (the console
//! session cookie, not a bearer token), [`SELF`] (any identified caller)
//! and [`GATED`] (not served by this fixture's configuration).

mod agent_fixture;
mod contract;
#[path = "support/routes.rs"]
mod routes;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use kavach_api::{AppState, EvidenceStoreKind};
use tower::ServiceExt;

use routes::{code_routes, spec_routes, unscanned_routes, Routes};

/// Operator routes that answer without credentials: (method, path, why).
const PUBLIC: &[(&str, &str, &str)] = &[
    (
        "get",
        "/auth/config",
        "tells the console how to sign in; no data",
    ),
    ("get", "/auth/login", "starts the OIDC sign-in redirect"),
    (
        "get",
        "/auth/callback",
        "the identity provider's sign-in redirect target",
    ),
    (
        "get",
        "/auth/step-up/callback",
        "the identity provider's step-up redirect target; checks its own cookie and state",
    ),
];

/// Operator routes whose credential is the console session cookie, not a
/// bearer token or header: they answer 401 without the cookie, or 503 when
/// console sign-in is not configured (as here). `tests/console_login.rs`
/// covers them with sign-in configured.
const SESSION: &[(&str, &str, &str)] = &[
    ("get", "/auth/session", "console session cookie"),
    ("post", "/auth/logout", "console session cookie"),
    (
        "post",
        "/auth/step-up/{record_id}",
        "console session cookie",
    ),
    (
        "get",
        "/auth/human-review/{record_id}",
        "console session cookie",
    ),
    (
        "post",
        "/auth/human-review/{record_id}/approval",
        "console session cookie and step-up",
    ),
];

/// Operator routes any identified caller may use: 401 without credentials,
/// answered without a Cedar permission.
const SELF: &[(&str, &str, &str)] = &[(
    "get",
    "/v1/me",
    "the caller's own identity and roles, for the console",
)];

/// Operator routes this fixture does not serve: they refuse before reading
/// anything.
const GATED: &[(&str, &str, &str)] = &[(
    "post",
    "/v1/dev/clock",
    "404 without a fixed development clock (`kavach dev up --clock`); not mounted at all \
     under --require-hardening",
)];

/// The routes the 401 check skips, and the ones the 403 check skips.
fn skipped_without_credentials() -> Vec<(&'static str, &'static str, &'static str)> {
    [PUBLIC, SESSION, GATED].concat()
}

fn skipped_for_the_unpermitted() -> Vec<(&'static str, &'static str, &'static str)> {
    [PUBLIC, SESSION, SELF, GATED].concat()
}

/// The body each write is sent with. Empty, except where the body names the
/// action: a proposal's kind decides which Cedar action is asked for, so an
/// unpermitted caller is shown a well-formed one.
fn body_for(method: &str, path: &str, permitted_check: bool) -> &'static str {
    match (method, path) {
        ("post", "/v1/change-requests") if permitted_check => {
            r#"{"kind":"update_retention","params":{"evidence_retention_days":30}}"#
        }
        _ => "{}",
    }
}

/// Agent routes that answer without an agent token.
const AGENT_PUBLIC: &[(&str, &str, &str)] = &[("get", "/health", "liveness probe, no data")];

/// A bearer token from the configured identity provider for a subject
/// that has no group and no role binding: authenticated, permitted nothing.
fn bearer(subject: &str) -> (&'static str, String) {
    let token = agent_fixture::token(
        "kavach-api",
        serde_json::json!({ "sub": subject, "groups": [] }),
    );
    ("authorization", format!("Bearer {token}"))
}

/// Every (method, path) of a listener, after checking that the routers and
/// the spec agree on it.
fn operations(listener: &str) -> Vec<(String, String)> {
    let code = code_routes();
    assert_eq!(
        spec_routes(),
        code,
        "docs/openapi.yaml (left) and the routers (right) differ: \
         a route in one only is not covered by this matrix"
    );
    flatten(&code[listener])
}

fn flatten(routes: &Routes) -> Vec<(String, String)> {
    routes
        .iter()
        .flat_map(|(path, methods)| methods.iter().map(|m| (m.clone(), path.clone())))
        .collect()
}

fn listed(list: &[(&str, &str, &str)], method: &str, path: &str) -> bool {
    list.iter().any(|(m, p, _)| *m == method && *p == path)
}

/// A concrete URI for a templated path: every `{param}` becomes a value no
/// fixture holds, so nothing is found even if authorization were skipped.
fn concrete(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                "p1-6-absent"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The status of one request. Without credentials every write carries an
/// empty JSON object, so a handler that parses before it authenticates
/// shows up as a 400 or 422.
async fn status(
    app: axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
) -> StatusCode {
    let body = body_for(method, path, !headers.is_empty());
    let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes()).unwrap();
    let write = !matches!(method, Method::GET | Method::DELETE);
    let mut request = Request::builder().method(method).uri(concrete(path));
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let body = if write {
        request = request.header("content-type", "application/json");
        Body::from(body)
    } else {
        Body::empty()
    };
    app.oneshot(request.body(body).unwrap())
        .await
        .unwrap()
        .status()
}

/// Runs every operation of `listener` through `app` and returns the ones
/// that did not answer `expected`, as `METHOD path -> status` lines.
async fn misses(
    state: &Arc<AppState>,
    listener: &str,
    skip: &[(&str, &str, &str)],
    headers: &[(&str, String)],
    expected: StatusCode,
) -> Vec<String> {
    let mut misses = Vec::new();
    for (method, path) in operations(listener) {
        if listed(skip, &method, &path) {
            continue;
        }
        let app = match listener {
            // The routers themselves, not `contract`'s checked ones: every
            // miss is listed, rather than the first undocumented status.
            "operator" => kavach_api::router(state.clone()),
            "agent" => kavach_api::dataplane::agent_router(state.clone()),
            other => panic!("no router for {other}"),
        };
        let got = status(app, &method, &path, headers).await;
        if got != expected {
            misses.push(format!("{} {path} -> {got}", method.to_uppercase()));
        }
    }
    misses
}

/// The route list is complete: the routers and `docs/openapi.yaml` agree in
/// both directions (checked by [`operations`]), and nothing in the crate
/// mounts a route the scan of the three router functions would not see.
#[test]
fn every_route_is_in_the_matrix() {
    let code = code_routes();
    assert_eq!(
        spec_routes(),
        code,
        "docs/openapi.yaml (left) and the routers (right) differ"
    );
    for listener in ["operator", "agent", "sor"] {
        assert!(!code[listener].is_empty(), "no {listener} routes found");
    }
    let problems = unscanned_routes();
    assert!(
        problems.is_empty(),
        "routes the matrix cannot see:\n{}",
        problems.join("\n")
    );
}

#[test]
fn every_public_route_is_a_real_route() {
    let operator = operations("operator");
    let agent = operations("agent");
    for (list, routes) in [
        (PUBLIC, &operator),
        (SESSION, &operator),
        (SELF, &operator),
        (GATED, &operator),
        (NO_BODY, &operator),
        (AGENT_PUBLIC, &agent),
    ] {
        for (method, path, why) in list {
            assert!(!why.is_empty(), "{method} {path}: give the reason");
            assert!(
                routes.iter().any(|(m, p)| m == method && p == path),
                "{method} {path} is listed as public but is not a route"
            );
        }
    }
}

#[tokio::test]
async fn every_operator_route_refuses_a_caller_without_credentials() {
    let state = agent_fixture::state(50).await;
    let misses = misses(
        &state,
        "operator",
        &skipped_without_credentials(),
        &[],
        StatusCode::UNAUTHORIZED,
    )
    .await;
    assert!(
        misses.is_empty(),
        "operator routes that did not answer 401 without credentials:\n{}",
        misses.join("\n")
    );
}

#[tokio::test]
async fn every_operator_route_refuses_a_principal_cedar_does_not_permit() {
    let state = agent_fixture::state(50).await;
    let misses = misses(
        &state,
        "operator",
        &skipped_for_the_unpermitted(),
        &[bearer("p1-6-nobody")],
        StatusCode::FORBIDDEN,
    )
    .await;
    assert!(
        misses.is_empty(),
        "operator routes that did not answer 403 to an unpermitted principal:\n{}",
        misses.join("\n")
    );
}

/// A bearer token, even an administrator's, is not a console session.
#[tokio::test]
async fn console_session_routes_refuse_a_bearer_token() {
    let state = agent_fixture::state(50).await;
    let admin = (
        "authorization",
        format!("Bearer {}", agent_fixture::operator_token()),
    );
    let mut misses = Vec::new();
    for (method, path, _) in SESSION {
        let got = status(
            kavach_api::router(state.clone()),
            method,
            path,
            std::slice::from_ref(&admin),
        )
        .await;
        if !matches!(got.as_u16(), 401 | 503) {
            misses.push(format!("{} {path} -> {got}", method.to_uppercase()));
        }
    }
    assert!(
        misses.is_empty(),
        "console session routes that accepted a bearer token:\n{}",
        misses.join("\n")
    );
}

#[tokio::test]
async fn every_agent_route_refuses_a_caller_without_an_agent_token() {
    let state = agent_fixture::state(50).await;
    for headers in [
        vec![],
        // An operator's credentials are not an agent's (H5a-5).
        vec![("x-kavach-principal", "operator-1".to_string())],
        vec![(
            "authorization",
            format!("Bearer {}", agent_fixture::operator_token()),
        )],
    ] {
        let misses = misses(
            &state,
            "agent",
            AGENT_PUBLIC,
            &headers,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        assert!(
            misses.is_empty(),
            "agent routes that did not answer 401 (headers {:?}):\n{}",
            headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            misses.join("\n")
        );
    }
}

/// The SoR listener has no caller credential: each body is a signed event,
/// verified before anything is acted on. An unsigned one is refused: 400 or
/// 401, or 404 where that ingestion is disabled (this fixture's authority
/// and reference-destination updates), which refuses before the body is read.
#[tokio::test]
async fn every_sor_route_refuses_an_unsigned_event() {
    let state = agent_fixture::state(50).await;
    let mut misses = Vec::new();
    for (method, path) in operations("sor") {
        let (got, _) = agent_fixture::send(
            kavach_api::dataplane::sor_router(state.clone()),
            &path,
            &[],
            serde_json::json!({ "event": "not.a.jws" }),
        )
        .await;
        assert_eq!(method, "post", "{path}");
        if !matches!(got.as_u16(), 400 | 401 | 404) {
            misses.push(format!("POST {path} -> {got}"));
        }
    }
    assert!(
        misses.is_empty(),
        "SoR routes that did not refuse an unsigned event:\n{}",
        misses.join("\n")
    );
}

/// Two tenants share one database; a superadmin bound in one is refused
/// on every operator route of the other (ADR-014 Tier 1: a process serves
/// one tenant, and a principal's roles are read for that tenant only).
#[tokio::test(flavor = "multi_thread")]
async fn a_superadmin_of_another_tenant_is_refused_on_every_operator_route() {
    let Some((owner, runtime)) = kavach_storage::testing::isolated_database_urls().await else {
        return;
    };
    let mut bank_b = agent_fixture::config(
        EvidenceStoreKind::Postgres {
            database_url: runtime,
        },
        true,
        50,
    );
    bank_b.dataplane = None;
    bank_b.migration_database_url = Some(owner);
    bank_b.roles.tenant_id = "bank-b".into();
    bank_b.roles.bootstrap_superadmins = ["p1-6-alice", "p1-6-bob"]
        .into_iter()
        .map(|sub| kavach_storage::BindingSubject {
            kind: kavach_storage::SubjectKind::Principal,
            issuer: agent_fixture::ISSUER.into(),
            value: sub.into(),
        })
        .collect();
    let mut bank_a = bank_b.clone();
    bank_a.roles.tenant_id = "bank-a".into();
    bank_a.roles.bootstrap_superadmins = Vec::new();
    let b = Arc::new(AppState::from_config(&bank_b).await.expect("bank-b"));
    let a = Arc::new(AppState::from_config(&bank_a).await.expect("bank-a"));
    let alice = [bearer("p1-6-alice")];

    // The binding works where it was made...
    assert_eq!(
        status(kavach_api::router(b), "get", "/v1/runtime", &alice).await,
        StatusCode::OK,
        "the bank-b superadmin is permitted in bank-b"
    );
    // ...and nowhere else.
    let misses = misses(
        &a,
        "operator",
        &skipped_for_the_unpermitted(),
        &alice,
        StatusCode::FORBIDDEN,
    )
    .await;
    assert!(
        misses.is_empty(),
        "bank-a routes that did not refuse bank-b's superadmin:\n{}",
        misses.join("\n")
    );
}

/// One byte over axum's default body limit, which the operator listener
/// keeps.
const OVERSIZED: usize = 2 * 1024 * 1024 + 1;

/// Operator writes that take no body, so an oversized one is never read and
/// the caller check answers instead.
const NO_BODY: &[(&str, &str, &str)] = &[(
    "post",
    "/v1/change-requests/{id}/cancel",
    "cancelling names the request in the path; there is no body",
)];

/// Checking the caller before the body does not move the size limit behind
/// authentication: an oversized body is refused (413) before the caller is
/// identified or anything is looked up, on every operator write that reads
/// a body, whoever sends it.
#[tokio::test]
async fn an_oversized_body_is_refused_before_the_caller_is_checked() {
    let state = agent_fixture::state(50).await;
    let body = format!(r#"{{"pad":"{}"}}"#, "x".repeat(OVERSIZED));
    let mut misses = Vec::new();
    for headers in [vec![], vec![bearer("p1-6-nobody")]] {
        for (method, path) in operations("operator") {
            if method == "get"
                || listed(&[PUBLIC, SESSION, GATED, NO_BODY].concat(), &method, &path)
            {
                continue;
            }
            let mut request = Request::builder()
                .method(Method::from_bytes(method.to_ascii_uppercase().as_bytes()).unwrap())
                .uri(concrete(&path))
                .header("content-type", "application/json");
            for (name, value) in &headers {
                request = request.header(*name, value);
            }
            let got = kavach_api::router(state.clone())
                .oneshot(request.body(Body::from(body.clone())).unwrap())
                .await
                .unwrap()
                .status();
            if got != StatusCode::PAYLOAD_TOO_LARGE {
                misses.push(format!(
                    "{} {path} ({}) -> {got}",
                    method.to_uppercase(),
                    if headers.is_empty() {
                        "no credentials"
                    } else {
                        "unpermitted"
                    }
                ));
            }
        }
    }
    assert!(
        misses.is_empty(),
        "operator writes that did not refuse an oversized body first:\n{}",
        misses.join("\n")
    );
}

/// A dpd30 event for the fixture's borrower, signed with `key`.
async fn sor_event(id: &str, record_ref: &str, key: agent_fixture::EventKey) -> String {
    agent_fixture::any_event(&agent_fixture::AnyEvent {
        event_id: id,
        event_type: "loan.dpd30",
        tenant_id: "default",
        subject_ref: agent_fixture::SUBJECT,
        record_ref,
        consent_refs: &["C-7f3a"],
        assigned_agent: "collections-agent",
        at: chrono::Utc::now(),
        key,
    })
    .await
}

/// The SoR listener's guard is the event signature. The same event is
/// refused when signed with another key under the registered key id, and
/// acted on when signed with the registered key: removing the signature
/// check fails here, not only a parse error.
#[tokio::test]
async fn the_sor_listener_refuses_an_event_signed_with_the_wrong_key() {
    let state = agent_fixture::state(50).await;
    let post = |event: String| {
        agent_fixture::send(
            kavach_api::dataplane::sor_router(state.clone()),
            "/v1/sor/events",
            &[],
            serde_json::json!({ "event": event }),
        )
    };
    let (forged, reply) = post(
        sor_event(
            "p1-6-forged",
            "lms:loan/P16-F",
            agent_fixture::EventKey::Forged,
        )
        .await,
    )
    .await;
    assert!(
        forged == StatusCode::UNPROCESSABLE_ENTITY && reply["code"] == "event_rejected",
        "a forged event was not refused: {forged} {reply}"
    );
    let (genuine, reply) = post(
        sor_event(
            "p1-6-genuine",
            "lms:loan/P16-G",
            agent_fixture::EventKey::Registered,
        )
        .await,
    )
    .await;
    assert_eq!(genuine, StatusCode::CREATED, "the control event: {reply}");
}
