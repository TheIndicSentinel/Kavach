//! `kavach-probe`: the container image's liveness probe.
//!
//! The image is hardened by default, so its listeners serve TLS, and the
//! image has no curl. This probe sends one unauthenticated `GET` and exits 0
//! when the answer is 200 or 401 (`/health` needs an authorised principal, so
//! an unauthenticated probe normally gets 401). Any other status, a refused
//! connection, a timeout or a certificate it cannot verify exits 1.
//!
//! - `KAVACH_PROBE_URL`: what to fetch. Default: `https://localhost:8080/health`
//!   when `KAVACH_TLS_CERT` is set (the API serves TLS), otherwise
//!   `http://127.0.0.1:8080/health`.
//! - `KAVACH_PROBE_CA`: a PEM file of the CA certificates to trust, in place of
//!   the system roots (a private CA, such as the pilot's).
//!
//! The probe sends no credentials, follows no redirects and ignores proxy
//! settings. It verifies the server certificate and name; it does not
//! present a client certificate, so with `--tls-client-ca` probe from the
//! orchestrator instead.

use std::process::ExitCode;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(4);

fn default_url(tls: bool) -> &'static str {
    if tls {
        "https://localhost:8080/health"
    } else {
        "http://127.0.0.1:8080/health"
    }
}

fn healthy(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::OK || status == reqwest::StatusCode::UNAUTHORIZED
}

fn client(ca: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(path) = ca {
        let pem = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| format!("{path} holds no PEM certificate: {e}"))?;
        if certs.is_empty() {
            return Err(format!("{path} holds no PEM certificate"));
        }
        builder = builder.tls_built_in_root_certs(false);
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| format!("cannot build the client: {e}"))
}

/// An error and its causes (reqwest's own message omits them: an unknown
/// issuer reads as "error sending request").
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

async fn run() -> Result<(), String> {
    let url = std::env::var("KAVACH_PROBE_URL")
        .unwrap_or_else(|_| default_url(std::env::var_os("KAVACH_TLS_CERT").is_some()).to_string());
    let ca = std::env::var("KAVACH_PROBE_CA").ok();
    let response = client(ca.as_deref())?
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{url}: {}", chain(&e)))?;
    let status = response.status();
    if healthy(status) {
        Ok(())
    } else {
        Err(format!("{url}: unhealthy status {status}"))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("kavach-probe: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_url_follows_the_listener_scheme() {
        assert_eq!(default_url(true), "https://localhost:8080/health");
        assert_eq!(default_url(false), "http://127.0.0.1:8080/health");
    }

    #[test]
    fn only_200_and_401_are_healthy() {
        assert!(healthy(reqwest::StatusCode::OK));
        assert!(healthy(reqwest::StatusCode::UNAUTHORIZED));
        for status in [403, 404, 500, 503] {
            assert!(!healthy(reqwest::StatusCode::from_u16(status).unwrap()));
        }
    }
}
