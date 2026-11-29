//! Hardening: refuse to start unless the process runs with every guarantee
//! on. This is the default (P1.1); `--allow-relaxed` (development only)
//! turns it off.
//!
//! Hardening changes no behaviour of its own. It turns what is a warning, an
//! allowance or a request-time refusal into a startup refusal, and it
//! reports every condition that fails at once, not the first.
//!
//! One rule holds whatever the flags, `--allow-relaxed` included
//! ([`loopback_violations`]): the unauthenticated request paths (the
//! `X-Kavach-Principal` header and `--access-control none`) are refused on
//! any listener that is not loopback.
//!
//! The conditions (`docs/BYPASS_INVENTORY.md`, section 1):
//! - no relaxation is on: the fixed list in [`crate::relaxations`], which
//!   covers `--insecure-dev`, access control off, the principal header,
//!   weaker database TLS, memory stores, test and development clocks, an
//!   unsigned tool registry, development keys and a test-double broker;
//! - the listeners serve TLS;
//! - every provider endpoint is HTTPS (no exception for loopback or an
//!   "isolated" network: the process cannot verify isolation), and carries no
//!   userinfo, query or fragment;
//! - the TLS private key, the HSM PIN file, the subject-pseudonym key and
//!   the console client secret and review-snapshot key are readable by their owner only, and the
//!   platform can say so;
//! - `POST /v1/dev/clock` is not mounted (see `crate::http`).
//!
//! A refusal prints **names and the scheme, host and port of an endpoint**,
//! never a path, userinfo, query, key or secret.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;

use reqwest::Url;

use crate::config::{ApiConfig, TlsConfig};
use crate::relaxations::{self, Relaxation};

/// One condition that does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A relaxation of [`Relaxation::ALL`] is on.
    Relaxed(Relaxation),
    /// The API listeners are plain HTTP.
    PlainListener,
    /// A provider endpoint is plain HTTP. `origin` is scheme, host and port.
    PlainProvider { audience: String, origin: String },
    /// A provider endpoint carries userinfo, a query or a fragment, or does
    /// not parse. Nothing of it is printed.
    ProviderEndpointForm { audience: String },
    /// The providers file could not be read or parsed.
    ProvidersUnreadable,
    /// A secret file is accessible by group or others.
    SecretFileMode { flag: &'static str, mode: u32 },
    /// A secret file could not be read.
    SecretFileUnreadable { flag: &'static str },
    /// The platform cannot report a file's mode.
    SecretFileUnverifiable { flag: &'static str },
    /// An unauthenticated request path is on and `listener` is not loopback.
    /// `--allow-relaxed` does not lift this.
    NotLoopback {
        relaxation: Relaxation,
        listener: SocketAddr,
    },
}

impl Violation {
    /// A stable name for the condition.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Relaxed(_) => "relaxation",
            Self::PlainListener => "tls",
            Self::PlainProvider { .. } => "provider_https",
            Self::ProviderEndpointForm { .. } => "provider_endpoint_form",
            Self::ProvidersUnreadable => "providers_unreadable",
            Self::SecretFileMode { .. } => "secret_file_mode",
            Self::SecretFileUnreadable { .. } => "secret_file_unreadable",
            Self::SecretFileUnverifiable { .. } => "secret_file_unverifiable",
            Self::NotLoopback { .. } => "loopback",
        }
    }

    /// One line; no secret, path, userinfo, query or fragment.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Relaxed(Relaxation::InsecureDev) => format!(
                "the relaxation `{}` is on (it also allows the console's pasted-token sign-in \
                 when console login is not configured)",
                Relaxation::InsecureDev.as_str()
            ),
            Self::Relaxed(r) => format!("the relaxation `{}` is on", r.as_str()),
            Self::PlainListener => {
                "the API listeners are plain HTTP; set --tls-cert and --tls-key".into()
            }
            Self::PlainProvider { audience, origin } => {
                format!("provider {audience} uses plain HTTP ({origin}); use HTTPS")
            }
            Self::ProviderEndpointForm { audience } => format!(
                "provider {audience} has an endpoint that does not parse, or carries userinfo, \
                 a query or a fragment; it must be a plain https base URL"
            ),
            Self::ProvidersUnreadable => "the providers file could not be read or parsed".into(),
            Self::SecretFileMode { flag, mode } => format!(
                "the {flag} file is mode {mode:o}; it must not be accessible by group or others"
            ),
            Self::SecretFileUnreadable { flag } => {
                format!("the {flag} file could not be read")
            }
            Self::SecretFileUnverifiable { flag } => {
                format!("the {flag} file's mode cannot be verified on this platform")
            }
            Self::NotLoopback {
                relaxation,
                listener,
            } => format!(
                "the relaxation `{}` accepts requests without a verified principal, and the \
                 listener {listener} is not loopback; bind every listener to 127.0.0.1 or ::1",
                relaxation.as_str()
            ),
        }
    }
}

/// `scheme://host[:port]` of an endpoint, and nothing else; `None` when it
/// does not parse or has no host.
#[must_use]
pub fn origin_of(endpoint: &str) -> Option<String> {
    let url = Url::parse(endpoint).ok()?;
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    })
}

/// How an error or log line names an endpoint: [`origin_of`], or
/// `(unparseable)`. Never the userinfo, path, query or fragment, any of
/// which can carry a credential.
pub(crate) fn shown_endpoint(endpoint: &str) -> String {
    origin_of(endpoint).unwrap_or_else(|| "(unparseable)".into())
}

/// Shown when a database URL does not parse.
pub const UNPARSEABLE_DATABASE_URL: &str = "<unparseable database url>";

/// How every log line, error and `Debug` print names a database URL:
/// `scheme://host[:port]/database`, or [`UNPARSEABLE_DATABASE_URL`]. Never
/// the user, password or query (`options`, `password`, `sslkey`, ...).
#[must_use]
pub fn shown_database_url(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return UNPARSEABLE_DATABASE_URL.into();
    };
    let host = parsed.host_str().unwrap_or_default();
    let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let database = parsed
        .path_segments()
        .and_then(|mut segments| segments.next())
        .unwrap_or_default();
    format!("{}://{host}{port}/{database}", parsed.scheme())
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Result<Option<u32>, ()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| Some(m.permissions().mode() & 0o777))
        .map_err(|_| ())
}

#[cfg(not(unix))]
fn mode_of(path: &Path) -> Result<Option<u32>, ()> {
    std::fs::metadata(path).map(|_| None).map_err(|_| ())
}

fn check_secret_file(flag: &'static str, path: &Path, out: &mut Vec<Violation>) {
    match mode_of(path) {
        Err(()) => out.push(Violation::SecretFileUnreadable { flag }),
        Ok(None) => out.push(Violation::SecretFileUnverifiable { flag }),
        Ok(Some(mode)) if mode & 0o077 != 0 => out.push(Violation::SecretFileMode { flag, mode }),
        Ok(Some(_)) => {}
    }
}

/// Every condition of the configuration that does not hold. `built` is what
/// only the built agent surfaces know (`Dataplane::relaxations`): empty
/// before the build, the list after it.
#[must_use]
pub fn violations(config: &ApiConfig, built: &[Relaxation]) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut on = relaxations::of_config(config);
    on.extend(built.iter().copied());
    out.extend(on.into_iter().map(Violation::Relaxed));
    if config.tls.is_none() {
        out.push(Violation::PlainListener);
    }
    if let Some(TlsConfig { key_path, .. }) = &config.tls {
        check_secret_file("--tls-key", key_path, &mut out);
    }
    if let Some(dp) = &config.dataplane {
        check_secret_file(
            "--subject-pseudonym-key",
            &dp.subject_pseudonym_key,
            &mut out,
        );
        if let Some(hsm) = &dp.hsm {
            check_secret_file("--hsm-pin-file", &hsm.pin_file, &mut out);
        }
        match crate::dataplane::provider_endpoints(&dp.providers) {
            None => out.push(Violation::ProvidersUnreadable),
            Some(endpoints) => {
                for (audience, endpoint) in endpoints {
                    out.extend(provider_violation(audience, &endpoint));
                }
            }
        }
    }
    if let Some(path) = &config.review_snapshot_key_file {
        check_secret_file("--review-snapshot-key-file", path, &mut out);
    }
    for (_, path) in &config.review_snapshot_previous_keys {
        check_secret_file("--review-snapshot-previous-key", path, &mut out);
    }
    out
}

/// The relaxations that accept a request without a verified principal.
const UNAUTHENTICATED: [Relaxation; 2] =
    [Relaxation::PrincipalHeader, Relaxation::AccessControlNone];

/// The loopback rule (P1.1): each unauthenticated request path that is on,
/// paired with each bound listener that is not loopback. It applies whatever
/// the flags, `--allow-relaxed` included. `listeners` is every listener the
/// process binds.
#[must_use]
pub fn loopback_violations(config: &ApiConfig, listeners: &[SocketAddr]) -> Vec<Violation> {
    let on = relaxations::of_config(config);
    UNAUTHENTICATED
        .into_iter()
        .filter(|relaxation| on.contains(relaxation))
        .flat_map(|relaxation| {
            listeners
                .iter()
                .filter(|listener| !listener.ip().is_loopback())
                .map(move |&listener| Violation::NotLoopback {
                    relaxation,
                    listener,
                })
        })
        .collect()
}

/// The console client secret file (ADR-018) is readable by its owner only.
#[must_use]
pub fn console_login_violations(
    login: Option<&crate::console_login::ConsoleLoginSettings>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    if let Some(login) = login {
        check_secret_file(
            "--console-client-secret-file",
            &login.client_secret_file,
            &mut out,
        );
    }
    out
}

fn provider_violation(audience: String, endpoint: &str) -> Option<Violation> {
    let Ok(url) = Url::parse(endpoint) else {
        return Some(Violation::ProviderEndpointForm { audience });
    };
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Some(Violation::ProviderEndpointForm { audience });
    }
    if url.scheme() == "https" {
        return None;
    }
    // Plain HTTP, or a scheme the gateway would refuse anyway.
    match origin_of(endpoint) {
        Some(origin) => Some(Violation::PlainProvider { audience, origin }),
        None => Some(Violation::ProviderEndpointForm { audience }),
    }
}

/// The text printed when the start is refused.
#[must_use]
pub fn refusal(program: &str, violations: &[Violation]) -> String {
    let mut text = format!(
        "{program}: refused to start. {} condition{} failed:\n",
        violations.len(),
        if violations.len() == 1 { "" } else { "s" }
    );
    for v in violations {
        let _ = writeln!(text, "  - {}: {}", v.name(), v.message());
    }
    if violations
        .iter()
        .any(|v| matches!(v, Violation::NotLoopback { .. }))
    {
        text.push_str(
            "Fix these. --allow-relaxed does not lift the loopback rule: a request path \
             without a verified principal never listens beyond loopback.",
        );
    } else {
        text.push_str("Fix these, or start with --allow-relaxed (development only).");
    }
    text
}

/// The exit status of a refused start (`EX_CONFIG`).
pub const EXIT_REFUSED: i32 = 78;

#[cfg(test)]
mod database_url_tests {
    use super::*;

    #[test]
    fn a_database_url_shows_scheme_host_port_and_database_only() {
        let url = "postgres://kavach_runtime:s3cr%40t-pw@db.internal:5433/kavach\
                   ?sslmode=verify-full&password=other-pw&options=-c%20search_path%3Dkt_1";
        let shown = shown_database_url(url);
        assert_eq!(shown, "postgres://db.internal:5433/kavach");
        for hidden in [
            "kavach_runtime",
            "s3cr",
            "other-pw",
            "sslmode",
            "search_path",
        ] {
            assert!(!shown.contains(hidden), "{hidden} in {shown}");
        }
        assert_eq!(
            shown_database_url("postgresql://u:p@localhost/kavach_test"),
            "postgresql://localhost/kavach_test"
        );
        assert_eq!(
            shown_database_url("postgres://u:p@[::1]:5432/kavach"),
            "postgres://[::1]:5432/kavach"
        );
        // Credentials with no host do not parse as a URL: the placeholder.
        assert_eq!(
            shown_database_url("postgres://u:p@/kavach?host=/var/run/postgresql"),
            UNPARSEABLE_DATABASE_URL
        );
    }

    #[test]
    fn an_unparseable_database_url_shows_a_placeholder() {
        for url in [
            "host=db user=kavach password=s3cret dbname=kavach",
            "not a url with s3cret",
            "",
        ] {
            assert_eq!(shown_database_url(url), UNPARSEABLE_DATABASE_URL);
        }
    }
}
