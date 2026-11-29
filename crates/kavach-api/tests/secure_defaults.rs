//! Secure by default (P1.1, CFG-01): `kavach-api` refuses every relaxation
//! unless `--allow-relaxed` is given, and refuses the unauthenticated request
//! paths (the `X-Kavach-Principal` header, `--access-control none`) on any
//! listener that is not loopback, whatever the flags. These tests run the real
//! binary.

#![cfg(unix)]

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const REFUSED: i32 = 78;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn repo(path: &str) -> String {
    root().join(path).to_str().unwrap().to_string()
}

/// Pack and model only: nothing else is set, so every default applies.
fn pack_and_model() -> Vec<String> {
    vec![
        "--pack".into(),
        repo("packs/finance/v0.yaml"),
        "--model".into(),
        repo("models/finance/credit-underwriting-v1.yaml"),
    ]
}

fn cedar() -> Vec<String> {
    vec![
        "--cedar-policy".into(),
        repo("crates/kavach-auth/policies/kavach.cedar"),
        "--cedar-entities".into(),
        repo("crates/kavach-auth/policies/entities.example.json"),
    ]
}

fn listeners(host: &str, http: u16) -> Vec<String> {
    vec![
        "--listen".into(),
        format!("{host}:{http}"),
        "--grpc-listen".into(),
        format!("{host}:{}", free_port()),
    ]
}

fn command(args: &[String]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kavach-api"));
    command
        .args(args)
        .env("NO_COLOR", "1")
        // Nothing from the developer's environment decides the outcome.
        .env_remove("KAVACH_REQUIRE_HARDENING")
        .env_remove("KAVACH_ALLOW_RELAXED")
        .env_remove("KAVACH_INSECURE_DEV")
        .env_remove("KAVACH_ACCESS_CONTROL")
        .env_remove("KAVACH_EVIDENCE_STORE")
        .env_remove("KAVACH_DATABASE_URL")
        .env_remove("KAVACH_MIGRATION_DATABASE_URL")
        .env_remove("KAVACH_CHECKPOINT_KEYS_DIR")
        .env_remove("KAVACH_HSM_KEYS")
        .env_remove("KAVACH_AGENT_OIDC_AUDIENCE")
        .env_remove("KAVACH_OIDC_ISSUER")
        .env_remove("KAVACH_OIDC_AUDIENCE")
        .env_remove("KAVACH_OIDC_JWKS_FILE")
        .env_remove("KAVACH_CEDAR_POLICY")
        .env_remove("KAVACH_CEDAR_ENTITIES")
        .stdin(Stdio::null());
    command
}

fn refused(args: &[String]) -> Output {
    command(args).output().expect("run kavach-api")
}

fn listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(300),
    )
    .is_ok()
}

/// Runs the binary until its startup banner, or until it exits; then stops it.
/// Returns how it exited (`None`: it was still running) and its output.
fn start(args: &[String]) -> (Option<std::process::ExitStatus>, String) {
    let mut child = command(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run kavach-api");
    let (output, readers) = capture(&mut child);
    let started = Instant::now();
    let exited = loop {
        if output.lock().unwrap().contains("listening http=") {
            break None;
        }
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "no banner and no exit in 60 s: {}",
            output.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = child.kill();
    let _ = child.wait();
    for reader in readers {
        reader.join().unwrap();
    }
    let text = output.lock().unwrap().clone();
    (exited, text)
}

fn capture(child: &mut Child) -> (Arc<Mutex<String>>, Vec<std::thread::JoinHandle<()>>) {
    let output = Arc::new(Mutex::new(String::new()));
    let mut readers = Vec::new();
    let streams: [Box<dyn Read + Send>; 2] = [
        Box::new(child.stdout.take().unwrap()),
        Box::new(child.stderr.take().unwrap()),
    ];
    for mut stream in streams {
        let output = Arc::clone(&output);
        readers.push(std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                output
                    .lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }));
    }
    (output, readers)
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kavach-{name}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn owner_only(path: &Path, contents: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap();
}

/// OIDC names the principals (Cedar needs a principal source). Nothing is
/// read from these settings before the hardening check.
fn oidc() -> Vec<String> {
    vec![
        "--oidc-issuer".into(),
        "https://issuer.example".into(),
        "--oidc-audience".into(),
        "kavach-api".into(),
        "--oidc-jwks-file".into(),
        "/nonexistent/jwks.json".into(),
    ]
}

#[test]
fn with_no_relaxation_flags_the_memory_store_is_refused_and_the_fix_is_named() {
    let http = free_port();
    let mut args = pack_and_model();
    args.extend(cedar());
    args.extend(oidc());
    args.extend(listeners("127.0.0.1", http));
    let out = refused(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(REFUSED), "{stderr}");
    assert!(stderr.contains("memory_evidence_store"), "{stderr}");
    assert!(stderr.contains("--allow-relaxed"), "{stderr}");
    assert!(!listening(http), "a listener is bound after a refusal");
}

#[test]
fn development_flags_alone_are_refused() {
    let http = free_port();
    let mut args = pack_and_model();
    args.extend([
        "--insecure-dev".into(),
        "--access-control".into(),
        "none".into(),
    ]);
    args.extend(listeners("127.0.0.1", http));
    let out = refused(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(REFUSED), "{stderr}");
    for relaxation in ["insecure_dev", "access_control_none", "principal_header"] {
        assert!(stderr.contains(relaxation), "{relaxation}: {stderr}");
    }
    assert!(!listening(http), "a listener is bound after a refusal");
}

#[test]
fn allow_relaxed_starts_a_development_stack_on_loopback() {
    let mut args = pack_and_model();
    args.extend([
        "--insecure-dev".into(),
        "--access-control".into(),
        "none".into(),
        "--allow-relaxed".into(),
    ]);
    args.extend(listeners("127.0.0.1", free_port()));
    let (exited, output) = start(&args);
    assert!(exited.is_none(), "it did not start ({exited:?}): {output}");
}

#[test]
fn the_principal_header_is_refused_off_loopback_even_with_allow_relaxed() {
    let http = free_port();
    let mut args = pack_and_model();
    args.extend(["--insecure-dev".into(), "--allow-relaxed".into()]);
    args.extend(cedar());
    args.extend(listeners("0.0.0.0", http));
    let out = refused(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(REFUSED), "{stderr}");
    assert!(stderr.contains("loopback"), "{stderr}");
    assert!(stderr.contains("principal_header"), "{stderr}");
    assert!(stderr.contains(&format!("0.0.0.0:{http}")), "{stderr}");
    assert!(!listening(http), "a listener is bound after a refusal");
}

#[test]
fn access_control_none_is_refused_off_loopback_even_with_allow_relaxed() {
    let http = free_port();
    let mut args = pack_and_model();
    args.extend([
        "--insecure-dev".into(),
        "--access-control".into(),
        "none".into(),
        "--allow-relaxed".into(),
    ]);
    // Only the gRPC listener is exposed: every listener counts.
    args.extend([
        "--listen".into(),
        format!("127.0.0.1:{http}"),
        "--grpc-listen".into(),
        format!("0.0.0.0:{}", free_port()),
    ]);
    let out = refused(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(REFUSED), "{stderr}");
    assert!(stderr.contains("access_control_none"), "{stderr}");
    assert!(stderr.contains("loopback"), "{stderr}");
    assert!(!listening(http), "a listener is bound after a refusal");
}

#[test]
fn other_relaxations_may_run_off_loopback_with_allow_relaxed() {
    // Memory store, plain HTTP: relaxed, but no unauthenticated request path.
    let mut args = pack_and_model();
    args.push("--allow-relaxed".into());
    args.extend(cedar());
    args.extend(["--mtls-principal-san".into(), "uri".into()]);
    let dir = temp_dir("relaxed-tls");
    let (cert, key) = self_signed(&dir);
    args.extend([
        "--tls-cert".into(),
        cert.clone(),
        "--tls-key".into(),
        key,
        "--tls-client-ca".into(),
        cert,
    ]);
    args.extend(listeners("0.0.0.0", free_port()));
    let (exited, output) = start(&args);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(exited.is_none(), "it did not start ({exited:?}): {output}");
}

#[test]
fn a_hardened_production_shaped_start_passes_every_check_on_all_interfaces() {
    let dir = temp_dir("hardened");
    let (cert, key) = self_signed(&dir);
    let keys = dir.join("checkpoint-keys");
    std::fs::create_dir_all(&keys).unwrap();
    owner_only(
        &keys.join("kavach-checkpoint-1.ed25519"),
        &hex::encode([8u8; 32]),
    );
    let http = free_port();
    let mut args = pack_and_model();
    args.extend(cedar());
    args.extend([
        "--mtls-principal-san".into(),
        "uri".into(),
        "--tls-cert".into(),
        cert.clone(),
        "--tls-key".into(),
        key,
        "--tls-client-ca".into(),
        cert,
        "--evidence-store".into(),
        "postgres".into(),
        // verify-full (the default). Nothing listens here, so the process
        // stops at its first connection: after every startup check.
        "--database-url".into(),
        "postgres://kavach_runtime@127.0.0.1:1/kavach".into(),
        "--checkpoint-keys-dir".into(),
        keys.to_str().unwrap().into(),
    ]);
    args.extend(listeners("0.0.0.0", http));
    let (exited, output) = start(&args);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !output.contains("refused to start"),
        "a hardened start was refused: {output}"
    );
    assert_ne!(
        exited.and_then(|status| status.code()),
        Some(REFUSED),
        "{output}"
    );
}

#[test]
fn require_hardening_and_allow_relaxed_cannot_be_combined() {
    let mut args = pack_and_model();
    args.extend(["--require-hardening".into(), "--allow-relaxed".into()]);
    args.extend(listeners("127.0.0.1", free_port()));
    let out = refused(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("--allow-relaxed"), "{stderr}");
}

#[test]
fn the_http_and_grpc_listeners_default_to_loopback() {
    let out = command(&["--help".to_string()])
        .output()
        .expect("run kavach-api --help");
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{help}");
    assert!(help.contains("127.0.0.1:8080"), "{help}");
    assert!(help.contains("127.0.0.1:50051"), "{help}");
    for default in ["[default: 0.0.0.0", "default: 0.0.0.0"] {
        assert!(!help.contains(default), "{help}");
    }
    assert!(help.contains("--allow-relaxed"), "{help}");
}

/// A self-signed certificate and its owner-only key, as paths.
fn self_signed(dir: &Path) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let (cert_path, key_path) = (dir.join("tls.crt"), dir.join("tls.key"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    owner_only(&key_path, &key.serialize_pem());
    (
        cert_path.to_str().unwrap().into(),
        key_path.to_str().unwrap().into(),
    )
}

// The container image's liveness probe (`kavach-probe`): with hardening the
// default, the image serves TLS, which bash's /dev/tcp cannot speak.

/// A running development server on loopback (memory store, so no database), its
/// HTTP port, and the files it uses. Stopped and cleaned up on drop.
struct Running {
    child: Child,
    dir: PathBuf,
    http: u16,
    cert: Option<String>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn serve(tls: bool) -> Running {
    let dir = temp_dir("probe");
    let http = free_port();
    let mut args = pack_and_model();
    // Access control off: allowed on loopback, and no principal source to set up.
    args.extend(["--allow-relaxed".into(), "--insecure-dev".into()]);
    args.extend(["--access-control".into(), "none".into()]);
    args.extend(listeners("127.0.0.1", http));
    let cert = tls.then(|| {
        let (cert, key) = self_signed(&dir);
        args.extend(["--tls-cert".into(), cert.clone(), "--tls-key".into(), key]);
        cert
    });
    let mut child = command(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("run kavach-api");
    let started = Instant::now();
    while !listening(http) {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("kavach-api exited before listening: {status}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "not listening in 60 s"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    Running {
        child,
        dir,
        http,
        cert,
    }
}

fn probe(url: &str, ca: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kavach-probe"));
    command
        .env("KAVACH_PROBE_URL", url)
        .env_remove("KAVACH_PROBE_CA")
        .env_remove("KAVACH_TLS_CERT")
        .stdin(Stdio::null());
    if let Some(ca) = ca {
        command.env("KAVACH_PROBE_CA", ca);
    }
    command.output().expect("run kavach-probe")
}

#[test]
fn the_probe_passes_a_tls_listener_it_can_verify() {
    let server = serve(true);
    let url = format!("https://localhost:{}/health", server.http);
    let out = probe(&url, server.cert.as_deref());
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_probe_fails_a_tls_listener_whose_certificate_it_cannot_verify() {
    let server = serve(true);
    let out = probe(&format!("https://localhost:{}/health", server.http), None);
    assert!(!out.status.success());
}

#[test]
fn the_probe_passes_a_plain_listener() {
    let server = serve(false);
    let out = probe(&format!("http://127.0.0.1:{}/health", server.http), None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_probe_fails_when_nothing_listens() {
    let out = probe(&format!("http://127.0.0.1:{}/health", free_port()), None);
    assert!(!out.status.success());
}
