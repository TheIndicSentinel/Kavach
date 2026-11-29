//! A Postgres credit-only `kavach-api` without a checkpoint key refuses to
//! start with `EX_CONFIG` (78) and tells the operator how to fix it, before it
//! connects to the database or binds a listener.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn a_credit_only_start_without_a_checkpoint_key_names_the_fix_and_exits_78() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (http, grpc) = (free_port(), free_port());
    let out = Command::new(env!("CARGO_BIN_EXE_kavach-api"))
        .args([
            "--insecure-dev",
            "--allow-relaxed",
            "--access-control",
            "none",
            "--evidence-store",
            "postgres",
            // Nothing listens here: the refusal must come before any connection.
            "--database-url",
            "postgres://kavach_runtime@127.0.0.1:1/kavach",
            "--pack",
            root.join("packs/finance/v0.yaml").to_str().unwrap(),
            "--model",
            root.join("models/finance/credit-underwriting-v1.yaml")
                .to_str()
                .unwrap(),
            "--listen",
            &format!("127.0.0.1:{http}"),
            "--grpc-listen",
            &format!("127.0.0.1:{grpc}"),
        ])
        .env_remove("KAVACH_CHECKPOINT_KEYS_DIR")
        .env_remove("KAVACH_HSM_KEYS")
        .env_remove("KAVACH_AGENT_OIDC_AUDIENCE")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run kavach-api");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(78), "{stderr}");
    for fix in [
        "credit checkpoints need a signing key",
        "checkpoint-key-init",
        "--checkpoint-keys-dir",
        "--hsm-keys checkpoint",
    ] {
        assert!(stderr.contains(fix), "{fix}: {stderr}");
    }
    assert!(
        TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], http)),
            Duration::from_millis(300)
        )
        .is_err(),
        "a listener is bound after a refusal"
    );
}
