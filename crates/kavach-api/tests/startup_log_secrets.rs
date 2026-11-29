//! A database password never reaches `kavach-api`'s startup output: not the
//! startup banner, not a `Debug` print of its configuration, not `--help`.
//! The URL is shown as scheme, host, port and database only.

#![cfg(unix)]

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A throwaway password that must appear nowhere in the output.
const SENTINEL: &str = "kavach-test-sentinel-pw";
const MIGRATION_SENTINEL: &str = "kavach-test-sentinel-migration-pw";
const HMAC_SENTINEL: &str = "kavach-test-sentinel-hmac-secret";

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

fn base_args() -> Vec<String> {
    let root = root();
    [
        "--insecure-dev",
        "--allow-relaxed",
        "--access-control",
        "none",
        "--pack",
        root.join("packs/finance/v0.yaml").to_str().unwrap(),
        "--model",
        root.join("models/finance/credit-underwriting-v1.yaml")
            .to_str()
            .unwrap(),
        "--listen",
        &format!("127.0.0.1:{}", free_port()),
        "--grpc-listen",
        &format!("127.0.0.1:{}", free_port()),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

/// Collects a child's stdout and stderr as they arrive.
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

#[tokio::test]
async fn a_postgres_start_logs_no_database_password() {
    let Some((owner, runtime)) = kavach_storage::testing::isolated_database_urls().await else {
        return;
    };
    // A login role that acts as `kavach_runtime` but carries the sentinel
    // password, so the process really connects with it and reaches the banner.
    let base = std::env::var(kavach_storage::testing::DATABASE_URL_ENV).unwrap();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&base)
        .await
        .unwrap();
    sqlx::query(&format!(
        "DO $$ BEGIN \
            CREATE ROLE kavach_sentinel LOGIN PASSWORD '{SENTINEL}' IN ROLE kavach_runtime; \
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
    ))
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    let runtime_credentials = format!(
        "kavach_runtime:{}@",
        kavach_storage::testing::RUNTIME_TEST_PASSWORD
    );
    assert!(runtime.contains(&runtime_credentials), "runtime URL shape");
    // `localhost`, not an IP: `password@1.2.3.4` happens to look like an email
    // address to the global log redactor, which would hide a leak. This test
    // must not depend on the redactor at all.
    let database_url = runtime
        .replace(
            &runtime_credentials,
            &format!("kavach_sentinel:{SENTINEL}@"),
        )
        .replace("@127.0.0.1:", "@localhost:");

    let dir = std::env::temp_dir().join(format!(
        "kavach-startup-log-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    owner_only(
        &dir.join("kavach-checkpoint-1.ed25519"),
        &hex::encode([8u8; 32]),
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_kavach-api"))
        .args(base_args())
        .args([
            "--evidence-store",
            "postgres",
            "--database-url",
            &database_url,
            "--migration-database-url",
            &owner,
            "--checkpoint-keys-dir",
            dir.to_str().unwrap(),
        ])
        .env_remove("KAVACH_HSM_KEYS")
        .env_remove("KAVACH_AGENT_OIDC_AUDIENCE")
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "debug")
        .stdin(Stdio::null())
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
        if started.elapsed() > Duration::from_secs(60) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = child.kill();
    let _ = child.wait();
    for reader in readers {
        reader.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    let output = output.lock().unwrap().clone();
    assert!(
        exited.is_none() && output.contains("listening http="),
        "kavach-api did not reach its startup banner ({exited:?}): {output}"
    );
    assert!(
        !output.contains(SENTINEL),
        "the database password is in the startup output: {output}"
    );
    assert!(
        !output.contains("kavach_sentinel"),
        "the database user is in the startup output: {output}"
    );
    assert!(
        !output.contains("sentinel"),
        "part of the database credentials is in the startup output: {output}"
    );
}

#[test]
fn help_never_shows_database_urls_from_the_environment() {
    let out = Command::new(env!("CARGO_BIN_EXE_kavach-api"))
        .arg("--help")
        .env(
            "KAVACH_DATABASE_URL",
            format!("postgres://kavach_runtime:{SENTINEL}@db:5432/kavach"),
        )
        .env(
            "KAVACH_MIGRATION_DATABASE_URL",
            format!("postgres://kavach:{MIGRATION_SENTINEL}@db:5432/kavach"),
        )
        .env("KAVACH_HMAC_SECRET", HMAC_SENTINEL)
        .stdin(Stdio::null())
        .output()
        .expect("run kavach-api --help");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("--database-url"), "{text}");
    assert!(!text.contains(SENTINEL), "{text}");
    assert!(!text.contains(MIGRATION_SENTINEL), "{text}");
    assert!(!text.contains(HMAC_SENTINEL), "{text}");
}
