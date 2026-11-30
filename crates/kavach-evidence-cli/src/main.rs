use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use kavach_evidence::verify_export_file;

#[derive(Parser)]
#[command(name = "kavach-evidence", about = "Kavach evidence chain tools")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// The chain to read and the database to read it from.
#[cfg(feature = "export")]
#[derive(clap::Args)]
struct TargetArgs {
    /// Postgres URL of the read-only `kavach_auditor` role. Prefer the
    /// environment variable: a URL on the command line is visible to other
    /// users of the machine.
    #[arg(long, env = "KAVACH_AUDITOR_DATABASE_URL", hide_env_values = true)]
    database_url: String,
    #[arg(long, default_value = "default")]
    tenant: String,
    #[arg(long, default_value_t = 0)]
    partition: i32,
    /// Accept a database role that could change the evidence. Development
    /// stacks only.
    #[arg(long)]
    allow_write_role: bool,
    /// Extra CA certificates (PEM) trusted for the Postgres server's
    /// certificate, besides the system roots. The connection always uses
    /// TLS with a verified certificate and host name.
    #[arg(long, env = "KAVACH_DATABASE_CA")]
    database_ca: Option<PathBuf>,
    /// Accept a database URL that asks for a weaker `sslmode` than
    /// `verify-full` (for example `sslmode=disable`). Development stacks
    /// only; without it such a URL is refused.
    #[arg(long)]
    allow_plaintext_database: bool,
}

#[cfg(feature = "export")]
#[derive(clap::Args)]
struct CreditTargetArgs {
    /// Postgres URL for the credit-only read role.
    #[arg(
        long,
        env = "KAVACH_CREDIT_AUDITOR_DATABASE_URL",
        hide_env_values = true
    )]
    database_url: String,
    #[arg(long, default_value = "default")]
    tenant: String,
    #[arg(long, default_value_t = 0)]
    partition: i32,
    /// Development stacks only: allow a role with evidence write privileges.
    #[arg(long)]
    allow_write_role: bool,
    #[arg(long, env = "KAVACH_DATABASE_CA")]
    database_ca: Option<PathBuf>,
    /// Development stacks only: accept a URL weaker than verified TLS.
    #[arg(long)]
    allow_plaintext_database: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify an exported evidence file (NDJSON or JSON array). Exit status:
    /// 0 verified, 1 failed, 2 verified except legacy (pre-1.1.0) events whose
    /// hash cannot be re-checked.
    Verify {
        /// Path to export file.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Verify an evidence bundle offline, with keys you supply. Exit status:
    /// 0 verified, 1 failed, 2 verified but not fully protected.
    VerifyBundle {
        /// The bundle directory.
        bundle: PathBuf,
        /// Your trusted public keys (JSON). Never taken from the bundle.
        #[arg(long)]
        keys: PathBuf,
        /// A checkpoint you kept off-host (one JSON object, or the last
        /// line of a file of them). Without it, a chain cut short or
        /// rewritten by someone holding the keys is not noticed.
        #[arg(long)]
        expect_checkpoint: Option<PathBuf>,
        /// A folder of kept checkpoints, one `.json` file each (as
        /// scripts/fetch-kept-checkpoints.sh leaves it). They must form one
        /// history; checked with --expect-checkpoint if both are given.
        #[arg(long)]
        kept_checkpoints: Option<PathBuf>,
        /// Fail if the newest kept checkpoint is older than this at --at
        /// (a whole number and s, m, h or d: 90m, 2h, 1d).
        #[arg(long, value_parser = kavach_evidence_cli::verify::parse_age)]
        max_checkpoint_age: Option<chrono::TimeDelta>,
        /// Accept `dev-` keys: a development stack is being verified.
        #[arg(long)]
        dev: bool,
        /// The time (RFC 3339) at which an allow without an outcome counts
        /// as missing one. Defaults to now.
        #[arg(long)]
        at: Option<chrono::DateTime<chrono::Utc>>,
        /// Exit 0 even when the bundle verifies but is not fully protected
        /// (unsigned, uncovered records, no kept checkpoint, missing
        /// outcomes). Without this, such a bundle exits 2.
        #[arg(long)]
        allow_warnings: bool,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Export the agent evidence chain as a bundle (docs/EVIDENCE_BUNDLE.md).
    #[cfg(feature = "export")]
    Export {
        #[command(flatten)]
        target: TargetArgs,
        /// Directory to create. It must not exist.
        #[arg(long)]
        out: PathBuf,
        /// Export only the records after the checkpoint at this record.
        #[arg(long)]
        after_checkpoint: Option<i64>,
        /// Directory holding the export key (`<key-id>.ed25519`, owner-only).
        #[arg(long, requires = "key_id", conflicts_with_all = ["unsigned", "hsm_module"])]
        key_dir: Option<PathBuf>,
        /// The export key: an id starting with `export-`. It belongs to
        /// whoever exports and is never a key of the API. In a key file
        /// (`--key-dir`) or an HSM (`--hsm-module`, its label).
        #[arg(long)]
        key_id: Option<String>,
        /// The export key is in an HSM: the vendor's PKCS#11 module. The key
        /// must have been generated in the HSM.
        #[arg(
            long,
            env = "KAVACH_HSM_MODULE",
            requires_all = ["key_id", "hsm_token_label", "hsm_pin_file"],
            conflicts_with = "unsigned"
        )]
        hsm_module: Option<PathBuf>,
        /// Label of the token holding the export key.
        #[arg(long, env = "KAVACH_HSM_TOKEN_LABEL", requires = "hsm_module")]
        hsm_token_label: Option<String>,
        /// Owner-only file holding the token's user PIN.
        #[arg(long, env = "KAVACH_HSM_PIN_FILE", requires = "hsm_module")]
        hsm_pin_file: Option<PathBuf>,
        /// Write the bundle without a signature. Nothing then vouches for
        /// the set of outcomes, and the verifier says so.
        #[arg(long)]
        unsigned: bool,
    },
    /// Export and verify one complete v1 credit decision-event partition as NDJSON.
    #[cfg(feature = "export")]
    ExportDecisionEvents {
        #[command(flatten)]
        target: CreditTargetArgs,
        /// NDJSON file to create. Existing files are never overwritten.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print stored checkpoints as JSON lines, to copy off-host.
    #[cfg(feature = "export")]
    Checkpoints {
        #[command(flatten)]
        target: TargetArgs,
        /// Only the newest checkpoint.
        #[arg(long, conflicts_with = "after")]
        latest: bool,
        /// Checkpoints of records after this one (0: all).
        #[arg(long)]
        after: Option<i64>,
    },
}

#[cfg(feature = "export")]
mod database {
    use std::path::Path;

    use kavach_evidence_cli::postgres::{
        run_checkpoints, run_decision_event_export, run_export, Signing, Target, Which,
    };

    use super::{CreditTargetArgs, TargetArgs};

    fn target(args: TargetArgs) -> Target {
        Target {
            database_url: args.database_url,
            tenant_id: args.tenant,
            partition_id: args.partition,
            allow_write_role: args.allow_write_role,
            tls: kavach_storage::DatabaseTls::new(args.allow_plaintext_database, args.database_ca),
        }
    }

    fn credit_target(args: CreditTargetArgs) -> Target {
        Target {
            database_url: args.database_url,
            tenant_id: args.tenant,
            partition_id: args.partition,
            allow_write_role: args.allow_write_role,
            tls: kavach_storage::DatabaseTls::new(args.allow_plaintext_database, args.database_ca),
        }
    }

    fn runtime() -> Result<tokio::runtime::Runtime, String> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {e}"))
    }

    pub fn export(
        args: TargetArgs,
        out: &Path,
        after_checkpoint: Option<i64>,
        signing: &Signing,
    ) -> Result<(), String> {
        let summary = runtime()?
            .block_on(run_export(&target(args), after_checkpoint, out, signing))
            .map_err(|e| e.to_string())?;
        let p = &summary.manifest.payload;
        println!(
            "OK: exported {} record(s) (after {} through {}), {} outcome(s), {} checkpoint(s) to {}",
            p.files.records.count,
            p.segment.after_seq,
            p.segment.last_seq,
            p.files.outcomes.count,
            p.files.checkpoints.count,
            out.display()
        );
        println!("manifest hash: {}", summary.manifest.hash);
        if !summary.relaxations.is_empty() {
            let used = summary.relaxations.join(", ");
            println!("relaxations used: {used}");
            eprintln!(
                "WARNING: this export ran with a safeguard turned off ({used}); \
                 a production export reads as the read-only kavach_auditor role over \
                 verified TLS"
            );
        }
        match &p.key_id {
            Some(key_id) => println!("signed with: {key_id}"),
            None => eprintln!(
                "WARNING: the bundle is UNSIGNED: nothing vouches for the set of outcomes"
            ),
        }
        match summary.last_checkpoint {
            None => eprintln!("WARNING: no checkpoint covers these records"),
            Some(seq) if summary.uncovered_records > 0 => eprintln!(
                "NOTE: {} record(s) are newer than the last checkpoint (record {seq})",
                summary.uncovered_records
            ),
            Some(_) => {}
        }
        Ok(())
    }

    pub fn checkpoints(args: TargetArgs, which: Which) -> Result<(), String> {
        let checkpoints = runtime()?
            .block_on(run_checkpoints(&target(args), which))
            .map_err(|e| e.to_string())?;
        for checkpoint in &checkpoints {
            println!(
                "{}",
                serde_json::to_string(checkpoint).map_err(|e| e.to_string())?
            );
        }
        if checkpoints.is_empty() {
            eprintln!("NOTE: no checkpoints");
        }
        Ok(())
    }

    pub fn export_decision_events(args: CreditTargetArgs, out: &Path) -> Result<(), String> {
        let target = credit_target(args);
        let report = runtime()?
            .block_on(run_decision_event_export(&target, out))
            .map_err(|e| e.to_string())?;
        println!(
            "OK: exported and verified {} decision event(s), head_hash={} to {}",
            report.events_checked,
            report.head_hash,
            out.display()
        );
        eprintln!(
            "WARNING: v1 credit decision-event exports have no signed checkpoint; a truncated tail cannot be detected offline"
        );
        if !report.legacy_unchecked.is_empty() {
            eprintln!(
                "WARNING: {} legacy event(s) could not be re-hashed due to historical timestamp precision",
                report.legacy_unchecked.len()
            );
            std::process::exit(2);
        }
        Ok(())
    }
}

/// `verify-bundle`: prints the report and returns the exit status.
fn verify_bundle(command: Commands) -> i32 {
    use kavach_evidence_cli::verify::{verify_dir, Verdict, VerifyRequest, EXIT_FAILED};
    let Commands::VerifyBundle {
        bundle,
        keys,
        expect_checkpoint,
        kept_checkpoints,
        max_checkpoint_age,
        dev,
        at,
        allow_warnings,
        json,
    } = command
    else {
        return EXIT_FAILED;
    };
    let verdict = Verdict {
        result: verify_dir(&VerifyRequest {
            bundle: &bundle,
            keys: &keys,
            expect_checkpoint: expect_checkpoint.as_deref(),
            kept_checkpoints: kept_checkpoints.as_deref(),
            max_checkpoint_age,
            dev,
            now: at.unwrap_or_else(chrono::Utc::now),
        }),
        allow_warnings,
        bundle,
    };
    if json {
        println!("{}", verdict.json());
    } else {
        print!("{}", verdict.text());
    }
    verdict.exit_code()
}

fn run(command: Commands) -> Result<(), String> {
    match command {
        command @ Commands::VerifyBundle { .. } => match verify_bundle(command) {
            0 => Ok(()),
            code => process::exit(code),
        },
        Commands::Verify { file } => {
            let report = verify_export_file(&file).map_err(|e| e.to_string())?;
            let legacy = report.legacy_unchecked.len();
            println!(
                "OK: verified {} of {} event(s); head_hash={}",
                report.events_checked - legacy,
                report.events_checked,
                report.head_hash
            );
            if legacy > 0 {
                // Never a silent pass: these could not be re-checked.
                println!(
                    "WARNING: {legacy} event(s) written before schema 1.1.0 cannot be \
                     re-checked: storage kept their timestamps at lower precision than \
                     they were hashed at. This is not proof of tampering, and not a \
                     pass. Re-baseline: export, then start a fresh chain. Events: {}",
                    report.legacy_unchecked.join(", ")
                );
                process::exit(2);
            }
            Ok(())
        }
        #[cfg(feature = "export")]
        Commands::Export {
            target,
            out,
            after_checkpoint,
            key_dir,
            key_id,
            hsm_module,
            hsm_token_label,
            hsm_pin_file,
            unsigned,
        } => {
            use kavach_evidence_cli::postgres::Signing;
            let signing = match (key_dir, hsm_module, key_id, unsigned) {
                (Some(key_dir), None, Some(key_id), false) => Signing::Key { key_dir, key_id },
                (None, Some(module), Some(key_id), false) => Signing::Hsm {
                    module,
                    token_label: hsm_token_label.unwrap_or_default(),
                    pin_file: hsm_pin_file.unwrap_or_default(),
                    key_id,
                },
                (None, None, None, true) => Signing::Unsigned,
                _ => {
                    return Err(
                        "sign the bundle with --key-id (an export- key) and --key-dir or \
                         --hsm-module, or pass --unsigned to write it without a signature"
                            .into(),
                    )
                }
            };
            database::export(target, &out, after_checkpoint, &signing)
        }
        #[cfg(feature = "export")]
        Commands::ExportDecisionEvents { target, out } => {
            database::export_decision_events(target, &out)
        }
        #[cfg(feature = "export")]
        Commands::Checkpoints {
            target,
            latest,
            after,
        } => {
            use kavach_evidence_cli::postgres::Which;
            let which = match (latest, after) {
                (true, _) => Which::Latest,
                (false, Some(seq)) => Which::After(seq),
                (false, None) => return Err("pass --latest or --after <seq>".into()),
            };
            database::checkpoints(target, which)
        }
    }
}

fn main() {
    if let Err(err) = run(Cli::parse().command) {
        eprintln!("FAIL: {err}");
        process::exit(1);
    }
}
