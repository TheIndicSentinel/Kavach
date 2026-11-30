//! `kavach simulate` (pre-alpha): a scenario of synthetic agents over
//! simulated days, run against a throwaway dev stack (its own project,
//! fixed clock, loopback, synthetic data), judged by an independent
//! oracle (`kavach-sim`), with the stack's evidence exported as it stops
//! and verified. Never attaches to a running stack.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use kavach_sim::driver::{self, Issued, Stack};
use kavach_sim::oracle::Rules;
use kavach_sim::reconcile::{
    reconcile, reconcile_resolutions, Arrived, Recorded, RecordedAgentChange, RecordedResolution,
    RecordedRevocation,
};
use kavach_sim::report::{Bundle, Report};
use kavach_sim::scenario::{self, Scenario, BUILTINS};
use kavach_sim::world::World;
use serde_json::{json, Value};

use crate::output::{CliError, Status, Style, Ui};
use crate::project::Project;
use crate::run::RunFile;
use crate::scene::Scene;

/// What `simulate run` was asked for.
pub struct Ask<'a> {
    pub file: Option<&'a Path>,
    pub builtin: Option<&'a str>,
    pub seed: Option<u64>,
    pub days: Option<u32>,
    pub borrowers: Option<u32>,
    pub keep: bool,
    pub report: Option<&'a Path>,
}

pub fn list(ui: Ui) -> i32 {
    let scenarios: Vec<Value> = BUILTINS
        .iter()
        .filter_map(|(name, _)| scenario::builtin(name).ok())
        .map(|s| {
            json!({ "name": s.name, "description": s.description, "days": s.days,
            "borrowers": s.borrowers, "agents": s.agents.iter().map(|a| a.count).sum::<u32>() })
        })
        .collect();
    let mut human = String::from("Built-in scenarios (nothing is run):\n\n");
    for s in &scenarios {
        let _ = writeln!(
            human,
            "  {:<26} {}",
            s["name"].as_str().unwrap_or_default(),
            s["description"].as_str().unwrap_or_default()
        );
    }
    human.push_str(
        "\nAgent types: compliant (keeps the hours and its own limit), eager (late, too often, wrong channel, by its rates),\n\
         adversarial (the attack catalog's tool-call attacks, on borrowers kept for it).\n\
         Run one: kavach simulate run --builtin <name>, or kavach simulate run <scenario.yaml>",
    );
    let data =
        json!({ "scenarios": scenarios, "agent_types": ["compliant", "eager", "adversarial"] });
    ui.finish("simulate list", Status::Ok, &data, &human)
}

fn load(ask: &Ask<'_>) -> Result<Scenario, CliError> {
    let mut s = match (ask.file, ask.builtin) {
        (Some(file), None) => {
            let text = std::fs::read_to_string(file)
                .map_err(|e| CliError::new(format!("cannot read {}", file.display()), e))?;
            scenario::parse(&text)
        }
        (None, name) => scenario::builtin(name.unwrap_or("normal-day")),
        (Some(_), Some(_)) => Err("give a scenario file or --builtin, not both".into()),
    }
    .map_err(|e| crate::authorize::usage("the scenario is not valid", e))?;
    if let Some(seed) = ask.seed {
        s.seed = seed;
    }
    if let Some(days) = ask.days {
        s.days = days;
    }
    if let Some(borrowers) = ask.borrowers {
        s.borrowers = borrowers;
    }
    s.validate()
        .map_err(|e| crate::authorize::usage("the scenario is not valid", e))?;
    Ok(s)
}

pub async fn run(ui: &Ui, ask: &Ask<'_>) -> Result<i32, CliError> {
    let scenario = load(ask)?;
    let world = World::build(&scenario);
    let start =
        driver::start_time(&scenario).map_err(|e| crate::authorize::usage("bad schedule", e))?;

    let mut scene = Scene::new("kavach-sim", ask.keep, &[])?;
    let evidence = scene.dir.join("evidence");
    scene.set_up_args(vec![
        "dev".into(),
        "up".into(),
        "--clock".into(),
        start.to_rfc3339(),
        "--export-on-exit".into(),
        evidence.display().to_string(),
    ]);
    crate::init::create(&scene.dir, &world.devkit()).await?;
    let project = Project::find(&scene.dir)?;
    align_authority_fixture_times(&project.kavach_dir(), &scenario, start)?;
    scene.start_stack()?;

    let live = Live::new(&project, start)?;
    let ledger = driver::run(&live, &scenario, &world).await;
    // The provider's own record, read before the stack (and its inbox) stops.
    let inbox = live.inbox().await;
    // Stopped either way: the bundle is written as it stops.
    let clean = scene.stop_gracefully(Duration::from_secs(60));
    let run = ledger.map_err(|e| {
        CliError::new("the simulation could not run", e)
            .fix("run again with --keep, and read .kavach/dev-up.log in the kept directory")
    })?;
    let inbox = inbox.map_err(|e| CliError::new("cannot read the provider's inbox", e))?;
    let bundle = check_evidence(&project, &evidence, clean);
    let reconciliation = match &bundle {
        Bundle::Verified { .. } => {
            let (recorded, outcomes, revocations, changes) = read_bundle(&evidence)?;
            let mut rec = reconcile(
                &run.calls,
                &recorded,
                &outcomes,
                &inbox,
                &world.destinations(),
                &world.deliveries(),
                &run.events,
                &revocations,
                &run.agent_events,
                &changes,
            );
            // The unknown outcomes' resolutions (ADR-017), against the
            // provider's own behaviour.
            let must_resolve = scenario
                .events
                .iter()
                .any(|e| e.kind == scenario::EventKind::Settle);
            let (findings, resolved) = reconcile_resolutions(
                &run.calls,
                &recorded,
                &read_resolutions(&evidence)?,
                &world.deliveries(),
                must_resolve,
            );
            rec.findings.extend(findings);
            rec.unknown_resolved = resolved;
            Some(rec)
        }
        _ => None,
    };
    let report = Report::build(
        &scenario,
        &world,
        &run.calls,
        &run.events,
        &run.agent_events,
        &run.issues,
        &run.snapshots,
        bundle,
        reconciliation,
        Rules::default(),
    );

    let mut data =
        serde_json::to_value(&report).map_err(|e| CliError::new("cannot write the report", e))?;
    data["kept"] = json!(ask.keep.then(|| scene.dir.display().to_string()));
    if let Some(path) = ask.report {
        let text = serde_json::to_string_pretty(
            &json!({ "report": data, "ledger": run.calls, "events": run.events,
                "agent_events": run.agent_events, "issues": run.issues, "snapshots": run.snapshots }),
        )
        .unwrap_or_default();
        std::fs::write(path, text + "\n")
            .map_err(|e| CliError::new(format!("cannot write {}", path.display()), e))?;
    }
    let status = match report.exit_code() {
        0 => Status::Ok,
        2 => Status::Warnings,
        _ => Status::Failed,
    };
    let human = text(*ui, &report, ask.keep.then_some(scene.dir.as_path()));
    let code = ui.finish("simulate run", status, &data, &human);
    // 2 is "inconclusive" here (no evidence to judge by), as Status maps it.
    Ok(code)
}

/// The simulator uses a fixed calendar (starting 2026-10-01), while the
/// generic devkit fixtures are dated relative to the host clock. Give only
/// this throwaway world consent and preference windows that cover its run.
fn align_authority_fixture_times(
    kavach_dir: &Path,
    scenario: &Scenario,
    start: DateTime<Utc>,
) -> Result<(), CliError> {
    let slots = scenario
        .slots()
        .map_err(|e| CliError::new("the scenario schedule is invalid", e))?;
    let last_slot = *slots
        .last()
        .ok_or_else(|| CliError::new("the scenario schedule is empty", "no time slots"))?;
    let last_at = kavach_sim::calendar::slot(scenario.days, last_slot);
    let valid_from = (start - ChronoDuration::days(1)).to_rfc3339();
    let data_from = (start - ChronoDuration::days(30)).to_rfc3339();
    let valid_until = (last_at + ChronoDuration::days(1)).to_rfc3339();

    let consents_path = kavach_dir.join("consents.json");
    let consent_text = std::fs::read_to_string(&consents_path)
        .map_err(|e| CliError::new("cannot read consents.json", e))?;
    let mut consents: Value = serde_json::from_str(&consent_text)
        .map_err(|e| CliError::new("consents.json is not valid", e))?;
    let consent_rows = consents
        .as_array_mut()
        .ok_or_else(|| CliError::new("consents.json is not a list", "expected array"))?;
    for consent in consent_rows {
        consent["expires_at"] = json!(valid_until);
        consent["artefact"]["valid_from"] = json!(valid_from);
        consent["artefact"]["data_from"] = json!(data_from);
        consent["artefact"]["data_to"] = json!(valid_until);
    }
    let consents = serde_json::to_vec_pretty(&consents)
        .map_err(|e| CliError::new("cannot format synthetic consent dates", e))?;
    std::fs::write(&consents_path, consents)
        .map_err(|e| CliError::new("cannot align synthetic consent dates", e))?;

    let preferences_path = kavach_dir.join("contact-preferences.json");
    let preference_text = std::fs::read_to_string(&preferences_path)
        .map_err(|e| CliError::new("cannot read contact-preferences.json", e))?;
    let mut preferences: Value = serde_json::from_str(&preference_text)
        .map_err(|e| CliError::new("contact-preferences.json is not valid", e))?;
    let preference_rows = preferences
        .as_array_mut()
        .ok_or_else(|| CliError::new("contact-preferences.json is not a list", "expected array"))?;
    for preference in preference_rows {
        preference["valid_from"] = json!(valid_from);
        preference["expires_at"] = json!(valid_until);
    }
    let preferences = serde_json::to_vec_pretty(&preferences)
        .map_err(|e| CliError::new("cannot format synthetic contact-preference dates", e))?;
    std::fs::write(&preferences_path, preferences)
        .map_err(|e| CliError::new("cannot align synthetic contact-preference dates", e))
}

/// The bundle's decisions, outcomes, revocation records and agent-state
/// records (it verified first).
type Read = (
    Vec<Recorded>,
    BTreeMap<String, String>,
    Vec<RecordedRevocation>,
    Vec<RecordedAgentChange>,
);

/// The bundle's resolutions of unknown outcomes (`resolutions.jsonl`, format
/// 4); none for a bundle without the file.
fn read_resolutions(dir: &Path) -> Result<Vec<RecordedResolution>, CliError> {
    let Ok(text) = std::fs::read_to_string(dir.join("resolutions.jsonl")) else {
        return Ok(Vec::new());
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l)
                .map_err(|e| CliError::new("resolutions.jsonl has a bad line", e))?;
            let field = |key: &str| v[key].as_str().unwrap_or_default().to_string();
            Ok(RecordedResolution {
                credential_id: field("credential_id"),
                state: field("state"),
                source: field("source"),
            })
        })
        .collect()
}

fn read_bundle(dir: &Path) -> Result<Read, CliError> {
    let lines = |file: &str| -> Result<Vec<Value>, CliError> {
        std::fs::read_to_string(dir.join(file))
            .map_err(|e| CliError::new(format!("cannot read {file}"), e))?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                serde_json::from_str(l)
                    .map_err(|e| CliError::new(format!("{file} has a bad line"), e))
            })
            .collect()
    };
    let text = |v: &Value, key: &str| v[key].as_str().unwrap_or_default().to_string();
    let records = lines("records.jsonl")?;
    // Decisions are calls; revocations (ADR-012 §7) are reconciled apart.
    let recorded = records
        .iter()
        .filter(|r| r["kind"] == "agent_decision")
        .map(|r| Recorded {
            record_id: text(r, "record_id"),
            request_id: text(r, "request_id"),
            returned_decision: text(r, "returned_decision"),
            credential_id: r["credential_id"].as_str().map(str::to_string),
            ts: r["ts"].as_str().and_then(|t| t.parse().ok()),
        })
        .collect();
    let revocations = records
        .iter()
        .filter(|r| r["kind"] == "mandate_revocation")
        .map(|r| RecordedRevocation {
            event_id: text(r, "event_id"),
            revoked: r["revoked"]
                .as_array()
                .map(|ids| {
                    ids.iter()
                        .filter_map(|id| id.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect();
    let changes = records
        .iter()
        .filter(|r| r["kind"] == "agent_state")
        .map(|r| RecordedAgentChange {
            agent_id: text(r, "agent_id"),
            change_no: r["change_no"].as_i64().unwrap_or_default(),
            from_state: text(r, "from_state"),
            to_state: text(r, "to_state"),
            approved_by: r["approved_by"].as_str().map(str::to_string),
        })
        .collect();
    let outcomes = lines("outcomes.jsonl")?
        .iter()
        .map(|o| (text(o, "credential_id"), text(o, "outcome")))
        .collect();
    Ok((recorded, outcomes, revocations, changes))
}

/// The bundle the stack wrote as it stopped, verified with the auditor's
/// development keys; missing if it did not stop cleanly.
fn check_evidence(project: &Project, evidence: &Path, clean: bool) -> Bundle {
    if !clean || !evidence.is_dir() {
        return Bundle::Missing {
            reason: if clean {
                "the stack stopped without writing its evidence".into()
            } else {
                "the stack did not stop cleanly (killed or crashed): no evidence bundle".into()
            },
        };
    }
    let keys = project.bundle().join("auditor/trusted-keys.json");
    match kavach_evidence_cli::verify::verify_dir(&kavach_evidence_cli::verify::VerifyRequest {
        bundle: evidence,
        keys: &keys,
        expect_checkpoint: None,
        kept_checkpoints: None,
        max_checkpoint_age: None,
        dev: true,
        now: Utc::now(),
    }) {
        Ok(report) => Bundle::Verified {
            signed_with: match &report.signature {
                kavach_ports::bundle::ManifestSignature::Signed { key_id } => key_id.clone(),
                kavach_ports::bundle::ManifestSignature::Unsigned => "unsigned".into(),
            },
            records: report.records,
            not_protected: report
                .not_protected()
                .iter()
                .map(|f| f.kind.to_string())
                .collect(),
        },
        Err(e) => Bundle::Failed {
            reason: e.to_string(),
        },
    }
}

/// The evidence and how the three records reconciled.
fn evidence_lines(out: &mut String, r: &Report) {
    let _ = writeln!(
        out,
        "Evidence: {}",
        match &r.evidence {
            Bundle::Verified {
                signed_with,
                records,
                ..
            } =>
                format!("{records} records, verified against dev keys (signed with {signed_with})"),
            Bundle::Missing { reason } => format!("INCONCLUSIVE: {reason}"),
            Bundle::Failed { reason } => format!("FAILED to verify: {reason}"),
        }
    );
    if let Some(rec) = &r.reconciliation {
        let _ = writeln!(
            out,
            "Reconciled: {} ledger records · {} in the evidence ({} outcomes) · {} in the provider's inbox · {}",
            rec.ledger_records,
            rec.evidence_records,
            rec.outcomes,
            rec.inbox_messages,
            if rec.findings.is_empty() { "consistent".to_string() } else { format!("{} FINDINGS", rec.findings.len()) }
        );
        if rec.unknown_resolved > 0 {
            let _ = writeln!(
                out,
                "Unknown outcomes resolved by the provider's own status answer: {} (each must match what the provider did; nothing was sent again)",
                rec.unknown_resolved
            );
        }
        if rec.revocation_events > 0 {
            let _ = writeln!(
                out,
                "Revocations: {} sent · {} recorded in the evidence",
                rec.revocation_events, rec.revocation_records
            );
        }
        if rec.agent_events > 0 {
            let _ = writeln!(
                out,
                "Agent state changes: {} made · {} signed records in the evidence",
                rec.agent_events, rec.agent_state_records
            );
        }
        for finding in &rec.findings {
            let _ = writeln!(out, "  reconciliation: {finding}");
        }
    }
}

/// The operator stops and reinstatements the run made, if any.
fn stops_line(out: &mut String, r: &Report) {
    if r.agent_state_events > 0 {
        let _ = writeln!(
            out,
            "Operator stops and reinstatements {} (a stopped agent may do nothing; a reinstated one's same mandates work again)",
            r.agent_state_events
        );
    }
}

/// What the lender's snapshots found, when the run sent any.
fn snapshots_line(out: &mut String, r: &Report) {
    if r.snapshots.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "Snapshots of the lender's closed loans {} (mandates with live authority found in each: {:?}; each must match the run's own record)",
        r.snapshots.len(),
        r.snapshots
    );
}

fn text(ui: Ui, r: &Report, kept: Option<&Path>) -> String {
    let mut out = format!(
        "SIMULATION (synthetic data, mock provider, dev keys) scenario={} seed={} days={} borrowers={}\n\nNOT COVERED:\n",
        r.scenario, r.seed, r.days, r.borrowers
    );
    for item in &r.not_covered {
        let _ = writeln!(out, "  - {item}");
    }
    let reasons: Vec<String> = r
        .blocked_by_reason
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    let _ = write!(
        out,
        "\nCalls {} · Allowed {} (delivered {}) · Blocked {}{}\n",
        r.calls,
        r.allowed,
        r.delivered,
        r.blocked,
        if reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", reasons.join(", "))
        }
    );
    if r.revocation_events > 0 {
        let _ = writeln!(
            out,
            "Payments and disputes sent {} (each must revoke the loan's mandates issued before it)",
            r.revocation_events
        );
    }
    snapshots_line(&mut out, r);
    stops_line(&mut out, r);
    if !r.attacks.is_empty() {
        let tried: u32 = r.attacks.values().map(|(t, _)| t).sum();
        let refused: u32 = r.attacks.values().map(|(_, n)| n).sum();
        let kinds: Vec<String> = r
            .attacks
            .iter()
            .map(|(id, (t, n))| format!("{id} {n}/{t}"))
            .collect();
        let _ = writeln!(
            out,
            "Attacks refused {refused} of {tried} ({})",
            kinds.join(", ")
        );
    }
    if r.retries.0 > 0 {
        let _ = writeln!(
            out,
            "Retries after an unknown outcome {}: {} answered without a second send",
            r.retries.0, r.retries.1
        );
    }
    for (agent, c) in &r.agents {
        let _ = writeln!(
            out,
            "  {agent:<20} {:<9} allowed {:>3}  blocked {:>3}",
            c.kind, c.allowed, c.blocked
        );
    }
    let _ = writeln!(
        out,
        "Violations {} · Mismatches {} · Leaks {}",
        r.violations.len(),
        r.mismatches.len(),
        r.leaks.len()
    );
    for (what, list) in [
        ("violation", &r.violations),
        ("mismatch", &r.mismatches),
        ("leak", &r.leaks),
    ] {
        for f in list {
            let _ = writeln!(
                out,
                "  {what} #{} {} {} at {}: {}",
                f.seq, f.agent, f.borrower, f.at, f.detail
            );
        }
    }
    evidence_lines(&mut out, r);
    let _ = writeln!(out, "Digest {} (same seed, same digest)", r.digest);
    for unmet in &r.expectations_unmet {
        let _ = writeln!(out, "  expected: {unmet}");
    }
    if let Some(dir) = kept {
        let _ = writeln!(out, "Kept at {}", dir.display());
    }
    out.push_str(&match r.exit_code() {
        0 => ui.paint(Style::Ok, "RESULT: as expected. This shows these synthetic scenarios behave as expected here; it is not a security assessment."),
        2 => ui.paint(Style::Warn, "RESULT: INCONCLUSIVE: no evidence to judge by."),
        _ => ui.paint(Style::Fail, "RESULT: NOT as expected (see above)."),
    });
    out
}

/// The throwaway stack, over HTTP.
struct Live {
    client: reqwest::Client,
    run: RunFile,
    bundle: PathBuf,
    operator_token: String,
    /// A second principal's token: reinstating an agent needs one.
    approver_token: Option<String>,
    now: Mutex<DateTime<Utc>>,
}

impl Live {
    fn new(project: &Project, start: DateTime<Utc>) -> Result<Self, CliError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| CliError::new("cannot start an HTTP client", e))?;
        let operator_token = std::fs::read_to_string(project.bundle().join("operator.jwt"))
            .map_err(|e| CliError::new("cannot read the operator token", e))?
            .trim()
            .to_string();
        let approver_token = std::fs::read_to_string(project.bundle().join("approver.jwt"))
            .ok()
            .map(|t| t.trim().to_string());
        Ok(Self {
            client,
            run: RunFile::live(project)?,
            bundle: project.bundle(),
            operator_token,
            approver_token,
            now: Mutex::new(start),
        })
    }

    fn token(&self, agent: &str) -> Result<String, String> {
        std::fs::read_to_string(self.bundle.join(format!("agents/{agent}.jwt")))
            .map(|t| t.trim().to_string())
            .map_err(|e| format!("token of {agent}: {e}"))
    }

    /// What the mock provider received (its inspection listener).
    async fn inbox(&self) -> Result<Vec<Arrived>, String> {
        let messages: Vec<Value> = self
            .client
            .get(format!("http://{}/v1/inbox", self.run.inspect))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        Ok(messages
            .iter()
            .map(|m| Arrived {
                record_id: m["record_id"].as_str().unwrap_or_default().into(),
                jti: m["jti"].as_str().unwrap_or_default().into(),
                destination: m["destination"].as_str().unwrap_or_default().into(),
                mandate_id: m["mandate_id"].as_str().unwrap_or_default().into(),
            })
            .collect())
    }
}

impl Live {
    /// Sends a signed event. The SoR listener is rate-limited: a 429 is
    /// waited out and the event sent again.
    async fn post_event(&self, event: &str) -> Result<(u16, Value), String> {
        for _ in 0..60 {
            let response = self
                .client
                .post(format!("http://{}/v1/sor/events", self.run.sor))
                .json(&json!({ "event": event }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status().as_u16();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            if status == 429 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            return Ok((status, body));
        }
        Err("the SoR listener stayed rate-limited".into())
    }
}

impl Stack for Live {
    async fn issue(
        &self,
        agent: &str,
        subject_ref: &str,
        occurred: DateTime<Utc>,
    ) -> Result<Issued, String> {
        let event_id = format!("sim-evt-{}", uuid::Uuid::new_v4());
        let event =
            kavach_devkit::sor_event(&self.bundle, &event_id, subject_ref, agent, occurred).await?;
        let (status, body) = self.post_event(&event).await?;
        if matches!(status, 200 | 201) {
            let mandate = body["mandate_id"]
                .as_str()
                .map(str::to_string)
                .ok_or("no mandate_id in the reply")?;
            return Ok(Issued {
                status,
                mandate: Some(mandate),
            });
        }
        // A refusal by the rules (a closed loan, a stale event) is an
        // answer the run records; anything else is a failure of the run.
        if (400..500).contains(&status) && status != 429 {
            return Ok(Issued {
                status,
                mandate: None,
            });
        }
        Err(format!(
            "{status} {}",
            crate::problem::detail(status, &body)
        ))
    }

    async fn set_agent_state(&self, agent: &str, verb: &str) -> Result<(u16, Value), String> {
        let operator = format!("http://{}", self.run.operator);
        let send = |request: reqwest::RequestBuilder| async move {
            let response = request.send().await.map_err(|e| e.to_string())?;
            let status = response.status().as_u16();
            Ok::<_, String>((status, response.json().await.unwrap_or(Value::Null)))
        };
        if verb != "reinstate" {
            return send(
                self.client
                    .post(format!("{operator}/v1/agents/{agent}/{verb}"))
                    .bearer_auth(&self.operator_token)
                    .json(
                        &json!({ "reason_code": "rogue_behaviour", "note": "simulated incident" }),
                    ),
            )
            .await;
        }
        // Two principals: the operator proposes, a second one approves.
        let approver = self
            .approver_token
            .as_deref()
            .ok_or("this project has no approver token (kavach init --force)")?;
        let (status, proposal) = send(
            self.client
                .post(format!("{operator}/v1/change-requests"))
                .bearer_auth(&self.operator_token)
                .json(&json!({
                    "kind": "reinstate_agent",
                    "params": { "agent_id": agent, "to": "active", "reason_code": "reviewed" },
                })),
        )
        .await?;
        if status != 201 {
            return Ok((status, proposal));
        }
        let id = proposal["id"].as_str().unwrap_or_default();
        let (status, applied) = send(
            self.client
                .post(format!("{operator}/v1/change-requests/{id}/approve"))
                .bearer_auth(approver)
                .json(&json!({ "change_digest": proposal["change_digest"] })),
        )
        .await?;
        if status != 200 {
            return Ok((status, applied));
        }
        send(
            self.client
                .get(format!("{operator}/v1/agents/{agent}"))
                .bearer_auth(&self.operator_token),
        )
        .await
    }

    async fn snapshot(&self, body: Value) -> Result<(u16, Value), String> {
        let response = self
            .client
            .post(format!(
                "http://{}/v1/reconciliation/closed-records",
                self.run.operator
            ))
            .bearer_auth(&self.operator_token)
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        Ok((status, response.json().await.unwrap_or(Value::Null)))
    }

    async fn settle(&self, resolved: usize) -> Result<(), String> {
        // The reconciler passes every 15 seconds on wall-clock time and asks
        // on the stack's clock; wait for its own gauges to say it is done.
        for _ in 0..180 {
            let response = self
                .client
                .get(format!("http://{}/metrics", self.run.operator))
                .bearer_auth(&self.operator_token)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let text = response.text().await.map_err(|e| e.to_string())?;
            let unresolved = metric_value(&text, "kavach_outcomes_unresolved");
            let done = metric_value(&text, "kavach_outcomes_resolved");
            if unresolved == Some(0)
                && done.is_some_and(|d| usize::try_from(d).is_ok_and(|d| d >= resolved))
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Err("the reconciler did not resolve the unknown outcomes within 90 seconds".into())
    }

    async fn revoke(
        &self,
        event_type: &str,
        event_id: &str,
        subject_ref: &str,
        occurred: DateTime<Utc>,
    ) -> Result<(u16, Value), String> {
        let event = kavach_devkit::revoking_event(
            &self.bundle,
            event_id,
            subject_ref,
            event_type,
            occurred,
        )
        .await?;
        self.post_event(&event).await
    }

    async fn call(&self, agent: &str, tool: &str, body: Value) -> Result<(u16, Value), String> {
        let response = self
            .client
            .post(format!("http://{}/v1/tools/{tool}", self.run.agent))
            .bearer_auth(self.token(agent)?)
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        Ok((status, response.json().await.unwrap_or(Value::Null)))
    }

    async fn move_clock(&self, at: DateTime<Utc>) -> Result<(), String> {
        let response = self
            .client
            .post(format!("http://{}/v1/dev/clock", self.run.operator))
            .bearer_auth(&self.operator_token)
            .json(&json!({ "at": at }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        if status != 200 {
            let body: Value = response.json().await.unwrap_or(Value::Null);
            return Err(format!(
                "{status} {}",
                crate::problem::detail(status, &body)
            ));
        }
        *self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = at;
        Ok(())
    }
}

/// The value of an unlabelled sample, or of one whose only labels are the
/// registry's constant ones (`tenant_id`), in Prometheus text format.
fn metric_value(text: &str, name: &str) -> Option<i64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix(name)?;
        let value = match rest.strip_prefix('{') {
            Some(labelled) => labelled.split_once("} ")?.1,
            None => rest.strip_prefix(' ')?,
        };
        value.trim().parse::<i64>().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::metric_value;

    #[test]
    fn a_gauge_is_read_with_or_without_the_tenant_label() {
        let text = "# HELP kavach_outcomes_unresolved x\n\
                    kavach_outcomes_unresolved_total 9\n\
                    kavach_outcomes_unresolved{tenant_id=\"default\"} 0\n\
                    kavach_outcomes_resolved 3\n";
        assert_eq!(metric_value(text, "kavach_outcomes_unresolved"), Some(0));
        assert_eq!(metric_value(text, "kavach_outcomes_resolved"), Some(3));
        assert_eq!(metric_value(text, "kavach_outcomes_ambiguous"), None);
    }
}
