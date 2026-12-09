//! Reruns the failed jobs of a run when no hosted runner acquired them.
//!
//! GitHub cancels a macOS arm64 job after about 15 minutes when no hosted runner picks it up, and
//! it annotates the job with "not acquired by Runner". The workflow rerun-no-runner.yml runs this
//! after a failed or cancelled run and reruns that run's failed jobs with gh run rerun --failed.
//!
//! It reruns only when every failed or cancelled job of the attempt ran no step and has that
//! annotation. A real failure, or a job cancelled by a newer push, gives false. It stops at
//! attempt 3. Right before the request it also checks that the run is still the attempt it
//! inspected, and that it is the newest run of its workflow on its branch and event. The rerun API
//! takes no attempt precondition, so a run that changes in the seconds between that read and the
//! request is not caught.
//!
//! Environment: GITHUB_REPOSITORY, RUN_ID, RUN_ATTEMPT, GH_TOKEN.

use crate::proc;
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::Write;

#[derive(clap::Args)]
pub struct Args {}

const MAX_ATTEMPT: i64 = 3;
pub const PAGE_SIZE: usize = 100;
const MAX_PAGES: u32 = 3;
const NO_RUNNER: &str = "not acquired by Runner";

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn failed_jobs(jobs: &[Value]) -> Vec<&Value> {
    jobs.iter()
        .filter(|job| matches!(text(job, "conclusion"), Some("failure" | "cancelled")))
        .collect()
}

fn ran_a_step(job: &Value) -> bool {
    let steps = job.get("steps").and_then(Value::as_array);
    steps.is_some_and(|steps| {
        steps.iter().any(|step| {
            text(step, "status") == Some("completed") && text(step, "conclusion") != Some("skipped")
        })
    })
}

fn no_runner(job: &Value, annotations_by_job_id: &HashMap<i64, Vec<Value>>) -> bool {
    if ran_a_step(job) {
        return false;
    }
    let id = job["id"].as_i64().unwrap_or_default();
    annotations_by_job_id.get(&id).is_some_and(|notes| {
        notes
            .iter()
            .any(|note| text(note, "message").unwrap_or("").contains(NO_RUNNER))
    })
}

pub fn decide(
    jobs: &[Value],
    annotations_by_job_id: &HashMap<i64, Vec<Value>>,
    run_attempt: i64,
) -> bool {
    let failed = failed_jobs(jobs);
    if run_attempt >= MAX_ATTEMPT || failed.is_empty() {
        return false;
    }
    failed
        .iter()
        .all(|job| no_runner(job, annotations_by_job_id))
}

/// True while the run is still the attempt that was inspected, and it has finished.
pub fn current(run: &Value, attempt: i64) -> bool {
    run.get("run_attempt").and_then(Value::as_i64) == Some(attempt)
        && text(run, "status") == Some("completed")
}

fn head_repo(run: &Value) -> Option<&str> {
    run.get("head_repository")?.get("full_name")?.as_str()
}

/// True when both runs come from the same head repository, and that repository is known.
fn same_repo(run: &Value, other: &Value) -> bool {
    head_repo(run).is_some() && head_repo(run) == head_repo(other)
}

/// True when no newer run of the same head repository and branch exists.
///
/// GitHub lists runs newest first. A branch filter also matches fork PRs that use the same branch
/// name, and those runs cannot supersede this one, so only runs from the same head repository
/// count. A run without a head repository is skipped, and a row without one never counts. The
/// reason of a refusal goes to out.
pub fn newest(run: &Value, recent_runs: &[Value], out: &mut impl Write) -> bool {
    if head_repo(run).is_none() {
        let _ = writeln!(out, "rerun=no reason=unknown head repository");
        return false;
    }
    let same: Vec<&Value> = recent_runs.iter().filter(|r| same_repo(run, r)).collect();
    let Some(first) = same.first() else {
        let _ = writeln!(out, "rerun=no reason=run not listed");
        return false;
    };
    let id = |r: &Value| r.get("id").and_then(Value::as_i64).unwrap_or(0);
    if first.get("id") != run.get("id") || same.iter().any(|r| id(r) > id(run)) {
        let _ = writeln!(out, "rerun=no reason=newer run exists");
        return false;
    }
    true
}

/// The runs of the branch, newest first, read one page at a time up to MAX_PAGES.
///
/// Reading stops after the first page that holds a run of the same head repository. A busy branch
/// can list many fork runs above it, and those cannot supersede this run. fetch_page(page)
/// returns one page of workflow_runs rows.
pub fn recent_runs_of(
    run: &Value,
    mut fetch_page: impl FnMut(u32) -> Result<Vec<Value>>,
) -> Result<Vec<Value>> {
    if head_repo(run).is_none() {
        return Ok(Vec::new());
    }
    let mut rows = Vec::new();
    let mut last = 0;
    for page in 1..=MAX_PAGES {
        last = page;
        let batch = fetch_page(page)?;
        let done = batch.len() < PAGE_SIZE || batch.iter().any(|r| same_repo(run, r));
        rows.extend(batch);
        if done {
            break;
        }
    }
    if last > 1 {
        // A run that started while the later pages were read lands on page 1: read it again.
        let seen: HashSet<Option<i64>> = rows
            .iter()
            .map(|r| r.get("id").and_then(Value::as_i64))
            .collect();
        let mut fresh: Vec<Value> = fetch_page(1)?
            .into_iter()
            .filter(|r| !seen.contains(&r.get("id").and_then(Value::as_i64)))
            .collect();
        fresh.extend(rows);
        rows = fresh;
    }
    Ok(rows)
}

/// One JSON value per line of the gh output, across every page.
fn items(path: &str, jq: &str) -> Result<Vec<Value>> {
    let out = proc::gh(&["api", "--paginate", "--jq", jq, path])?;
    out.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).context("read a line of gh output"))
        .collect()
}

fn json(path: &str) -> Result<Value> {
    serde_json::from_str(&proc::gh(&["api", path])?).context("read the gh output")
}

/// Python's urllib.parse.quote with no safe characters.
fn quote(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub fn run(_args: Args) -> Result<()> {
    let var = |name: &str| std::env::var(name).with_context(|| format!("{name} is not set"));
    let repo = var("GITHUB_REPOSITORY")?;
    let run_id = var("RUN_ID")?;
    let attempt: i64 = var("RUN_ATTEMPT")?
        .parse()
        .context("RUN_ATTEMPT is not a number")?;
    let jobs = items(
        &format!("repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100"),
        ".jobs[] | tojson",
    )?;
    let failed = failed_jobs(&jobs);
    let mut annotations = HashMap::new();
    for job in &failed {
        let id = job["id"].as_i64().context("a job has no id")?;
        let notes = items(
            &format!("repos/{repo}/check-runs/{id}/annotations?per_page=100"),
            ".[] | tojson",
        )?;
        annotations.insert(id, notes);
    }
    let names: Vec<String> = failed
        .iter()
        .map(|job| text(job, "name").map_or_else(|| job["id"].to_string(), str::to_string))
        .collect();
    let names = if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    };
    println!("attempt={attempt} failed jobs: {names}");
    if !decide(&jobs, &annotations, attempt) {
        println!("rerun=no reason=not qualifying");
        return Ok(());
    }
    // Read the run again after the jobs: a newer attempt or a newer run can start meanwhile.
    let run = json(&format!("repos/{repo}/actions/runs/{run_id}"))?;
    if !current(&run, attempt) {
        let reason = if run.get("run_attempt").and_then(Value::as_i64) != Some(attempt) {
            "attempt moved"
        } else {
            "run not completed"
        };
        println!("rerun=no reason={reason}");
        return Ok(());
    }
    let recent = recent_runs_of(&run, |page| {
        let path = format!(
            "repos/{repo}/actions/workflows/{}/runs?branch={}&event={}&per_page={PAGE_SIZE}&page={page}",
            run["workflow_id"],
            quote(text(&run, "head_branch").unwrap_or("")),
            quote(text(&run, "event").context("the run has no event")?),
        );
        json(&path)?["workflow_runs"]
            .as_array()
            .cloned()
            .context("the workflow run list has no workflow_runs")
    })?;
    if !newest(&run, &recent, &mut std::io::stdout()) {
        return Ok(());
    }
    println!("rerun=yes");
    proc::run(
        "gh",
        &["run", "rerun", &run_id, "--failed", "--repo", &repo],
    )
}
