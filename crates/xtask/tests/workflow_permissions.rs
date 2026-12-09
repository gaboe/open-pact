//! Checks who may request an identity token in the release workflows (port of
//! scripts/packaging/check_workflow_permissions.py). Each test keeps the name of its Python test method.
//!
//! Policy: the sign job of client-release.yml mints the release signature. The jobs that call
//! authenticode.yml and its own sign job also hold id-token: write, but their token names
//! authenticode.yml, which the release verification rejects. rerun-no-runner.yml has one job with
//! its own permissions, and every job after an authenticode-* job runs when that job is skipped.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

const CALL: &str = "./.github/workflows/authenticode.yml";

fn workflows() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/workflows")
        .canonicalize()
        .unwrap()
}

fn load(name: &str) -> Yaml {
    parse(&fs::read_to_string(workflows().join(name)).unwrap())
}

fn parse(text: &str) -> Yaml {
    YamlLoader::load_from_str(text)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

/// The jobs of a workflow, in file order.
fn jobs_of(workflow: &Yaml) -> Vec<(String, &Yaml)> {
    workflow["jobs"]
        .as_hash()
        .expect("the workflow has jobs")
        .iter()
        .map(|(name, job)| (name.as_str().unwrap().to_string(), job))
        .collect()
}

fn job<'a>(workflow: &'a Yaml, name: &str) -> &'a Yaml {
    let job = &workflow["jobs"][name];
    assert!(!job.is_badvalue(), "no job {name}");
    job
}

/// "id-token" in (job.get("permissions") or {})
fn token(job: &Yaml) -> bool {
    match &job["permissions"] {
        Yaml::Hash(map) => map.contains_key(&Yaml::String("id-token".into())),
        Yaml::String(text) => text.contains("id-token"),
        _ => false,
    }
}

fn steps(job: &Yaml) -> Vec<&Yaml> {
    job["steps"]
        .as_vec()
        .map(|steps| steps.iter().collect())
        .unwrap_or_default()
}

fn third_party(job: &Yaml) -> Vec<String> {
    steps(job)
        .into_iter()
        .filter_map(|step| step["uses"].as_str())
        .filter(|uses| !uses.starts_with("./"))
        .map(str::to_string)
        .collect()
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The pattern owner/repo@<40 lowercase hex digits>, with word characters, dots and dashes in the names.
fn pinned(action: &str) -> bool {
    let name_char = |c: char| word(c) || c == '.' || c == '-';
    let Some((name, sha)) = action.split_once('@') else {
        return false;
    };
    let Some((owner, repo)) = name.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !repo.is_empty()
        && owner.chars().all(name_char)
        && repo.chars().all(name_char)
        && sha.len() == 40
        && sha.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

#[track_caller]
fn assert_pinned(action: &str) {
    assert!(pinned(action), "not pinned by commit SHA: {action}");
}

fn keys(hash: &Yaml) -> Vec<String> {
    hash.as_hash()
        .map(|map| {
            map.keys()
                .map(|key| key.as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn permissions(pairs: &[(&str, &str)]) -> Yaml {
    let mut map = yaml_rust2::yaml::Hash::new();
    for (key, value) in pairs {
        map.insert(Yaml::String((*key).into()), Yaml::String((*value).into()));
    }
    Yaml::Hash(map)
}

// RerunWorkflowTest

#[test]
fn test_no_workflow_level_permissions() {
    let workflow = load("rerun-no-runner.yml");
    assert_eq!(workflow["permissions"], permissions(&[]));
}

#[test]
fn test_one_job_with_exactly_the_rerun_permissions() {
    let workflow = load("rerun-no-runner.yml");
    assert_eq!(keys(&workflow["jobs"]), ["rerun"]);
    assert_eq!(
        workflow["jobs"]["rerun"]["permissions"],
        permissions(&[
            ("actions", "write"),
            ("checks", "read"),
            ("contents", "read")
        ])
    );
}

#[test]
fn test_it_holds_no_identity_token() {
    let workflow = load("rerun-no-runner.yml");
    assert!(!token(job(&workflow, "rerun")));
}

// ReleaseTokenTest

#[test]
fn test_no_workflow_level_token() {
    let release = load("client-release.yml");
    assert!(!keys(&release["permissions"]).contains(&"id-token".to_string()));
}

#[test]
fn test_the_token_is_only_in_the_sign_job_and_the_authenticode_calls() {
    let release = load("client-release.yml");
    for (name, job) in jobs_of(&release) {
        let allowed = name == "sign" || job["uses"].as_str() == Some(CALL);
        assert_eq!(token(job), allowed, "{name}");
        if token(job) {
            assert_eq!(
                job["permissions"]["id-token"].as_str(),
                Some("write"),
                "{name}"
            );
        }
    }
}

#[test]
fn test_every_authenticode_call_needs_the_signing_variable() {
    let release = load("client-release.yml");
    let mut calls: Vec<String> = jobs_of(&release)
        .into_iter()
        .filter(|(_, job)| job["uses"].as_str() == Some(CALL))
        .map(|(name, _)| name)
        .collect();
    calls.sort();
    assert_eq!(calls, ["authenticode-exes", "authenticode-msi"]);
    for name in calls {
        let condition = release["jobs"][name.as_str()]["if"]
            .as_str()
            .unwrap_or_default();
        assert!(
            condition.contains("vars.ARTIFACT_SIGNING_ACCOUNT != ''"),
            "{name}"
        );
    }
}

#[test]
fn test_the_sign_job_pins_every_action_by_commit_sha() {
    let release = load("client-release.yml");
    let actions = third_party(job(&release, "sign"));
    assert!(!actions.is_empty());
    for action in actions {
        assert_pinned(&action);
    }
}

// AuthenticodeWorkflowTest

#[test]
fn test_it_is_only_called() {
    // A YAML 1.2 parser reads the key on as a string, not as true.
    let workflow = load("authenticode.yml");
    assert_eq!(keys(&workflow["on"]), ["workflow_call"]);
}

#[test]
fn test_exactly_one_job_holds_the_token() {
    let workflow = load("authenticode.yml");
    let holders: Vec<String> = jobs_of(&workflow)
        .into_iter()
        .filter(|(_, job)| token(job))
        .map(|(name, _)| name)
        .collect();
    assert_eq!(holders, ["sign"]);
    assert!(!keys(&workflow["permissions"]).contains(&"id-token".to_string()));
}

#[test]
fn test_every_action_is_pinned_by_commit_sha() {
    let workflow = load("authenticode.yml");
    let actions = third_party(job(&workflow, "sign"));
    assert!(!actions.is_empty());
    for action in actions {
        assert_pinned(&action);
    }
}

#[test]
fn test_it_never_signs_a_release_with_cosign() {
    let text = fs::read_to_string(workflows().join("authenticode.yml")).unwrap();
    assert!(!text.contains("cosign"));
}

#[test]
fn test_it_uploads_only_under_the_signed_name() {
    // The unsigned input keeps its name, so a rerun of a failed job still finds it.
    let workflow = load("authenticode.yml");
    let uploads: Vec<&Yaml> = steps(job(&workflow, "sign"))
        .into_iter()
        .filter(|step| {
            step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/upload-artifact@"))
        })
        .collect();
    assert_eq!(uploads.len(), 1);
    let name = uploads[0]["with"]["name"].as_str().unwrap();
    assert_eq!(name, "${{ inputs.artifact }}-signed");
    assert_ne!(name, "${{ inputs.artifact }}");
    assert!(!keys(&uploads[0]["with"]).contains(&"overwrite".to_string()));
}

// SkippedAuthenticodeTest
//
// A job is skipped when a job it needs is skipped. Without the signing variables the
// authenticode-* jobs are skipped, so each job after them needs !cancelled() in its if: to run.

fn needs(jobs: &Yaml, name: &str) -> Vec<String> {
    match &jobs[name]["needs"] {
        Yaml::String(value) => vec![value.clone()],
        Yaml::Array(values) => values
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect(),
        _ => Vec::new(),
    }
}

fn upstream(jobs: &Yaml, name: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut pending = needs(jobs, name);
    while let Some(current) = pending.pop() {
        if seen.insert(current.clone()) {
            pending.extend(needs(jobs, &current));
        }
    }
    seen
}

#[test]
fn test_the_check_sees_the_authenticode_jobs_upstream() {
    let release = load("client-release.yml");
    assert!(upstream(&release["jobs"], "package").contains("authenticode-msi"));
}

#[test]
fn test_a_job_after_an_authenticode_job_runs_when_that_job_is_skipped() {
    let release = load("client-release.yml");
    let jobs = &release["jobs"];
    for (name, job) in jobs_of(&release) {
        if job["uses"].as_str() == Some(CALL) {
            continue;
        }
        if upstream(jobs, &name)
            .iter()
            .any(|up| jobs[up.as_str()]["uses"].as_str() == Some(CALL))
        {
            let condition = job["if"].as_str().unwrap_or_default();
            assert!(condition.contains("!cancelled()"), "{name}");
        }
    }
}

// The slice 4 addition: the jobs that hold an identity token run no cargo, so a build tool
// that a pull request changed cannot mint a signature.

/// Whether a job holds an identity token: its own permissions, or the workflow's when the job
/// sets none. GitHub reads "write-all" as a grant of every permission, id-token included.
fn holds_identity_token(workflow: &Yaml, job: &Yaml) -> bool {
    let grant = if job["permissions"].is_badvalue() {
        &workflow["permissions"]
    } else {
        &job["permissions"]
    };
    match grant {
        Yaml::Hash(map) => {
            map.get(&Yaml::String("id-token".into()))
                .and_then(Yaml::as_str)
                == Some("write")
        }
        Yaml::String(text) => text.as_str() == "write-all",
        _ => false,
    }
}

/// The first build tool that a run or uses step of the job names.
fn names_build_tool(job: &Yaml) -> Option<&'static str> {
    const TOOLS: [&str; 3] = ["cargo", "rust-toolchain", "rustup"];
    for step in steps(job) {
        for key in ["run", "uses"] {
            let text = step[key].as_str().unwrap_or_default();
            if let Some(tool) = TOOLS.into_iter().find(|tool| text.contains(*tool)) {
                return Some(tool);
            }
        }
    }
    None
}

/// Each job that holds an identity token and names a build tool, as "job: tool".
fn token_jobs_naming_a_build_tool(workflow: &Yaml) -> Vec<String> {
    jobs_of(workflow)
        .into_iter()
        .filter(|(_, job)| holds_identity_token(workflow, job))
        .filter_map(|(name, job)| names_build_tool(job).map(|tool| format!("{name}: {tool}")))
        .collect()
}

/// The .yml and .yaml files of the workflow folder, sorted. GitHub reads both extensions.
fn workflow_files() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(workflows())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| is_workflow_file(name))
        .collect();
    names.sort();
    names
}

fn is_workflow_file(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension == "yml" || extension == "yaml")
}

#[test]
fn test_no_job_that_holds_an_identity_token_runs_cargo() {
    let mut checked = 0;
    for name in workflow_files() {
        let workflow = load(&name);
        checked += jobs_of(&workflow)
            .iter()
            .filter(|(_, job)| holds_identity_token(&workflow, job))
            .count();
        let offending = token_jobs_naming_a_build_tool(&workflow);
        assert!(
            offending.is_empty(),
            "{name} has a job that holds an identity token and names a build tool: {offending:?}"
        );
    }
    assert!(
        checked >= 3,
        "the check saw only {checked} jobs with a token"
    );
}

/// A one-job workflow whose only step runs cargo. The permissions go where the arguments say.
fn probe(workflow_permissions: &str, job_permissions: &str) -> String {
    format!(
        "name: probe\non: workflow_dispatch\n{workflow_permissions}jobs:\n  probe:\n    runs-on: ubuntu-latest\n{job_permissions}    steps:\n      - run: cargo --version\n"
    )
}

fn offending(text: &str) -> Vec<String> {
    token_jobs_naming_a_build_tool(&parse(text))
}

#[test]
fn test_the_check_refuses_each_identity_token_variant() {
    // The variants of the review of PR 206, each in memory: the job's own permissions, the
    // workflow's permissions when the job sets none, and write-all.
    assert_eq!(
        offending(&probe("", "    permissions:\n      id-token: write\n")),
        ["probe: cargo"]
    );
    assert_eq!(
        offending(&probe("permissions:\n  id-token: write\n", "")),
        ["probe: cargo"]
    );
    assert_eq!(
        offending(&probe("", "    permissions: write-all\n")),
        ["probe: cargo"]
    );
    // A .yaml file is read like a .yml file.
    assert!(is_workflow_file("probe.yaml"));
    assert_eq!(
        offending(&probe("", "    permissions:\n      id-token: write\n")),
        ["probe: cargo"]
    );
}

#[test]
fn test_the_check_accepts_what_grants_no_identity_token() {
    // The job's own permissions replace the workflow's, so id-token there does not reach it.
    assert!(
        offending(&probe(
            "permissions:\n  id-token: write\n",
            "    permissions:\n      contents: read\n"
        ))
        .is_empty()
    );
    assert!(offending(&probe("", "    permissions:\n      id-token: read\n")).is_empty());
    assert!(offending(&probe("", "    permissions: read-all\n")).is_empty());
}
