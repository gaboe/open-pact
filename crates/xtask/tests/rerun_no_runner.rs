use serde_json::{Value, json};
use std::collections::HashMap;
use xtask::rerun_no_runner::{PAGE_SIZE, current, decide, newest, recent_runs_of};

fn no_runner() -> Value {
    json!({"message": "The job was not acquired by Runner of type hosted even after multiple attempts"})
}

fn other_note() -> Value {
    json!({"message": "Process completed with exit code 1."})
}

fn job(id: i64, conclusion: &str, steps: Vec<Value>, name: &str) -> Value {
    json!({"id": id, "name": name, "conclusion": conclusion, "steps": steps})
}

fn step(conclusion: &str) -> Value {
    json!({"name": "step", "status": "completed", "conclusion": conclusion})
}

fn success() -> Value {
    job(900, "success", vec![step("success")], "linux")
}

fn repo() -> Value {
    json!({"full_name": "gaboe/open-pact"})
}

fn base_run() -> Value {
    json!({
        "id": 7,
        "run_attempt": 1,
        "status": "completed",
        "workflow_id": 3,
        "event": "push",
        "head_repository": repo(),
    })
}

/// Python's dict(base, key=value).
fn with(base: Value, key: &str, value: Value) -> Value {
    let mut base = base;
    base[key] = value;
    base
}

fn row(id: i64, head: Value) -> Value {
    json!({"id": id, "head_repository": head})
}

fn mine(id: i64) -> Value {
    row(id, repo())
}

fn fork() -> Value {
    json!({"full_name": "someone/open-pact"})
}

fn newest_quiet(run: &Value, rows: &[Value]) -> bool {
    newest(run, rows, &mut std::io::sink())
}

// CurrentTest

#[test]
fn test_the_inspected_completed_attempt_is_current() {
    assert!(current(&base_run(), 1));
}

#[test]
fn test_a_moved_attempt_is_not_current() {
    assert!(!current(&with(base_run(), "run_attempt", json!(2)), 1));
}

#[test]
fn test_a_run_still_in_progress_is_not_current() {
    assert!(!current(
        &with(base_run(), "status", json!("in_progress")),
        1
    ));
}

// NewestTest

#[test]
fn test_the_run_listed_first_is_newest() {
    assert!(newest_quiet(&base_run(), &[mine(7), mine(6)]));
}

#[test]
fn test_a_newer_run_listed_first_is_not_newest() {
    assert!(!newest_quiet(&base_run(), &[mine(8), mine(7)]));
}

#[test]
fn test_an_empty_list_is_not_newest() {
    assert!(!newest_quiet(&base_run(), &[]));
}

#[test]
fn test_a_newer_run_from_another_fork_does_not_count() {
    assert!(newest_quiet(&base_run(), &[row(9, fork()), mine(7)]));
}

#[test]
fn test_a_newer_run_from_the_same_repository_counts() {
    assert!(!newest_quiet(&base_run(), &[mine(9), mine(7)]));
}

// UnknownHeadTest

#[test]
fn test_a_run_without_a_head_repository_is_skipped() {
    let run = with(base_run(), "head_repository", Value::Null);
    let mut out = Vec::new();
    assert!(!newest(&run, &[row(7, Value::Null)], &mut out));
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("unknown head repository")
    );
}

#[test]
fn test_a_row_without_a_head_repository_never_counts_as_newer() {
    assert!(newest_quiet(&base_run(), &[row(9, Value::Null), mine(7)]));
}

#[test]
fn test_no_page_is_read_for_a_run_without_a_head_repository() {
    let mut calls = Vec::new();
    let run = with(base_run(), "head_repository", Value::Null);
    let rows = recent_runs_of(&run, |page| {
        calls.push(page);
        Ok(Vec::new())
    })
    .unwrap();
    assert_eq!((rows, calls), (Vec::new(), Vec::new()));
}

// RecentRunsTest

fn fork_page(start: i64, size: usize) -> Vec<Value> {
    (0..size as i64).map(|i| row(start - i, fork())).collect()
}

/// Reads from a table of pages and records which pages were asked for.
type Calls = std::rc::Rc<std::cell::RefCell<Vec<u32>>>;

fn reader(
    pages: HashMap<u32, Vec<Value>>,
) -> (impl FnMut(u32) -> anyhow::Result<Vec<Value>>, Calls) {
    let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let log = calls.clone();
    (
        move |page| {
            log.borrow_mut().push(page);
            Ok(pages.get(&page).cloned().unwrap_or_default())
        },
        calls,
    )
}

fn mine_then_forks() -> Vec<Value> {
    let mut page = vec![mine(7)];
    page.extend(fork_page(900, PAGE_SIZE - 1));
    page
}

#[test]
fn test_reading_stops_at_the_page_with_the_first_same_repository_run() {
    let (fetch, calls) = reader(HashMap::from([
        (1, fork_page(1000, PAGE_SIZE)),
        (2, mine_then_forks()),
        (3, fork_page(800, PAGE_SIZE)),
    ]));
    let rows = recent_runs_of(&base_run(), fetch).unwrap();
    assert_eq!(*calls.borrow(), vec![1, 2, 1]);
    assert!(newest_quiet(&base_run(), &rows));
}

#[test]
fn test_a_run_that_starts_while_later_pages_are_read_is_seen() {
    let newer = mine(1001);
    let mut reads = Vec::new();
    let rows = recent_runs_of(&base_run(), |page| {
        reads.push(page);
        if page == 1 {
            // The first read of page 1 lists forks only; the second sees the new run on top.
            if reads.iter().filter(|p| **p == 1).count() == 1 {
                return Ok(fork_page(1000, PAGE_SIZE));
            }
            let mut top = vec![newer.clone()];
            top.extend(fork_page(1000, PAGE_SIZE - 1));
            return Ok(top);
        }
        Ok(mine_then_forks())
    })
    .unwrap();
    assert!(!newest_quiet(&base_run(), &rows));
}

#[test]
fn test_a_flood_of_fork_runs_is_read_for_three_pages_at_most() {
    let (fetch, calls) = reader(HashMap::from([
        (1, fork_page(1000, PAGE_SIZE)),
        (2, fork_page(900, PAGE_SIZE)),
        (3, fork_page(800, PAGE_SIZE)),
        (4, vec![mine(7)]),
    ]));
    let rows = recent_runs_of(&base_run(), fetch).unwrap();
    assert_eq!(*calls.borrow(), vec![1, 2, 3, 1]);
    assert_eq!(rows.len(), 3 * PAGE_SIZE);
    assert!(!newest_quiet(&base_run(), &rows));
}

#[test]
fn test_a_short_page_ends_the_reading() {
    let (fetch, calls) = reader(HashMap::from([(1, fork_page(1000, 5))]));
    let rows = recent_runs_of(&base_run(), fetch).unwrap();
    assert_eq!((rows.len(), calls.borrow().clone()), (5, vec![1]));
}

// DecideTest

fn notes(entries: &[(i64, Value)]) -> HashMap<i64, Vec<Value>> {
    entries
        .iter()
        .map(|(id, note)| (*id, vec![note.clone()]))
        .collect()
}

#[test]
fn test_a_no_runner_job_alone_among_successes_reruns() {
    let jobs = [job(1, "failure", vec![], "macos-arm64"), success()];
    assert!(decide(&jobs, &notes(&[(1, no_runner())]), 1));
}

#[test]
fn test_no_rerun_at_attempt_three() {
    let jobs = [job(1, "failure", vec![], "macos-arm64"), success()];
    assert!(!decide(&jobs, &notes(&[(1, no_runner())]), 3));
}

#[test]
fn test_a_cancelled_job_without_the_annotation_does_not_rerun() {
    // A newer push to the same pull request cancels the older run's jobs.
    let jobs = [job(1, "cancelled", vec![], "macos-arm64"), success()];
    assert!(!decide(&jobs, &HashMap::new(), 1));
}

#[test]
fn test_a_no_runner_job_next_to_a_real_failure_does_not_rerun() {
    let real = job(
        2,
        "failure",
        vec![step("success"), step("failure")],
        "linux",
    );
    let jobs = [job(1, "failure", vec![], "macos-arm64"), real];
    assert!(!decide(&jobs, &notes(&[(1, no_runner())]), 1));
}

#[test]
fn test_a_run_with_no_failed_job_does_not_rerun() {
    assert!(!decide(&[success()], &HashMap::new(), 1));
}

#[test]
fn test_a_failed_job_that_ran_a_step_does_not_rerun() {
    let ran = job(
        1,
        "failure",
        vec![step("success"), step("failure")],
        "macos-arm64",
    );
    assert!(!decide(&[ran, success()], &notes(&[(1, no_runner())]), 1));
}

#[test]
fn test_skipped_steps_do_not_count_as_ran() {
    let skipped = job(1, "cancelled", vec![step("skipped")], "macos-arm64");
    assert!(decide(
        &[skipped, success()],
        &notes(&[(1, no_runner())]),
        2
    ));
}

#[test]
fn test_an_unrelated_annotation_does_not_count() {
    let jobs = [job(1, "failure", vec![], "macos-arm64"), success()];
    assert!(!decide(&jobs, &notes(&[(1, other_note())]), 1));
}
