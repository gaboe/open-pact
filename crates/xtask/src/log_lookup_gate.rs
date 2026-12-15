//! Gate for migration 0013 (the log lookup indexes). It runs three steps on a throwaway PostgreSQL:
//! an upgrade from the previous gateway with log appends running, the mine check through the real
//! client, and the rollback from docs/gateway.md followed by the previous gateway and its mine check.
//!
//! Usage: GATE_DIR=<scratch dir> cargo xtask log-lookup-gate <previous-bin-dir> <new-bin-dir>
//!   previous-bin-dir: open-pact-gateway, open-pact-client and open-pact-witness built before 0013
//!   new-bin-dir: the same three built from this checkout (target/release)
//! Needs docker. It starts a postgres:17-alpine container, and it stops every process and removes
//! the container it started. Exit 0 when every check and budget passes.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::checkpoint_proxy::request;
use crate::repo;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(clap::Args)]
pub struct Args {
    pub previous_bin_dir: PathBuf,
    pub new_bin_dir: PathBuf,
}

const FIXTURE_ROWS: u64 = 200_000;
const STALL_BUDGET_MS: f64 = 2000.0; // longest append while the index build runs
const STARTUP_BUDGET_MS: f64 = 5000.0; // process start to /healthz; the chart starts liveness at 10 s
const INDEXED_KINDS: [&str; 4] = [
    "device_enrolled",
    "device_approved",
    "device_revoked",
    "manifest_accepted",
];
const WRITER_KINDS: [&str; 5] = [
    "device_enrolled",
    "device_approved",
    "device_revoked",
    "manifest_accepted",
    "retention_purge",
];
const CLOCK_MS: &str = "(extract(epoch from clock_timestamp()) * 1000)::float8";

fn random_hex(bytes: usize) -> String {
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64)
        ^ u64::from(std::process::id());
    (0..bytes)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            format!("{:02x}", (seed >> 33) as u8)
        })
        .collect()
}

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What a finished command printed.
struct Done {
    code: i32,
    out: String,
    err: String,
}

struct Gate {
    root: PathBuf,
    work: PathBuf,
    container: String,
    children: Vec<Child>,
    failures: Vec<String>,
    report: serde_json::Map<String, Value>,
}

impl Gate {
    fn expect(&mut self, ok: bool, what: impl Into<String>) {
        if !ok {
            self.failures.push(what.into());
        }
    }

    fn env_for(&self, env: &[(String, String)]) -> Vec<(String, String)> {
        let mut all = base_env();
        all.extend(env.iter().cloned());
        all
    }

    fn run(
        &self,
        program: &str,
        args: &[&str],
        env: &[(String, String)],
        input: Option<&str>,
    ) -> Result<Done> {
        let mut child = Command::new(program)
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            .envs(self.env_for(env))
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("start {program}"))?;
        if let Some(input) = input {
            child.stdin.take().unwrap().write_all(input.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        Ok(Done {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    /// Starts a long-running process; returns its index in children.
    fn start(&mut self, program: &Path, env: &[(String, String)], log: &str) -> Result<usize> {
        let file = fs::File::create(self.work.join(log))?;
        let child = Command::new(program)
            .current_dir(&self.root)
            .env_clear()
            .envs(self.env_for(env))
            .stdout(file.try_clone()?)
            .stderr(file)
            .spawn()
            .with_context(|| format!("start {}", program.display()))?;
        self.children.push(child);
        Ok(self.children.len() - 1)
    }

    fn stop(&mut self, index: usize) {
        let _ = self.children[index].kill();
        let _ = self.children[index].wait();
    }

    /// Runs SQL on the gate database through psql in the container; returns the rows, | separated.
    fn sql(&self, database: &str, sql: &str) -> Result<String> {
        let done = self.run(
            "docker",
            &[
                "exec",
                "-i",
                &self.container,
                "psql",
                "-q",
                "-X",
                "-At",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "postgres",
                "-d",
                database,
            ],
            &[],
            Some(sql),
        )?;
        if done.code != 0 {
            bail!("psql: {}{}", done.err, done.out);
        }
        Ok(done.out)
    }

    /// EXPLAIN ANALYZE of translog::mine with its three bind parameters, prepared in one transaction.
    fn mine_plan(
        &self,
        mine_sql: &str,
        name: &str,
        size: u64,
        manifest: &str,
        commitment: &str,
    ) -> Result<Vec<String>> {
        let script = format!(
            "BEGIN;\nSET LOCAL plan_cache_mode = force_custom_plan;\nPREPARE {name} (bigint, text, text) AS {mine_sql};\nEXPLAIN (ANALYZE, BUFFERS) EXECUTE {name}({size}, '{manifest}', '{commitment}');\nDEALLOCATE {name};\nCOMMIT;\n"
        );
        Ok(self
            .sql("gate", &script)?
            .lines()
            .map(String::from)
            .collect())
    }

    fn wait_http(&self, url: &str, since: Instant, timeout_ms: u128) -> Result<f64> {
        while since.elapsed().as_millis() < timeout_ms {
            if request("GET", url, None, None).is_ok_and(|r| (200..300).contains(&r.status)) {
                return Ok(since.elapsed().as_secs_f64() * 1000.0);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        bail!("no answer from {url} within {timeout_ms} ms")
    }
}

/// The environment every child gets: the TypeScript gate runs docker with no `DOCKER_HOST` too.
fn base_env() -> Vec<(String, String)> {
    ["PATH", "HOME"]
        .map(|k| (k.to_string(), std::env::var(k).unwrap_or_default()))
        .to_vec()
}

impl Drop for Gate {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container])
            .env_clear()
            .envs(base_env())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// The SQL of translog::mine, read from the gateway source at run time, so the plan check runs
/// the query the gateway runs.
fn mine_sql(root: &Path) -> Result<String> {
    let source = fs::read_to_string(root.join("crates/open-pact-gateway/src/translog.rs"))?;
    let body = &source[source
        .find("pub async fn mine(")
        .context("translog::mine not found")?..];
    let call = body
        .find("query_as::<_, Row>(")
        .context("translog::mine SQL not found")?;
    let open = body[call..]
        .find('"')
        .context("translog::mine SQL not found")?
        + call
        + 1;
    let close = body[open..]
        .find("\",")
        .context("translog::mine SQL not found")?
        + open;
    // A Rust string line ends in a backslash: the newline and the next line's indent are skipped.
    Ok(body[open..close]
        .split("\\\n")
        .enumerate()
        .map(|(i, part)| if i == 0 { part } else { part.trim_start() })
        .collect())
}

#[derive(Default)]
struct Appends {
    count: u64,
    max_ms: f64,
    errors: u64,
    kinds: std::collections::BTreeMap<String, u64>,
    spans: Vec<(f64, f64)>,
}

/// Appends one entry every 20 ms until told to stop. Each append has the gateway's shape (lock,
/// count, insert) and cycles through the indexed kinds and a retention purge. Each append keeps its
/// span on the database clock.
fn appender(
    container: String,
    running: Arc<AtomicBool>,
    shared: Arc<Mutex<Appends>>,
) -> Result<()> {
    let mut child = Command::new("docker")
        .env_clear()
        .envs(base_env())
        .args([
            "exec",
            "-i",
            &container,
            "psql",
            "-q",
            "-X",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            "gate",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    // A reader thread lets a silent psql hit a timeout instead of blocking the writer for good.
    let (lines, answers) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(|l| l.ok()) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let mut i = 0usize;
    while running.load(Ordering::SeqCst) {
        let kind = WRITER_KINDS[i % WRITER_KINDS.len()];
        let data = if kind == "retention_purge" {
            "{}".to_string()
        } else {
            format!(
                "{{\"commitment\":\"{}\"}}",
                sha256_hex(&format!("writer-commitment-{i}"))
            )
        };
        let begin = Instant::now();
        write!(
            stdin,
            "BEGIN;\nSELECT 'S ' || {CLOCK_MS};\nSELECT pg_advisory_xact_lock(hashtext('open-pact log_entries')) AS locked \\gset\nINSERT INTO log_entries (idx, kind, data) SELECT count(*), '{kind}', '{data}'::jsonb FROM log_entries;\nSELECT 'E ' || {CLOCK_MS};\nCOMMIT;\nSELECT 'DONE';\n"
        )?;
        let (mut start, mut end, mut done) = (None, None, false);
        while let Ok(line) = answers.recv_timeout(Duration::from_secs(30)) {
            if line.trim() == "DONE" {
                done = true;
                break;
            }
            if let Some(ms) = line.trim().strip_prefix("S ") {
                start = ms.parse::<f64>().ok();
            } else if let Some(ms) = line.trim().strip_prefix("E ") {
                end = ms.parse::<f64>().ok();
            }
        }
        if !done {
            // psql exited (a failed statement stops it), closed its output or went silent: the
            // append is not confirmed. The caller counts the failure once, from the join.
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            bail!("psql ended an append before DONE");
        }
        let mut shared = shared.lock().unwrap();
        match (start, end) {
            (Some(start), Some(end)) => {
                shared.count += 1;
                *shared.kinds.entry(kind.to_string()).or_default() += 1;
                shared.spans.push((start, end));
                shared.max_ms = shared.max_ms.max(begin.elapsed().as_secs_f64() * 1000.0);
            }
            _ => shared.errors += 1,
        }
        drop(shared);
        i += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    Ok(())
}

fn rounded(ms: f64) -> i64 {
    ms.round() as i64
}

fn steps(gate: &mut Gate, previous: &Path, new: &Path) -> Result<()> {
    let db_password = random_hex(16);
    let pg_port = free_port()?;
    let gateway_port = free_port()?;
    let witness_port = free_port()?;
    let gateway_url = format!("http://127.0.0.1:{gateway_port}");
    let db_url = format!("postgres://postgres:{db_password}@127.0.0.1:{pg_port}/gate");
    let gateway_env: Vec<(String, String)> = [
        ("DATABASE_URL", db_url.clone()),
        ("LISTEN_ADDR", format!("127.0.0.1:{gateway_port}")),
        ("DEV_INSECURE_KEK", "1".into()),
        ("LOG_ORIGIN", "pact.example.com/log".into()),
        ("PUBLIC_URL", gateway_url.clone()),
        ("AUTO_APPROVE", "false".into()),
        ("WITNESS_URLS", format!("http://127.0.0.1:{witness_port}")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let home = gate.work.join("device-home").to_string_lossy().into_owned();
    let healthz = format!("{gateway_url}/healthz");
    let mine = mine_sql(&gate.root)?;
    let commitment = sha256_hex("fixture-commitment-42");
    let mut plans = 0;
    let mut plan = |gate: &Gate| -> Result<Vec<String>> {
        plans += 1;
        gate.mine_plan(
            &mine,
            &format!("mine_plan_{}", plans - 1),
            FIXTURE_ROWS,
            "fixture-manifest",
            &commitment,
        )
    };

    // 1. A throwaway PostgreSQL 17.
    let up = gate.run(
        "docker",
        &[
            "run",
            "-d",
            "--name",
            &gate.container.clone(),
            "-e",
            &format!("POSTGRES_PASSWORD={db_password}"),
            "-p",
            &format!("127.0.0.1:{pg_port}:5432"),
            "postgres:17-alpine",
        ],
        &[],
        None,
    )?;
    if up.code != 0 {
        bail!("docker run: {}", up.err);
    }
    for attempt in 0.. {
        if gate.sql("postgres", "SELECT 1").is_ok() {
            break;
        }
        if attempt > 120 {
            bail!("the database never answered");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    gate.sql("postgres", "CREATE DATABASE gate")?;

    // 2. The previous gateway migrates the empty database to 0012.
    let mut t = Instant::now();
    let prev0 = gate.start(
        &previous.join("open-pact-gateway"),
        &gateway_env,
        "previous-migrate.log",
    )?;
    gate.wait_http(&healthz, t, 60_000)?;
    gate.stop(prev0);
    let applied = gate.sql(
        "gate",
        "SELECT count(*)::int, max(version)::int FROM _sqlx_migrations WHERE success",
    )?;
    let (n, v) = applied.trim().split_once('|').context("no migration row")?;
    gate.report.insert(
        "previousSchema".into(),
        json!({"n": n.parse::<i64>()?, "v": v.parse::<i64>()?}),
    );
    gate.expect(
        n == "12" && v == "12",
        "previous gateway did not leave migrations 1 to 12 applied",
    );

    // 3. Fixture: the kind mix of the load test at 8,000 devices (16,001 rows: two device entries per
    //    device, one manifest entry), scaled to 200,000 rows. Commitments have the gateway's form, a
    //    SHA-256 hex digest. Every 500th row is device_revoked and every 1000th is manifest_accepted,
    //    so each indexed kind is present. The last row is one retention purge.
    // The previous gateway already wrote its startup entry (the manifest), so the fixture fills the rest.
    let existing: u64 = gate
        .sql("gate", "SELECT count(*)::int FROM log_entries")?
        .trim()
        .parse()?;
    gate.expect(existing >= 1, "the previous gateway wrote no startup entry");
    gate.sql("gate", &format!("INSERT INTO log_entries (idx, kind, data)
    SELECT g,
           CASE WHEN g % 1000 = 0 THEN 'manifest_accepted'
                WHEN g % 500 = 1 THEN 'device_revoked'
                WHEN g % 2 = 1 THEN 'device_enrolled'
                ELSE 'device_approved' END,
           jsonb_build_object('commitment', encode(sha256(convert_to('fixture-commitment-' || ((g - 1) / 2), 'UTF8')), 'hex'))
    FROM generate_series({existing}, {}) AS g
    UNION ALL
    SELECT {}, 'retention_purge', '{{}}'::jsonb", FIXTURE_ROWS - 2, FIXTURE_ROWS - 1))?;
    gate.sql("gate", "ANALYZE log_entries")?;
    let rows: u64 = gate
        .sql("gate", "SELECT count(*)::int FROM log_entries")?
        .trim()
        .parse()?;
    gate.report.insert("fixtureRows".into(), json!(rows));
    gate.expect(rows == FIXTURE_ROWS, "fixture row count");
    let kinds = gate.sql(
        "gate",
        "SELECT kind, count(*)::int FROM log_entries GROUP BY kind ORDER BY kind",
    )?;
    let fixture_kinds: serde_json::Map<String, Value> = kinds
        .lines()
        .filter_map(|l| l.split_once('|'))
        .map(|(k, n)| (k.to_string(), json!(n.parse::<i64>().unwrap_or(0))))
        .collect();
    gate.expect(
        WRITER_KINDS.iter().all(|k| fixture_kinds.contains_key(*k)),
        "the fixture lacks an indexed kind or the purge",
    );
    gate.report
        .insert("fixtureKinds".into(), Value::Object(fixture_kinds));

    let before = plan(gate)?;
    gate.expect(
        before.iter().any(|l| l.contains("Seq Scan on log_entries")),
        "previous schema should scan log_entries",
    );
    gate.report.insert("explainBefore".into(), json!(before));

    // 4. The upgrade. A writer appends one entry every 20 ms from before the new gateway starts until it answers.
    let appends = Arc::new(Mutex::new(Appends::default()));
    let running = Arc::new(AtomicBool::new(true));
    let writer = {
        let (container, running, appends) =
            (gate.container.clone(), running.clone(), appends.clone());
        std::thread::spawn(move || appender(container, running, appends))
    };
    let until = Instant::now() + Duration::from_secs(10);
    while appends.lock().unwrap().count < 1 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    gate.expect(
        appends.lock().unwrap().count >= 1,
        "the writer committed no append before the new gateway started",
    );
    t = Instant::now();
    let next = gate.start(
        &new.join("open-pact-gateway"),
        &gateway_env,
        "new-start.log",
    )?;
    let started = gate.wait_http(&healthz, t, 60_000);
    running.store(false, Ordering::SeqCst);
    if !matches!(writer.join(), Ok(Ok(()))) {
        appends.lock().unwrap().errors += 1;
    }
    let startup_ms = started?;
    let a = appends.lock().unwrap();
    gate.report
        .insert("startupMs".into(), json!(rounded(startup_ms)));
    gate.report.insert(
        "appends".into(),
        json!({"count": a.count, "maxMs": rounded(a.max_ms), "errors": a.errors, "kinds": a.kinds}),
    );
    gate.expect(
        startup_ms <= STARTUP_BUDGET_MS,
        format!(
            "startup {} ms over {} ms",
            rounded(startup_ms),
            STARTUP_BUDGET_MS
        ),
    );
    gate.expect(
        a.max_ms <= STALL_BUDGET_MS,
        format!(
            "append stall {} ms over {} ms",
            rounded(a.max_ms),
            STALL_BUDGET_MS
        ),
    );
    gate.expect(a.errors == 0, "appends failed during the upgrade");
    gate.expect(a.count > 0, "the writer recorded no append");
    gate.expect(
        a.kinds.keys().any(|k| INDEXED_KINDS.contains(&k.as_str())),
        "the timed writer inserted no indexed kind",
    );
    let spans = a.spans.clone();
    drop(a);

    let m13 = gate.sql("gate", "SELECT success, (extract(epoch from installed_on) * 1000)::float8, (execution_time::float8 / 1000000)::float8 FROM _sqlx_migrations WHERE version = 13")?;
    let fields: Vec<&str> = m13.trim().split('|').collect();
    gate.expect(
        fields.len() == 3 && fields[0] == "t",
        "migration 13 not applied",
    );
    // installed_on is now() of the migration transaction, so the transaction runs for exec_ms from it.
    let window_start: f64 = fields.get(1).and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let exec_ms: f64 = fields.get(2).and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let window_end = window_start + exec_ms;
    let overlapping = spans
        .iter()
        .filter(|(s, e)| *s < window_end && *e > window_start)
        .count();
    gate.report.insert(
        "migration13".into(),
        json!({"transactionMs": rounded(exec_ms), "overlappingAppends": overlapping}),
    );
    gate.expect(
        exec_ms < STALL_BUDGET_MS,
        format!(
            "migration 13 transaction {} ms, not under {} ms",
            rounded(exec_ms),
            STALL_BUDGET_MS
        ),
    );
    gate.expect(
        overlapping > 0,
        "no timed append overlaps the migration window",
    );

    let indexes: Vec<String> = gate
        .sql(
            "gate",
            "SELECT indexname FROM pg_indexes WHERE tablename = 'log_entries' ORDER BY indexname",
        )?
        .lines()
        .map(String::from)
        .collect();
    gate.expect(
        indexes.iter().any(|i| i == "log_entries_commitment")
            && indexes.iter().any(|i| i == "log_entries_manifest"),
        "both indexes must exist after the upgrade",
    );
    gate.report.insert("indexes".into(), json!(indexes));
    gate.sql("gate", "ANALYZE log_entries")?;
    let after = plan(gate)?;
    gate.expect(
        after.iter().any(|l| l.contains("log_entries_commitment"))
            && after.iter().any(|l| l.contains("log_entries_manifest")),
        "mine must use both partial indexes",
    );
    gate.expect(
        !after.iter().any(|l| l.contains("Seq Scan on log_entries")),
        "mine must not scan log_entries",
    );
    gate.report.insert("explainAfter".into(), json!(after));

    // 5. The mine check through the real client: enrol, approve, then check (the client mines its entries).
    let witness_env: Vec<(String, String)> = [
        ("WITNESS_NAME", "witness.example.org/demo".to_string()),
        (
            "WITNESS_KEY_FILE",
            gate.root
                .join("deploy/compose/demo-witness.key")
                .to_string_lossy()
                .into_owned(),
        ),
        ("WITNESS_LOG_KEY_URL", format!("{gateway_url}/v1/log/key")),
        (
            "WITNESS_STATE",
            gate.work
                .join("witness-state.json")
                .to_string_lossy()
                .into_owned(),
        ),
        ("LISTEN_ADDR", format!("127.0.0.1:{witness_port}")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    gate.start(&new.join("open-pact-witness"), &witness_env, "witness.log")?;
    gate.wait_http(
        &format!("http://127.0.0.1:{witness_port}/healthz"),
        Instant::now(),
        60_000,
    )?;
    let gw = new.join("open-pact-gateway").to_string_lossy().into_owned();
    let client = new.join("open-pact-client").to_string_lossy().into_owned();
    let invite = gate.run(
        &gw,
        &[
            "invite",
            "--url",
            &gateway_url,
            "--ttl",
            "1h",
            "--note",
            "gate",
        ],
        &gateway_env,
        None,
    )?;
    gate.expect(
        invite.code == 0 && invite.out.trim().starts_with("opi1:"),
        "invite",
    );
    let join = gate.run(
        &client,
        &[
            "--home",
            &home,
            "join",
            invite.out.trim(),
            "--yes",
            "--software-key",
            "--no-wait",
        ],
        &[],
        None,
    )?;
    let code = join
        .out
        .split("Device code for IT: ")
        .nth(1)
        .map(|r| r.chars().take(12).collect::<String>())
        .filter(|c| c.len() == 12 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    gate.expect(
        join.code == 0 && code.is_some(),
        format!(
            "join: {}",
            if join.err.is_empty() {
                tail(&join.out, 300)
            } else {
                join.err.clone()
            }
        ),
    );
    let approve = gate.run(
        &gw,
        &["devices", "approve", code.as_deref().unwrap_or("none")],
        &gateway_env,
        None,
    )?;
    gate.expect(
        approve.code == 0 && approve.out.contains("approved pseudonym:"),
        "approve",
    );
    let check1 = gate.run(&client, &["--home", &home, "check"], &[], None)?;
    let proofs1 = check1.out.contains("Inclusion proofs verified");
    gate.report.insert(
        "mineCheckNew".into(),
        json!({"exit": check1.code, "inclusionProofs": proofs1}),
    );
    gate.expect(
        proofs1,
        format!(
            "mine check on the new gateway: {}{}",
            tail(&check1.out, 400),
            tail(&check1.err, 200)
        ),
    );

    // 6. The earlier gateway refuses the upgraded database.
    gate.stop(next);
    let refused = gate.start(
        &previous.join("open-pact-gateway"),
        &gateway_env,
        "previous-refused.log",
    )?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let exited = loop {
        if let Some(status) = gate.children[refused].try_wait()? {
            break Some(status.code().unwrap_or(-1));
        }
        if Instant::now() > deadline {
            gate.stop(refused);
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let refused_text = fs::read_to_string(gate.work.join("previous-refused.log"))?;
    let tail_lines: Vec<&str> = refused_text.trim().lines().collect();
    let refused_log = tail_lines[tail_lines.len().saturating_sub(2)..].join(" | ");
    gate.report.insert(
        "previousRefusesUpgraded".into(),
        json!({"exit": exited.map_or(json!("running"), |c| json!(c)), "lastLines": refused_log}),
    );
    gate.expect(exited.is_some_and(|c| c != 0) && refused_text.contains("migration 13 was previously applied but is missing"), format!("the earlier gateway must refuse the upgraded database with the migration 13 error: {refused_log}"));

    // 7. The rollback block from docs/gateway.md, run with every gateway stopped.
    let doc = fs::read_to_string(gate.root.join("docs/gateway.md"))?;
    let section = doc.find("### Migration 0013 and its rollback");
    let open = section.and_then(|s| doc[s..].find("```sql").map(|o| o + s));
    let close = open.and_then(|o| doc[o + 7..].find("```").map(|c| c + o + 7));
    let found = matches!((section, open, close), (Some(s), Some(o), Some(c)) if o > s && c > o);
    gate.expect(found, "rollback block not found in docs/gateway.md");
    let rollback_sql = if let (Some(o), Some(c)) = (open, close) {
        format!("{}\n", doc[o + 7..c].trim())
    } else {
        String::new()
    };
    let rb = gate.run(
        "docker",
        &[
            "exec",
            "-i",
            &gate.container.clone(),
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            "gate",
        ],
        &[],
        Some(&rollback_sql),
    )?;
    gate.report.insert("rollbackExit".into(), json!(rb.code));
    gate.expect(rb.code == 0, format!("rollback: {}{}", rb.err, rb.out));
    let gone = gate.sql("gate", "SELECT indexname FROM pg_indexes WHERE tablename = 'log_entries' AND indexname IN ('log_entries_commitment', 'log_entries_manifest')")?.lines().count();
    let version13 = gate.sql(
        "gate",
        "SELECT count(*)::int FROM _sqlx_migrations WHERE version = 13",
    )?;
    gate.expect(
        gone == 0 && version13.trim() == "0",
        "rollback left an index or migration 13 behind",
    );

    // 8. The earlier gateway starts on the rolled-back database and its mine check passes.
    t = Instant::now();
    let previous_gateway = gate.start(
        &previous.join("open-pact-gateway"),
        &gateway_env,
        "previous-after-rollback.log",
    )?;
    let previous_ms = gate.wait_http(&healthz, t, 60_000)?;
    gate.report
        .insert("previousStartupMs".into(), json!(rounded(previous_ms)));
    let check2 = gate.run(
        &previous.join("open-pact-client").to_string_lossy(),
        &["--home", &home, "check"],
        &[],
        None,
    )?;
    let proofs2 = check2.out.contains("Inclusion proofs verified");
    gate.report.insert(
        "mineCheckPrevious".into(),
        json!({"exit": check2.code, "inclusionProofs": proofs2}),
    );
    gate.expect(
        proofs2,
        format!(
            "mine check on the previous gateway: {}{}",
            tail(&check2.out, 400),
            tail(&check2.err, 200)
        ),
    );
    let scans = plan(gate)?
        .iter()
        .any(|l| l.contains("Seq Scan on log_entries"));
    gate.report.insert("previousPlanScans".into(), json!(scans));
    gate.stop(previous_gateway);
    Ok(())
}

fn tail(text: &str, n: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    chars[chars.len().saturating_sub(n)..].iter().collect()
}

pub fn run(args: Args) -> Result<()> {
    let root = repo::root()?;
    let Some(work) = std::env::var_os("GATE_DIR").filter(|w| !w.is_empty()) else {
        eprintln!(
            "usage: GATE_DIR=<scratch dir> cargo xtask log-lookup-gate <previous-bin-dir> <new-bin-dir>"
        );
        std::process::exit(2);
    };
    let work = std::env::current_dir()?.join(work);
    fs::create_dir_all(&work)?;
    let absolute = |dir: &Path| root.join(dir);
    let (previous, new) = (
        absolute(&args.previous_bin_dir),
        absolute(&args.new_bin_dir),
    );
    let mut gate = Gate {
        root,
        work,
        container: format!("op-s5-gate-{}", random_hex(4)),
        children: Vec::new(),
        failures: Vec::new(),
        report: serde_json::Map::new(),
    };
    if let Err(error) = steps(&mut gate, &previous, &new) {
        gate.failures.push(format!("aborted: {error}"));
    }
    let passed = gate.failures.is_empty();
    let mut report = std::mem::take(&mut gate.report);
    report.insert("passed".into(), json!(passed));
    report.insert("failures".into(), json!(gate.failures));
    drop(gate);
    println!("{}", serde_json::to_string_pretty(&Value::Object(report))?);
    if !passed {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mine_sql_is_read_from_the_gateway_source() {
        let sql = mine_sql(&repo::root().unwrap()).unwrap();
        assert!(sql.to_lowercase().contains("select"), "{sql}");
        assert!(!sql.contains("\\\n"), "{sql}");
    }

    #[test]
    fn a_failed_append_is_counted_by_its_caller_only() {
        // No such container: docker exec fails, so the appender returns an error at once.
        let shared = Arc::new(Mutex::new(Appends::default()));
        let running = Arc::new(AtomicBool::new(true));
        assert!(
            appender(
                "open-pact-no-such-container".into(),
                running,
                shared.clone()
            )
            .is_err()
        );
        assert_eq!(shared.lock().unwrap().errors, 0);
    }

    #[test]
    fn sha256_hex_matches_a_known_digest() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
