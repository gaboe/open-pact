#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
use std::fs;
use std::path::Path;
use std::time::Duration;

use open_pact_core::ControlValue;
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;

use super::cause::Cause;
use super::common::{bounded_age, parse_groups};
use super::exec::run_status;
use super::{Reading, failing_for, unknown_reading};

const XPROTECT: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";
const REMEDIATOR: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect";
const HISTORY: &str = "/Library/Receipts/InstallHistory.plist";
const SCAN_SERVICE: &str = "com.apple.XProtect.daemon.scan";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";
/// `system_profiler` asks findmydeviced for the Activation Lock state. It usually ends in a quarter
/// of a second, but on a busy Mac one run took over 3 s, the shared limit of `exec::TIMEOUT`.
const SYSTEM_PROFILER_TIMEOUT: Duration = Duration::from_secs(10);

fn command(program: &str, args: &[&str]) -> Option<String> {
    run_status(program, args)
        .filter(|r| r.success)
        .map(|r| r.text)
}

#[derive(Deserialize)]
struct SystemProfilerHardware {
    #[serde(rename = "SPHardwareDataType")]
    hardware: Vec<SystemProfilerHardwareItem>,
}

#[derive(Deserialize)]
struct SystemProfilerHardwareItem {
    activation_lock_status: Option<String>,
}

pub fn remote_wipe() -> Reading {
    remote_wipe_from(
        super::exec::run_status_with_timeout(
            SYSTEM_PROFILER,
            &["-json", "SPHardwareDataType"],
            SYSTEM_PROFILER_TIMEOUT,
        )
        .filter(|r| r.success)
        .map(|r| r.text)
        .as_deref(),
    )
}

fn remote_wipe_from(text: Option<&str>) -> Reading {
    failing_for(
        text.map_or_else(|| ControlValue::from("unknown"), parse_activation_lock),
        "off",
        Cause::ActivationLockOff,
    )
}

fn parse_activation_lock(text: &str) -> ControlValue {
    let Ok(output) = serde_json::from_str::<SystemProfilerHardware>(text) else {
        return "unknown".into();
    };
    match output
        .hardware
        .first()
        .and_then(|item| item.activation_lock_status.as_deref())
    {
        Some("activation_lock_enabled") => "on".into(),
        Some("activation_lock_disabled") => "off".into(),
        _ => "unknown".into(),
    }
}

pub fn os_auto_updates() -> Reading {
    let values = [
        "AutomaticCheckEnabled",
        "ConfigDataInstall",
        "CriticalUpdateInstall",
    ]
    .map(update_setting);
    update_reading(values[0], values[1], values[2])
}

/// The reading of `os_auto_updates`. Each switch that is off is a cause: `ConfigDataInstall` and
/// `CriticalUpdateInstall` are both the one switch "Install system data files and security updates".
fn update_reading(check: UpdateSetting, data: UpdateSetting, critical: UpdateSetting) -> Reading {
    let value = parse_update_flags(check, data, critical);
    let mut causes = Vec::new();
    if value == *"off" {
        if check == UpdateSetting::Off {
            causes.push(Cause::MacUpdateCheckOff);
        }
        if data == UpdateSetting::Off || critical == UpdateSetting::Off {
            causes.push(Cause::MacUpdateSystemFilesOff);
        }
    }
    Reading { value, causes }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpdateSetting {
    On,
    Off,
    Unknown,
}

fn update_setting(key: &str) -> UpdateSetting {
    let Some(result) = run_status(
        "/usr/bin/defaults",
        &["read", "/Library/Preferences/com.apple.SoftwareUpdate", key],
    ) else {
        return UpdateSetting::Unknown;
    };
    classify_update_result(result.success, &result.text)
}

fn classify_update_result(success: bool, text: &str) -> UpdateSetting {
    if success {
        return parse_update_value(text);
    }
    if text.contains("Could not find key") {
        UpdateSetting::On
    } else {
        UpdateSetting::Unknown
    }
}

fn parse_update_value(value: &str) -> UpdateSetting {
    match value.trim() {
        "0" => UpdateSetting::Off,
        "1" => UpdateSetting::On,
        _ => UpdateSetting::Unknown,
    }
}

fn parse_update_flags(
    check: UpdateSetting,
    data: UpdateSetting,
    critical: UpdateSetting,
) -> ControlValue {
    match (check, data, critical) {
        (UpdateSetting::Off, _, _) | (_, UpdateSetting::Off, _) | (_, _, UpdateSetting::Off) => {
            "off".into()
        }
        (UpdateSetting::On, UpdateSetting::On, UpdateSetting::On) => "on".into(),
        _ => "unknown".into(),
    }
}
pub fn antimalware_realtime() -> Reading {
    let (active, cause) = xprotect();
    Reading {
        value: parse_realtime(active),
        causes: cause.into_iter().collect(),
    }
}
fn parse_realtime(active: &str) -> ControlValue {
    match active {
        "yes" => "on",
        "no" => "off",
        _ => "unknown",
    }
    .into()
}
pub fn work_account() -> Reading {
    work_account_reading(work_account_value())
}

/// The reading of `work_account`: an administrator account is the cause.
fn work_account_reading(value: ControlValue) -> Reading {
    failing_for(value, "admin", Cause::AdminAccount)
}

fn work_account_value() -> ControlValue {
    let Some(group) = command(
        "/usr/bin/dscl",
        &[".", "-read", "/Groups/admin", "PrimaryGroupID"],
    ) else {
        return "unknown".into();
    };
    let Some(gid) = group
        .trim()
        .strip_prefix("PrimaryGroupID:")
        .and_then(|s| s.trim().parse::<u32>().ok())
    else {
        return "unknown".into();
    };
    command("/usr/bin/id", &["-G"]).map_or_else(|| "unknown".into(), |s| parse_groups(&s, &[gid]))
}

pub fn uptime_days() -> Reading {
    command("/usr/sbin/sysctl", &["-n", "kern.boottime"]).map_or_else(unknown_reading, |s| {
        boot_time_reading(&s, OffsetDateTime::now_utc().unix_timestamp())
    })
}

/// `uptime_days` for the output of `sysctl -n kern.boottime`. The cause is the day of the last boot.
fn boot_time_reading(text: &str, now: i64) -> Reading {
    let boot = text
        .trim()
        .strip_prefix("{ sec = ")
        .and_then(|s| s.split_once(','))
        .and_then(|(s, _)| s.trim().parse::<i64>().ok())
        .filter(|boot| *boot > 0 && *boot <= now);
    match boot {
        Some(boot) => Reading {
            value: bounded_age((now - boot) / 86400, i32::MAX),
            causes: OffsetDateTime::from_unix_timestamp(boot)
                .map(|time| Cause::BootedAt {
                    date: time.date().to_string(),
                })
                .into_iter()
                .collect(),
        },
        None => unknown_reading(),
    }
}

pub fn password_min_length() -> ControlValue {
    command("/usr/bin/pwpolicy", &["getaccountpolicies"])
        .map_or_else(|| "unknown".into(), |text| parse_pwpolicy_min_length(&text))
}

/// Reads the global account policy plist. Each `policyAttributePassword matches '.{N,}'` rule in
/// `policyCategoryPasswordContent[].policyContent` requires N characters, and every rule must hold,
/// so the largest N is the enforced minimum. A length rule in a shape this parser does not know makes
/// the result `unknown`. The plist is read by its structure (see `password_policy::shown_min`), so
/// the same words under another key are no rule.
pub(super) fn parse_pwpolicy_min_length(text: &str) -> ControlValue {
    super::password_policy::text_min_length(text)
}

pub fn preboot_auth() -> Reading {
    preboot_from(command("/usr/bin/fdesetup", &["status"]).as_deref())
}

fn preboot_from(out: Option<&str>) -> Reading {
    failing_for(
        out.map_or("unknown", parse_preboot),
        "none",
        Cause::FileVaultOff,
    )
}

fn parse_preboot(text: &str) -> &'static str {
    match text.trim() {
        "FileVault is On." => "user_secret",
        "FileVault is Off." => "none",
        _ => "unknown",
    }
}

pub fn antimalware_active() -> Reading {
    let (value, cause) = xprotect();
    Reading {
        value: value.into(),
        causes: cause.into_iter().collect(),
    }
}

/// The XProtect state, and the cause when XProtect is off.
fn xprotect() -> (&'static str, Option<Cause>) {
    xprotect_at(Path::new(XPROTECT), Path::new(REMEDIATOR))
}

/// `xprotect` for the XProtect bundle and the remediator at these paths.
fn xprotect_at(bundle_path: &Path, remediator_path: &Path) -> (&'static str, Option<Cause>) {
    let bundle = fs::metadata(bundle_path);
    let remediator = fs::metadata(remediator_path);
    if [&bundle, &remediator].iter().any(|m| {
        m.as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    }) {
        return ("no", Some(Cause::XProtectMissing));
    }
    if bundle.is_err() || remediator.is_err() {
        return ("unknown", None);
    }
    let disabled = command("/bin/launchctl", &["print-disabled", "system"]);
    let service = command(
        "/bin/launchctl",
        &["print", "system/com.apple.XProtect.daemon.scan"],
    );
    xprotect_from(disabled.as_deref(), service.as_deref())
}

/// The XProtect state for the output of `launchctl print-disabled` and of the scan service. The
/// cause is the service that is off, or else the scan service that is not registered or failed.
fn xprotect_from(disabled: Option<&str>, service: Option<&str>) -> (&'static str, Option<Cause>) {
    let Some(disabled) = disabled else {
        return ("unknown", None);
    };
    let cause = match xprotect_disabled(disabled) {
        Some(true) => Some(Cause::XProtectDisabled),
        Some(false) if !scan_service_running(service) => Some(Cause::XProtectUnhealthy),
        _ => None,
    };
    (parse_xprotect(disabled, service), cause)
}

/// Whether an XProtect service is off in the output of `launchctl print-disabled`. `None` when the
/// list is not in the expected shape, or an XProtect service has a value that this parser does not know.
fn xprotect_disabled(disabled: &str) -> Option<bool> {
    if !disabled.contains("disabled services = {") || !disabled.trim_end().ends_with('}') {
        return None;
    }
    for line in disabled.lines().map(str::trim) {
        if let Some((name, value)) = line.split_once(" => ")
            && name
                .trim_matches('"')
                .to_ascii_lowercase()
                .starts_with("com.apple.xprotect")
        {
            match value {
                "true" | "disabled" => return Some(true),
                "false" | "enabled" => (),
                _ => return None,
            }
        }
    }
    Some(false)
}

fn parse_xprotect(disabled: &str, service: Option<&str>) -> &'static str {
    match xprotect_disabled(disabled) {
        Some(true) => "no",
        Some(false) if scan_service_running(service) => "yes",
        _ => "unknown",
    }
}

/// Whether the scan service is registered and its last run did not fail.
fn scan_service_running(service: Option<&str>) -> bool {
    match service {
        // An on-demand daemon can be idle between scans. It must still be registered.
        Some(text) => {
            text.contains(SCAN_SERVICE)
                && text.contains("program = ")
                && !text.lines().map(str::trim).any(|line| {
                    // A daemon that is running has not exited yet, so it has no exit code to fail.
                    line.strip_prefix("last exit code = ").is_some_and(|code| {
                        code != "(never exited)" && code.parse::<i32>() != Ok(0)
                    }) || line == "state = spawn scheduled"
                })
        }
        None => false,
    }
}

pub fn antimalware_signature_age_days() -> Reading {
    let Some(version) = command(
        "/usr/bin/plutil",
        &[
            "-extract",
            "CFBundleShortVersionString",
            "raw",
            "-o",
            "-",
            XPROTECT,
        ],
    ) else {
        return unknown_reading();
    };
    let Some(history) = command("/usr/bin/plutil", &["-p", HISTORY]) else {
        return unknown_reading();
    };
    parse_signature_reading(&history, version.trim(), OffsetDateTime::now_utc())
}

const SOFTWAREUPDATE: &str = "/usr/sbin/softwareupdate";
const SOFTWAREUPDATE_TIMEOUT: Duration = Duration::from_secs(120);
const NO_NEW_SOFTWARE: &str = "No new software available.";

/// Version 2 is 0 only when `softwareupdate --list --include-config-data` clearly says that no
/// XProtect update is pending. With an XProtect update pending it is the version 1 value, the age of
/// the install. An unclear or failed query, or output still open after the short grace, gives the
/// version 1 value too. It is unknown when version 1 is unknown. The scheduled job reuses a clear
/// answer for up to 6 hours (see `update_answer`); a run that a person starts always asks Apple.
pub(super) fn antimalware_signature_age_days_v2(input: &super::CheckInput<'_>) -> Reading {
    let installed = antimalware_signature_age_days();
    antimalware_signature_age_days_v2_with(
        installed,
        input.home,
        input.run,
        time::OffsetDateTime::now_utc().unix_timestamp(),
        || {
            super::exec::run_status_strict(
                SOFTWAREUPDATE,
                &["--list", "--include-config-data"],
                SOFTWAREUPDATE_TIMEOUT,
            )
            .map(|ran| (ran.stdout, ran.stderr))
        },
    )
}

/// Uses the job's recent answer or asks once, then keeps a clear answer for that XProtect version.
fn antimalware_signature_age_days_v2_with(
    installed: Reading,
    home: Option<&crate::home::Home>,
    run: super::Run<'_>,
    now: i64,
    query: impl FnOnce() -> Option<(String, String)>,
) -> Reading {
    if !matches!(installed.value, ControlValue::Integer(_)) {
        return installed;
    }
    let version = installed.causes.iter().find_map(|cause| match cause {
        Cause::XProtectFrom { version, .. } => Some(version.clone()),
        _ => None,
    });
    let cached = matches!(run, super::Run::Background { .. })
        .then(|| {
            home.zip(version.as_deref())
                .and_then(|(home, version)| crate::update_answer::recent(home, version, now))
        })
        .flatten();
    if let Some(answer) = cached {
        return reading_for_answer(installed, &answer);
    }
    let asked_at = now;
    let listing = query();
    let streams = listing
        .as_ref()
        .map(|(stdout, stderr)| (stdout.as_str(), stderr.as_str()));
    let answer = streams.and_then(clear_update_answer);
    let reading = match answer.as_ref() {
        Some(answer) => reading_for_answer(installed, answer),
        None => installed,
    };
    if let (Some(home), Some(version), Some(answer)) = (home, version.as_deref(), answer)
        && let Err(error) = crate::update_answer::store(home, answer, version, asked_at)
    {
        eprintln!(
            "warning: could not keep the XProtect update answer for the scheduled job: {error:#}"
        );
    }
    reading
}

/// The reading for a clear answer. A pending XProtect update is the reason that the value is the
/// install age, so it is the cause.
fn reading_for_answer(installed: Reading, answer: &crate::update_answer::Answer) -> Reading {
    match answer {
        crate::update_answer::Answer::NonePending => Reading {
            value: ControlValue::Integer(0),
            causes: installed.causes,
        },
        crate::update_answer::Answer::Pending { label } => Reading {
            value: installed.value,
            causes: installed
                .causes
                .into_iter()
                .chain(std::iter::once(Cause::XProtectPending {
                    label: label.clone(),
                }))
                .collect(),
        },
    }
}

/// The answer Apple gave, or `None` when it is unclear. `streams` is stdout and stderr of a
/// `softwareupdate` run that exited with status 0 in time and was read whole. An XProtect label on
/// stdout is always a pending update. Without one, both streams must hold only the lines that the
/// tool prints; any other line is an unclear answer.
fn clear_update_answer(streams: (&str, &str)) -> Option<crate::update_answer::Answer> {
    let (stdout, stderr) = streams;
    // Keep an XProtect label even when another line makes the listing unclear.
    if let Some(label) = pending_xprotect(stdout) {
        return Some(crate::update_answer::Answer::Pending { label });
    }
    let mut labels = Vec::new();
    for line in stdout.lines().map(str::trim_end) {
        let known = line.is_empty()
            || matches!(
                line,
                "Software Update Tool" | "Finding available software" | FOUND_UPDATES
            )
            || (line.starts_with(['\t', ' '])
                && line.trim_start_matches(['\t', ' ']).starts_with("Title:"));
        if known {
            continue;
        }
        match line.strip_prefix("* Label: ") {
            Some(name) if !name.is_empty() => labels.push(name),
            _ => return None,
        }
    }
    let mut no_new = false;
    for line in stderr.lines().map(str::trim) {
        match line {
            NO_NEW_SOFTWARE => no_new = true,
            "" | FOUND_UPDATES => {}
            _ => return None,
        }
    }
    if no_new && labels.is_empty() || !no_new && !labels.is_empty() {
        Some(crate::update_answer::Answer::NonePending)
    } else {
        None
    }
}

/// The first XProtect update label, if stdout names one.
fn pending_xprotect(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .filter_map(|line| line.trim_end().strip_prefix("* Label: "))
        .find(|label| label.to_ascii_lowercase().starts_with("xprotect"))
        .map(str::to_owned)
}

const FOUND_UPDATES: &str = "Software Update found the following new or updated software:";

/// The install age of the installed XProtect data, with its version and install day as the cause.
fn parse_signature_reading(history: &str, installed_version: &str, now: OffsetDateTime) -> Reading {
    if !history.trim_start().starts_with('[') || !history.trim_end().ends_with(']') {
        return unknown_reading();
    }
    let mut date = None;
    let mut name = "";
    let mut version = "";
    let mut last = None;
    for line in history.lines().map(str::trim) {
        if line.ends_with("=> {") {
            date = None;
            name = "";
            version = "";
        } else if let Some(value) = line.strip_prefix("\"date\" => ") {
            date = open_pact_core::timestamp::parse_iso_with_offset(value);
        } else if let Some(value) = line.strip_prefix("\"displayName\" => ") {
            name = value.trim_matches('"');
        } else if let Some(value) = line.strip_prefix("\"displayVersion\" => ") {
            version = value.trim_matches('"');
        } else if line == "}" && name == "XProtectPlistConfigData" && version == installed_version {
            last = last.max(date);
        }
    }
    match last {
        Some(date) if date <= now => Reading {
            value: bounded_age((now - date).whole_days(), 3650),
            causes: vec![Cause::XProtectFrom {
                version: installed_version.to_owned(),
                date: date.date().to_string(),
            }],
        },
        _ => unknown_reading(),
    }
}

/// The unified log keeps XProtect Remediator events for a few days, fewer on a busy Mac. Each
/// Remediator plugin writes one event per run. The predicate selects only those events.
const XPROTECT_LOG_PREDICATE: &str =
    r#"subsystem == "com.apple.XProtectFramework.PluginAPI" AND category == "XPEvent.structured""#;
const REMEDIATOR_PREFIX: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediator";
const LOG: &str = "/usr/bin/log";
const LOG_TIMEOUT: Duration = Duration::from_secs(10);
/// `log show` reads a `--end` time without an offset in the time zone of its own process, so the
/// command runs in UTC and the time does not depend on the Mac.
const LOG_ENV: [(&str, &str); 1] = [("TZ", "UTC")];

struct RemediatorEvent {
    time: OffsetDateTime,
    status: String,
}

/// The most stdout that one `log show` read of the Remediator events may produce. A seven day read
/// is about 40 KB, so a larger stream is not the Remediator log that this check expects.
const LOG_MAX_STDOUT: usize = 16 << 20;

/// What one `log show` run gave: its stdout, and whether the run was stopped after the limit.
struct LogRead {
    text: String,
    cut: bool,
}

/// The reads of a fixture as `(stdout, cut)`, and how many were taken.
#[cfg(test)]
type FixtureReads = (Vec<(String, bool)>, usize);

#[cfg(test)]
thread_local! {
    /// The reads that stand in for `log show` in a test that runs the registered check, and how many
    /// were taken. The last read repeats.
    static LOG_FIXTURE: std::cell::RefCell<Option<FixtureReads>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `check` with `text` as the complete stdout of every `log show`, in place of the real command.
#[cfg(test)]
pub(super) fn with_log_fixture<T>(text: &str, check: impl FnOnce() -> T) -> T {
    with_log_fixtures(&[(text, false)], check)
}

/// Runs `check` with one read per `log show` call, in order, as `(stdout, cut)`.
#[cfg(test)]
pub(super) fn with_log_fixtures<T>(reads: &[(&str, bool)], check: impl FnOnce() -> T) -> T {
    let reads = reads
        .iter()
        .map(|(text, cut)| ((*text).to_owned(), *cut))
        .collect();
    LOG_FIXTURE.with(|fixture| *fixture.borrow_mut() = Some((reads, 0)));
    let value = check();
    LOG_FIXTURE.with(|fixture| *fixture.borrow_mut() = None);
    value
}

/// Runs `log` with `args`. None when the command fails, times out, prints text that is not UTF-8, or
/// prints anything on stderr (see `accepted`). A run that this check stopped on purpose after
/// `max_stdout` bytes (`may_cut`) is a read with `cut` set.
fn read_log(args: &[&str], max_stdout: usize, may_cut: bool) -> Option<LogRead> {
    #[cfg(test)]
    if let Some(read) = LOG_FIXTURE.with(|fixture| {
        fixture.borrow_mut().as_mut().map(|(reads, taken)| {
            let read = reads[(*taken).min(reads.len() - 1)].clone();
            *taken += 1;
            read
        })
    }) {
        return Some(LogRead {
            text: read.0,
            cut: read.1,
        });
    }
    accepted(super::exec::run_limited(
        LOG,
        args,
        &LOG_ENV,
        LOG_TIMEOUT,
        max_stdout,
        may_cut,
    )?)
}

/// The read of a run that succeeded or was stopped on purpose and printed nothing at all on stderr,
/// because a warning there can mean that the output is incomplete.
fn accepted(ran: super::exec::Limited) -> Option<LogRead> {
    if !(ran.success || ran.cut) || !ran.stderr.is_empty() {
        return None;
    }
    Some(LogRead {
        text: ran.stdout,
        cut: ran.cut,
    })
}

/// The Remediator events of the last 7 days. None when `log show` fails, times out, prints too
/// much or anything on stderr, or does not end with a complete stream. `--loss` makes `log show`
/// print a record for events that it lost, and `--info --debug` show the levels that it hides.
fn remediator_events() -> Option<Vec<RemediatorEvent>> {
    let read = read_log(
        &[
            "show",
            "--style",
            "ndjson",
            "--info",
            "--debug",
            "--loss",
            "--last",
            "7d",
            "--predicate",
            XPROTECT_LOG_PREDICATE,
        ],
        LOG_MAX_STDOUT,
        false,
    )?;
    if read.cut {
        return None;
    }
    parse_remediator_events(&read.text)
}

/// The records of `log show --style ndjson`: one JSON object with an `eventType` per line. A read
/// that was not `cut` ends with the trailer `{"count":N,"finished":1}`, where N is the number of
/// records. None for a line that is not such an object, and for a trailer that is missing, comes
/// before the end or counts wrong, because only a complete stream shows that no record is missing.
fn log_records(text: &str, cut: bool) -> Option<Vec<Value>> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    if !cut {
        let trailer = serde_json::from_str::<Value>(lines.pop()?).ok()?;
        if trailer.get("finished").and_then(Value::as_i64) != Some(1)
            || trailer.get("count").and_then(Value::as_u64) != Some(lines.len() as u64)
        {
            return None;
        }
    }
    lines
        .into_iter()
        .map(|line| {
            let record = serde_json::from_str::<Value>(line).ok()?;
            record.get("eventType")?.as_str()?;
            Some(record)
        })
        .collect()
}

/// Parses the stdout of the complete Remediator read (see `log_records`). None when any record
/// cannot be read: a record that is not a `logEvent` (a record of lost events is one), one without a
/// string `processImagePath`, or a Remediator event whose status or time does not parse. A record of
/// another process with a string path is skipped.
fn parse_remediator_events(text: &str) -> Option<Vec<RemediatorEvent>> {
    let mut events = Vec::new();
    for value in log_records(text, false)? {
        if value.get("eventType").and_then(Value::as_str) != Some("logEvent") {
            return None;
        }
        let path = value.get("processImagePath")?.as_str()?;
        if !path.starts_with(REMEDIATOR_PREFIX) {
            continue;
        }
        let status = value
            .get("eventMessage")?
            .as_str()
            .and_then(|message| serde_json::from_str::<Value>(message).ok())?
            .get("status_message")?
            .as_str()?
            .to_owned();
        let time = parse_log_time(value.get("timestamp")?.as_str()?)?;
        events.push(RemediatorEvent { time, status });
    }
    Some(events)
}

/// Reads `2026-11-22 19:43:04.306145+0100`, the local time with its offset, as RFC 3339.
fn parse_log_time(text: &str) -> Option<OffsetDateTime> {
    let split = text.len().checked_sub(5)?;
    let (head, offset) = (text.get(..split)?, text.get(split..)?);
    let (sign, digits) = (offset.get(..1)?, offset.get(1..)?);
    if !matches!(sign, "+" | "-") || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (date, clock) = head.split_once(' ')?;
    let iso = format!("{date}T{clock}{sign}{}:{}", &digits[..2], &digits[2..]);
    open_pact_core::timestamp::parse_rfc3339(&iso)
}

/// Whole days since the newest Remediator run that was not canceled. A status that is not known
/// to be a finished run, a future time, or no such run reads unknown.
fn scan_age_reading(events: &[RemediatorEvent], now: OffsetDateTime) -> Reading {
    let mut newest = None;
    for event in events {
        match event.status.as_str() {
            "PluginCanceled" => {}
            "Success" | "NoThreatDetected" | "ThreatDetected" => {
                newest = newest.max(Some(event.time));
            }
            _ => return unknown_reading(),
        }
    }
    match newest {
        Some(time) if time <= now => Reading {
            value: bounded_age((now - time).whole_days(), 3650),
            causes: vec![Cause::ScanAt {
                date: time.date().to_string(),
            }],
        },
        Some(_) => unknown_reading(),
        None => Reading {
            value: "unknown".into(),
            causes: vec![Cause::NoScanInLog],
        },
    }
}

/// The most stdout that a read of the oldest log records keeps. `log show` prints the oldest
/// records first, about 1 KB each, so this holds some hundred of them.
const OLDEST_READ_MAX: usize = 256 << 10;

/// A read of the unified log from before its first record. A full read takes minutes, but the first
/// records come in about a second, so the read without `end` stops after `OLDEST_READ_MAX` bytes and
/// gives only a candidate. The read with an `end` must be complete: a stop would hide the records
/// that it did not show. `--info --debug` show the levels that `log show` hides, and a record at one
/// of them can be the oldest. `log stats --overview` also reports the start of the log, but it took
/// 170 s on a Mac with 22 days of log, and its start is the time sync record, 3 days before the
/// first log record.
fn read_oldest_log(end: Option<&str>) -> Option<LogRead> {
    let mut args = vec![
        "show",
        "--style",
        "ndjson",
        "--info",
        "--debug",
        "--loss",
        "--start",
        "2016-01-01",
    ];
    if let Some(end) = end {
        args.extend(["--end", end]);
    }
    read_log(&args, OLDEST_READ_MAX, end.is_none())
}

/// The oldest `logEvent` of a read: `Some(None)` for a read with none, and None for a read that
/// cannot be trusted: a line that is not a record, a `logEvent` with no readable time or a time in
/// the future, a record that is neither a `logEvent` nor a time sync record, or a read that is not
/// complete (see `log_records`). Time sync records are not log records and are skipped.
fn oldest_log_event(read: &LogRead, now: OffsetDateTime) -> Option<Option<OffsetDateTime>> {
    let mut oldest = None;
    for record in log_records(&read.text, read.cut)? {
        match record.get("eventType").and_then(Value::as_str)? {
            "logEvent" => {
                let time = parse_log_time(record.get("timestamp")?.as_str()?)?;
                if time > now {
                    return None;
                }
                oldest = Some(oldest.map_or(time, |oldest: OffsetDateTime| oldest.min(time)));
            }
            "timesyncEvent" => {}
            _ => return None,
        }
    }
    Some(oldest)
}

/// `--end` for a read that covers the whole second of `time`: the start of the next second, in UTC
/// with an explicit `+0000` offset.
fn log_end_after(time: OffsetDateTime) -> String {
    let whole = time - time::Duration::nanoseconds(i64::from(time.nanosecond()));
    let end = (whole + time::Duration::seconds(1)).to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}+0000",
        end.year(),
        u8::from(end.month()),
        end.day(),
        end.hour(),
        end.minute(),
        end.second()
    )
}

/// Whole days since the oldest log record. The first read gives only a candidate: the first
/// `log show` records, which the manual does not promise to be the oldest. A second read, which
/// ends after the whole second of the candidate, must be complete (not cut), still show the
/// candidate, and show no log record earlier than it. `log show` ends a read at the chunk of the
/// log that holds the time, so the second read can still hold records after the candidate. A failed
/// or warning read, a cut confirming read, or any record that cannot be trusted in either read,
/// reads unknown.
fn oldest_record_reading(
    mut read: impl FnMut(Option<&str>) -> Option<LogRead>,
    now: OffsetDateTime,
) -> Reading {
    let Some(Some(candidate)) = read(None).and_then(|first| oldest_log_event(&first, now)) else {
        return unknown_reading();
    };
    let confirmed = read(Some(&log_end_after(candidate)))
        .filter(|second| !second.cut)
        .and_then(|second| oldest_log_event(&second, now))
        == Some(Some(candidate));
    if confirmed {
        Reading {
            value: bounded_age((now - candidate).whole_days(), i32::MAX),
            causes: vec![Cause::LogOldest {
                date: candidate.date().to_string(),
            }],
        }
    } else {
        unknown_reading()
    }
}

/// The test readings of the value alone, for the fixtures that compare values.
#[cfg(test)]
fn parse_boot_time(text: &str, now: i64) -> ControlValue {
    boot_time_reading(text, now).value
}

#[cfg(test)]
fn parse_signature_age(
    history: &str,
    installed_version: &str,
    now: OffsetDateTime,
) -> ControlValue {
    parse_signature_reading(history, installed_version, now).value
}

#[cfg(test)]
fn scan_age_value(events: &[RemediatorEvent], now: OffsetDateTime) -> ControlValue {
    scan_age_reading(events, now).value
}

#[cfg(test)]
fn oldest_record_age(
    read: impl FnMut(Option<&str>) -> Option<LogRead>,
    now: OffsetDateTime,
) -> ControlValue {
    oldest_record_reading(read, now).value
}

pub fn log_oldest_record_days() -> Reading {
    oldest_record_reading(read_oldest_log, OffsetDateTime::now_utc())
}

pub fn antimalware_full_scan_age_days() -> Reading {
    remediator_events().map_or_else(unknown_reading, |events| {
        scan_age_reading(&events, OffsetDateTime::now_utc())
    })
}

pub(super) fn web_protection(run: super::Run<'_>) -> Reading {
    let (value, causes) = super::browsers::macos(run);
    Reading {
        value: value.into(),
        causes,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rule_text_in_policy_parameters_is_no_rule_of_the_policy() {
        let plist = |content: &str, parameters: &str| {
            format!(
                "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>policyCategoryPasswordContent</key><array><dict>\n<key>policyContent</key>\n<string>{content}</string>\n<key>policyParameters</key>\n<dict><key>note</key><string>{parameters}</string></dict>\n</dict></array></dict></plist>"
            )
        };
        let rule = |n: u32| format!("policyAttributePassword matches &apos;.{{{n},}}+&apos;");
        assert_eq!(
            parse_pwpolicy_min_length(&plist(&rule(4), &rule(16))).to_string(),
            "4"
        );
        assert_eq!(
            parse_pwpolicy_min_length(&plist("other text", &rule(16))).to_string(),
            "none"
        );
        // A key with no string after it is skipped.
        let broken = "<plist><dict><key>policyContent</key><integer>1</integer></dict></plist>";
        assert_eq!(parse_pwpolicy_min_length(broken).to_string(), "none");
    }

    use super::*;
    const HEAD: &str = "Software Update Tool\n\nFinding available software\n";
    const NONE: &str = "No new software available.\n";

    fn run_listing(streams: Option<(&str, &str)>, installed: ControlValue) -> ControlValue {
        antimalware_signature_age_days_v2_with(
            Reading {
                value: installed,
                causes: vec![Cause::XProtectFrom {
                    version: "5367".into(),
                    date: "2026-12-01".into(),
                }],
            },
            None,
            crate::checks::Run::Foreground,
            1_000,
            || streams.map(|(out, err)| (out.to_owned(), err.to_owned())),
        )
        .value
    }

    #[test]
    fn signature_age_v2_is_zero_only_when_the_catalog_clearly_has_no_pending_xprotect_update() {
        let other = "Software Update found the following new or updated software:\n* Label: macOSSonomaUpdate-14.6\n\tTitle: macOS Sonoma 14.6, Version: 14.6, Size: 1234MiB, Recommended: YES, \n";
        let xprotect = "Software Update found the following new or updated software:\n* Label: XProtectPlistConfigData_10_15-5378\n\tTitle: XProtectPlistConfigData, Version: 5378, Size: 1234KiB, Recommended: YES, \n";
        let lower = "* Label: xprotectplistconfigdata_10_15-5378\n";
        let installed = ControlValue::Integer(11);
        let zero = ControlValue::Integer(0);
        let same = installed.clone();
        assert_eq!(run_listing(Some((HEAD, NONE)), installed.clone()), zero);
        assert_eq!(run_listing(Some(("", NONE)), installed.clone()), zero);
        assert_eq!(
            run_listing(Some((&format!("{HEAD}{other}"), "")), installed.clone()),
            zero
        );
        assert_eq!(
            run_listing(Some((&format!("{HEAD}{xprotect}"), "")), installed.clone()),
            same
        );
        assert_eq!(run_listing(Some((lower, "")), installed.clone()), same);
        assert_eq!(run_listing(Some((lower, NONE)), installed.clone()), same);
        assert_eq!(
            run_listing(Some((&format!("{HEAD}{other}"), NONE)), installed.clone()),
            same
        );
        assert_eq!(run_listing(Some((HEAD, "")), installed.clone()), same);
        assert_eq!(run_listing(Some(("", "")), installed), same);
    }

    #[test]
    fn signature_age_v2_reads_any_unknown_line_on_either_stream_as_no_answer() {
        let same = ControlValue::Integer(11);
        assert_eq!(
            run_listing(Some((&format!("{HEAD}surprise\n"), NONE)), same.clone()),
            same
        );
        assert_eq!(
            run_listing(Some((HEAD, &format!("{NONE}surprise\n"))), same.clone()),
            same
        );
        assert_eq!(
            run_listing(Some(("* Label:   \n", NONE)), same.clone()),
            same
        );
        assert_eq!(
            run_listing(
                Some((
                    "* Label: macOSUpdate\n",
                    "Error: the catalog is unavailable\n"
                )),
                same.clone()
            ),
            same
        );
        assert_eq!(
            run_listing(
                Some((
                    HEAD,
                    "Error: expected No new software available. but it failed\n"
                )),
                same.clone()
            ),
            same
        );
        assert_eq!(
            run_listing(Some(("No new software available.\n", "")), same),
            ControlValue::Integer(11)
        );
    }

    #[test]
    fn signature_age_v2_keeps_the_version_one_value_when_the_query_fails() {
        assert_eq!(
            run_listing(None, ControlValue::Integer(11)),
            ControlValue::Integer(11)
        );
    }

    #[test]
    fn signature_age_v2_is_unknown_whenever_the_installed_age_is_unknown() {
        let unknown = ControlValue::Text("unknown".into());
        assert_eq!(run_listing(Some((HEAD, NONE)), unknown.clone()), unknown);
        assert_eq!(
            run_listing(Some(("* Label: XProtectX\n", "")), unknown.clone()),
            unknown
        );
        assert_eq!(
            run_listing(Some(("* Label: macOSUpdate\n", "")), unknown.clone()),
            unknown
        );
        assert_eq!(run_listing(None, unknown.clone()), unknown);
    }

    #[test]
    fn filevault_preboot() {
        assert_eq!(parse_preboot("FileVault is On.\n"), "user_secret");
        assert_eq!(parse_preboot("FileVault is Off.\n"), "none");
        assert_eq!(
            parse_preboot("FileVault is On.\nEncryption in progress"),
            "unknown"
        );
    }
    #[cfg(unix)]
    fn version_two_of_shell_listing(script: &str) -> ControlValue {
        let listing = super::super::exec::run_status_strict(
            "/bin/sh",
            &["-c", script],
            Duration::from_millis(1200),
        );
        run_listing(
            listing
                .as_ref()
                .map(|ran| (ran.stdout.as_str(), ran.stderr.as_str())),
            ControlValue::Integer(11),
        )
    }

    #[cfg(unix)]
    #[test]
    fn shell_listings_follow_the_two_stream_grammar() {
        let head = "printf 'Software Update Tool\\n\\nFinding available software\\n'";
        let none_err = "printf 'No new software available.\\n' >&2";
        let cases: &[(String, i32)] = &[
            // The real output of a Mac with nothing pending.
            (format!("{head}; {none_err}"), 0),
            // The phrase only on stderr, no stdout at all.
            (none_err.to_owned(), 0),
            ("printf '* Label: macOSUpdate\\n'".into(), 0),
            ("printf '* Label:macOSUpdate\\n'".into(), 11),
            (
                "printf '* Label: macOSUpdate\\n \\302\\240Title: macOS\\n'".into(),
                11,
            ),
            (
                "printf '* Label: macOSUpdate\\n\\tTitle: macOS, Version: 1\\n'".into(),
                0,
            ),
            (
                "printf '* Label: macOSUpdate\\nError: the catalog is unavailable\\n'".into(),
                11,
            ),
            (
                "printf 'No new '; printf 'software available.\\n' >&2".into(),
                11,
            ),
            (format!("{none_err}; printf '\\377\\n' >&2"), 11),
            (
                "printf 'No new software available.\\n'; printf '\\377\\n' >&2".into(),
                11,
            ),
            ("printf 'No new software available.\\n'".into(), 11),
            ("printf '* Label: XProtectPlistConfigData\\n'".into(), 11),
            (
                format!("printf '* Label: XProtectPlistConfigData\\n'; {none_err}"),
                11,
            ),
            (format!("{head}; printf 'surprise\\n'; {none_err}"), 11),
            (format!("{head}; printf 'surprise\\n' >&2"), 11),
            (
                format!("{head}; printf 'Error: boom\\n' >&2; {none_err}"),
                11,
            ),
            (
                format!("{head}; {none_err}; printf '* Label: macOSUpdate\\n'"),
                11,
            ),
            (format!("{head}; {none_err}; exit 1"), 11),
        ];
        for (script, expected) in cases {
            assert_eq!(
                version_two_of_shell_listing(script),
                ControlValue::Integer(*expected),
                "{script}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_listing_with_invalid_utf8_gives_the_version_one_value() {
        let script = "printf '* Label: macOSUpdate\\n* La\\377bel: XProtectUpdate\\n'";
        assert_eq!(
            version_two_of_shell_listing(script),
            ControlValue::Integer(11)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_listing_that_is_still_open_after_the_exit_gives_the_version_one_value() {
        // The background subshell keeps stdout open for 0.8 s, past the reader's grace period.
        let script = "printf '* Label: macOSUpdate\\n'; (/bin/sleep 0.8; printf '* Label: XProtectUpdate\\n') & exit 0";
        assert_eq!(
            version_two_of_shell_listing(script),
            ControlValue::Integer(11)
        );
    }

    #[test]
    fn registered_xprotect_can_be_idle_but_not_disabled() {
        let service = "system/com.apple.XProtect.daemon.scan = {\n program = /Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect\n state = not running\n}";
        assert_eq!(
            parse_xprotect("disabled services = {\n}\n", Some(service)),
            "yes"
        );
        assert_eq!(
            parse_xprotect(
                "disabled services = {\n \"com.apple.XProtect.daemon.scan\" => true\n}",
                Some(service)
            ),
            "no"
        );
        assert_eq!(
            parse_xprotect("disabled services = {\n}\n", None),
            "unknown"
        );
        assert_eq!(
            parse_xprotect("Operation not permitted", Some(service)),
            "unknown"
        );
    }

    #[test]
    fn running_xprotect_that_never_exited_is_healthy() {
        let service = "system/com.apple.XProtect.daemon.scan = {\n state = running\n program = /Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect\n last exit code = (never exited)\n}";
        assert_eq!(
            parse_xprotect("disabled services = {\n}\n", Some(service)),
            "yes"
        );
    }

    #[test]
    fn failed_xprotect_scan_is_not_healthy() {
        let service = "system/com.apple.XProtect.daemon.scan = {\n program = /Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect\n state = spawn scheduled\n last exit code = 78\n}";
        assert_eq!(
            parse_xprotect("disabled services = {\n}\n", Some(service)),
            "unknown"
        );
    }
    #[test]
    fn signature_receipt_must_match_installed_definitions() {
        let history = r#"[
  0 => {
    "date" => 2026-10-14 17:16:24 +0000
    "displayName" => "XProtectPlistConfigData"
    "displayVersion" => "5367"
  }
  1 => {
    "date" => 2026-10-19 01:00:00 +0000
    "displayName" => "XProtectPayloads"
    "displayVersion" => "163"
  }
]"#;
        let now = open_pact_core::timestamp::parse_rfc3339("2026-10-20T00:00:00Z")
            .unwrap()
            .to_offset(time::UtcOffset::UTC);
        assert_eq!(
            parse_signature_age(history, "5367", now),
            ControlValue::Integer(5)
        );
        assert_eq!(parse_signature_age(history, "5366", now), "unknown");
        assert_eq!(
            parse_signature_age(
                history,
                "5367",
                open_pact_core::timestamp::parse_rfc3339("2026-10-01T00:00:00Z")
                    .unwrap()
                    .to_offset(time::UtcOffset::UTC)
            ),
            "unknown"
        );
    }

    #[test]
    fn signature_age_counts_completed_elapsed_days() {
        let history = "[\n 0 => {\n \"date\" => 2026-10-19 23:59:00 +0000\n \"displayName\" => \"XProtectPlistConfigData\"\n \"displayVersion\" => \"5367\"\n }\n]";
        let now = open_pact_core::timestamp::parse_rfc3339("2026-10-20T00:01:00Z").unwrap();
        assert_eq!(
            parse_signature_age(history, "5367", now.to_offset(time::UtcOffset::UTC)),
            ControlValue::Integer(0)
        );
    }
    #[test]
    fn steer_003_future_signature_receipt_is_unknown() {
        let history = "[\n 0 => {\n \"date\" => 2026-10-21 00:01:00 +0000\n \"displayName\" => \"XProtectPlistConfigData\"\n \"displayVersion\" => \"5367\"\n }\n]";
        let now = open_pact_core::timestamp::parse_rfc3339("2026-10-20T23:59:00Z")
            .unwrap()
            .to_offset(time::UtcOffset::UTC);
        assert_eq!(parse_signature_age(history, "5367", now), "unknown");
    }
}

#[cfg(test)]
mod v31_tests {
    use super::*;
    #[test]
    fn update_flags_treat_absent_settings_as_enabled() {
        for (check, data, critical, expected) in [
            (
                UpdateSetting::On,
                UpdateSetting::On,
                UpdateSetting::On,
                "on",
            ),
            (
                UpdateSetting::Off,
                UpdateSetting::On,
                UpdateSetting::On,
                "off",
            ),
            (
                UpdateSetting::On,
                UpdateSetting::On,
                UpdateSetting::Off,
                "off",
            ),
            (
                UpdateSetting::On,
                UpdateSetting::Off,
                UpdateSetting::On,
                "off",
            ),
            (
                UpdateSetting::Unknown,
                UpdateSetting::On,
                UpdateSetting::On,
                "unknown",
            ),
            (
                UpdateSetting::On,
                UpdateSetting::Unknown,
                UpdateSetting::On,
                "unknown",
            ),
            (
                UpdateSetting::On,
                UpdateSetting::On,
                UpdateSetting::Unknown,
                "unknown",
            ),
        ] {
            assert_eq!(parse_update_flags(check, data, critical), expected);
        }
    }

    #[test]
    fn automatic_check_key_absent_means_enabled() {
        assert_eq!(
            parse_update_flags(
                classify_update_result(false, "Could not find key AutomaticCheckEnabled"),
                classify_update_result(true, "1"),
                classify_update_result(true, "1"),
            ),
            "on"
        );
        assert_eq!(
            parse_update_flags(
                classify_update_result(true, "0"),
                classify_update_result(true, "1"),
                classify_update_result(true, "1"),
            ),
            "off"
        );
    }

    #[test]
    fn update_values_accept_only_zero_and_one() {
        assert_eq!(parse_update_value("1\n"), UpdateSetting::On);
        assert_eq!(parse_update_value("0"), UpdateSetting::Off);
        assert_eq!(parse_update_value("true"), UpdateSetting::Unknown);
    }

    #[test]
    fn update_command_distinguishes_absent_keys_from_failures() {
        assert_eq!(
            classify_update_result(false, "Could not find key ConfigDataInstall"),
            UpdateSetting::On
        );
        assert_eq!(
            classify_update_result(false, "domain could not be read"),
            UpdateSetting::Unknown
        );
        assert_eq!(
            parse_update_flags(
                classify_update_result(false, "Could not find key AutomaticCheckEnabled"),
                classify_update_result(false, "Could not find key ConfigDataInstall"),
                classify_update_result(true, "1"),
            ),
            "on"
        );
    }
    #[test]
    fn xprotect_realtime_fixtures() {
        for (active, expected) in [("yes", "on"), ("no", "off"), ("unknown", "unknown")] {
            assert_eq!(parse_realtime(active), expected);
        }
    }
    #[test]
    fn boot_time_fixtures() {
        assert_eq!(
            parse_boot_time("{ sec = 172800, usec = 0 } Mon Jan 3", 345600),
            ControlValue::Integer(2)
        );
        for text in ["", "permission denied", "{ sec = 400000, usec = 0 }"] {
            assert_eq!(parse_boot_time(text, 345600), "unknown");
        }
    }
}

#[cfg(test)]
#[path = "../../tests/contracts/adapters/macos_v3.rs"]
pub(super) mod contract_adapter;

#[cfg(test)]
mod timestamp_pins {
    use super::*;

    fn signature_age(date: &str) -> ControlValue {
        let history = format!(
            "[\n 0 => {{\n \"date\" => {date}\n \"displayName\" => \"XProtectPlistConfigData\"\n \"displayVersion\" => \"5367\"\n }}\n]"
        );
        parse_signature_age(
            &history,
            "5367",
            open_pact_core::timestamp::parse_rfc3339("2026-10-20T12:00:00Z").unwrap(),
        )
    }

    #[test]
    fn signature_dates_read_numeric_offsets() {
        assert_eq!(
            signature_age("2026-10-19 23:59:00 +0000"),
            ControlValue::Integer(0)
        );
        assert_eq!(
            signature_age("2026-10-19 23:59:00 +0200"),
            ControlValue::Integer(0)
        );
        assert_eq!(
            signature_age("2026-10-19 23:59:00 -0130"),
            ControlValue::Integer(0)
        );
        assert_eq!(
            signature_age("2026-10-19 23:59:00 +02:00"),
            ControlValue::Integer(0)
        );
        assert_eq!(signature_age("2026-10-19 23:59:00 UTC"), "unknown");
    }
}

#[cfg(test)]
mod xprotect_log {
    use super::*;

    const SNOW: &str = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediatorSnowBeagle";
    const TIME: &str = "2026-11-23 02:21:43.239896+0100";

    fn event(time: &str, status: &str, process: &str) -> String {
        message_event(
            time,
            &format!(
                r#"{{\"status_message\":\"{status}\",\"status_code\":20,\"execution_duration\":8.3e-05,\"caused_by\":[]}}"#
            ),
            process,
        )
    }

    fn message_event(time: &str, message: &str, process: &str) -> String {
        format!(
            r#"{{"eventType":"logEvent","processImagePath":"{process}","timestamp":"{time}","eventMessage":"{message}"}}"#
        )
    }

    /// The lines of a complete read: the records, then the trailer that counts them.
    fn lines(records: &[String]) -> String {
        let mut all = records.to_vec();
        all.push(format!(r#"{{"count":{},"finished":1}}"#, records.len()));
        all.join("\n")
    }

    fn now() -> OffsetDateTime {
        open_pact_core::timestamp::parse_rfc3339("2026-11-23T14:00:00+01:00").unwrap()
    }

    fn scan(text: &str) -> ControlValue {
        parse_remediator_events(text)
            .map_or_else(|| "unknown".into(), |events| scan_age_value(&events, now()))
    }

    fn assert_unknown(text: &str) {
        assert_eq!(scan(text), "unknown", "{text}");
    }

    #[test]
    fn clean_runs_read_a_fresh_scan() {
        let text = lines(&[
            event("2026-11-22 19:43:04.306145+0100", "NoThreatDetected", SNOW),
            event("2026-11-23 02:21:43.239896+0100", "Success", SNOW),
            event("2026-11-23 02:21:44.000001+0100", "PluginCanceled", SNOW),
        ]);
        assert_eq!(scan(&text), ControlValue::Integer(0));
    }

    #[test]
    fn only_canceled_runs_prove_no_scan_so_it_reads_unknown() {
        let text = lines(&[event(TIME, "PluginCanceled", SNOW)]);
        assert_eq!(scan(&text), "unknown");
    }

    #[test]
    fn a_string_path_of_another_process_is_ignored() {
        let text = lines(&[
            event(TIME, "NoThreatDetected", SNOW),
            event(
                "2026-11-23 02:22:43.239896+0100",
                "ThreatDetected",
                "/usr/libexec/other",
            ),
        ]);
        let events = parse_remediator_events(&text).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(scan_age_value(&events, now()), ControlValue::Integer(0));
    }

    #[test]
    fn a_record_of_another_process_with_no_readable_message_is_ignored() {
        let text = lines(&[
            event(TIME, "NoThreatDetected", SNOW),
            message_event("not a time", "<private>", "/usr/libexec/other"),
        ]);
        assert_eq!(scan(&text), ControlValue::Integer(0));
    }

    #[test]
    fn an_empty_log_reads_unknown() {
        let events = parse_remediator_events(&lines(&[])).unwrap();
        assert!(events.is_empty());
        assert_eq!(scan_age_value(&events, now()), "unknown");
    }

    #[test]
    fn a_malformed_line_reads_unknown() {
        let clean = event(TIME, "NoThreatDetected", SNOW);
        let truncated = &clean[..clean.len() / 2];
        assert_unknown(&format!(
            "{clean}\n{truncated}\n{{\"count\":2,\"finished\":1}}"
        ));
        assert_unknown(&format!(
            "{clean}\nnot json\n{{\"count\":2,\"finished\":1}}"
        ));
    }

    #[test]
    fn a_record_without_a_string_path_reads_unknown() {
        let clean = event(TIME, "NoThreatDetected", SNOW);
        for other in [
            r#"{"eventType":"logEvent","processImagePath":null,"timestamp":"2026-11-23 02:21:43.239896+0100"}"#,
            r#"{"eventType":"logEvent","processImagePath":7,"timestamp":"2026-11-23 02:21:43.239896+0100"}"#,
            r#"{"eventType":"logEvent","timestamp":"2026-11-23 02:21:43.239896+0100"}"#,
            "[]",
        ] {
            assert_unknown(&format!("{clean}\n{other}\n{{\"count\":2,\"finished\":1}}"));
        }
    }

    #[test]
    fn a_remediator_event_with_an_unparsed_status_reads_unknown() {
        for message in [
            "<private>",
            r#"{\"status_message\":\"UnrecognizedStatus\"}"#,
            r#"{\"status_message\":7}"#,
            r#"{\"status_code\":20}"#,
        ] {
            assert_unknown(&lines(&[message_event(TIME, message, SNOW)]));
        }
        let no_message = format!(
            r#"{{"eventType":"logEvent","processImagePath":"{SNOW}","timestamp":"{TIME}"}}"#
        );
        assert_unknown(&lines(&[no_message]));
    }

    #[test]
    fn a_remediator_event_with_an_unparsed_time_reads_unknown() {
        for time in ["bad", "2026-11-23 02:21:43.239896"] {
            assert_unknown(&lines(&[event(time, "NoThreatDetected", SNOW)]));
        }
        let no_time = format!(
            r#"{{"eventType":"logEvent","processImagePath":"{SNOW}","eventMessage":"{{\"status_message\":\"NoThreatDetected\"}}"}}"#
        );
        assert_unknown(&lines(&[no_time]));
    }

    #[test]
    fn a_read_without_the_final_trailer_is_incomplete() {
        let clean = event(TIME, "NoThreatDetected", SNOW);
        assert!(parse_remediator_events(&clean).is_none());
        assert!(parse_remediator_events("").is_none());
        assert!(parse_remediator_events("\n\n").is_none());
        // A trailer that is not the last line does not complete the read.
        assert_unknown(&format!("{{\"count\":1,\"finished\":1}}\n{clean}"));
        assert_unknown(&format!("{clean}\n{{\"count\":1,\"finished\":1}}\n{clean}"));
        // A trailer that says the read is not finished does not complete it.
        assert_unknown(&format!("{clean}\n{{\"count\":1,\"finished\":0}}"));
    }

    #[test]
    fn the_trailer_count_must_equal_the_records() {
        let clean = event(TIME, "NoThreatDetected", SNOW);
        for trailer in [
            r#"{"count":2,"finished":1}"#,
            r#"{"count":0,"finished":1}"#,
            r#"{"finished":1}"#,
            r#"{"count":"1","finished":1}"#,
        ] {
            assert_unknown(&format!("{clean}\n{trailer}"));
        }
        assert_eq!(
            scan(&format!("{clean}\n{{\"count\":1,\"finished\":1}}\n\n")),
            ControlValue::Integer(0)
        );
    }

    #[test]
    fn a_record_of_lost_events_or_of_any_other_type_reads_unknown() {
        let clean = event(TIME, "NoThreatDetected", SNOW);
        for other in [
            r#"{"eventType":"lossEvent","timestamp":"2026-11-23 02:21:43.239896+0100","eventMessage":"lost"}"#,
            r#"{"eventType":"timesyncEvent","timestamp":"2026-11-23 02:21:43.239896+0100"}"#,
            r#"{"eventType":7,"timestamp":"2026-11-23 02:21:43.239896+0100"}"#,
        ] {
            assert_unknown(&format!("{clean}\n{other}\n{{\"count\":2,\"finished\":1}}"));
        }
    }

    #[test]
    fn scan_age_counts_whole_days_from_the_newest_run() {
        let text = lines(&[event(
            "2026-11-20 13:00:00.000000+0100",
            "NoThreatDetected",
            SNOW,
        )]);
        let events = parse_remediator_events(&text).unwrap();
        // Three days and one hour before now.
        assert_eq!(scan_age_value(&events, now()), ControlValue::Integer(3));
    }

    #[test]
    fn a_future_run_reads_unknown() {
        let text = lines(&[event(
            "2026-11-24 13:00:00.000000+0100",
            "NoThreatDetected",
            SNOW,
        )]);
        let events = parse_remediator_events(&text).unwrap();
        assert_eq!(scan_age_value(&events, now()), "unknown");
    }

    fn sync(time: &str) -> String {
        format!(r#"{{"eventType":"timesyncEvent","timestamp":"{time}"}}"#)
    }

    fn record(time: &str) -> String {
        format!(
            r#"{{"eventType":"logEvent","timestamp":"{time}","processImagePath":"/fictional/daemon"}}"#
        )
    }

    /// A complete read: the records, then the trailer that counts them.
    fn complete(records: &[String]) -> Option<LogRead> {
        Some(LogRead {
            text: lines(records),
            cut: false,
        })
    }

    /// A read that was stopped after the limit: whole lines, and no trailer.
    fn stopped(records: &[String]) -> Option<LogRead> {
        Some(LogRead {
            text: format!("{}\n", records.join("\n")),
            cut: true,
        })
    }

    /// The age from the two reads, in order, and the `--end` that the second one was asked for.
    fn oldest(first: Option<LogRead>, second: Option<LogRead>) -> (ControlValue, Option<String>) {
        let mut reads = [first, second].into_iter();
        let mut asked = None;
        let value = oldest_record_age(
            |end| {
                if end.is_some() {
                    asked = end.map(str::to_owned);
                }
                reads.next().flatten()
            },
            now(),
        );
        (value, asked)
    }

    const FIRST: &str = "2026-11-13 06:39:05.457080+0000";

    #[test]
    fn the_oldest_log_record_gives_whole_days_after_a_second_read_finds_nothing_older() {
        // The time sync record is 5 days older than the first log record and does not count.
        let first = [
            sync("2026-11-08 16:30:00.661346+0000"),
            record(FIRST),
            record("2026-11-13 06:39:06.000000+0000"),
            record("2026-11-14 09:00:00.000000+0000"),
        ];
        // The second read ends before the candidate. `log show` keeps the whole chunk of the log
        // that holds that time, so it can hold the candidate itself and later records.
        let second = [sync("2026-11-08 16:30:00.661346+0000"), record(FIRST)];
        let (value, asked) = oldest(stopped(&first), complete(&second));
        assert_eq!(value, ControlValue::Integer(10));
        // The read ends after the whole second of the candidate, with an explicit offset.
        assert_eq!(asked.as_deref(), Some("2026-11-13 06:39:06+0000"));
        // A complete read of a short log.
        assert_eq!(
            oldest(complete(&first), complete(&second)).0,
            ControlValue::Integer(10)
        );
    }

    #[test]
    fn a_confirming_read_that_was_cut_makes_the_age_unknown() {
        let first = [record(FIRST)];
        let second = [record(FIRST)];
        assert_eq!(oldest(stopped(&first), stopped(&second)).0, "unknown");
    }

    #[test]
    fn a_confirming_read_must_still_contain_the_candidate() {
        let first = [record(FIRST)];
        let only_sync = [sync("2026-11-08 16:30:00.661346+0000")];
        let later = [record("2026-11-13 06:39:06.000000+0000")];
        for second in [&only_sync[..], &later[..], &[][..]] {
            assert_eq!(
                oldest(stopped(&first), complete(second)).0,
                "unknown",
                "{second:?}"
            );
        }
    }

    #[test]
    fn a_record_earlier_in_the_same_second_as_the_candidate_makes_the_age_unknown() {
        let first = [record(FIRST)];
        let same_second = [record("2026-11-13 06:39:05.000001+0000"), record(FIRST)];
        assert_eq!(oldest(stopped(&first), complete(&same_second)).0, "unknown");
    }

    #[test]
    fn an_older_record_in_the_second_read_makes_the_age_unknown() {
        let first = [record(FIRST)];
        let older = [record("2026-11-12 06:39:05.000000+0000"), record(FIRST)];
        assert_eq!(oldest(stopped(&first), complete(&older)).0, "unknown");
    }

    #[test]
    fn the_second_read_must_succeed() {
        let first = [record(FIRST)];
        assert_eq!(oldest(stopped(&first), None).0, "unknown");
        assert_eq!(oldest(None, complete(&first)).0, "unknown");
        let bad = [record(FIRST), record("bad")];
        assert_eq!(oldest(stopped(&first), complete(&bad)).0, "unknown");
    }

    #[test]
    fn a_record_that_cannot_be_trusted_makes_the_first_read_unknown() {
        let good = record(FIRST);
        let future = record("2026-11-24 13:00:00.000000+0100");
        for records in [
            vec![],
            vec![sync("2026-11-08 16:30:00.661346+0000")],
            vec![good.clone(), "not json".into()],
            vec![good.clone(), "[]".into()],
            vec![
                good.clone(),
                r#"{"timestamp":"2026-11-13 06:39:05.457080+0000"}"#.into(),
            ],
            vec![good.clone(), r#"{"eventType":"logEvent"}"#.into()],
            vec![good.clone(), record("bad")],
            vec![
                good.clone(),
                r#"{"eventType":"lossEvent","timestamp":"2026-11-13 06:39:06.000000+0000"}"#.into(),
            ],
            // A record in the future is no record, even when it is not the oldest.
            vec![good.clone(), future.clone()],
            vec![future],
        ] {
            assert_eq!(
                oldest(stopped(&records), stopped(std::slice::from_ref(&good))).0,
                "unknown",
                "{records:?}"
            );
        }
    }

    #[test]
    fn a_read_that_was_not_stopped_must_be_complete() {
        let good = record(FIRST);
        for text in [
            good.clone(),
            format!("{good}\n{{\"count\":2,\"finished\":1}}"),
            format!("{good}\n{{\"count\":1,\"finished\":0}}"),
            format!("{{\"count\":1,\"finished\":1}}\n{good}"),
        ] {
            let first = Some(LogRead { text, cut: false });
            assert_eq!(
                oldest(first, stopped(std::slice::from_ref(&good))).0,
                "unknown"
            );
        }
    }

    #[test]
    fn the_end_of_the_second_read_is_the_next_whole_second_after_the_candidate_in_utc() {
        let at = |text: &str| log_end_after(parse_log_time(text).unwrap());
        assert_eq!(
            at("2026-11-13 07:39:05.457080+0100"),
            "2026-11-13 06:39:06+0000"
        );
        assert_eq!(
            at("2026-11-13 23:59:59.999999+0000"),
            "2026-11-14 00:00:00+0000"
        );
        assert_eq!(
            at("2026-11-13 00:00:00.000000+0000"),
            "2026-11-13 00:00:01+0000"
        );
    }

    #[test]
    fn a_read_with_text_on_stderr_is_refused_even_when_it_is_only_blank() {
        let ran = |stderr: &str, success: bool, cut: bool| super::super::exec::Limited {
            success,
            cut,
            stdout: "{}\n".into(),
            stderr: stderr.into(),
        };
        assert!(accepted(ran("", true, false)).is_some());
        assert!(accepted(ran("", false, true)).is_some_and(|read| read.cut));
        assert!(accepted(ran("\n", true, false)).is_none());
        assert!(accepted(ran(" ", false, true)).is_none());
        assert!(accepted(ran("", false, false)).is_none());
    }

    #[test]
    #[ignore]
    fn print_the_log_reads_of_this_mac() {
        let timed = |name: &str, run: &dyn Fn() -> Option<LogRead>| {
            let started = std::time::Instant::now();
            let read = run();
            println!(
                "{name}: elapsed {:?}, read {}",
                started.elapsed(),
                read.map_or("none".to_owned(), |read| format!(
                    "{} bytes, cut {}",
                    read.text.len(),
                    read.cut
                ))
            );
        };
        timed("oldest log read", &|| read_oldest_log(None));
        timed("confirming read", &|| {
            let first = read_oldest_log(None)?;
            let candidate = oldest_log_event(&first, OffsetDateTime::now_utc())??;
            read_oldest_log(Some(&log_end_after(candidate)))
        });
        let started = std::time::Instant::now();
        println!(
            "log_oldest_record_days = {:?}",
            log_oldest_record_days().value
        );
        println!("elapsed {:?}", started.elapsed());
    }

    #[test]
    fn log_times_keep_their_fraction_and_offset() {
        assert_eq!(
            parse_log_time("2026-11-22 19:43:04.306145+0100"),
            open_pact_core::timestamp::parse_rfc3339("2026-11-22T19:43:04.306145+01:00")
        );
        assert_eq!(parse_log_time("not a time"), None);
        assert_eq!(parse_log_time("2026-11-22 19:43:04.306145+01xx"), None);
    }
}

#[cfg(test)]
mod cause_tests {
    use super::*;

    #[test]
    fn a_disabled_automatic_update_switch_is_the_cause() {
        let off = update_reading(UpdateSetting::Off, UpdateSetting::On, UpdateSetting::On);
        assert_eq!(off.causes, vec![Cause::MacUpdateCheckOff]);
        // The third and the second input are the one switch for system files.
        for (data, critical) in [
            (UpdateSetting::Off, UpdateSetting::On),
            (UpdateSetting::On, UpdateSetting::Off),
            (UpdateSetting::Off, UpdateSetting::Off),
        ] {
            let off = update_reading(UpdateSetting::On, data, critical);
            assert_eq!(off.causes, vec![Cause::MacUpdateSystemFilesOff]);
        }
        let both = update_reading(UpdateSetting::Off, UpdateSetting::On, UpdateSetting::Off);
        assert_eq!(
            both.causes,
            vec![Cause::MacUpdateCheckOff, Cause::MacUpdateSystemFilesOff]
        );
        let unknown = update_reading(UpdateSetting::Unknown, UpdateSetting::On, UpdateSetting::On);
        assert!(unknown.causes.is_empty());
        let on = update_reading(UpdateSetting::On, UpdateSetting::On, UpdateSetting::On);
        assert!(on.causes.is_empty());
    }

    #[test]
    fn filevault_off_is_the_cause_of_no_startup_protection() {
        assert_eq!(
            preboot_from(Some("FileVault is Off.")).causes,
            vec![Cause::FileVaultOff]
        );
        assert!(preboot_from(Some("FileVault is On.")).causes.is_empty());
    }

    #[test]
    fn a_disabled_xprotect_service_is_the_cause() {
        let disabled = "disabled services = {\n\t\"com.apple.XProtect.daemon.scan\" => true\n}";
        let (value, cause) = xprotect_from(Some(disabled), None);
        assert_eq!(value, "no");
        assert_eq!(cause, Some(Cause::XProtectDisabled));
        let scan = "system/com.apple.XProtect.daemon.scan = {\n\tprogram = /x\n}";
        let enabled = "disabled services = {\n\t\"com.apple.XProtect.daemon.scan\" => false\n}";
        let (value, cause) = xprotect_from(Some(enabled), Some(scan));
        assert_eq!(value, "yes");
        assert_eq!(cause, None);
    }

    #[test]
    fn a_disabled_activation_lock_is_the_cause() {
        let off = remote_wipe_from(Some(
            r#"{"SPHardwareDataType":[{"activation_lock_status":"activation_lock_disabled"}]}"#,
        ));
        assert_eq!(off.causes, vec![Cause::ActivationLockOff]);
        let on = remote_wipe_from(Some(
            r#"{"SPHardwareDataType":[{"activation_lock_status":"activation_lock_enabled"}]}"#,
        ));
        assert!(on.causes.is_empty());
    }

    #[test]
    fn an_administrator_account_is_the_cause() {
        assert_eq!(
            work_account_reading("admin".into()).causes,
            vec![Cause::AdminAccount]
        );
        assert!(work_account_reading("standard".into()).causes.is_empty());
    }
}

#[cfg(test)]
mod cause_fixture_tests {
    use super::*;
    use time::{Date, Month, Time};

    fn at(year: i32, month: Month, day: u8) -> OffsetDateTime {
        Date::from_calendar_date(year, month, day)
            .unwrap()
            .with_time(Time::from_hms(12, 0, 0).unwrap())
            .assume_utc()
    }

    #[test]
    fn a_missing_xprotect_file_is_its_cause_on_a_temp_folder() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("XProtect.bundle/Contents/Info.plist");
        let remediator = dir.path().join("XProtect.app/Contents/MacOS/XProtect");
        assert_eq!(
            xprotect_at(&bundle, &remediator),
            ("no", Some(Cause::XProtectMissing))
        );
        // The remediator alone is not enough: the bundle must be there too.
        fs::create_dir_all(remediator.parent().unwrap()).unwrap();
        fs::write(&remediator, "").unwrap();
        assert_eq!(
            xprotect_at(&bundle, &remediator),
            ("no", Some(Cause::XProtectMissing))
        );
    }

    #[test]
    fn a_disabled_or_unregistered_scan_service_is_its_cause() {
        let disabled = "disabled services = {\n \"com.apple.XProtect.daemon.scan\" => true\n}";
        assert_eq!(
            xprotect_from(Some(disabled), None),
            ("no", Some(Cause::XProtectDisabled))
        );
        let idle = "disabled services = {\n}\n";
        assert_eq!(
            xprotect_from(Some(idle), None),
            ("unknown", Some(Cause::XProtectUnhealthy))
        );
        let failed = "system/com.apple.XProtect.daemon.scan = {\n program = /x\n state = spawn scheduled\n last exit code = 78\n}";
        assert_eq!(
            xprotect_from(Some(idle), Some(failed)),
            ("unknown", Some(Cause::XProtectUnhealthy))
        );
        let running = "system/com.apple.XProtect.daemon.scan = {\n program = /x\n last exit code = (never exited)\n}";
        assert_eq!(xprotect_from(Some(idle), Some(running)), ("yes", None));
        assert_eq!(
            xprotect_from(Some("Operation not permitted"), None),
            ("unknown", None)
        );
    }

    #[test]
    fn the_installed_xprotect_data_and_its_day_are_the_cause_of_its_age() {
        let history = r#"[
  0 => {
    "date" => 2026-10-14 17:16:24 +0000
    "displayName" => "XProtectPlistConfigData"
    "displayVersion" => "5367"
  }
]"#;
        let now = at(2026, Month::December, 15);
        let reading = parse_signature_reading(history, "5367", now);
        assert!(matches!(reading.value, ControlValue::Integer(_)));
        assert_eq!(
            reading.causes,
            vec![Cause::XProtectFrom {
                version: "5367".to_owned(),
                date: "2026-10-14".to_owned(),
            }]
        );
        let other = parse_signature_reading(history, "5366", now);
        assert_eq!(other.value, ControlValue::from("unknown"));
        assert!(other.causes.is_empty());
    }

    #[test]
    fn a_listed_xprotect_update_is_the_pending_cause() {
        let listing = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: XProtectPlistConfigData_10_15-5400\n\tTitle: XProtectPlistConfigData, Version: 5400, Size: 1234KiB, Recommended: YES, \n";
        assert_eq!(
            pending_xprotect(listing),
            Some("XProtectPlistConfigData_10_15-5400".to_owned())
        );
        assert_eq!(pending_xprotect("* Label: macOSSonomaUpdate-14.6\n"), None);
    }

    #[test]
    fn the_last_finished_scan_and_a_log_without_one_are_the_causes() {
        let now = at(2026, Month::December, 15);
        let run = |time: OffsetDateTime, status: &str| RemediatorEvent {
            time,
            status: status.to_owned(),
        };
        let done = scan_age_reading(
            &[run(at(2026, Month::December, 10), "NoThreatDetected")],
            now,
        );
        assert_eq!(
            done.causes,
            vec![Cause::ScanAt {
                date: "2026-12-10".to_owned()
            }]
        );
        let canceled =
            scan_age_reading(&[run(at(2026, Month::December, 10), "PluginCanceled")], now);
        assert_eq!(canceled.value, ControlValue::from("unknown"));
        assert_eq!(canceled.causes, vec![Cause::NoScanInLog]);
        let unknown = scan_age_reading(&[run(at(2026, Month::December, 10), "Surprise")], now);
        assert!(unknown.causes.is_empty());
    }

    #[test]
    fn the_day_of_the_last_boot_is_the_cause_of_its_uptime() {
        let now = at(2026, Month::December, 15).unix_timestamp();
        let boot = at(2026, Month::December, 1).unix_timestamp();
        let reading = boot_time_reading(&format!("{{ sec = {boot}, usec = 0 }} Tue"), now);
        assert_eq!(reading.value, ControlValue::Integer(14));
        assert_eq!(
            reading.causes,
            vec![Cause::BootedAt {
                date: "2026-12-01".to_owned()
            }]
        );
    }

    #[test]
    fn the_oldest_log_record_is_the_cause_of_its_age() {
        let now = at(2026, Month::December, 15);
        let record = r#"{"eventType":"logEvent","timestamp":"2026-01-05 10:00:00.000000+0000"}"#;
        let reading = oldest_record_reading(
            |end| {
                let text = if end.is_none() {
                    format!("{record}\n")
                } else {
                    format!("{record}\n{{\"count\":1,\"finished\":1}}\n")
                };
                Some(LogRead {
                    text,
                    cut: end.is_none(),
                })
            },
            now,
        );
        assert_eq!(
            reading.causes,
            vec![Cause::LogOldest {
                date: "2026-01-05".to_owned()
            }]
        );
    }

    fn installed(age: i32, version: &str) -> Reading {
        Reading {
            value: ControlValue::Integer(age),
            causes: vec![Cause::XProtectFrom {
                version: version.to_owned(),
                date: "2026-12-01".to_owned(),
            }],
        }
    }

    fn no_update() -> (String, String) {
        (String::new(), NO_NEW_SOFTWARE.to_owned())
    }

    #[test]
    fn background_reuses_a_clear_answer_for_six_hours() {
        let dir = tempfile::tempdir().unwrap();
        let home = crate::home::Home(dir.path().to_path_buf());
        let mut queries = 0;
        for check in 0..12 {
            let reading = antimalware_signature_age_days_v2_with(
                installed(20, "5367"),
                Some(&home),
                crate::checks::Run::Background {
                    web_protection: None,
                },
                1_000 + i64::from(check) * 300,
                || {
                    queries += 1;
                    Some(no_update())
                },
            );
            assert_eq!(reading.value, ControlValue::Integer(0));
            assert!(reading.causes.contains(&Cause::XProtectFrom {
                version: "5367".to_owned(),
                date: "2026-12-01".to_owned(),
            }));
        }
        assert_eq!(queries, 1);
        let after_six_hours = antimalware_signature_age_days_v2_with(
            installed(21, "5367"),
            Some(&home),
            crate::checks::Run::Background {
                web_protection: None,
            },
            1_000 + crate::update_answer::MAX_AGE_SECONDS,
            || {
                queries += 1;
                Some((
                    "* Label: XProtectPlistConfigData_5400\n".into(),
                    String::new(),
                ))
            },
        );
        assert_eq!(queries, 2);
        assert_eq!(after_six_hours.value, ControlValue::Integer(21));
    }

    #[test]
    fn foreground_queries_and_replaces_the_cached_answer() {
        let dir = tempfile::tempdir().unwrap();
        let home = crate::home::Home(dir.path().to_path_buf());
        crate::update_answer::store(
            &home,
            crate::update_answer::Answer::NonePending,
            "5367",
            1_000,
        )
        .unwrap();
        let mut queries = 0;
        let foreground = antimalware_signature_age_days_v2_with(
            installed(20, "5367"),
            Some(&home),
            crate::checks::Run::Foreground,
            1_001,
            || {
                queries += 1;
                Some((
                    "* Label: XProtectPlistConfigData_5400\nsurprise\n".into(),
                    String::new(),
                ))
            },
        );
        assert_eq!(queries, 1);
        assert_eq!(foreground.value, ControlValue::Integer(20));
        assert!(foreground.causes.contains(&Cause::XProtectPending {
            label: "XProtectPlistConfigData_5400".into()
        }));
        let reused = antimalware_signature_age_days_v2_with(
            installed(24, "5367"),
            Some(&home),
            crate::checks::Run::Background {
                web_protection: None,
            },
            1_002,
            || panic!("a fresh foreground answer must be reused"),
        );
        assert_eq!(reused.value, ControlValue::Integer(24));
        assert!(reused.causes.contains(&Cause::XProtectPending {
            label: "XProtectPlistConfigData_5400".into()
        }));
    }

    #[test]
    fn failed_or_unclear_queries_are_not_cached_and_are_retried() {
        let dir = tempfile::tempdir().unwrap();
        let home = crate::home::Home(dir.path().to_path_buf());
        crate::update_answer::store(
            &home,
            crate::update_answer::Answer::NonePending,
            "5367",
            1_000 - crate::update_answer::MAX_AGE_SECONDS,
        )
        .unwrap();
        let previous = std::fs::read(home.file(crate::update_answer::FILE)).unwrap();
        let mut queries = 0;
        for response in [None, Some(("unexpected output".into(), String::new()))] {
            let reading = antimalware_signature_age_days_v2_with(
                installed(20, "5367"),
                Some(&home),
                crate::checks::Run::Background {
                    web_protection: None,
                },
                1_000 + i64::from(queries),
                || {
                    queries += 1;
                    response.clone()
                },
            );
            assert_eq!(reading.value, ControlValue::Integer(20));
            assert_eq!(
                std::fs::read(home.file(crate::update_answer::FILE)).unwrap(),
                previous
            );
            assert_eq!(
                crate::update_answer::recent(&home, "5367", 1_000 + i64::from(queries)),
                None
            );
        }
        assert_eq!(queries, 2);
    }

    #[test]
    fn a_preview_queries_without_writing_and_unknown_version_one_does_not_query() {
        let dir = tempfile::tempdir().unwrap();
        let home = crate::home::Home(dir.path().to_path_buf());
        let mut queries = 0;
        let preview = antimalware_signature_age_days_v2_with(
            installed(20, "5367"),
            None,
            crate::checks::Run::Foreground,
            1_000,
            || {
                queries += 1;
                Some(no_update())
            },
        );
        assert_eq!(preview.value, ControlValue::Integer(0));
        assert_eq!(queries, 1);

        let unknown = antimalware_signature_age_days_v2_with(
            unknown_reading(),
            Some(&home),
            crate::checks::Run::Background {
                web_protection: None,
            },
            1_001,
            || {
                queries += 1;
                Some(no_update())
            },
        );
        assert_eq!(unknown.value, ControlValue::from("unknown"));
        assert_eq!(queries, 1);
    }
}
