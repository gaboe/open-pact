use std::fs;
use std::time::Duration;

use open_pact_core::ControlValue;
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;

use super::common::{bounded_age, parse_groups};
use super::exec::run_status;

const XPROTECT: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist";
const REMEDIATOR: &str =
    "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect";
const HISTORY: &str = "/Library/Receipts/InstallHistory.plist";
const SCAN_SERVICE: &str = "com.apple.XProtect.daemon.scan";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";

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

pub fn remote_wipe() -> ControlValue {
    let Some(result) = run_status(SYSTEM_PROFILER, &["-json", "SPHardwareDataType"]) else {
        return "unknown".into();
    };
    if !result.success {
        return "unknown".into();
    }
    parse_activation_lock(&result.text)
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

pub fn os_auto_updates() -> ControlValue {
    let values = [
        "AutomaticCheckEnabled",
        "ConfigDataInstall",
        "CriticalUpdateInstall",
    ]
    .map(update_setting);
    parse_update_flags(values[0], values[1], values[2])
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
pub fn antimalware_realtime() -> ControlValue {
    parse_realtime(antimalware_active())
}
fn parse_realtime(active: &str) -> ControlValue {
    match active {
        "yes" => "on",
        "no" => "off",
        _ => "unknown",
    }
    .into()
}
pub fn work_account() -> ControlValue {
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

pub fn uptime_days() -> ControlValue {
    command("/usr/sbin/sysctl", &["-n", "kern.boottime"]).map_or_else(
        || "unknown".into(),
        |s| parse_boot_time(&s, OffsetDateTime::now_utc().unix_timestamp()),
    )
}
fn parse_boot_time(text: &str, now: i64) -> ControlValue {
    text.trim()
        .strip_prefix("{ sec = ")
        .and_then(|s| s.split_once(','))
        .and_then(|(s, _)| s.trim().parse::<i64>().ok())
        .filter(|boot| *boot > 0 && *boot <= now)
        .map_or_else(
            || "unknown".into(),
            |boot| bounded_age((now - boot) / 86400, i32::MAX),
        )
}

pub fn password_min_length() -> ControlValue {
    command("/usr/bin/pwpolicy", &["getaccountpolicies"])
        .map_or_else(|| "unknown".into(), |text| parse_pwpolicy_min_length(&text))
}

/// Reads the global account policy plist. Each `policyAttributePassword matches '.{N,}'` rule
/// requires N characters, and every rule must hold, so the largest N is the enforced minimum.
/// A length rule in a shape this parser does not know makes the result `unknown`.
fn parse_pwpolicy_min_length(text: &str) -> ControlValue {
    const RULE: &str = "policyAttributePassword matches ";
    if !text.contains("<plist") || !text.contains("</plist>") {
        return "unknown".into();
    }
    if ["minchars", "minimumlength"]
        .iter()
        .any(|key| text.to_ascii_lowercase().contains(key))
    {
        return "unknown".into();
    }
    let mut longest = 0;
    for line in text.lines() {
        let Some((_, rule)) = line.split_once(RULE) else {
            continue;
        };
        let rule = rule.split("</string>").next().unwrap_or_default();
        let rule = rule.replace("&apos;", "'").replace("&#39;", "'");
        let Some(pattern) = rule
            .trim()
            .strip_prefix('\'')
            .and_then(|r| r.strip_suffix('\''))
        else {
            return "unknown".into();
        };
        let pattern = pattern.trim_start_matches('^').trim_end_matches('$');
        if !pattern.starts_with(".{") {
            continue;
        }
        let Some(length) = pattern
            .strip_prefix(".{")
            .and_then(|r| r.strip_suffix('}').or_else(|| r.strip_suffix("}+")))
            .and_then(|r| r.split_once(','))
            .filter(|(_, max)| max.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|(min, _)| min.parse::<i32>().ok())
        else {
            return "unknown".into();
        };
        longest = longest.max(length);
    }
    if longest == 0 {
        "none".into()
    } else {
        longest.into()
    }
}

/// The longest minimum that the app writes. A larger number is a typing error of a manifest.
const MAX_MIN_LENGTH: i32 = 1000;
const OWN_POLICY_ID: &str = "org.open-pact.password-min-length";

/// The plist text for `pwpolicy setaccountpolicies` that makes the global account policy require
/// `min` characters. `text` is the output of `pwpolicy getaccountpolicies`; the first line
/// ("Getting global account policies") is dropped. Every `policyAttributePassword matches '.{k,}'`
/// rule (also `'.{k,}+'`) gets `k = min`. When no such rule exists, one rule with its own
/// identifier is added to `policyCategoryPasswordContent`, and that array is created when it is missing.
/// Everything else stays as it was. A policy in a shape that this function does not know is an
/// error, and so is one that the check reads as unknown: nothing is written that the check cannot
/// read back as `min`.
pub fn password_policy_with_min_length(text: &str, min: i32) -> Result<String, String> {
    const RULE: &str = "policyAttributePassword matches ";
    if !(1..=MAX_MIN_LENGTH).contains(&min) {
        return Err(format!("A minimum length of {min} is not valid."));
    }
    let start = text
        .find("<?xml")
        .or_else(|| text.find("<plist"))
        .ok_or("The account policy is not a property list.")?;
    let text = &text[start..];
    if !text.contains("<plist") || !text.contains("</plist>") {
        return Err("The account policy is not a property list.".into());
    }
    let lowered = text.to_ascii_lowercase();
    if ["minchars", "minimumlength"]
        .iter()
        .any(|key| lowered.contains(key))
    {
        return Err(
            "The account policy sets a length in a way that this app does not change.".into(),
        );
    }
    let mut changed = false;
    let mut rewritten = String::with_capacity(text.len() + 512);
    for line in text.split_inclusive('\n') {
        let Some(at) = line.find(RULE) else {
            rewritten.push_str(line);
            continue;
        };
        let rule_start = at + RULE.len();
        let rule_end = line[rule_start..]
            .find("</string>")
            .map_or(line.len(), |end| rule_start + end);
        let raw = &line[rule_start..rule_end];
        let decoded = raw.replace("&apos;", "'").replace("&#39;", "'");
        let pattern = decoded
            .trim()
            .strip_prefix('\'')
            .and_then(|r| r.strip_suffix('\''))
            .ok_or(
                "A password rule of the account policy is in a shape that this app does not read.",
            )?;
        let pattern = pattern.trim_start_matches('^').trim_end_matches('$');
        if !pattern.starts_with(".{") {
            rewritten.push_str(line);
            continue;
        }
        let bounds = pattern
            .strip_prefix(".{")
            .and_then(|r| r.strip_suffix('}').or_else(|| r.strip_suffix("}+")))
            .and_then(|r| r.split_once(','))
            .filter(|(min, max)| {
                !min.is_empty()
                    && min.bytes().all(|b| b.is_ascii_digit())
                    && max.bytes().all(|b| b.is_ascii_digit())
            })
            .ok_or(
                "A length rule of the account policy is in a shape that this app does not read.",
            )?;
        if bounds.1.parse::<i32>().is_ok_and(|max| max < min) {
            return Err(
                "A length rule of the account policy has a maximum below the minimum.".into(),
            );
        }
        // The first ".{" of the raw rule is the one that the decoded pattern starts with.
        let digits = raw
            .find(".{")
            .map(|open| open + 2)
            .and_then(|from| Some((from, from + raw[from..].find(',')?)))
            .ok_or(
                "A length rule of the account policy is in a shape that this app does not read.",
            )?;
        rewritten.push_str(&line[..rule_start + digits.0]);
        rewritten.push_str(&min.to_string());
        rewritten.push_str(&line[rule_start + digits.1..]);
        changed = true;
    }
    if changed {
        return Ok(rewritten);
    }
    add_own_rule(&rewritten, min)
}

fn add_own_rule(text: &str, min: i32) -> Result<String, String> {
    const KEY: &str = "<key>policyCategoryPasswordContent</key>";
    let rule = format!(
        "\t\t<dict>\n\t\t\t<key>policyContent</key>\n\t\t\t<string>policyAttributePassword matches '.{{{min},}}+'</string>\n\t\t\t<key>policyContentDescription</key>\n\t\t\t<dict>\n\t\t\t\t<key>en</key>\n\t\t\t\t<string>Enter a password that is {min} characters or more.</string>\n\t\t\t</dict>\n\t\t\t<key>policyIdentifier</key>\n\t\t\t<string>{OWN_POLICY_ID}</string>\n\t\t</dict>\n"
    );
    let unknown = || "The account policy is in a shape that this app does not read.".to_owned();
    if let Some(key) = text.find(KEY) {
        let after = key + KEY.len();
        let rest = &text[after..];
        let trimmed = rest.trim_start();
        let at = after + (rest.len() - trimmed.len());
        if trimmed.starts_with("<array/>") {
            let end = at + "<array/>".len();
            return Ok(format!(
                "{}\n\t<array>\n{rule}\t</array>{}",
                text[..at].trim_end_matches([' ', '\t', '\n']),
                &text[end..]
            ));
        }
        if !trimmed.starts_with("<array>") {
            return Err(unknown());
        }
        // The array ends at its own closing tag: the nesting of arrays inside it is counted.
        let mut depth = 0;
        let mut cursor = at;
        let close = loop {
            let open = text[cursor..].find("<array>").map(|n| cursor + n);
            let shut = text[cursor..].find("</array>").map(|n| cursor + n);
            match (open, shut) {
                (Some(open), Some(shut)) if open < shut => {
                    depth += 1;
                    cursor = open + "<array>".len();
                }
                (_, Some(shut)) => {
                    depth -= 1;
                    if depth == 0 {
                        break shut;
                    }
                    cursor = shut + "</array>".len();
                }
                _ => return Err(unknown()),
            }
        };
        // The closing tag keeps its own indentation; the new rule goes in front of that line.
        let line_start = text[..close].rfind('\n').map_or(close, |n| n + 1);
        let at_line_start = text[line_start..close].trim().is_empty();
        let insert = if at_line_start { line_start } else { close };
        let rule = if at_line_start {
            rule
        } else {
            format!("\n{rule}")
        };
        return Ok(format!("{}{rule}{}", &text[..insert], &text[insert..]));
    }
    // No password content at all: the array goes in at the end of the top-level dictionary.
    let plist_end = text.rfind("</plist>").ok_or_else(unknown)?;
    let body = &text[..plist_end];
    if let Some(empty) = body.rfind("<dict/>")
        && body[empty + "<dict/>".len()..].trim().is_empty()
    {
        return Ok(format!(
            "{}<dict>\n\t{KEY}\n\t<array>\n{rule}\t</array>\n</dict>\n{}",
            &text[..empty],
            &text[plist_end..]
        ));
    }
    let close = body.rfind("</dict>").ok_or_else(unknown)?;
    if !body[close + "</dict>".len()..].trim().is_empty() {
        return Err(unknown());
    }
    let line_start = text[..close].rfind('\n').map_or(close, |n| n + 1);
    let fresh = format!("\t{KEY}\n\t<array>\n{rule}\t</array>\n");
    Ok(format!(
        "{}{fresh}{}",
        &text[..line_start],
        &text[line_start..]
    ))
}

pub fn preboot_auth() -> ControlValue {
    command("/usr/bin/fdesetup", &["status"])
        .map_or("unknown", |s| parse_preboot(&s))
        .into()
}

fn parse_preboot(text: &str) -> &'static str {
    match text.trim() {
        "FileVault is On." => "user_secret",
        "FileVault is Off." => "none",
        _ => "unknown",
    }
}

pub fn antimalware_active() -> &'static str {
    let bundle = fs::metadata(XPROTECT);
    let remediator = fs::metadata(REMEDIATOR);
    if [&bundle, &remediator].iter().any(|m| {
        m.as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    }) {
        return "no";
    }
    if bundle.is_err() || remediator.is_err() {
        return "unknown";
    }
    let Some(disabled) = command("/bin/launchctl", &["print-disabled", "system"]) else {
        return "unknown";
    };
    let service = command(
        "/bin/launchctl",
        &["print", "system/com.apple.XProtect.daemon.scan"],
    );
    parse_xprotect(&disabled, service.as_deref())
}

fn parse_xprotect(disabled: &str, service: Option<&str>) -> &'static str {
    if !disabled.contains("disabled services = {") || !disabled.trim_end().ends_with('}') {
        return "unknown";
    }
    for line in disabled.lines().map(str::trim) {
        if let Some((name, value)) = line.split_once(" => ")
            && name
                .trim_matches('"')
                .to_ascii_lowercase()
                .starts_with("com.apple.xprotect")
        {
            match value {
                "true" | "disabled" => return "no",
                "false" | "enabled" => (),
                _ => return "unknown",
            }
        }
    }
    match service {
        // An on-demand daemon can be idle between scans. It must still be registered.
        Some(text)
            if text.contains(SCAN_SERVICE)
                && text.contains("program = ")
                && !text.lines().map(str::trim).any(|line| {
                    // A daemon that is running has not exited yet, so it has no exit code to fail.
                    line.strip_prefix("last exit code = ").is_some_and(|code| {
                        code != "(never exited)" && code.parse::<i32>() != Ok(0)
                    }) || line == "state = spawn scheduled"
                }) =>
        {
            "yes"
        }
        _ => "unknown",
    }
}

pub fn antimalware_signature_age_days() -> ControlValue {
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
        return "unknown".into();
    };
    let Some(history) = command("/usr/bin/plutil", &["-p", HISTORY]) else {
        return "unknown".into();
    };
    parse_signature_age(&history, version.trim(), OffsetDateTime::now_utc())
}

fn parse_signature_age(
    history: &str,
    installed_version: &str,
    now: OffsetDateTime,
) -> ControlValue {
    if !history.trim_start().starts_with('[') || !history.trim_end().ends_with(']') {
        return "unknown".into();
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
    last.map_or_else(
        || "unknown".into(),
        |date| {
            if date > now {
                "unknown".into()
            } else {
                bounded_age((now - date).whole_days(), 3650)
            }
        },
    )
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
fn scan_age_value(events: &[RemediatorEvent], now: OffsetDateTime) -> ControlValue {
    let mut newest = None;
    for event in events {
        match event.status.as_str() {
            "PluginCanceled" => {}
            "Success" | "NoThreatDetected" | "ThreatDetected" => {
                newest = newest.max(Some(event.time));
            }
            _ => return "unknown".into(),
        }
    }
    match newest {
        Some(time) if time <= now => bounded_age((now - time).whole_days(), 3650),
        _ => "unknown".into(),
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
fn oldest_record_age(
    mut read: impl FnMut(Option<&str>) -> Option<LogRead>,
    now: OffsetDateTime,
) -> ControlValue {
    let Some(Some(candidate)) = read(None).and_then(|first| oldest_log_event(&first, now)) else {
        return "unknown".into();
    };
    let confirmed = read(Some(&log_end_after(candidate)))
        .filter(|second| !second.cut)
        .and_then(|second| oldest_log_event(&second, now))
        == Some(Some(candidate));
    if confirmed {
        bounded_age((now - candidate).whole_days(), i32::MAX)
    } else {
        "unknown".into()
    }
}

pub fn log_oldest_record_days() -> ControlValue {
    oldest_record_age(read_oldest_log, OffsetDateTime::now_utc())
}

pub fn antimalware_full_scan_age_days() -> ControlValue {
    remediator_events().map_or_else(
        || "unknown".into(),
        |events| scan_age_value(&events, OffsetDateTime::now_utc()),
    )
}

pub fn web_protection() -> ControlValue {
    super::browsers::macos().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filevault_preboot() {
        assert_eq!(parse_preboot("FileVault is On.\n"), "user_secret");
        assert_eq!(parse_preboot("FileVault is Off.\n"), "none");
        assert_eq!(
            parse_preboot("FileVault is On.\nEncryption in progress"),
            "unknown"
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
        println!("log_oldest_record_days = {:?}", log_oldest_record_days());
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
mod password_policy {
    use super::*;

    const DEFAULT_POLICY: &str = include_str!("fixtures/pwpolicy_default.plist");

    fn length_of(plist: &str) -> String {
        parse_pwpolicy_min_length(plist).to_string()
    }

    #[test]
    fn the_default_policy_gets_its_rule_raised_and_nothing_else_changes() {
        assert_eq!(length_of(DEFAULT_POLICY), "4");
        let set = password_policy_with_min_length(DEFAULT_POLICY, 12).unwrap();
        assert_eq!(length_of(&set), "12");
        let body = DEFAULT_POLICY
            .split_once('\n')
            .map(|(_, rest)| rest)
            .unwrap();
        assert_eq!(set, body.replace(".{4,}+", ".{12,}+"));
        assert!(set.contains("Gib ein Passwort ein, das aus mindestens vier Zeichen besteht."));
    }

    #[test]
    fn a_policy_without_a_length_rule_gets_one_rule_of_its_own() {
        let plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>policyCategoryPasswordContent</key>\n\t<array>\n\t\t<dict>\n\t\t\t<key>policyContent</key>\n\t\t\t<string>policyAttributePassword matches '[0-9]+'</string>\n\t\t\t<key>policyIdentifier</key>\n\t\t\t<string>example.digit</string>\n\t\t</dict>\n\t</array>\n</dict>\n</plist>\n";
        assert_eq!(length_of(plist), "none");
        let set = password_policy_with_min_length(plist, 10).unwrap();
        assert_eq!(length_of(&set), "10");
        assert!(set.contains("example.digit"));
        assert!(set.contains("org.open-pact.password-min-length"));
        assert!(set.contains("policyAttributePassword matches '[0-9]+'"));
        assert_eq!(set.matches("<array>").count(), 1);
        assert_eq!(set.matches("</array>").count(), 1);
        // A second run finds the rule of its own and raises it; it adds no second one.
        let again = password_policy_with_min_length(&set, 14).unwrap();
        assert_eq!(length_of(&again), "14");
        assert_eq!(
            again.matches("org.open-pact.password-min-length").count(),
            1
        );
    }

    #[test]
    fn a_policy_without_password_content_gets_the_array_and_the_rule() {
        let plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>policyCategoryAuthentication</key>\n\t<array/>\n</dict>\n</plist>\n";
        let set = password_policy_with_min_length(plist, 8).unwrap();
        assert_eq!(length_of(&set), "8");
        assert!(set.contains("policyCategoryAuthentication"));
        let empty = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict/>\n</plist>\n";
        assert_eq!(
            length_of(&password_policy_with_min_length(empty, 8).unwrap()),
            "8"
        );
        let empty_array = "<plist version=\"1.0\">\n<dict>\n\t<key>policyCategoryPasswordContent</key>\n\t<array/>\n</dict>\n</plist>\n";
        assert_eq!(
            length_of(&password_policy_with_min_length(empty_array, 9).unwrap()),
            "9"
        );
    }

    #[test]
    fn every_length_rule_gets_the_minimum() {
        let two = DEFAULT_POLICY.replace(
            "\t</array>\n</dict>",
            "\t\t<dict>\n\t\t\t<key>policyContent</key>\n\t\t\t<string>policyAttributePassword matches '^.{6,}$'</string>\n\t\t\t<key>policyIdentifier</key>\n\t\t\t<string>example.second</string>\n\t\t</dict>\n\t</array>\n</dict>",
        );
        assert_eq!(length_of(&two), "6");
        let set = password_policy_with_min_length(&two, 11).unwrap();
        assert_eq!(length_of(&set), "11");
        assert!(set.contains("'.{11,}+'"));
        assert!(set.contains("'^.{11,}$'"));
        assert!(!set.contains("{4,}") && !set.contains("{6,}"));
    }

    #[test]
    fn an_escaped_quote_in_a_rule_stays_as_it_was() {
        let plist = DEFAULT_POLICY.replace("'.{4,}+'", "&apos;.{4,}+&apos;");
        let set = password_policy_with_min_length(&plist, 9).unwrap();
        assert!(set.contains("matches &apos;.{9,}+&apos;"));
        assert_eq!(length_of(&set), "9");
    }

    #[test]
    fn the_result_never_holds_a_key_that_the_check_reads_as_unknown() {
        for text in [DEFAULT_POLICY, "<plist><dict/></plist>"] {
            let set = password_policy_with_min_length(text, 10).unwrap();
            let lowered = set.to_ascii_lowercase();
            assert!(!lowered.contains("minchars") && !lowered.contains("minimumlength"));
        }
        let unknown = DEFAULT_POLICY.replace("policyContent</key>", "minChars</key>");
        assert!(password_policy_with_min_length(&unknown, 10).is_err());
    }

    #[test]
    fn a_policy_that_is_not_understood_is_an_error_and_never_a_guess() {
        for text in [
            "",
            "garbage",
            "Getting global account policies\nnothing here",
            "<plist><dict>",
        ] {
            assert!(password_policy_with_min_length(text, 10).is_err(), "{text}");
        }
        let odd = DEFAULT_POLICY.replace("'.{4,}+'", "'.{x,}+'");
        assert!(password_policy_with_min_length(&odd, 10).is_err());
        let capped = DEFAULT_POLICY.replace("'.{4,}+'", "'.{4,8}'");
        assert!(password_policy_with_min_length(&capped, 10).is_err());
        assert!(password_policy_with_min_length(DEFAULT_POLICY, 0).is_err());
        assert!(password_policy_with_min_length(DEFAULT_POLICY, 100_000).is_err());
    }
}
