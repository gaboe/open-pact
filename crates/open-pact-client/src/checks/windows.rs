use std::collections::BTreeMap;
use std::sync::OnceLock;

#[cfg(test)]
use super::buckets;
use super::buckets::Lock;
use super::{Cause, Reading};
use open_pact_core::ControlValue;
use time::Date;
#[cfg(any(windows, test))]
mod logic;
#[cfg(windows)]
mod native;

/// The values of the checks of this machine: one string per key. `native` reads them; the
/// parsers below turn each string into a control value.
struct Batch {
    values: BTreeMap<String, String>,
    diagnostics: String,
    completed: bool,
}

static VALUES: OnceLock<Batch> = OnceLock::new();

pub fn os_auto_updates() -> ControlValue {
    metric("os_auto_updates", &["on", "off"])
}
pub fn antimalware_realtime() -> ControlValue {
    metric("antimalware_realtime", &["on", "off"])
}
pub fn work_account() -> ControlValue {
    metric("work_account", &["admin", "standard"])
}
pub fn uptime_days() -> ControlValue {
    number("uptime_days", i32::MAX, false)
}
pub fn password_min_length() -> ControlValue {
    parse_min_length(value("password_min_length").unwrap_or_default())
}
fn parse_min_length(text: &str) -> ControlValue {
    match parse_number(text, i32::MAX, false) {
        ControlValue::Integer(0) => "none".into(),
        other => other,
    }
}
pub fn antimalware_active_threats() -> ControlValue {
    number("antimalware_active_threats", i32::MAX, false)
}
fn metric(key: &str, allowed: &[&str]) -> ControlValue {
    parse_metric(value(key).unwrap_or_default(), allowed)
}
fn parse_metric(text: &str, allowed: &[&str]) -> ControlValue {
    if allowed.contains(&text) {
        text.into()
    } else {
        "unknown".into()
    }
}
/// `log_clear_events`: `none`, or entries joined by `;`. `1102:<epoch>` is the newest clear event of
/// the Security log. `104:<epoch>:<Channel>` is a System event 104, which Windows also writes when
/// another log, such as Application, is cleared. A 104 counts when its event data names the System
/// log, and when it names no log (an empty or unreadable name): the cleared log is then unknown. The result is the time of the newest event that counts, `null` when none does, and
/// `unknown` for a malformed entry.
fn parse_clear_events(text: &str) -> ControlValue {
    if text == "none" {
        return ControlValue::Null;
    }
    let mut newest: Option<i64> = None;
    for entry in text.split(';') {
        let parts: Vec<&str> = entry.split(':').collect();
        let (epoch, counts) = match parts.as_slice() {
            ["1102", epoch] => (*epoch, true),
            ["104", epoch, channel] => (
                *epoch,
                channel.is_empty() || channel.eq_ignore_ascii_case("System"),
            ),
            _ => return "unknown".into(),
        };
        if epoch.is_empty() || !epoch.bytes().all(|c| c.is_ascii_digit()) {
            return "unknown".into();
        }
        let Some(epoch) = epoch.parse::<i64>().ok().filter(|e| *e > 0) else {
            return "unknown".into();
        };
        if counts {
            newest = newest.max(Some(epoch));
        }
    }
    let Some(newest) = newest else {
        return ControlValue::Null;
    };
    let Ok(time) = time::OffsetDateTime::from_unix_timestamp(newest) else {
        return "unknown".into();
    };
    parse_log_cleared(&format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    ))
}
fn parse_log_cleared(text: &str) -> ControlValue {
    if text == "null" {
        return ControlValue::Null;
    }
    if text.ends_with('Z') && open_pact_core::timestamp::is_rfc3339(text) {
        text.into()
    } else {
        "unknown".into()
    }
}

pub fn disk_encryption() -> Reading {
    let bitlocker = value("bitlocker");
    let value: ControlValue = bitlocker.map_or("unknown", parse_bitlocker).into();
    // A standard-user token reads 0 for every state, so a 0 without the right is no answer.
    needs_admin(value, bitlocker == Some("0"))
}

pub fn firewall() -> ControlValue {
    value("firewall").map_or("unknown", parse_firewall).into()
}

/// A lock timeout set by policy wins over the user's secure screen saver.
pub fn screen_lock() -> Reading {
    let (lock, causes) = lock();
    Reading {
        value: lock.bucket().into(),
        causes,
    }
}

/// `screen_lock@2`: the same setting in whole minutes.
pub fn screen_lock_minutes() -> Reading {
    let (lock, causes) = lock();
    Reading {
        value: lock.minutes(),
        causes,
    }
}

/// The lock of this computer and the facts that decide it. An unreadable setting has no cause.
fn lock() -> (Lock, Vec<Cause>) {
    match value("lock_policy") {
        Some("!") | None => return (Lock::Unknown, Vec::new()),
        Some(value) if !value.is_empty() => match parse_dword(value) {
            Some(seconds) if seconds > 0 => {
                return (
                    Lock::Seconds(u64::from(seconds)),
                    vec![Cause::LockPolicy {
                        secs: u64::from(seconds),
                    }],
                );
            }
            Some(_) => {}
            None => return (Lock::Unknown, Vec::new()),
        },
        _ => {}
    }
    screen_savers_lock(value("screen_savers").unwrap_or_default())
}

/// Whether this run had no administrator right. A batch that does not say, such as a fixture, is
/// not judged.
fn without_admin() -> bool {
    value("admin") == Some("0")
}

/// `value` with `NeedsAdmin` when it is `unknown`, the run had no administrator right, and
/// `gated` says that the read is one that needs it.
fn needs_admin(value: ControlValue, gated: bool) -> Reading {
    let causes = if gated && value == "unknown" && without_admin() {
        vec![Cause::NeedsAdmin]
    } else {
        Vec::new()
    };
    Reading { value, causes }
}

pub fn os_supported() -> ControlValue {
    value("os")
        .map_or("unknown", |data| {
            parse_os_supported(data, time::OffsetDateTime::now_utc().date())
        })
        .into()
}

pub fn os_patch_age_days() -> Reading {
    needs_admin(
        parse_patch_age(
            value("patch_date").unwrap_or_default(),
            time::OffsetDateTime::now_utc().date(),
        ),
        true,
    )
}

fn parse_patch_age(text: &str, today: Date) -> ControlValue {
    parse_last_update(text)
        .and_then(|date| {
            let days = (today - date).whole_days();
            i32::try_from(days)
                .ok()
                .filter(|days| (0..=3650).contains(days))
                .map(ControlValue::Integer)
        })
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
pub(super) fn contract_patch_age(
    last: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> ControlValue {
    buckets::elapsed_age_days(last, now, 3650)
}

pub fn auto_login() -> ControlValue {
    value("autologin")
        .map_or("unknown", |value| {
            if value == "!" {
                "unknown"
            } else {
                parse_auto_login(value)
            }
        })
        .into()
}

pub fn secure_boot() -> ControlValue {
    value("secure_boot")
        .filter(|v| *v != "!")
        .and_then(parse_dword)
        .map_or("unknown", |v| match v {
            0 => "off",
            1 => "on",
            _ => "unknown",
        })
        .into()
}

pub fn antimalware_active() -> ControlValue {
    value("antimalware")
        .map_or("unknown", parse_antimalware)
        .into()
}

pub fn web_protection() -> ControlValue {
    super::browsers::windows(
        value("smartscreen").unwrap_or_default(),
        value("browsers").unwrap_or_default(),
    )
    .into()
}

pub fn preboot_auth() -> Reading {
    needs_admin(
        parse_preboot(value("preboot").unwrap_or_default()).into(),
        true,
    )
}

pub fn antimalware_signature_age_days() -> ControlValue {
    number("signature_days", 3650, false)
}

pub fn antimalware_full_scan_age_days() -> ControlValue {
    number("full_scan_days", 3650, false)
}

pub fn log_oldest_record_days() -> Reading {
    needs_admin(
        parse_retention(value("log_retention").unwrap_or_default()),
        true,
    )
}

/// `log_oldest_record_days@3`: the age of the oldest record, or `since_install` when the logs
/// reach back to the Windows install and were never cleared. `declared` tells whether the output
/// of the rule lists `since_install`. The decision uses nothing else from the manifest.
pub fn log_oldest_record_days_v3(declared: bool) -> Reading {
    needs_admin(
        parse_retention_v3(
            value("log_retention").unwrap_or_default(),
            value("log_oldest_epochs").unwrap_or_default(),
            value("os_install_epoch").unwrap_or_default(),
            value("log_clear_events").unwrap_or_default(),
            time::OffsetDateTime::now_utc(),
            declared,
        ),
        true,
    )
}

pub fn process_audit() -> Reading {
    needs_admin(
        parse_process_audit(value("process_audit").unwrap_or_default()).into(),
        true,
    )
}

pub fn powershell_logging() -> ControlValue {
    parse_logging(value("powershell_logging").unwrap_or_default()).into()
}

pub fn log_cleared() -> Reading {
    needs_admin(
        parse_log_cleared(value("log_cleared").unwrap_or_default()),
        true,
    )
}

#[cfg(target_os = "windows")]
pub(super) fn event_markers() -> super::EventMarkerReads {
    super::EventMarkerReads {
        security_log_cleared: event_marker_read("security_log_cleared_epoch"),
        antimalware_detection: event_marker_read("antimalware_detection_epoch"),
    }
}

#[cfg(target_os = "windows")]
fn event_marker_read(key: &str) -> super::EventMarkerRead {
    parse_event_marker_read(value(key))
}

#[cfg(any(target_os = "windows", test))]
fn parse_event_marker_read(value: Option<&str>) -> super::EventMarkerRead {
    value
        .and_then(parse_event_marker)
        .map(super::EventMarkerRead::Read)
        .unwrap_or_default()
}

#[cfg(any(target_os = "windows", test))]
fn parse_event_marker(value: &str) -> Option<Option<i64>> {
    if value == "none" {
        Some(None)
    } else {
        value.parse().ok().map(Some)
    }
}

fn number(key: &str, max: i32, none: bool) -> ControlValue {
    parse_number(value(key).unwrap_or_default(), max, none)
}

fn parse_number(text: &str, max: i32, none: bool) -> ControlValue {
    if none && text == "none" {
        return "none".into();
    }
    if text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
        return "unknown".into();
    }
    text.parse::<i32>()
        .ok()
        .filter(|v| *v <= max)
        .map(ControlValue::Integer)
        .unwrap_or_else(|| "unknown".into())
}

fn parse_preboot(text: &str) -> &'static str {
    let Some((status, types)) = text.split_once('|') else {
        return "unknown";
    };
    if status == "0" && types.is_empty() {
        return "none";
    }
    if status != "1" {
        return "unknown";
    }
    let types: Option<Vec<u32>> = types.split(',').map(|t| t.parse().ok()).collect();
    let Some(types) = types else {
        return "unknown";
    };
    // Recovery passwords do not establish the normal startup unlock method.
    if types.iter().any(|t| !matches!(t, 1..=10)) {
        return "unknown";
    }
    if types.contains(&1) {
        return "hardware_only";
    }
    if types.iter().any(|t| matches!(t, 2 | 5 | 7 | 9 | 10)) {
        return "unknown";
    }
    if types.iter().any(|t| matches!(t, 4 | 6 | 8)) {
        "user_secret"
    } else {
        "unknown"
    }
}

fn parse_retention(text: &str) -> ControlValue {
    let Some((security, system)) = text.split_once('|') else {
        return "unknown".into();
    };
    match (
        parse_number(security, i32::MAX, false),
        parse_number(system, i32::MAX, false),
    ) {
        (ControlValue::Integer(a), ControlValue::Integer(b)) => ControlValue::Integer(a.min(b)),
        _ => "unknown".into(),
    }
}

const DAY_SECONDS: i64 = 86_400;

/// `retention` is the `log_retention` read of version 2, `<Security days>|<System days>`. `oldest`
/// is `<Security epoch>|<System epoch>`, the Unix seconds of the oldest record of each log.
/// `install` is the Unix second of the Windows install; a time before 2000-01-01 is no install
/// time. `events` is the `log_clear_events` read. The result is the number of version 2, from
/// the exact time difference, unless `declared` (the output of the rule lists `since_install`),
/// the install time is readable and not after `now`, both oldest records lie within 1 day of the
/// install time (before or after), and no clear event counts (see `parse_clear_events`). A
/// computer whose logs were cleared keeps the number, also when the clear came on the first day.
/// A feature update moves the install time past older records and keeps the number too. The
/// number is also the result when the install time is unreadable. `unknown` when an oldest record
/// is unreadable or lies in the future.
fn parse_retention_v3(
    retention: &str,
    oldest: &str,
    install: &str,
    events: &str,
    now: time::OffsetDateTime,
    declared: bool,
) -> ControlValue {
    let Some((security, system)) = oldest.split_once('|') else {
        return "unknown".into();
    };
    let epoch = |text: &str| -> Option<i64> {
        (!text.is_empty() && text.bytes().all(|c| c.is_ascii_digit()))
            .then(|| text.parse().ok())
            .flatten()
    };
    let (Some(security), Some(system)) = (epoch(security), epoch(system)) else {
        return "unknown".into();
    };
    let now = now.unix_timestamp();
    if security.max(system) > now {
        return "unknown".into();
    }
    let days = parse_retention(retention);
    if !declared || parse_clear_events(events) != ControlValue::Null {
        return days;
    }
    // 2000-01-01T00:00:00Z.
    let Some(install) = epoch(install).filter(|install| (946_684_800..=now).contains(install))
    else {
        return days;
    };
    let near = |record: i64| (record - install).abs() <= DAY_SECONDS;
    if near(security) && near(system) {
        "since_install".into()
    } else {
        days
    }
}

fn parse_process_audit(text: &str) -> &'static str {
    let Some((flags, command_line)) = text.split_once('|') else {
        return "unknown";
    };
    let Some(flags) = parse_dword(flags).filter(|f| *f <= 7) else {
        return "unknown";
    };
    if !matches!(command_line, "" | "0" | "1") {
        return "unknown";
    }
    if flags & 1 != 0 && command_line == "1" {
        "on"
    } else {
        "off"
    }
}

fn parse_logging(text: &str) -> &'static str {
    let Some((machine, user)) = text.split_once('|') else {
        return "unknown";
    };
    if !machine.is_empty() {
        return match machine {
            "1" => "on",
            "0" => "off",
            _ => "unknown",
        };
    }
    let users = user.split(';').collect::<Vec<_>>();
    if users.iter().any(|value| matches!(*value, "" | "0")) {
        "off"
    } else if users.iter().all(|value| *value == "1") {
        "on"
    } else {
        "unknown"
    }
}

fn value(name: &str) -> Option<&'static str> {
    batch().values.get(name).map(String::as_str)
}

fn batch() -> &'static Batch {
    #[cfg(test)]
    if let Some(batch) = contract_adapter::batch() {
        return batch;
    }
    VALUES.get_or_init(|| {
        let batch = collect();
        if !batch.completed {
            eprintln!("warning: {}", batch.diagnostics);
        }
        batch
    })
}

/// Reads every value, and gives up on a section that is still running after a minute.
#[cfg(windows)]
fn collect() -> Batch {
    const BATCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
    let collected = native::start().finish(BATCH_TIMEOUT);
    Batch {
        values: collected.values,
        diagnostics: collected.diagnostics,
        completed: collected.completed,
    }
}

/// There are no native reads off Windows. The contract tests of this module feed their own values.
#[cfg(not(windows))]
fn collect() -> Batch {
    Batch {
        values: BTreeMap::new(),
        diagnostics: "no native Windows reads on this platform".to_owned(),
        completed: false,
    }
}

#[cfg(test)]
fn parse_values(out: &str) -> BTreeMap<String, String> {
    out.split_inclusive('\n')
        .filter_map(|line| {
            let line = line.strip_suffix('\n')?.trim_end_matches('\r');
            let (key, value) = line.split_once('\t')?;
            Some((key.to_string(), value.to_string()))
        })
        .collect()
}

pub fn parse_dword(value: &str) -> Option<u32> {
    let value = value.trim();
    value
        .strip_prefix("0x")
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .or_else(|| value.parse().ok())
}

pub fn parse_last_update(value: &str) -> Option<Date> {
    open_pact_core::timestamp::parse_date(value.trim())
}

/// The Shell property has no official value table, so unrecognized values stay unknown.
/// Measured as an administrator on Windows 11 24H2: 1 is protection on, 2 is a volume with no
/// encryption, 5 is an encrypted volume whose protectors are off, 6 is a locked volume, and 8 is
/// a fully encrypted volume waiting for activation: its key is stored in the clear.
/// A standard-user token reads 0 for every state.
pub fn parse_bitlocker(out: &str) -> &'static str {
    match out.trim() {
        "1" => "full",
        "3" | "4" => "partial",
        "2" | "5" | "7" | "8" => "none",
        _ => "unknown",
    }
}

pub fn parse_firewall(out: &str) -> &'static str {
    let profiles: Vec<&str> = out.split_whitespace().collect();
    if profiles.len() != 3 || !profiles.iter().all(|p| matches!(*p, "True" | "False")) {
        "unknown"
    } else if profiles.iter().all(|p| *p == "True") {
        "on"
    } else {
        "off"
    }
}

#[cfg(test)]
fn parse_screen_saver(
    active: Option<&str>,
    secure: Option<&str>,
    timeout: Option<&str>,
) -> &'static str {
    screen_saver_lock(active, secure, timeout).bucket()
}

fn screen_saver_lock(active: Option<&str>, secure: Option<&str>, timeout: Option<&str>) -> Lock {
    match (active, secure) {
        (Some("0"), _) | (Some("1"), Some("0")) => Lock::None,
        (Some("1"), Some("1")) => {
            timeout
                .and_then(|t| t.trim().parse::<u64>().ok())
                .map_or(Lock::Unknown, |seconds| {
                    if seconds == 0 {
                        Lock::None
                    } else {
                        Lock::Seconds(seconds)
                    }
                })
        }
        _ => Lock::Unknown,
    }
}

#[cfg(test)]
fn parse_screen_savers(data: &str) -> &'static str {
    screen_savers_lock(data).0.bucket()
}

/// The weakest screen saver lock of the users in `data`, and the facts that decide it: those of
/// the user whose saver is the weakest. A saver whose program is missing locks nothing, and one
/// that cannot be judged makes the whole answer unknown, with no cause. A record has an optional
/// fifth field: the letters of the settings that a policy set (see `registry_sections.rs`).
fn screen_savers_lock(data: &str) -> (Lock, Vec<Cause>) {
    if data.is_empty() {
        return (Lock::Unknown, Vec::new());
    }
    let mut weakest = Lock::Seconds(0);
    let mut causes = Vec::new();
    for user in data.split(';') {
        let fields: Vec<_> = user.split('|').collect();
        let (active, secure, timeout, executable, policy) = match fields.as_slice() {
            [active, secure, timeout, executable] => (active, secure, timeout, executable, &""),
            [active, secure, timeout, executable, policy] => {
                (active, secure, timeout, executable, policy)
            }
            _ => return (Lock::Unknown, Vec::new()),
        };
        let (lock, mut user_causes) = match (*active, *executable) {
            ("!", _) => (Lock::Unknown, Vec::new()),
            // Windows starts no saver without a saver program, so nothing locks.
            (_, "none") => (Lock::None, vec![Cause::SaverNone]),
            // Nor without an active flag: a missing flag is a saver that is off.
            ("", _) => (Lock::None, vec![Cause::SaverOff]),
            _ => {
                let lock = screen_saver_lock(Some(active), Some(secure), Some(timeout));
                match (lock, *executable) {
                    (Lock::None | Lock::Unknown, _) | (_, "valid") => {
                        (lock, saver_causes(lock, active, secure))
                    }
                    (_, "missing") => (Lock::None, vec![Cause::SaverFileMissing]),
                    _ => (Lock::Unknown, Vec::new()),
                }
            }
        };
        if lock == Lock::Unknown {
            return (Lock::Unknown, Vec::new());
        }
        // The user cannot change the setting that decides when a policy set it: the card then
        // sends the user to IT, not to the dialog.
        if user_causes
            .iter()
            .filter_map(decided_by)
            .any(|letter| policy.contains(letter))
        {
            user_causes.insert(0, Cause::SaverByPolicy);
        }
        let combined = weakest.weaker(lock);
        if combined == lock && combined != weakest {
            causes = user_causes;
        }
        weakest = combined;
    }
    (weakest, causes)
}

/// The letter of the setting that decides a cause: Active, Secure, Timeout or Executable. A setting
/// that is empty or missing is never a policy value, so `SaverNone` has none.
fn decided_by(cause: &Cause) -> Option<char> {
    match cause {
        Cause::SaverOff => Some('a'),
        Cause::SaverNotSecure => Some('s'),
        Cause::SaverNeverStarts | Cause::SaverWait { .. } => Some('t'),
        Cause::SaverFileMissing => Some('e'),
        _ => None,
    }
}

/// Why a readable screen saver gives `lock`: the setting that decides.
fn saver_causes(lock: Lock, active: &str, secure: &str) -> Vec<Cause> {
    match (lock, active, secure) {
        (Lock::None, "0", _) => vec![Cause::SaverOff],
        (Lock::None, "1", "0") => vec![Cause::SaverNotSecure],
        (Lock::None, ..) => vec![Cause::SaverNeverStarts],
        (Lock::Seconds(secs), ..) => vec![Cause::SaverWait { secs }],
        (Lock::Unknown, ..) => Vec::new(),
    }
}

struct Lifecycle {
    build: u32,
    version: &'static str,
    editions: &'static [&'static str],
    server: bool,
    end: (i32, u32, u32),
}

const CONSUMER: &[&str] = &[
    "Core",
    "CoreSingleLanguage",
    "Professional",
    "ProfessionalEducation",
    "ProfessionalWorkstation",
];
const ENTERPRISE: &[&str] = &["Enterprise", "Education", "ServerRdsh"];
const ENTERPRISE_IOT: &[&str] = &["Enterprise", "Education", "ServerRdsh", "IoTEnterprise"];
const LTSC: &[&str] = &["EnterpriseS"];
const IOT_LTSC: &[&str] = &["IoTEnterpriseS"];
const LTSC_IOT: &[&str] = &["EnterpriseS", "IoTEnterpriseS"];
const SERVER: &[&str] = &[
    "ServerStandard",
    "ServerDatacenter",
    "ServerStandardEval",
    "ServerDatacenterEval",
    "ServerAzureCor",
    "ServerDatacenterAzureEdition",
    "ServerSolution",
];

const LIFECYCLES: &[Lifecycle] = &[
    Lifecycle {
        build: 10240,
        version: "1507",
        editions: LTSC_IOT,
        server: false,
        end: (2025, 10, 14),
    },
    Lifecycle {
        build: 14393,
        version: "1607",
        editions: LTSC_IOT,
        server: false,
        end: (2026, 10, 13),
    },
    Lifecycle {
        build: 17763,
        version: "1809",
        editions: LTSC_IOT,
        server: false,
        end: (2029, 1, 9),
    },
    Lifecycle {
        build: 19044,
        version: "21H2",
        editions: LTSC,
        server: false,
        end: (2027, 1, 12),
    },
    Lifecycle {
        build: 19044,
        version: "21H2",
        editions: IOT_LTSC,
        server: false,
        end: (2032, 1, 13),
    },
    Lifecycle {
        build: 26100,
        version: "24H2",
        editions: LTSC,
        server: false,
        end: (2029, 10, 9),
    },
    Lifecycle {
        build: 26100,
        version: "24H2",
        editions: IOT_LTSC,
        server: false,
        end: (2034, 10, 10),
    },
    Lifecycle {
        build: 22000,
        version: "21H2",
        editions: CONSUMER,
        server: false,
        end: (2023, 10, 10),
    },
    Lifecycle {
        build: 22000,
        version: "21H2",
        editions: ENTERPRISE_IOT,
        server: false,
        end: (2024, 10, 8),
    },
    Lifecycle {
        build: 22621,
        version: "22H2",
        editions: CONSUMER,
        server: false,
        end: (2024, 10, 8),
    },
    Lifecycle {
        build: 22621,
        version: "22H2",
        editions: ENTERPRISE_IOT,
        server: false,
        end: (2025, 10, 14),
    },
    Lifecycle {
        build: 22631,
        version: "23H2",
        editions: CONSUMER,
        server: false,
        end: (2025, 11, 11),
    },
    Lifecycle {
        build: 22631,
        version: "23H2",
        editions: ENTERPRISE_IOT,
        server: false,
        end: (2026, 11, 10),
    },
    Lifecycle {
        build: 26100,
        version: "24H2",
        editions: CONSUMER,
        server: false,
        end: (2026, 10, 13),
    },
    Lifecycle {
        build: 26100,
        version: "24H2",
        editions: ENTERPRISE_IOT,
        server: false,
        end: (2027, 10, 12),
    },
    Lifecycle {
        build: 26200,
        version: "25H2",
        editions: CONSUMER,
        server: false,
        end: (2027, 10, 12),
    },
    Lifecycle {
        build: 26200,
        version: "25H2",
        editions: ENTERPRISE_IOT,
        server: false,
        end: (2028, 10, 10),
    },
    Lifecycle {
        build: 26300,
        version: "26H2",
        editions: CONSUMER,
        server: false,
        end: (2028, 10, 10),
    },
    Lifecycle {
        build: 26300,
        version: "26H2",
        editions: ENTERPRISE_IOT,
        server: false,
        end: (2029, 10, 9),
    },
    Lifecycle {
        build: 28000,
        version: "26H1",
        editions: CONSUMER,
        server: false,
        end: (2028, 3, 14),
    },
    Lifecycle {
        build: 28000,
        version: "26H1",
        editions: ENTERPRISE,
        server: false,
        end: (2029, 3, 13),
    },
    Lifecycle {
        build: 14393,
        version: "",
        editions: SERVER,
        server: true,
        end: (2027, 1, 12),
    },
    Lifecycle {
        build: 17763,
        version: "",
        editions: SERVER,
        server: true,
        end: (2029, 1, 9),
    },
    Lifecycle {
        build: 20348,
        version: "",
        editions: SERVER,
        server: true,
        end: (2031, 10, 14),
    },
    Lifecycle {
        build: 26100,
        version: "",
        editions: SERVER,
        server: true,
        end: (2034, 11, 14),
    },
];

pub fn parse_os_supported(data: &str, today: Date) -> &'static str {
    let fields: Vec<_> = data.split('|').collect();
    let [build, version, edition, install_type] = fields.as_slice() else {
        return "unknown";
    };
    let Ok(build) = build.parse::<u32>() else {
        return "unknown";
    };
    let server = match *install_type {
        "Client" => false,
        "Server" | "Server Core" => true,
        _ => return "unknown",
    };
    LIFECYCLES
        .iter()
        .find(|row| {
            row.build == build
                && row.server == server
                && row.editions.contains(edition)
                && (server || version.is_empty() || row.version == *version)
        })
        .and_then(|row| open_pact_core::timestamp::ymd(row.end.0, row.end.1, row.end.2))
        .map_or("unknown", |end| if today <= end { "yes" } else { "no" })
}

pub fn parse_auto_login(value: &str) -> &'static str {
    match value.trim() {
        "1" => "on",
        "0" | "" => "off",
        _ => "unknown",
    }
}

/// Security Center does not document `productState`; its bit layout is community-derived.
pub fn parse_antimalware(out: &str) -> &'static str {
    if out.trim() == "defender=yes" {
        return "yes";
    }
    let states: Vec<u32> = out
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    if states.is_empty() {
        "unknown"
    } else if states.iter().any(|s| (s >> 12) & 0xF == 1) {
        "yes"
    } else {
        "no"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{EventMarkerRead, EventMarkerReads};

    #[test]
    #[cfg(windows)]
    fn native_batch_emits_every_metric() {
        let batch = batch();
        eprintln!("{}", batch.diagnostics);
        assert!(batch.completed, "{}", batch.diagnostics);
        for key in [
            "bitlocker",
            "firewall",
            "antimalware",
            "secure_boot",
            "autologin",
            "screen_savers",
            "lock_policy",
            "os",
            "patch_date",
            "preboot",
            "signature_days",
            "full_scan_days",
            "os_auto_updates",
            "antimalware_realtime",
            "antimalware_active_threats",
            "work_account",
            "uptime_days",
            "password_min_length",
            "security_log_cleared_epoch",
            "antimalware_detection_epoch",
            "log_retention",
            "log_cleared",
            "log_oldest_epochs",
            "os_install_epoch",
            "log_clear_events",
            "process_audit",
            "powershell_logging",
            "smartscreen",
            "browsers",
        ] {
            assert!(
                batch.values.contains_key(key),
                "batch did not emit {key}; {}; emitted keys={:?}",
                batch.diagnostics,
                batch.values.keys().collect::<Vec<_>>()
            );
        }
    }

    #[test]
    #[cfg(windows)]
    fn native_batch_reads_a_plausible_install_time() {
        let install = value("os_install_epoch").unwrap_or_default();
        let epoch: i64 = install
            .parse()
            .unwrap_or_else(|_| panic!("os_install_epoch is {install:?}, not a number"));
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // 2000-01-01T00:00:00Z.
        assert!(epoch > 946_684_800 && epoch <= now, "{epoch}");
    }

    #[test]
    fn captured_windows_admin_batch_values() {
        let values = parse_values(concat!(
            "preboot\t0|\r\n",
            "signature_days\t0\r\n",
            "full_scan_days\tunknown\r\n",
            "security_log_cleared_epoch\t1792500000\r\n",
            "antimalware_detection_epoch\tnone\r\n",
            "log_retention\t12|12\r\n",
            "log_cleared\t2026-10-14T08:00:00Z\r\n",
            "log_clear_events\t1102:1792500000;104:1792400000:Application\r\n",
            "process_audit\t1|\r\n",
            "powershell_logging\t|\r\n",
        ));
        assert_eq!(parse_preboot(&values["preboot"]), "none");
        assert_eq!(
            parse_number(&values["signature_days"], 3650, false),
            ControlValue::Integer(0)
        );
        assert_eq!(
            parse_number(&values["full_scan_days"], 3650, false),
            "unknown"
        );
        assert_eq!(
            parse_event_marker(&values["security_log_cleared_epoch"]),
            Some(Some(1_792_500_000))
        );
        assert_eq!(
            parse_event_marker(&values["antimalware_detection_epoch"]),
            Some(None)
        );
        assert_eq!(parse_event_marker("unknown"), None);
        assert_eq!(
            parse_retention(&values["log_retention"]),
            ControlValue::Integer(12)
        );
        assert_eq!(
            parse_log_cleared(&values["log_cleared"]),
            "2026-10-14T08:00:00Z"
        );
        assert_eq!(
            parse_clear_events(&values["log_clear_events"]),
            "2026-10-20T12:40:00Z"
        );
        assert_eq!(parse_process_audit(&values["process_audit"]), "off");
        assert_eq!(parse_logging(&values["powershell_logging"]), "off");
    }

    #[test]
    fn screen_saver_records_measured_on_windows_11() {
        // Measured on a default Windows 11 Pro 24H2 account: the flag is 1 and nothing else is set.
        for (raw, expected) in [
            ("1|||none", "none"),
            ("|||none", "none"),
            ("1|1|300|none", "none"),
            ("1|1|300|valid", "le_5min"),
            ("1|1|300|unknown", "unknown"),
            ("!|1|300|valid", "unknown"),
        ] {
            assert_eq!(parse_screen_savers(raw), expected, "{raw}");
        }
    }

    #[test]
    #[cfg(windows)]
    fn native_batch_reads_the_local_password_policy() {
        let batch = batch();
        let text = batch.values.get("password_min_length").map(String::as_str);
        assert!(
            text.is_some_and(|text| text.parse::<u32>().is_ok()),
            "password_min_length={text:?}; {}",
            batch.diagnostics
        );
    }

    #[test]
    fn event_marker_reads_keep_sources_independent() {
        assert_eq!(
            parse_event_marker_read(Some("1792500000")),
            EventMarkerRead::Read(Some(1_792_500_000))
        );
        assert_eq!(
            parse_event_marker_read(Some("none")),
            EventMarkerRead::Read(None)
        );
        assert_eq!(
            parse_event_marker_read(Some("unknown")),
            EventMarkerRead::Unknown
        );
        assert_eq!(parse_event_marker_read(None), EventMarkerRead::Unknown);
        let reads = EventMarkerReads {
            security_log_cleared: parse_event_marker_read(Some("1792500000")),
            antimalware_detection: parse_event_marker_read(Some("unknown")),
        };
        assert_eq!(
            reads.security_log_cleared,
            EventMarkerRead::Read(Some(1_792_500_000))
        );
        assert_eq!(reads.antimalware_detection, EventMarkerRead::Unknown);
    }

    #[test]
    fn preboot_protectors_exclude_recovery_and_weak_unlock_paths() {
        for (raw, expected) in [
            ("0|", "none"),
            ("1|1,3", "hardware_only"),
            ("1|4,3", "user_secret"),
            ("1|6,3", "user_secret"),
            ("1|8,3", "user_secret"),
            ("1|1,4,3", "hardware_only"),
            ("1|3", "unknown"),
            ("1|2,4", "unknown"),
            ("1|0,4", "unknown"),
            ("1|", "unknown"),
            ("unknown", "unknown"),
            ("Access denied", "unknown"),
        ] {
            assert_eq!(parse_preboot(raw), expected, "{raw}");
        }
    }

    #[test]
    fn numeric_metrics_reject_missing_localized_and_out_of_range_values() {
        for (raw, expected) in [("0", 0), ("3", 3), ("3650", 3650)] {
            assert_eq!(
                parse_number(raw, 3650, false),
                ControlValue::Integer(expected)
            );
        }
        for raw in [
            "",
            "unknown",
            "!",
            "-1",
            "+1",
            "3.0",
            "3,0",
            "3651",
            "18446744073709551616",
            "none",
            "n/a",
        ] {
            assert_eq!(parse_number(raw, 3650, false), "unknown", "{raw}");
        }
        assert_eq!(
            parse_number("10000", 10000, false),
            ControlValue::Integer(10000)
        );
        assert_eq!(parse_number("10001", 10000, false), "unknown");
        assert_eq!(
            parse_number("8760", 8760, true),
            ControlValue::Integer(8760)
        );
        assert_eq!(parse_number("8761", 8760, true), "unknown");
        assert_eq!(parse_number("none", 8760, true), "none");
    }

    #[test]
    fn retention_needs_both_logs_and_reports_the_shorter_history() {
        assert_eq!(parse_retention("12|30"), ControlValue::Integer(12));
        assert_eq!(parse_retention("31|0"), ControlValue::Integer(0));
        assert_eq!(parse_retention("4000|5000"), ControlValue::Integer(4000));
        for raw in ["12|unknown", "unknown|12", "12|", "12", "12|30|40", "!"] {
            assert_eq!(parse_retention(raw), "unknown", "{raw}");
        }
    }

    #[test]
    fn retention_v3_reports_since_install_only_when_the_logs_reach_the_install() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let ago = |days: f64| (1_800_000_000_f64 - days * 86_400.0) as i64;
        let pair = |security: f64, system: f64| format!("{}|{}", ago(security), ago(system));
        // The `log_retention` read of the same records: whole days of each log.
        let retention =
            |security: f64, system: f64| format!("{}|{}", security as i64, system as i64);
        let run = |security: f64, system: f64, install: f64, declared: bool| {
            parse_retention_v3(
                &retention(security, system),
                &pair(security, system),
                &ago(install).to_string(),
                "none",
                now,
                declared,
            )
        };
        // A 14 day old computer whose logs start at the install.
        assert_eq!(run(13.9, 13.9, 14.0, true), "since_install");
        // The two oldest records may lie up to 1 day from the install, before or after.
        assert_eq!(run(13.1, 14.9, 14.0, true), "since_install");
        // Edge: exactly 1 day after, then just past it.
        assert_eq!(run(13.0, 13.0, 14.0, true), "since_install");
        assert_eq!(run(12.99, 13.0, 14.0, true), ControlValue::Integer(12));
        // Cleared logs: the oldest record is 5 days old on a computer installed 14 days ago.
        assert_eq!(run(5.0, 5.0, 14.0, true), ControlValue::Integer(5));
        // One log reaches the install and the other was cleared.
        assert_eq!(run(13.9, 5.0, 14.0, true), ControlValue::Integer(5));
        // A feature update moved the install time past older records.
        assert_eq!(run(30.0, 30.0, 10.0, true), ControlValue::Integer(30));
        // An old install with its full history reports since_install, whatever the minimum is.
        assert_eq!(run(400.0, 400.0, 400.0, true), "since_install");
        // An output without since_install keeps the number of version 2.
        assert_eq!(run(13.9, 13.9, 14.0, false), ControlValue::Integer(13));
        // The number is the exact elapsed time of version 2, not the difference of whole seconds:
        // a record 0.7 seconds short of a day old is 0 days, although its whole second is a day away.
        assert_eq!(
            parse_retention_v3("0|0", &pair(1.0, 1.0), "1", "none", now, false),
            ControlValue::Integer(0)
        );
        // A clear event keeps the number at any time, also 6 hours after the install.
        let early = pair(13.75, 13.75);
        let early_days = retention(13.75, 13.75);
        let with_events = |events: &str| {
            parse_retention_v3(
                &early_days,
                &early,
                &ago(14.0).to_string(),
                events,
                now,
                true,
            )
        };
        assert_eq!(with_events("none"), "since_install");
        let cleared_at = ago(13.9);
        for events in [
            format!("1102:{cleared_at}"),
            format!("104:{cleared_at}:System"),
            format!("104:{cleared_at}:"),
            "unknown".to_owned(),
            String::new(),
        ] {
            assert_eq!(with_events(&events), ControlValue::Integer(13), "{events}");
        }
        // The clearing of another log does not block the exception.
        assert_eq!(
            with_events(&format!("104:{cleared_at}:Application")),
            "since_install"
        );
        // An unreadable oldest record or one in the future is unknown.
        for oldest in ["", "unknown", "none|none", "5", "-1|5", "1800000100|5"] {
            assert_eq!(
                parse_retention_v3("14|14", oldest, &ago(14.0).to_string(), "none", now, true),
                "unknown",
                "{oldest}"
            );
        }
        // An unreadable install, one after now, or one before 2000 keeps the number.
        for install in ["unknown", "", "1800000001", "1", "946684799"] {
            assert_eq!(
                parse_retention_v3("0|0", &pair(0.0, 0.0), install, "none", now, true),
                ControlValue::Integer(0),
                "{install}"
            );
        }
    }

    #[test]
    fn clear_events_count_only_for_the_security_and_the_system_log() {
        // Sample event data of Windows: event 104 of the System log names the log it cleared.
        assert_eq!(parse_clear_events("none"), ControlValue::Null);
        assert_eq!(
            parse_clear_events("1102:1792500000"),
            "2026-10-20T12:40:00Z"
        );
        assert_eq!(
            parse_clear_events("104:1792500000:System"),
            "2026-10-20T12:40:00Z"
        );
        assert_eq!(
            parse_clear_events("104:1792500000:system"),
            "2026-10-20T12:40:00Z"
        );
        // An event 104 with no cleared-log name may have cleared the System log: it counts.
        assert_eq!(
            parse_clear_events("104:1792500000:"),
            "2026-10-20T12:40:00Z"
        );
        // Clearing another log is not a clear of these logs.
        for text in [
            "104:1792500000:Application",
            "104:1792500000:Microsoft-Windows-PowerShell/Operational",
        ] {
            assert_eq!(parse_clear_events(text), ControlValue::Null, "{text}");
        }
        // The newest event that counts wins, in any order.
        assert_eq!(
            parse_clear_events("104:1792600000:Application;104:1792500000:System;1102:1792400000"),
            "2026-10-20T12:40:00Z"
        );
        assert_eq!(
            parse_clear_events("1102:1792700000;104:1792500000:System"),
            "2026-10-22T20:13:20Z"
        );
        for text in [
            "",
            "unknown",
            "1102:",
            "1102:x",
            "1102:0",
            "104:1792500000",
            "105:1792500000:System",
            "1102:1792500000;",
            "104:1792500000:System:extra",
        ] {
            assert_eq!(parse_clear_events(text), "unknown", "{text:?}");
        }
    }

    #[test]
    fn process_creation_requires_success_audit_and_command_line() {
        for (raw, expected) in [
            ("1|1", "on"),
            ("3|1", "on"),
            ("0|1", "off"),
            ("2|1", "off"),
            ("4|1", "off"),
            ("1|0", "off"),
            ("1|", "off"),
            ("1|!", "unknown"),
            ("!|1", "unknown"),
            ("8|1", "unknown"),
            ("unknown", "unknown"),
        ] {
            assert_eq!(parse_process_audit(raw), expected, "{raw}");
        }
    }

    #[test]
    fn script_block_logging_uses_machine_policy_before_user_policy() {
        for (raw, expected) in [
            ("1|0", "on"),
            ("0|1", "off"),
            ("|1", "on"),
            ("|1;0", "off"),
            ("|1;!", "unknown"),
            ("|1;1", "on"),
            ("1|!;0", "on"),
            ("|0", "off"),
            ("|", "off"),
            ("!|1", "unknown"),
            ("|!", "unknown"),
            ("2|", "unknown"),
            ("unknown", "unknown"),
        ] {
            assert_eq!(parse_logging(raw), expected, "{raw}");
        }
    }

    #[test]
    fn patch_age_returns_integer_days_and_rejects_future_dates() {
        let today = open_pact_core::timestamp::ymd(2026, 10, 20).unwrap();
        assert_eq!(
            parse_patch_age("2026-10-13", today),
            ControlValue::Integer(7)
        );
        assert_eq!(
            parse_patch_age("2026-10-20", today),
            ControlValue::Integer(0)
        );
        assert_eq!(parse_patch_age("2026-10-21", today), "unknown");
        assert_eq!(parse_patch_age("2000-01-01", today), "unknown");
    }

    #[test]
    fn dword() {
        assert_eq!(parse_dword("0x1"), Some(1));
        assert_eq!(parse_dword("0x384"), Some(900));
        assert_eq!(parse_dword("900"), Some(900));
        assert_eq!(parse_dword("bad"), None);
    }

    #[test]
    fn partial_batch_keeps_only_complete_metrics() {
        let values = parse_values("bitlocker\t1\r\nsecure_boot\t1");
        assert_eq!(values.get("bitlocker").map(String::as_str), Some("1"));
        assert!(!values.contains_key("secure_boot"));
        assert!(!values.contains_key("firewall"));
    }

    #[test]
    fn values_use_tagged_lines() {
        let out = "bitlocker\t1\r\nfirewall\tTrue False True\r\nwarning text\r\n";
        let values = parse_values(out);
        assert_eq!(values.get("bitlocker").map(String::as_str), Some("1"));
        assert_eq!(
            values.get("firewall").map(String::as_str),
            Some("True False True")
        );
        assert!(!values.contains_key("warning text"));
    }

    #[test]
    fn bitlocker() {
        assert_eq!(parse_bitlocker("1\r\n"), "full");
        assert_eq!(parse_bitlocker("2"), "none");
        assert_eq!(parse_bitlocker("3"), "partial");
        assert_eq!(parse_bitlocker("4"), "partial");
        assert_eq!(parse_bitlocker("5"), "none");
        assert_eq!(parse_bitlocker("6"), "unknown");
        assert_eq!(parse_bitlocker("7"), "none");
        assert_eq!(parse_bitlocker("8"), "none");
        assert_eq!(parse_bitlocker("0"), "unknown");
        assert_eq!(parse_bitlocker(""), "unknown");
    }

    #[test]
    fn firewall() {
        assert_eq!(parse_firewall("True\r\nTrue\r\nTrue\r\n"), "on");
        assert_eq!(parse_firewall("True\r\nFalse\r\nTrue\r\n"), "off");
        assert_eq!(parse_firewall("True\r\nTrue\r\n"), "unknown");
        assert_eq!(
            parse_firewall("Get-NetFirewallProfile : Access denied"),
            "unknown"
        );
    }

    #[test]
    fn screen_saver() {
        let saver = |t| parse_screen_saver(Some("1"), Some("1"), Some(t));
        assert_eq!(saver("300"), "le_5min");
        assert_eq!(saver("900"), "le_15min");
        assert_eq!(saver("1200"), "gt_15min");
        assert_eq!(
            parse_screen_saver(Some("1"), Some("0"), Some("300")),
            "none"
        );
        assert_eq!(
            parse_screen_saver(Some("0"), Some("1"), Some("300")),
            "none"
        );
        assert_eq!(parse_screen_saver(None, None, None), "unknown");
    }

    #[test]
    fn screen_savers_require_executable_evidence_and_all_users() {
        for (data, expected) in [
            ("1|1|300|valid", "le_5min"),
            ("1|1|300|missing", "none"),
            ("1|1|300|unknown", "unknown"),
            ("1|1|0|valid", "none"),
            ("0|||unknown", "none"),
            ("1|0||unknown", "none"),
            ("1|1|300|valid;1|1|1200|valid", "gt_15min"),
            ("1|1|300|valid;0|||unknown", "none"),
            ("1|1|300|valid;!|!|!|unknown", "unknown"),
            ("!|!|!|unknown;0|||unknown", "unknown"),
            ("1|1|300|valid;", "unknown"),
            ("", "unknown"),
            ("unknown", "unknown"),
        ] {
            assert_eq!(parse_screen_savers(data), expected, "{data}");
        }
    }

    #[test]
    fn screen_saver_minutes_use_the_weakest_user_and_round_up() {
        use ControlValue::Integer;
        for (data, expected) in [
            ("1|1|300|valid", Integer(5)),
            ("1|1|301|valid", Integer(6)),
            ("1|1|300|valid;1|1|1200|valid", Integer(20)),
            ("1|1|300|missing", "none".into()),
            ("1|1|300|valid;0|||unknown", "none".into()),
            ("1|1|300|valid;!|!|!|unknown", "unknown".into()),
            ("", "unknown".into()),
        ] {
            assert_eq!(screen_savers_lock(data).0.minutes(), expected, "{data}");
        }
    }

    #[test]
    fn lifecycle_dates_match_published_release_dates() {
        for (raw, end) in [
            ("10240|1507|EnterpriseS|Client", "2025-10-14"),
            ("14393|1607|IoTEnterpriseS|Client", "2026-10-13"),
            ("17763|1809|EnterpriseS|Client", "2029-01-09"),
            ("19044|21H2|EnterpriseS|Client", "2027-01-12"),
            ("19044|21H2|IoTEnterpriseS|Client", "2032-01-13"),
            ("26100|24H2|EnterpriseS|Client", "2029-10-09"),
            ("26100|24H2|IoTEnterpriseS|Client", "2034-10-10"),
            ("22000|21H2|Professional|Client", "2023-10-10"),
            ("22000|21H2|IoTEnterprise|Client", "2024-10-08"),
            ("22621|22H2|Professional|Client", "2024-10-08"),
            ("22621|22H2|IoTEnterprise|Client", "2025-10-14"),
            ("22631|23H2|Professional|Client", "2025-11-11"),
            ("22631|23H2|IoTEnterprise|Client", "2026-11-10"),
            ("26100|24H2|Professional|Client", "2026-10-13"),
            ("26100|24H2|IoTEnterprise|Client", "2027-10-12"),
            ("26200|25H2|Professional|Client", "2027-10-12"),
            ("26200|25H2|IoTEnterprise|Client", "2028-10-10"),
            ("26300|26H2|Professional|Client", "2028-10-10"),
            ("26300|26H2|IoTEnterprise|Client", "2029-10-09"),
            ("28000|26H1|Professional|Client", "2028-03-14"),
            ("28000|26H1|Enterprise|Client", "2029-03-13"),
            ("14393|1607|ServerStandard|Server", "2027-01-12"),
            ("17763|1809|ServerStandard|Server", "2029-01-09"),
            ("20348|21H2|ServerStandard|Server", "2031-10-14"),
            ("26100|24H2|ServerStandard|Server", "2034-11-14"),
        ] {
            let end = open_pact_core::timestamp::parse_date(end).unwrap();
            assert_eq!(parse_os_supported(raw, end), "yes", "{raw}");
            assert_eq!(
                parse_os_supported(raw, end.next_day().unwrap()),
                "no",
                "{raw}"
            );
        }
    }

    #[test]
    fn every_lifecycle_row_and_edition_is_reachable_at_its_boundary() {
        for row in LIFECYCLES {
            let last = open_pact_core::timestamp::ymd(row.end.0, row.end.1, row.end.2).unwrap();
            for edition in row.editions {
                for install in if row.server {
                    &["Server", "Server Core"][..]
                } else {
                    &["Client"][..]
                } {
                    for version in [row.version, ""] {
                        let raw = format!("{}|{version}|{edition}|{install}", row.build);
                        assert_eq!(parse_os_supported(&raw, last), "yes", "{raw}");
                        assert_eq!(
                            parse_os_supported(&raw, last.next_day().unwrap()),
                            "no",
                            "{raw}"
                        );
                    }
                }
            }
        }
        let today = open_pact_core::timestamp::ymd(2026, 10, 20).unwrap();
        for raw in [
            "26100|24H2|UnknownEdition|Client",
            "26100|24H2|Professional|Server",
            "28001|26H1|Professional|Client",
            "26100|future|Professional|Client",
            "26100|24H2|Professional|Other",
            "26100|24H2|Professional|Client|extra",
        ] {
            assert_eq!(parse_os_supported(raw, today), "unknown", "{raw}");
        }
    }

    #[test]
    fn disabled_screen_saver_timer_is_not_a_lock() {
        assert_eq!(parse_screen_saver(Some("1"), Some("1"), Some("0")), "none");
    }

    #[test]
    fn windows_iot_releases_have_their_own_lifecycle() {
        let today = open_pact_core::timestamp::ymd(2026, 10, 20).unwrap();
        for data in [
            "22631|23H2|IoTEnterprise|Client",
            "26100|24H2|IoTEnterprise|Client",
            "26200|25H2|IoTEnterprise|Client",
        ] {
            assert_eq!(parse_os_supported(data, today), "yes", "{data}");
        }
        assert_eq!(
            parse_os_supported("14393|1607|IoTEnterpriseS|Client", today),
            "no"
        );
    }

    #[test]
    fn supported_servers_use_server_lifecycle() {
        let today = open_pact_core::timestamp::ymd(2026, 10, 20).unwrap();
        for data in [
            "14393|1607|ServerStandard|Server",
            "17763|1809|ServerDatacenter|Server Core",
            "20348|21H2|ServerStandard|Server",
            "26100|24H2|ServerDatacenter|Server",
        ] {
            assert_eq!(parse_os_supported(data, today), "yes", "{data}");
        }
        assert_eq!(
            parse_os_supported("99999|future|ServerStandard|Server", today),
            "unknown"
        );
    }

    #[test]
    fn os_supported() {
        let today = open_pact_core::timestamp::ymd(2026, 10, 20).unwrap();
        assert_eq!(
            parse_os_supported("26200|25H2|Professional|Client", today),
            "yes"
        );
        assert_eq!(
            parse_os_supported("26100|24H2|Professional|Client", today),
            "no"
        );
        assert_eq!(
            parse_os_supported("19045|22H2|Professional|Client", today),
            "unknown"
        );
        assert_eq!(
            parse_os_supported("19044|21H2|EnterpriseS|Client", today),
            "yes"
        );
        assert_eq!(
            parse_os_supported("19044|21H2|IoTEnterpriseS|Client", today),
            "yes"
        );
        assert_eq!(
            parse_os_supported(
                "19044|21H2|EnterpriseS|Client",
                open_pact_core::timestamp::ymd(2027, 1, 13).unwrap()
            ),
            "no"
        );
        assert_eq!(parse_os_supported("bad", today), "unknown");
    }

    #[test]
    fn patch_age_is_unknown_without_lcu_evidence() {
        assert_eq!(
            parse_last_update("2026-10-13\r\n"),
            open_pact_core::timestamp::ymd(2026, 10, 13)
        );
        assert_eq!(parse_last_update("October 13, 2026"), None);
        assert_eq!(
            parse_patch_age("", open_pact_core::timestamp::ymd(2026, 10, 20).unwrap()),
            "unknown"
        );
    }

    #[test]
    fn auto_login() {
        assert_eq!(parse_auto_login("1"), "on");
        assert_eq!(parse_auto_login("0"), "off");
        assert_eq!(parse_auto_login(""), "off");
        assert_eq!(parse_auto_login("enabled"), "unknown");
    }

    #[test]
    fn antimalware() {
        assert_eq!(parse_antimalware("397568\r\n"), "yes");
        assert_eq!(parse_antimalware("393472\r\n"), "no");
        assert_eq!(parse_antimalware("393472\r\n397568\r\n"), "yes");
        assert_eq!(parse_antimalware(""), "unknown");
        assert_eq!(parse_antimalware("defender=yes"), "yes");
    }
}

#[cfg(test)]
mod v31_tests {
    use super::*;
    #[test]
    fn batch_fixtures_parse_new_controls() {
        for (fixture, toggle, account, threats, uptime) in [
            (
                "os_auto_updates\ton\nantimalware_realtime\ton\nwork_account\tadmin\nantimalware_active_threats\t2\nuptime_days\t10\n",
                "on",
                "admin",
                "2",
                "10",
            ),
            (
                "os_auto_updates\toff\nantimalware_realtime\toff\nwork_account\tstandard\nantimalware_active_threats\t0\nuptime_days\t0\n",
                "off",
                "standard",
                "0",
                "0",
            ),
            (
                "os_auto_updates\tunknown\nantimalware_realtime\t!\nwork_account\tunknown\nantimalware_active_threats\tunknown\nuptime_days\tunknown\n",
                "unknown",
                "unknown",
                "unknown",
                "unknown",
            ),
        ] {
            let values = parse_values(fixture);
            for key in ["os_auto_updates", "antimalware_realtime"] {
                assert_eq!(parse_metric(&values[key], &["on", "off"]), toggle);
            }
            assert_eq!(
                parse_metric(&values["work_account"], &["admin", "standard"]),
                account
            );
            for (key, expected) in [
                ("antimalware_active_threats", threats),
                ("uptime_days", uptime),
            ] {
                assert_eq!(
                    parse_number(&values[key], i32::MAX, false).to_string(),
                    expected
                );
            }
        }
    }
    #[test]
    fn minimum_password_length_parses_batch_values() {
        let values = parse_values("password_min_length\t12\r\n");
        assert_eq!(
            parse_min_length(&values["password_min_length"]),
            ControlValue::Integer(12)
        );
        for (text, expected) in [
            ("8", ControlValue::Integer(8)),
            ("0", ControlValue::from("none")),
            ("", ControlValue::from("unknown")),
            ("unknown", ControlValue::from("unknown")),
            ("-1", ControlValue::from("unknown")),
            ("1x", ControlValue::from("unknown")),
            ("99999999999", ControlValue::from("unknown")),
        ] {
            assert_eq!(parse_min_length(text), expected, "{text:?}");
        }
    }
    #[test]
    fn clearing_timestamp_is_distinct_from_no_event_and_failed_read() {
        assert_eq!(parse_log_cleared("null"), ControlValue::Null);
        assert_eq!(
            serde_json::to_string(&parse_log_cleared("null")).unwrap(),
            "null"
        );
        assert_eq!(
            parse_log_cleared("2026-10-22T10:00:00Z"),
            "2026-10-22T10:00:00Z"
        );
        for text in [
            "unknown",
            "none",
            "0",
            "!",
            "2026-10-22T10:00:00+02:00",
            "2026-99-99T00:00:00Z",
        ] {
            assert_eq!(parse_log_cleared(text), "unknown");
        }
    }
}

#[cfg(test)]
mod cause_tests {
    use super::*;
    use contract_adapter::with_values;

    /// A batch with a machine policy value and the screen saver records of the users.
    fn lock_of(policy: &str, savers: &str) -> (&'static str, Vec<Cause>) {
        let text = format!("lock_policy\t{policy}\nscreen_savers\t{savers}\n");
        let reading = with_values(&text, screen_lock);
        (
            match &reading.value {
                ControlValue::Text(text) => match text.as_str() {
                    "none" => "none",
                    "unknown" => "unknown",
                    "le_5min" => "le_5min",
                    "le_15min" => "le_15min",
                    "gt_15min" => "gt_15min",
                    other => panic!("{other}"),
                },
                other => panic!("{other:?}"),
            },
            reading.causes,
        )
    }

    #[test]
    fn a_policy_that_locks_the_computer_is_the_cause_whatever_the_saver_says() {
        assert_eq!(
            lock_of("300", "1|1|600|valid"),
            ("le_5min", vec![Cause::LockPolicy { secs: 300 }])
        );
        assert_eq!(
            lock_of("1200", ""),
            ("gt_15min", vec![Cause::LockPolicy { secs: 1200 }])
        );
    }

    #[test]
    fn no_screen_saver_is_the_cause_of_none_on_a_default_windows() {
        // Tom's computer: the key says no saver. Without the key or with the program none.
        assert_eq!(lock_of("0", "||300|none"), ("none", vec![Cause::SaverNone]));
        assert_eq!(lock_of("", "|||none"), ("none", vec![Cause::SaverNone]));
        assert_eq!(
            lock_of("0", "1|1|300|none"),
            ("none", vec![Cause::SaverNone])
        );
    }

    #[test]
    fn a_screen_saver_that_is_off_or_asks_for_no_password_or_never_starts_says_so() {
        assert_eq!(
            lock_of("0", "0|1|300|valid"),
            ("none", vec![Cause::SaverOff])
        );
        assert_eq!(
            lock_of("0", "1|0|300|valid"),
            ("none", vec![Cause::SaverNotSecure])
        );
        assert_eq!(
            lock_of("0", "1|1|0|valid"),
            ("none", vec![Cause::SaverNeverStarts])
        );
    }

    #[test]
    fn a_screen_saver_that_locks_late_names_its_wait() {
        assert_eq!(
            lock_of("0", "1|1|1200|valid"),
            ("gt_15min", vec![Cause::SaverWait { secs: 1200 }])
        );
        assert_eq!(
            lock_of("0", "1|1|300|valid"),
            ("le_5min", vec![Cause::SaverWait { secs: 300 }])
        );
    }

    #[test]
    fn a_screen_saver_program_that_is_gone_is_the_cause_of_none() {
        assert_eq!(
            lock_of("0", "1|1|300|missing"),
            ("none", vec![Cause::SaverFileMissing])
        );
    }

    #[test]
    fn a_missing_active_flag_with_a_saver_program_is_a_saver_that_is_off() {
        assert_eq!(
            lock_of("0", "|1|300|valid"),
            ("none", vec![Cause::SaverOff])
        );
    }

    #[test]
    fn a_setting_that_a_policy_set_sends_the_owner_to_it_only_when_it_decides() {
        // The letters of the fifth field: Active, Secure, Timeout, Executable.
        for (savers, value, causes) in [
            (
                "1|1|1200|valid|t",
                "gt_15min",
                vec![Cause::SaverByPolicy, Cause::SaverWait { secs: 1200 }],
            ),
            (
                "0|1|300|valid|a",
                "none",
                vec![Cause::SaverByPolicy, Cause::SaverOff],
            ),
            (
                "1|0|300|valid|s",
                "none",
                vec![Cause::SaverByPolicy, Cause::SaverNotSecure],
            ),
            (
                "1|1|0|valid|t",
                "none",
                vec![Cause::SaverByPolicy, Cause::SaverNeverStarts],
            ),
            (
                "1|1|300|missing|e",
                "none",
                vec![Cause::SaverByPolicy, Cause::SaverFileMissing],
            ),
            // A policy value that does not decide changes nothing: the wait is the user's own.
            (
                "1|1|1200|valid|ase",
                "gt_15min",
                vec![Cause::SaverWait { secs: 1200 }],
            ),
            // The record of the user whose saver is the weakest gives the flags.
            (
                "1|1|1200|valid|t;1|1|300|valid",
                "gt_15min",
                vec![Cause::SaverByPolicy, Cause::SaverWait { secs: 1200 }],
            ),
            (
                "1|1|1200|valid;1|1|300|valid|t",
                "gt_15min",
                vec![Cause::SaverWait { secs: 1200 }],
            ),
        ] {
            assert_eq!(lock_of("0", savers), (value, causes), "{savers}");
        }
        assert_eq!(
            lock_of("0", "1|1|300|valid|t|x"),
            ("unknown", Vec::new()),
            "a record with too many fields is unreadable"
        );
    }

    #[test]
    fn what_cannot_be_read_has_no_cause() {
        for (policy, savers) in [
            ("!", "1|1|300|valid"),
            ("x", "1|1|300|valid"),
            ("0", "!|1|300|valid"),
            ("0", "1|1|abc|valid"),
            ("0", "1|1|300|unknown"),
            ("0", "1|1|300"),
            ("0", ""),
        ] {
            assert_eq!(
                lock_of(policy, savers),
                ("unknown", Vec::new()),
                "{policy} {savers}"
            );
        }
    }

    #[test]
    fn with_several_users_the_weakest_saver_gives_the_cause() {
        // The user with no saver decides, whichever place the user has.
        for savers in ["1|1|300|valid;||0|none", "||0|none;1|1|300|valid"] {
            assert_eq!(
                lock_of("0", savers),
                ("none", vec![Cause::SaverNone]),
                "{savers}"
            );
        }
        // The longer wait decides among savers that lock.
        for savers in [
            "1|1|300|valid;1|1|1200|valid",
            "1|1|1200|valid;1|1|300|valid",
        ] {
            assert_eq!(
                lock_of("0", savers),
                ("gt_15min", vec![Cause::SaverWait { secs: 1200 }]),
                "{savers}"
            );
        }
    }

    #[test]
    fn minutes_keep_the_same_causes() {
        let reading = with_values(
            "lock_policy\t0\nscreen_savers\t||0|none\n",
            screen_lock_minutes,
        );
        assert_eq!(reading.value, "none");
        assert_eq!(reading.causes, vec![Cause::SaverNone]);
    }

    /// The reads that need an administrator, with a batch value that stands for a read that gave
    /// nothing.
    /// The key of the batch, the check, and the batch value of a read that gave nothing.
    type Gate = (&'static str, fn() -> Reading, &'static str);

    fn gated() -> [Gate; 6] {
        [
            ("preboot", preboot_auth, ""),
            ("log_retention", log_oldest_record_days, ""),
            ("process_audit", process_audit, ""),
            ("log_cleared", log_cleared, "unknown"),
            ("patch_date", os_patch_age_days, ""),
            ("bitlocker", disk_encryption, "0"),
        ]
    }

    #[test]
    fn an_unknown_value_of_a_run_without_the_administrator_right_needs_it() {
        for (key, check, nothing) in gated() {
            let reading = with_values(&format!("admin\t0\n{key}\t{nothing}\n"), check);
            assert_eq!(reading.value, "unknown", "{key}");
            assert_eq!(reading.causes, vec![Cause::NeedsAdmin], "{key}");
        }
    }

    #[test]
    fn an_unknown_value_of_an_administrator_run_does_not_blame_the_right() {
        for (key, check, nothing) in gated() {
            let reading = with_values(&format!("admin\t1\n{key}\t{nothing}\n"), check);
            assert_eq!(reading.value, "unknown", "{key}");
            assert!(reading.causes.is_empty(), "{key}");
        }
    }

    #[test]
    fn a_batch_that_does_not_say_who_ran_it_blames_nobody() {
        for (key, check, nothing) in gated() {
            let reading = with_values(&format!("{key}\t{nothing}\n"), check);
            assert!(reading.causes.is_empty(), "{key}");
        }
    }

    #[test]
    fn a_value_that_was_read_has_no_cause_even_without_the_right() {
        let reading = with_values("admin\t0\nbitlocker\t1\n", disk_encryption);
        assert_eq!(reading.value, "full");
        assert!(reading.causes.is_empty());
        // Any code but 0 is a read: the Shell property of a standard user is 0 for every state.
        let reading = with_values("admin\t0\nbitlocker\t9\n", disk_encryption);
        assert_eq!(reading.value, "unknown");
        assert!(reading.causes.is_empty());
    }
}

#[cfg(test)]
#[path = "../../tests/contracts/adapters/windows.rs"]
pub(super) mod contract_adapter;

#[cfg(test)]
mod timestamp_pins {
    use super::*;

    #[test]
    fn log_cleared_stamps_must_end_in_z_and_parse() {
        assert_eq!(
            parse_log_cleared("2026-10-12T09:00:00Z"),
            ControlValue::from("2026-10-12T09:00:00Z")
        );
        assert_eq!(
            parse_log_cleared("2026-10-12T09:00:00.5Z"),
            ControlValue::from("2026-10-12T09:00:00.5Z")
        );
        assert_eq!(
            parse_log_cleared("2026-10-12T23:59:60Z"),
            ControlValue::from("2026-10-12T23:59:60Z")
        );
        assert_eq!(parse_log_cleared("2026-10-12T09:00:00+00:00"), "unknown");
        assert_eq!(parse_log_cleared("2026-02-30T00:00:00Z"), "unknown");
        assert_eq!(parse_log_cleared("null"), ControlValue::Null);
    }

    #[test]
    fn last_update_dates_read_iso_days_with_chrono_display() {
        assert_eq!(
            parse_last_update("2026-10-13\r\n").map(|d| d.to_string()),
            Some("2026-10-13".into())
        );
        assert_eq!(
            parse_last_update("2026-1-5").map(|d| d.to_string()),
            Some("2026-01-05".into())
        );
        assert_eq!(parse_last_update("2026-02-30"), None);
        assert_eq!(parse_last_update("2026-10-13T00:00:00Z"), None);
        assert_eq!(
            parse_last_update("026-10-13").map(|d| d.to_string()),
            Some("0026-10-13".into())
        );
        assert_eq!(
            parse_last_update("+2026-10-13").map(|d| d.to_string()),
            Some("2026-10-13".into())
        );
        assert_eq!(parse_last_update("02026-10-13"), None);
        assert_eq!(parse_last_update("10000-01-01"), None);
        assert_eq!(
            parse_last_update("-0001-10-13").map(|d| d.to_string()),
            Some("-0001-10-13".into())
        );
        assert_eq!(
            parse_last_update("2026-10-1").map(|d| d.to_string()),
            Some("2026-10-01".into())
        );
        assert_eq!(parse_last_update("2026-010-13"), None);
    }
}
