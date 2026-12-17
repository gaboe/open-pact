use std::collections::BTreeMap;
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::{Mutex, PoisonError};

#[cfg(test)]
use super::buckets;
use super::buckets::Lock;
use super::cause::{LogFile, LogFiles, StartupPin};
use super::{Cause, Reading, cause};
use open_pact_core::ControlValue;
use time::Date;
#[cfg(any(windows, test))]
mod logic;
#[cfg(any(windows, test))]
use logic::power_lock;
#[cfg(windows)]
mod native;

/// The values of the checks of this machine: one string per key. `native` reads them; the
/// parsers below turn each string into a control value.
struct Batch {
    values: BTreeMap<String, String>,
    diagnostics: String,
    completed: bool,
}

/// The batch of the newest run, or none before the first read of a run.
type Newest = Mutex<Option<&'static Batch>>;

/// The values of the newest run. A desktop app runs many checks in one process, so each run reads
/// again (`forget`), and the reads inside one run share one batch.
static VALUES: Newest = Newest::new(None);

/// Makes the next read collect again. `checks::run` calls it at the start of each Windows run.
pub(super) fn forget() {
    forget_in(&VALUES);
}

fn forget_in(newest: &Newest) {
    *newest.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// The batch of the newest run; the first caller collects it, and the others wait for the same
/// one. A run leaves one batch behind for the life of the process, which keeps `value` handing
/// out `&'static str`.
fn newest_in(newest: &Newest, collect: impl FnOnce() -> Batch) -> &'static Batch {
    let mut held = newest.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(batch) = *held {
        return batch;
    }
    let batch: &'static Batch = Box::leak(Box::new(collect()));
    *held = Some(batch);
    batch
}

/// The text of a value, and nothing for a number or null.
fn text(value: &ControlValue) -> &str {
    match value {
        ControlValue::Text(text) => text,
        _ => "",
    }
}

/// The day today, which the causes that name a day of the past count back from.
fn today() -> Date {
    time::OffsetDateTime::now_utc().date()
}

/// `value` with the `causes` that the read behind it gives.
fn with(value: impl Into<ControlValue>, causes: Vec<Cause>) -> Reading {
    Reading {
        value: value.into(),
        causes,
    }
}

pub fn os_auto_updates() -> Reading {
    let result = metric("os_auto_updates", &["on", "off"]);
    let causes = if result == "off" {
        auto_updates_causes(value("os_auto_updates_why").unwrap_or_default())
    } else {
        Vec::new()
    };
    with(result, causes)
}

/// The cause of an `off` value, from `os_auto_updates_why`: `paused`, `paused|<day>`,
/// `policy` or `agent`.
fn auto_updates_causes(why: &str) -> Vec<Cause> {
    match why.split_once('|').unwrap_or((why, "")) {
        ("paused", "") => vec![Cause::UpdatesPaused { until: None }],
        ("paused", until) => vec![Cause::UpdatesPaused {
            until: Some(until.to_owned()),
        }],
        ("policy", _) => vec![Cause::UpdatesOffByPolicy],
        ("agent", _) => vec![Cause::UpdateAgentOff],
        _ => Vec::new(),
    }
}

/// Microsoft Defender is not the main antivirus: its mode, from `defender_state`.
fn defender_cause() -> Option<Cause> {
    value("defender_state")
        .and_then(|state| state.strip_prefix("mode:"))
        .filter(|mode| !mode.is_empty())
        .map(|mode| Cause::DefenderNotPrimary {
            mode: mode.to_owned(),
        })
}

pub fn antimalware_realtime() -> Reading {
    let result = metric("antimalware_realtime", &["on", "off"]);
    let causes = match text(&result) {
        "off" => vec![Cause::RealtimeOff],
        "unknown" => defender_cause().into_iter().collect(),
        _ => Vec::new(),
    };
    with(result, causes)
}
pub fn work_account() -> Reading {
    let result = metric("work_account", &["admin", "standard"]);
    let causes = if result == "admin" {
        vec![Cause::AdminAccount]
    } else {
        Vec::new()
    };
    with(result, causes)
}
pub fn uptime_days() -> Reading {
    let result = number("uptime_days", i32::MAX, false);
    let causes = event_day(&result, "boot_date")
        .map(|date| Cause::BootedAt { date })
        .into_iter()
        .collect();
    with(result, causes)
}
/// The day of an event that an age measures, from the key `key` of the batch: `YYYY-MM-DD`, the date
/// of the timestamp of the event in its own time zone. A count of days says no day: it moves by one
/// whenever the event is near midnight, so a batch without the key (an older client) names none.
fn event_day(age: &ControlValue, key: &str) -> Option<String> {
    if !matches!(age, ControlValue::Integer(_)) {
        return None;
    }
    let mut parts = value(key)?.splitn(3, '-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day)
        .ok()
        .map(cause::iso_date)
}
pub fn password_min_length() -> Reading {
    let reading = parse_min_length(value("password_min_length").unwrap_or_default());
    let causes = super::hints::password_minimum_causes(&reading.to_string());
    with(reading, causes)
}

fn parse_min_length(text: &str) -> ControlValue {
    match parse_number(text, i32::MAX, false) {
        ControlValue::Integer(0) => "none".into(),
        other => other,
    }
}
pub fn antimalware_active_threats() -> Reading {
    let result = number("antimalware_active_threats", i32::MAX, false);
    let causes = match &result {
        ControlValue::Integer(count) if *count > 0 => vec![Cause::ActiveThreats {
            count: count.unsigned_abs(),
        }],
        other if *other == "unknown" => defender_cause().into_iter().collect(),
        _ => Vec::new(),
    };
    with(result, causes)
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
    let reading = needs_admin(value, bitlocker == Some("0"));
    if reading.causes.is_empty() {
        with(
            reading.value,
            bitlocker_causes(bitlocker.unwrap_or_default(), is_home()),
        )
    } else {
        reading
    }
}

/// Whether this is Windows Home, which has Device encryption and no BitLocker panel: the edition
/// of the `os` read is `Core`, `CoreN`, `CoreSingleLanguage` or `CoreCountrySpecific`.
fn is_home() -> bool {
    edition().is_some_and(|edition| edition.starts_with("Core"))
}

/// The edition of the `os` read, or `None` when the read gave none: a rule that needs the edition
/// then has no evidence for it.
fn edition() -> Option<&'static str> {
    value("os")
        .and_then(|data| data.split('|').nth(2))
        .filter(|edition| !edition.is_empty())
}

/// What the Shell code of the system drive says about a drive that is not fully encrypted.
fn bitlocker_causes(code: &str, home: bool) -> Vec<Cause> {
    match code.trim() {
        "2" | "7" => vec![Cause::BitLockerOff { home }],
        // Encrypted, with the protectors off: the key is stored in the clear.
        "5" | "8" => vec![Cause::BitLockerSuspended { home }],
        "3" => vec![Cause::BitLockerConverting { encrypting: true }],
        "4" => vec![Cause::BitLockerConverting { encrypting: false }],
        _ => Vec::new(),
    }
}

pub fn firewall() -> Reading {
    let raw = value("firewall").unwrap_or_default();
    with(parse_firewall(raw), firewall_causes(raw))
}

/// The networks whose firewall is off: Domain, Private and Public, in the order of the read.
fn firewall_causes(raw: &str) -> Vec<Cause> {
    if parse_firewall(raw) != "off" {
        return Vec::new();
    }
    raw.split_whitespace()
        .zip([
            Cause::FirewallDomainOff,
            Cause::FirewallPrivateOff,
            Cause::FirewallPublicOff,
        ])
        .filter(|(state, _)| *state == "False")
        .map(|(_, cause)| cause)
        .collect()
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

/// The lock of this computer and the facts that decide it. An unreadable setting has no cause. The
/// shortest of the policy, the screen saver and the power settings decides. The policy is also an
/// upper bound: a screen saver or a power reading that cannot be judged leaves the policy.
fn lock() -> (Lock, Vec<Cause>) {
    let policy = match value("lock_policy") {
        Some("!") | None => return (Lock::Unknown, Vec::new()),
        Some(value) if !value.is_empty() => match parse_dword(value) {
            Some(seconds) if seconds > 0 => Some(u64::from(seconds)),
            Some(_) => None,
            None => return (Lock::Unknown, Vec::new()),
        },
        _ => None,
    };
    // Windows reads the limit when it starts. A value that was written after the start does not
    // count yet, so the result leaves it out and says so. A time that cannot be read is unknown.
    let pending = match (policy, value("lock_policy_new")) {
        (Some(_), Some("!")) => return (Lock::Unknown, Vec::new()),
        (Some(secs), Some("1")) => Some(secs),
        _ => None,
    };
    let counted = policy.filter(|_| pending.is_none());
    let (rest, causes) = screen_savers_lock(
        value("screen_savers").unwrap_or_default(),
        value("power_lock"),
        counted.is_some(),
    );
    let (lock, mut causes) = match (counted, rest) {
        (Some(policy), Lock::Seconds(rest)) if rest < policy => (Lock::Seconds(rest), causes),
        (Some(secs), _) => (Lock::Seconds(secs), vec![Cause::LockPolicy { secs }]),
        (None, rest) => (rest, causes),
    };
    if let Some(secs) = pending {
        causes.insert(0, Cause::LockPolicyAfterRestart { secs });
    }
    (lock, causes)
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

pub fn os_supported() -> Reading {
    let data = value("os").unwrap_or_default();
    let today = today();
    let result = parse_os_supported(data, today);
    with(result, os_causes(data, result, today))
}

/// Why a Windows version is not supported: the release ended, or this client does not know it.
fn os_causes(data: &str, result: &str, today: Date) -> Vec<Cause> {
    let fields: Vec<_> = data.split('|').collect();
    let [build, version, edition, _] = fields.as_slice() else {
        return Vec::new();
    };
    match (result, os_row(data)) {
        ("no", Some(end)) if end < today => vec![Cause::ReleaseEnded {
            version: (*version).to_owned(),
            edition: (*edition).to_owned(),
            ended: cause::iso_date(end),
        }],
        ("unknown", None) if build.parse::<u32>().is_ok() => vec![Cause::ReleaseNotListed {
            version: if version.is_empty() {
                "unknown".to_owned()
            } else {
                (*version).to_owned()
            },
            build: (*build).to_owned(),
            edition: (*edition).to_owned(),
        }],
        _ => Vec::new(),
    }
}

pub fn os_patch_age_days() -> Reading {
    let result = parse_patch_age(value("patch_date").unwrap_or_default(), today());
    let reading = needs_admin(result, true);
    if !reading.causes.is_empty() {
        return reading;
    }
    let raw = value("patch_date").unwrap_or_default();
    let installed = parse_last_update(raw).map_or_else(|| raw.trim().to_owned(), cause::iso_date);
    let causes = match &reading.value {
        ControlValue::Integer(_) => {
            let build = value("os")
                .and_then(|data| data.split('|').next())
                .unwrap_or_default();
            vec![Cause::CumulativeUpdate {
                build: build.to_owned(),
                installed,
            }]
        }
        other if *other == "unknown" && installed.is_empty() && value("admin") == Some("1") => {
            vec![Cause::NoCumulativeUpdate]
        }
        _ => Vec::new(),
    };
    with(reading.value, causes)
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

pub fn auto_login() -> Reading {
    let result: ControlValue = value("autologin")
        .map_or("unknown", |value| {
            if value == "!" {
                "unknown"
            } else {
                parse_auto_login(value)
            }
        })
        .into();
    let causes = if result == "on" {
        vec![Cause::AutoAdminLogon]
    } else {
        Vec::new()
    };
    with(result, causes)
}

pub fn secure_boot() -> Reading {
    let result: ControlValue = value("secure_boot")
        .filter(|v| *v != "!")
        .and_then(parse_dword)
        .map_or("unknown", |v| match v {
            0 => "off",
            1 => "on",
            _ => "unknown",
        })
        .into();
    let causes = match (text(&result), value("secure_boot")) {
        ("off", _) => vec![Cause::SecureBootOff],
        // A computer in legacy BIOS mode has no Secure Boot state key.
        ("unknown", Some("!")) => vec![Cause::LegacyBoot],
        _ => Vec::new(),
    };
    with(result, causes)
}

pub fn antimalware_active() -> Reading {
    let raw = value("antimalware");
    let result = raw.map_or("unknown", parse_antimalware);
    let causes = if result == "no" {
        let count = raw.unwrap_or_default().split_whitespace().count();
        vec![Cause::AntivirusOff {
            count: u32::try_from(count).unwrap_or(u32::MAX),
        }]
    } else {
        Vec::new()
    };
    with(result, causes)
}

pub fn web_protection() -> Reading {
    let (screen, browsers) = (
        value("smartscreen").unwrap_or_default(),
        value("browsers").unwrap_or_default(),
    );
    with(
        super::browsers::windows(screen, browsers),
        super::browsers::windows_causes(screen, browsers),
    )
}

pub fn preboot_auth() -> Reading {
    let raw = value("preboot").unwrap_or_default();
    let result = parse_preboot(raw);
    let reading = needs_admin(result.into(), true);
    if !reading.causes.is_empty() {
        return reading;
    }
    let causes = match result {
        // Protection reads 0 for a drive that is off and for one that is encrypted with its
        // protection suspended. The state of the drive tells them apart.
        "none" => bitlocker_causes(value("bitlocker").unwrap_or_default(), is_home()),
        "hardware_only" => {
            // A PIN protector (type 4 or 6) beside the one that holds the TPM alone.
            let has_pin = raw
                .split_once('|')
                .is_some_and(|(_, types)| types.split(',').any(|t| matches!(t, "4" | "6")));
            // Whether Windows offers the owner a startup PIN; a run that read no policy says unknown.
            // The first rule of the PIN is the edition, so an edition that could not be read is no
            // evidence that this is not Windows Home.
            let startup_pin = if edition().is_none() {
                StartupPin::Unknown
            } else {
                logic::security::startup_pin(is_home(), raw, value("fve_startup"))
            };
            vec![Cause::TpmOnlyProtector {
                has_pin,
                startup_pin,
            }]
        }
        _ => Vec::new(),
    };
    with(result, causes)
}

pub fn antimalware_signature_age_days() -> Reading {
    let result = number("signature_days", 3650, false);
    let causes = match &result {
        ControlValue::Integer(_) => event_day(&result, "signature_date")
            .map(|date| Cause::SignaturesFrom { date })
            .into_iter()
            .collect(),
        other if *other == "unknown" => defender_cause().into_iter().collect(),
        _ => Vec::new(),
    };
    with(result, causes)
}

pub fn antimalware_full_scan_age_days() -> Reading {
    let result = number("full_scan_days", 3650, false);
    let causes = match &result {
        ControlValue::Integer(_) => event_day(&result, "full_scan_date")
            .map(|date| Cause::FullScanAt { date })
            .into_iter()
            .collect(),
        // A primary Defender with no age has no finished full scan on record.
        other if *other == "unknown" => defender_cause().map_or_else(
            || {
                (value("defender_state") == Some("primary"))
                    .then_some(Cause::NoFullScan)
                    .into_iter()
                    .collect()
            },
            |cause| vec![cause],
        ),
        _ => Vec::new(),
    };
    with(result, causes)
}

pub fn log_oldest_record_days() -> Reading {
    let result = parse_retention(value("log_retention").unwrap_or_default());
    let reading = needs_admin(result, true);
    if reading.causes.is_empty() {
        let causes = log_days_cause(
            value("log_retention").unwrap_or_default(),
            value("log_oldest_epochs").unwrap_or_default(),
            value("log_files").unwrap_or_default(),
        );
        with(reading.value, causes)
    } else {
        reading
    }
}

/// The time of the oldest record of the shorter log, from `log_oldest_epochs`:
/// `<Security>|<System>`. The shorter log has the newer oldest record.
fn oldest_epoch(epochs: &str) -> Option<i64> {
    let (security, system) = epochs.split_once('|')?;
    Some(
        security
            .parse::<i64>()
            .ok()?
            .max(system.parse::<i64>().ok()?),
    )
}

/// The files of both logs, from `log_files`:
/// `<span>,<used>,<max>,<policy>,<retain>|<span>,<used>,<max>,<policy>,<retain>`. `policy` is the maximum
/// that a policy sets, 0 for none. `None` for `unknown`, a missing line, a field that is not a number,
/// and a `retain` that is not 0 or 1.
fn log_files_cause(text: &str) -> Option<LogFiles> {
    let one = |part: &str| -> Option<LogFile> {
        let mut fields = part.split(',');
        let file = LogFile {
            span_secs: fields.next()?.parse().ok()?,
            used: fields.next()?.parse().ok()?,
            max: fields.next()?.parse().ok()?,
            policy: match fields.next()?.parse::<u64>().ok()? {
                0 => None,
                bytes => Some(bytes),
            },
            retain: match fields.next()? {
                "0" => false,
                "1" => true,
                _ => return None,
            },
        };
        fields.next().is_none().then_some(file)
    };
    let (security, system) = text.split_once('|')?;
    Some(LogFiles {
        security: one(security)?,
        system: one(system)?,
    })
}

/// The days that each log keeps, from `log_retention`: `<Security>|<System>`, the time of the
/// oldest record of the shorter log, from `log_oldest_epochs`, and the files of both logs, from
/// `log_files`.
fn log_days_cause(retention: &str, epochs: &str, files: &str) -> Vec<Cause> {
    let Some((security, system)) = retention.split_once('|') else {
        return Vec::new();
    };
    match (security.parse::<u32>(), system.parse::<u32>()) {
        (Ok(security), Ok(system)) => vec![Cause::LogDays {
            security,
            system,
            oldest: oldest_epoch(epochs),
            files: log_files_cause(files),
        }],
        _ => Vec::new(),
    }
}

/// `log_oldest_record_days@3`: the age of the oldest record, or `since_install` when the logs
/// reach back to the Windows install and were never cleared. `declared` tells whether the output
/// of the rule lists `since_install`. The decision uses nothing else from the manifest.
pub fn log_oldest_record_days_v3(declared: bool) -> Reading {
    let events = value("log_clear_events").unwrap_or_default();
    let reading = needs_admin(
        parse_retention_v3(
            value("log_retention").unwrap_or_default(),
            value("log_oldest_epochs").unwrap_or_default(),
            value("os_install_epoch").unwrap_or_default(),
            events,
            time::OffsetDateTime::now_utc(),
            declared,
        ),
        true,
    );
    if !reading.causes.is_empty() {
        return reading;
    }
    let mut causes = match reading.value {
        ControlValue::Integer(_) => log_days_cause(
            value("log_retention").unwrap_or_default(),
            value("log_oldest_epochs").unwrap_or_default(),
            value("log_files").unwrap_or_default(),
        ),
        _ => Vec::new(),
    };
    // A cleared log keeps the number even when the logs reach back to the install.
    if declared
        && !causes.is_empty()
        && let ControlValue::Text(at) = parse_clear_events(events)
        && at != "unknown"
    {
        causes.push(Cause::LogCleared {
            at: at.chars().take(10).collect(),
        });
    }
    with(reading.value, causes)
}

pub fn process_audit() -> Reading {
    let raw = value("process_audit").unwrap_or_default();
    let reading = needs_admin(parse_process_audit(raw).into(), true);
    if reading.causes.is_empty() {
        with(reading.value, process_audit_causes(raw))
    } else {
        reading
    }
}

/// The settings that are off, from `<flags>|<command line>`: bit 1 of the flags is the success
/// audit, and the command line is on when the value is 1.
fn process_audit_causes(raw: &str) -> Vec<Cause> {
    if parse_process_audit(raw) != "off" {
        return Vec::new();
    }
    let Some((flags, command_line)) = raw.split_once('|') else {
        return Vec::new();
    };
    let mut causes = Vec::new();
    if parse_dword(flags).is_some_and(|flags| flags & 1 == 0) {
        causes.push(Cause::AuditProcessCreationOff);
    }
    if command_line != "1" {
        causes.push(Cause::AuditCommandLineOff);
    }
    causes
}

pub fn powershell_logging() -> Reading {
    let raw = value("powershell_logging").unwrap_or_default();
    let result = parse_logging(raw);
    let causes = if result == "off" {
        // The machine value decides when it is set. Else a user with no value has none set at all.
        match raw.split_once('|') {
            Some(("0", _)) => vec![Cause::ScriptBlockLoggingOff { machine: true }],
            Some(("", users)) if users.split(';').any(str::is_empty) => {
                vec![Cause::ScriptBlockLoggingNotSet]
            }
            _ => vec![Cause::ScriptBlockLoggingOff { machine: false }],
        }
    } else {
        Vec::new()
    };
    with(result, causes)
}

pub fn log_cleared() -> Reading {
    let raw = value("log_cleared").unwrap_or_default();
    let reading = needs_admin(parse_log_cleared(raw), true);
    if !reading.causes.is_empty() {
        return reading;
    }
    let causes = match &reading.value {
        ControlValue::Text(at) if at != "unknown" => vec![Cause::LogCleared {
            at: at.chars().take(10).collect(),
        }],
        _ => Vec::new(),
    };
    with(reading.value, causes)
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
    newest_in(&VALUES, || {
        let batch = collect();
        if !batch.completed {
            eprintln!("warning: {}", batch.diagnostics);
        }
        batch
    })
}

/// The address of the batch that the next read gets, for a test of the run.
#[cfg(test)]
pub(super) fn batch_address() -> usize {
    std::ptr::from_ref(batch()) as usize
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
    screen_savers_lock(data, None, false).0.bucket()
}

/// The weakest screen saver lock of the users in `data`, and the facts that decide it: those of
/// the user whose saver is the weakest. A saver whose program is missing locks nothing, and one
/// that cannot be judged makes the whole answer unknown, with no cause. A record has an optional
/// fifth field, the letters of the settings that a policy set, and an optional sixth, the sign-in
/// delay of the user (see `registry_sections.rs`). `power` is the text of `power_lock`: the lock that
/// the power settings cause counts for each user beside the screen saver, and the shorter decides.
/// `limit` is true when a machine inactivity limit is in effect: on Modern Standby it also locks
/// when the screen turns off, and a lock that only the limit causes has the cause `LockPolicy`.
fn screen_savers_lock(data: &str, power: Option<&str>, limit: bool) -> (Lock, Vec<Cause>) {
    if data.is_empty() {
        return (Lock::Unknown, Vec::new());
    }
    let mut weakest = Lock::Seconds(0);
    let mut causes = Vec::new();
    let mut locking_user = false;
    for user in data.split(';') {
        let fields: Vec<_> = user.split('|').collect();
        let (active, secure, timeout, executable, policy, delay) = match fields.as_slice() {
            [active, secure, timeout, executable] => {
                (active, secure, timeout, executable, &"", &"")
            }
            [active, secure, timeout, executable, policy] => {
                (active, secure, timeout, executable, policy, &"")
            }
            [active, secure, timeout, executable, policy, delay] => {
                (active, secure, timeout, executable, policy, delay)
            }
            _ => return (Lock::Unknown, Vec::new()),
        };
        let (lock, user_causes) = match (*active, *executable) {
            ("!", _) => (Lock::Unknown, Vec::new()),
            // Windows starts no saver without a saver program, so nothing locks.
            (_, "none") => (Lock::None, vec![Cause::SaverNone]),
            // Nor without an active flag: a missing flag is a saver that is off.
            ("", _) => (Lock::None, vec![Cause::SaverOff]),
            _ => {
                let lock = screen_saver_lock(Some(active), Some(secure), Some(timeout));
                let own = match (lock, *executable) {
                    (Lock::None | Lock::Unknown, _) | (_, "valid") => {
                        (lock, saver_causes(lock, active, secure))
                    }
                    (_, "missing") => (Lock::None, vec![Cause::SaverFileMissing]),
                    _ => (Lock::Unknown, Vec::new()),
                };
                // Under the limit a running saver also locks the session, whether or not it asks
                // for a password: the shorter decides, and a tie goes to the saver's own lock.
                let by_limit = if limit {
                    limit_saver_lock(active, timeout, executable)
                } else {
                    Lock::None
                };
                match (by_limit, own.0) {
                    (Lock::Unknown, _) => (Lock::Unknown, Vec::new()),
                    (Lock::Seconds(secs), Lock::None | Lock::Unknown) => {
                        (Lock::Seconds(secs), vec![Cause::LockPolicy { secs }])
                    }
                    (Lock::Seconds(secs), Lock::Seconds(own_secs)) if secs < own_secs => {
                        (Lock::Seconds(secs), vec![Cause::LockPolicy { secs }])
                    }
                    _ => own,
                }
            }
        };
        if lock == Lock::Unknown {
            return (Lock::Unknown, Vec::new());
        }
        // The power settings lock the user too: the shorter of the two decides, and a tie goes to
        // the screen saver.
        let by_power = power.map(|text| {
            let delay = power_lock::delay(delay);
            let lock = power_lock::lock(text, delay, limit);
            // The limit is the cause when the lock would be another without it.
            let by_limit = limit && lock != power_lock::lock(text, delay, false);
            (lock, by_limit)
        });
        let power_cause = |secs, by_limit| -> Vec<Cause> {
            if by_limit {
                vec![Cause::LockPolicy { secs }]
            } else {
                power
                    .and_then(|text| power_lock::cause(text, power_lock::delay(delay), secs))
                    .into_iter()
                    .collect()
            }
        };
        let mut power_decides = false;
        let (lock, mut user_causes) = match (lock, by_power) {
            (_, Some((Lock::Unknown, _))) => return (Lock::Unknown, Vec::new()),
            (Lock::None, Some((Lock::Seconds(secs), by_limit))) => {
                power_decides = !by_limit;
                (Lock::Seconds(secs), power_cause(secs, by_limit))
            }
            (Lock::Seconds(own), Some((Lock::Seconds(secs), by_limit))) if secs < own => {
                power_decides = !by_limit;
                (Lock::Seconds(secs), power_cause(secs, by_limit))
            }
            _ => (lock, user_causes),
        };
        // Neither the screen saver nor the power settings lock the user: the card says so, beside the
        // saver cause. When only one power source never locks, the sentence names it.
        if lock == Lock::None && by_power.is_some_and(|(power_lock, _)| power_lock == Lock::None) {
            user_causes.push(Cause::PowerNeverLocks {
                source: power.and_then(|text| {
                    power_lock::never_locks_on(text, power_lock::delay(delay), limit)
                }),
                some_accounts: false,
            });
        }
        // The user cannot change the setting that decides when a policy set it: the card then
        // sends the user to IT, not to the dialog. The same holds when the power settings decide but
        // a policy sets the screen saver: the saver cannot be the way out.
        if user_causes
            .iter()
            .filter_map(decided_by)
            .any(|letter| policy.contains(letter))
            || (power_decides && !policy.is_empty())
        {
            user_causes.insert(0, Cause::SaverByPolicy);
        }
        locking_user |= matches!(lock, Lock::Seconds(_));
        let combined = weakest.weaker(lock);
        if combined == lock && combined != weakest {
            causes = user_causes;
        }
        weakest = combined;
    }
    // Some accounts lock and the weakest one does not: the card says that only some accounts are free.
    if weakest == Lock::None && locking_user {
        for cause in &mut causes {
            if let Cause::PowerNeverLocks { some_accounts, .. } = cause {
                *some_accounts = true;
            }
        }
    }
    (weakest, causes)
}

/// When a running screen saver locks the session under a machine inactivity limit: at its timeout,
/// with no regard for `ScreenSaverIsSecure`. It runs when it is active, its file is valid and the
/// timeout is above zero. A saver that is off, whose file is missing or whose timeout is missing or
/// zero locks nothing; a setting that cannot be read makes it unknown.
fn limit_saver_lock(active: &str, timeout: &str, executable: &str) -> Lock {
    match (active, executable) {
        ("0" | "", _) | ("1", "missing") => Lock::None,
        ("1", "valid") => match timeout {
            "" => Lock::None,
            text => text.trim().parse::<u64>().map_or(Lock::Unknown, |seconds| {
                if seconds == 0 {
                    Lock::None
                } else {
                    Lock::Seconds(seconds)
                }
            }),
        },
        _ => Lock::Unknown,
    }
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

/// The day that the support of this Windows version ends, from the `os` read. `None` when the read is
/// no record or the table has no row for the version.
fn os_row(data: &str) -> Option<Date> {
    let fields: Vec<_> = data.split('|').collect();
    let [build, version, edition, install_type] = fields.as_slice() else {
        return None;
    };
    let Ok(build) = build.parse::<u32>() else {
        return None;
    };
    let server = match *install_type {
        "Client" => false,
        "Server" | "Server Core" => true,
        _ => return None,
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
}

pub fn parse_os_supported(data: &str, today: Date) -> &'static str {
    os_row(data).map_or("unknown", |end| if today <= end { "yes" } else { "no" })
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

    /// Prints what the check says about the inactivity limit of this computer. The VM job of the lock
    /// fix writes the value by hand, runs this before and after a restart, and removes the value.
    #[test]
    #[cfg(windows)]
    #[ignore = "reads the real machine: the Windows VM job of the lock fix runs it"]
    fn the_check_reports_the_state_of_the_inactivity_limit() {
        let batch = batch();
        eprintln!("lock_policy = {:?}", batch.values.get("lock_policy"));
        eprintln!(
            "lock_policy_new = {:?}",
            batch.values.get("lock_policy_new")
        );
        let reading = screen_lock_minutes();
        eprintln!(
            "screen_lock_minutes = {:?} causes = {:?}",
            reading.value, reading.causes
        );
    }

    #[test]
    #[cfg(windows)]
    fn native_batch_emits_every_metric() {
        let batch = batch();
        eprintln!("{}", batch.diagnostics);
        assert!(batch.completed, "{}", batch.diagnostics);
        eprintln!("power_lock = {:?}", batch.values.get("power_lock"));
        for key in [
            "bitlocker",
            "firewall",
            "antimalware",
            "secure_boot",
            "autologin",
            "screen_savers",
            "power_lock",
            "lock_policy",
            "lock_policy_new",
            "os",
            "patch_date",
            "preboot",
            "fve_startup",
            "signature_days",
            "full_scan_days",
            "signature_date",
            "full_scan_date",
            "boot_date",
            "os_auto_updates",
            "antimalware_realtime",
            "antimalware_active_threats",
            "defender_state",
            "os_auto_updates_why",
            "work_account",
            "uptime_days",
            "password_min_length",
            "security_log_cleared_epoch",
            "antimalware_detection_epoch",
            "log_retention",
            "log_cleared",
            "log_oldest_epochs",
            "log_files",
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

    /// An administrator read gives the file facts of both logs. They are the ones that the card turns
    /// into a size: the file holds something, and the maximum is at least the 1 MB that Windows allows.
    #[test]
    #[cfg(windows)]
    fn native_batch_reads_the_files_of_both_logs_as_an_administrator() {
        let line = value("log_files").unwrap_or_default();
        if value("admin") != Some("1") {
            assert_eq!(line, "unknown");
            return;
        }
        let files = log_files_cause(line).unwrap_or_else(|| panic!("log_files is {line:?}"));
        eprintln!("log_files = {line}");
        for file in [files.security, files.system] {
            assert!(file.used > 0 && file.max >= 1 << 20, "{file:?}");
        }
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
            assert_eq!(
                screen_savers_lock(data, None, false).0.minutes(),
                expected,
                "{data}"
            );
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
    use crate::checks::PowerSource;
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

    /// The minutes that `screen_lock@2` reports for a batch with the power settings of the computer.
    fn minutes_of(policy: &str, savers: &str, power: &str) -> (ControlValue, Vec<Cause>) {
        let text = format!("lock_policy\t{policy}\nscreen_savers\t{savers}\npower_lock\t{power}\n");
        let reading = with_values(&text, screen_lock_minutes);
        (reading.value, reading.causes)
    }

    /// A test notebook: screen off after 240 s and sleep after 600 s plugged in, 300 s and 600 s on
    /// battery.
    const POWER: &str = "s0|240,600,1|300,600,1";

    #[test]
    fn a_modern_standby_notebook_locks_after_the_screen_is_off_and_the_delay() {
        // "If you've been away" is set to 4 minutes: the battery is the weaker, 300 s + 240 s.
        let saver = "|||none||240";
        assert_eq!(
            minutes_of("", saver, POWER),
            (
                ControlValue::Integer(9),
                vec![Cause::ScreenOffLock {
                    off: 300,
                    delay: 240,
                    source: Some(PowerSource::Battery),
                }]
            )
        );
        // The same notebook without a battery: 240 s + 240 s.
        assert_eq!(
            minutes_of("0", saver, "s0|240,600,1"),
            (
                ControlValue::Integer(8),
                vec![Cause::ScreenOffLock {
                    off: 240,
                    delay: 240,
                    source: None,
                }]
            )
        );
        // The settings page of the notebook says "Every time", and a record from before the sixth field.
        assert_eq!(
            minutes_of("", "|||none||0", POWER).0,
            ControlValue::Integer(5)
        );
        assert_eq!(minutes_of("", "|||none", POWER).0, ControlValue::Integer(5));
    }

    #[test]
    fn a_modern_standby_sleep_timer_that_runs_out_before_the_display_one_turns_the_screen_off() {
        assert_eq!(
            minutes_of("", "|||none||60", "s0|600,120,1"),
            (
                ControlValue::Integer(3),
                vec![Cause::ScreenOffLock {
                    off: 120,
                    delay: 60,
                    source: None,
                }]
            )
        );
    }

    #[test]
    fn a_machine_limit_also_locks_a_modern_standby_computer_when_the_screen_turns_off() {
        // The limit is 6 minutes, the screen turns off after 2: the lock comes at 2 minutes.
        assert_eq!(
            minutes_of("360", "|||none||420", "s0|120,900,1"),
            (
                ControlValue::Integer(2),
                vec![Cause::LockPolicy { secs: 120 }]
            )
        );
        // Without a limit, the same settings lock after the screen is off and the delay.
        assert_eq!(
            minutes_of("", "|||none||420", "s0|120,900,1"),
            (
                ControlValue::Integer(9),
                vec![Cause::ScreenOffLock {
                    off: 120,
                    delay: 420,
                    source: None,
                }]
            )
        );
    }

    #[test]
    fn a_machine_limit_locks_when_a_saver_that_asks_for_no_password_starts() {
        // The saver starts after 2 minutes, the screen turns off after 6, the limit is 10 minutes.
        assert_eq!(
            minutes_of("600", "1|0|120|valid||420", "s0|360,900,1"),
            (
                ControlValue::Integer(2),
                vec![Cause::LockPolicy { secs: 120 }]
            )
        );
        // Without a limit the same saver locks nothing, and the screen off and the delay decide.
        assert_eq!(
            minutes_of("", "1|0|120|valid||420", "s0|360,900,1"),
            (
                ControlValue::Integer(13),
                vec![Cause::ScreenOffLock {
                    off: 360,
                    delay: 420,
                    source: None,
                }]
            )
        );
    }

    #[test]
    fn a_saver_that_runs_under_the_limit_locks_whatever_its_password_setting_says() {
        // The password setting is missing or unreadable: the saver still starts after 2 minutes.
        for savers in ["1||120|valid||420", "1|!|120|valid||420"] {
            assert_eq!(
                minutes_of("600", savers, "s0|360,900,1"),
                (
                    ControlValue::Integer(2),
                    vec![Cause::LockPolicy { secs: 120 }]
                ),
                "{savers}"
            );
        }
        // A saver that asks for a password keeps its own cause on a tie with the limit.
        assert_eq!(
            minutes_of("600", "1|1|120|valid||420", "s0|360,900,1"),
            (
                ControlValue::Integer(2),
                vec![Cause::SaverWait { secs: 120 }]
            )
        );
    }

    #[test]
    fn a_saver_that_does_not_run_leaves_the_limit_to_the_power_settings() {
        // The saver file is missing and the timeout is not set: the screen off at 360 s decides.
        for savers in [
            "1|0||missing||420",
            "1|0|120|missing||420",
            "0|0|120|valid||420",
        ] {
            assert_eq!(
                minutes_of("600", savers, "s0|360,900,1"),
                (
                    ControlValue::Integer(6),
                    vec![Cause::LockPolicy { secs: 360 }]
                ),
                "{savers}"
            );
        }
        // A saver whose timeout cannot be read is unknown, and the limit stays the upper bound.
        assert_eq!(
            minutes_of("600", "1|0|!|valid||420", "s0|360,900,1"),
            (
                ControlValue::Integer(10),
                vec![Cause::LockPolicy { secs: 600 }]
            )
        );
    }

    #[test]
    fn a_sign_in_delay_of_never_leaves_only_the_screen_saver() {
        assert_eq!(
            minutes_of("", "|||none||-1", "s0|240,600,1"),
            (
                "none".into(),
                vec![
                    Cause::SaverNone,
                    Cause::PowerNeverLocks {
                        source: None,
                        some_accounts: false,
                    }
                ]
            )
        );
        assert_eq!(
            minutes_of("", "1|1|600|valid||-1", "s0|240,600,1"),
            (
                ControlValue::Integer(10),
                vec![Cause::SaverWait { secs: 600 }]
            )
        );
    }

    /// The minutes of `screen_lock@2` for a batch whose limit key has the write state `new`.
    fn minutes_with_new(
        policy: &str,
        new: &str,
        savers: &str,
        power: &str,
    ) -> (ControlValue, Vec<Cause>) {
        let text = format!(
            "lock_policy\t{policy}\nlock_policy_new\t{new}\nscreen_savers\t{savers}\npower_lock\t{power}\n"
        );
        let reading = with_values(&text, screen_lock_minutes);
        (reading.value, reading.causes)
    }

    #[test]
    fn a_limit_written_before_the_start_counts() {
        let saver = "|||none||0";
        assert_eq!(
            minutes_with_new("300", "0", saver, "none|!,!,1"),
            (
                ControlValue::Integer(5),
                vec![Cause::LockPolicy { secs: 300 }]
            )
        );
        // A batch that does not say when the key was written counts the limit, as before.
        assert_eq!(
            minutes_of("300", saver, "none|!,!,1"),
            minutes_with_new("300", "0", saver, "none|!,!,1")
        );
    }

    #[test]
    fn a_limit_written_after_the_start_does_not_count_and_the_other_sources_decide() {
        // The button wrote 5 min, and Windows has not read it: no screen saver, no power lock.
        assert_eq!(
            minutes_with_new("300", "1", "|||none||0", "none|!,!,1"),
            (
                "none".into(),
                vec![
                    Cause::LockPolicyAfterRestart { secs: 300 },
                    Cause::SaverNone,
                    Cause::PowerNeverLocks {
                        source: None,
                        some_accounts: false
                    }
                ]
            )
        );
        // A saver that locks after 2 minutes counts, and the pending limit stays in the causes.
        assert_eq!(
            minutes_with_new("300", "1", "1|1|120|valid||0", "none|!,!,1"),
            (
                ControlValue::Integer(2),
                vec![
                    Cause::LockPolicyAfterRestart { secs: 300 },
                    Cause::SaverWait { secs: 120 }
                ]
            )
        );
        // The pending limit does not lock a Modern Standby screen when it turns off: the screen
        // off time of the power settings (120 s) does.
        assert_eq!(
            minutes_with_new("300", "1", "|||none||0", "s0|120,900,1").0,
            ControlValue::Integer(2)
        );
        // No limit, no pending state, whatever the flag says.
        assert_eq!(
            minutes_with_new("", "1", "|||none||0", "none|!,!,1"),
            minutes_with_new("", "0", "|||none||0", "none|!,!,1")
        );
    }

    #[test]
    fn a_write_time_that_cannot_be_read_leaves_the_lock_unknown() {
        assert_eq!(
            minutes_with_new("300", "!", "|||none||0", "none|!,!,1"),
            ("unknown".into(), Vec::new())
        );
    }

    #[test]
    fn the_sentence_names_the_power_source_where_the_computer_does_not_lock() {
        // Mains power asks for a password on wake, battery does not: the battery never locks.
        assert_eq!(
            minutes_of("", "|||none||0", "s3|!,120,1|!,120,0"),
            (
                "none".into(),
                vec![
                    Cause::SaverNone,
                    Cause::PowerNeverLocks {
                        source: Some(PowerSource::Battery),
                        some_accounts: false
                    }
                ]
            )
        );
        // The source that decides a time is named when the two differ.
        assert_eq!(
            minutes_of("", "|||none||0", "s3|!,120,1|!,900,1"),
            (
                ControlValue::Integer(15),
                vec![Cause::SleepLock {
                    secs: 900,
                    source: Some(PowerSource::Battery)
                }]
            )
        );
    }

    #[test]
    fn the_sentence_says_when_only_some_accounts_do_not_lock() {
        // The first account asks again at once, the second never.
        assert_eq!(
            minutes_of("", "|||none||0;|||none||-1", "s0|240,600,1"),
            (
                "none".into(),
                vec![
                    Cause::SaverNone,
                    Cause::PowerNeverLocks {
                        source: None,
                        some_accounts: true
                    }
                ]
            )
        );
        // Every account is free: the sentence does not say "some".
        assert_eq!(
            minutes_of("", "|||none||-1;|||none||-1", "s0|240,600,1").1,
            vec![
                Cause::SaverNone,
                Cause::PowerNeverLocks {
                    source: None,
                    some_accounts: false
                }
            ]
        );
    }

    #[test]
    fn a_policy_on_the_saver_is_named_when_the_power_settings_decide() {
        // A policy turns the saver off, and the sleep after 20 minutes locks.
        assert_eq!(
            minutes_of("", "0|1|120|valid|a", "s3|!,1200,1"),
            (
                ControlValue::Integer(20),
                vec![
                    Cause::SaverByPolicy,
                    Cause::SleepLock {
                        secs: 1200,
                        source: None
                    }
                ]
            )
        );
        // Without a policy on the saver, the saver stays a way out.
        assert_eq!(
            minutes_of("", "0|1|120|valid||0", "s3|!,1200,1").1,
            vec![Cause::SleepLock {
                secs: 1200,
                source: None
            }]
        );
    }

    #[test]
    fn the_shortest_of_the_saver_the_power_settings_and_the_policy_decides() {
        // The power path is 540 s with a delay of 4 minutes.
        // A saver that starts sooner than the power path keeps its own cause, also on a tie.
        assert_eq!(
            minutes_of("", "1|1|120|valid||240", POWER),
            (
                ControlValue::Integer(2),
                vec![Cause::SaverWait { secs: 120 }]
            )
        );
        assert_eq!(
            minutes_of("", "1|1|540|valid||240", POWER),
            (
                ControlValue::Integer(9),
                vec![Cause::SaverWait { secs: 540 }]
            )
        );
        // A saver that starts later does not change the power path.
        assert_eq!(
            minutes_of("", "1|1|1200|valid||240", POWER),
            (
                ControlValue::Integer(9),
                vec![Cause::ScreenOffLock {
                    off: 300,
                    delay: 240,
                    source: Some(PowerSource::Battery),
                }]
            )
        );
        // A policy that is shorter than the screen off time wins.
        assert_eq!(
            minutes_of("240", "|||none||240", POWER),
            (
                ControlValue::Integer(4),
                vec![Cause::LockPolicy { secs: 240 }]
            )
        );
        // A policy that is longer than the screen off time does not: the screen off locks first.
        assert_eq!(
            minutes_of("900", "|||none||240", POWER),
            (
                ControlValue::Integer(5),
                vec![Cause::LockPolicy { secs: 300 }]
            )
        );
        // The policy is the bound when the power settings cannot be read.
        assert_eq!(
            minutes_of("900", "|||none||240", "!"),
            (
                ControlValue::Integer(15),
                vec![Cause::LockPolicy { secs: 900 }]
            )
        );
    }

    #[test]
    fn the_weakest_user_decides_with_the_sign_in_delay_of_each() {
        assert_eq!(
            minutes_of("", "|||none||240;|||none||600", "s0|240,600,1"),
            (
                ControlValue::Integer(14),
                vec![Cause::ScreenOffLock {
                    off: 240,
                    delay: 600,
                    source: None,
                }]
            )
        );
    }

    #[test]
    fn a_power_setting_that_the_lock_does_not_use_cannot_cancel_a_valid_result() {
        // A computer with no sleep reads no setting, and keeps its screen saver.
        assert_eq!(
            minutes_of("", "1|1|120|valid||", "none|!,!,1"),
            (
                ControlValue::Integer(2),
                vec![Cause::SaverWait { secs: 120 }]
            )
        );
        // Classic sleep needs the sleep time, not the display time.
        assert_eq!(
            minutes_of("", "|||none||", "s3|!,600,1"),
            (
                ControlValue::Integer(10),
                vec![Cause::SleepLock {
                    secs: 600,
                    source: None,
                }]
            )
        );
    }

    #[test]
    fn a_power_setting_that_the_lock_uses_and_cannot_be_read_leaves_the_lock_unknown() {
        // The policy of STANDBYIDLE could not be read, so the sleep time is not known.
        assert_eq!(
            minutes_of("", "|||none||", "s3|180,!,1"),
            ("unknown".into(), Vec::new())
        );
        assert_eq!(
            minutes_of("", "|||none||", "s0|!,600,1"),
            ("unknown".into(), Vec::new())
        );
    }

    #[test]
    fn power_settings_that_cannot_be_read_leave_the_lock_unknown() {
        assert_eq!(
            minutes_of("", "|||none||240", "!"),
            ("unknown".into(), Vec::new())
        );
        assert_eq!(
            minutes_of("", "|||none||!", "s0|240,600,1"),
            ("unknown".into(), Vec::new())
        );
        // A batch without the key, such as a fixture, reads as it did.
        let reading = with_values(
            "lock_policy\t\nscreen_savers\t|||none\n",
            screen_lock_minutes,
        );
        assert_eq!(reading.value, "none");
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
            lock_of("0", "1|1|300|valid|t|300|x"),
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
    fn a_machine_limit_of_five_minutes_never_gives_more_than_five_minutes() {
        // The lock command sets the limit, so every computer below ends at 5 minutes or less, whatever
        // its saver, its sleep model, its sign-in delay or its power source says.
        let cases = [
            // Modern Standby: a long screen-off time and a long delay.
            ("|||none||600", "s0|900,900,1|900,900,1"),
            ("|||none||-1", "s0|240,600,1"),
            // Classic sleep.
            ("|||none||", "s3|!,1200,1"),
            // A computer with no sleep and no screen saver.
            ("||0|none", "none|!,!,1"),
            // A saver that a policy sets, and one that never asks for a password.
            ("1|1|1200|valid|t", "s0|900,900,1"),
            ("1|0|1200|valid", "s3|!,1200,1"),
            // Two users: the weakest decides.
            ("|||none||600;1|1|1200|valid", "s0|900,900,1"),
            ("1|1|1200|valid;|||none||600", "s3|!,1200,1"),
        ];
        for (savers, power) in cases {
            let (value, _) = minutes_of("300", savers, power);
            assert!(
                matches!(value, ControlValue::Integer(minutes) if minutes <= 5),
                "{savers} {power}: {value:?}"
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
            // The right is not to blame. An update read with the right that finds no update says so.
            let expected = if key == "patch_date" {
                vec![Cause::NoCumulativeUpdate]
            } else {
                Vec::new()
            };
            assert_eq!(reading.causes, expected, "{key}");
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
mod fresh_reads {
    use super::*;
    use std::cell::Cell;

    fn batch_with(name: &str) -> Batch {
        Batch {
            values: BTreeMap::from([(name.to_owned(), "1".to_owned())]),
            diagnostics: String::new(),
            completed: true,
        }
    }

    /// A desktop app checks many times in one process: each run reads the machine again, and the
    /// reads inside one run read it once.
    #[test]
    fn each_run_collects_again_and_the_reads_of_one_run_share_a_batch() {
        let newest = Newest::new(None);
        let reads = Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            batch_with("one")
        };
        let first = newest_in(&newest, read);
        assert!(std::ptr::eq(first, newest_in(&newest, read)));
        assert!(std::ptr::eq(first, newest_in(&newest, read)));
        assert_eq!(reads.get(), 1, "one run reads once");
        forget_in(&newest);
        let second = newest_in(&newest, read);
        assert_eq!(reads.get(), 2, "the next run reads again");
        assert!(!std::ptr::eq(first, second));
    }
}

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

#[cfg(test)]
mod why_tests {
    use super::*;
    use crate::checks::StartupPin;
    use contract_adapter::with_values;

    fn read(check: fn() -> Reading, batch: &str) -> Reading {
        with_values(batch, check)
    }

    fn causes(check: fn() -> Reading, batch: &str) -> Vec<Cause> {
        read(check, batch).causes
    }

    #[test]
    fn automatic_updates_that_are_off_say_which_setting_turned_them_off() {
        let off = |why: &str| {
            causes(
                os_auto_updates,
                &format!("os_auto_updates\toff\nos_auto_updates_why\t{why}\n"),
            )
        };
        assert_eq!(off("paused"), vec![Cause::UpdatesPaused { until: None }]);
        assert_eq!(
            off("paused|2027-01-03"),
            vec![Cause::UpdatesPaused {
                until: Some("2027-01-03".into())
            }]
        );
        assert_eq!(off("policy"), vec![Cause::UpdatesOffByPolicy]);
        assert_eq!(off("agent"), vec![Cause::UpdateAgentOff]);
        // An older machine client writes no reason, and an \`on\` value has nothing to explain.
        assert!(off("").is_empty());
        assert!(
            causes(
                os_auto_updates,
                "os_auto_updates\ton\nos_auto_updates_why\tpaused\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn a_release_that_ended_names_its_end_and_an_unlisted_one_says_so() {
        let os = |data: &str| read(os_supported, &format!("os\t{data}\n"));
        let ended = os("26100|24H2|Professional|Client");
        assert_eq!(ended.value, "no");
        assert_eq!(
            ended.causes,
            vec![Cause::ReleaseEnded {
                version: "24H2".into(),
                edition: "Professional".into(),
                ended: "2026-10-13".into(),
            }]
        );
        let unlisted = os("19045|22H2|Professional|Client");
        assert_eq!(unlisted.value, "unknown");
        assert_eq!(
            unlisted.causes,
            vec![Cause::ReleaseNotListed {
                version: "22H2".into(),
                build: "19045".into(),
                edition: "Professional".into(),
            }]
        );
        // A supported release, and a read that is no record, have nothing to explain.
        assert!(os("26200|25H2|Professional|Client").causes.is_empty());
        assert!(os("nonsense").causes.is_empty());
    }

    #[test]
    fn a_cumulative_update_names_its_build_and_day_and_a_missing_one_says_so() {
        let patch = |batch: &str| read(os_patch_age_days, batch);
        let found = patch("os\t26100|24H2|Professional|Client\npatch_date\t2026-11-20\n");
        assert!(matches!(found.value, ControlValue::Integer(_)));
        assert_eq!(
            found.causes,
            vec![Cause::CumulativeUpdate {
                build: "26100".into(),
                installed: "2026-11-20".into(),
            }]
        );
        // An administrator run that found no update says so. A run with no right says that instead.
        assert_eq!(
            causes(os_patch_age_days, "admin\t1\npatch_date\t\n"),
            vec![Cause::NoCumulativeUpdate]
        );
        assert_eq!(
            causes(os_patch_age_days, "admin\t0\npatch_date\t\n"),
            vec![Cause::NeedsAdmin]
        );
    }

    #[test]
    fn bitlocker_says_whether_it_is_off_suspended_or_working() {
        let code = |code: &str| causes(disk_encryption, &format!("bitlocker\t{code}\n"));
        assert_eq!(code("2"), vec![Cause::BitLockerOff { home: false }]);
        assert_eq!(code("5"), vec![Cause::BitLockerSuspended { home: false }]);
        assert_eq!(code("8"), vec![Cause::BitLockerSuspended { home: false }]);
        // Windows Home has Device encryption, not the BitLocker panel.
        let home = |code: &str| {
            causes(
                disk_encryption,
                &format!("os\t26100|24H2|Core|Client\nbitlocker\t{code}\n"),
            )
        };
        assert_eq!(home("2"), vec![Cause::BitLockerOff { home: true }]);
        assert_eq!(home("5"), vec![Cause::BitLockerSuspended { home: true }]);
        assert_eq!(
            code("3"),
            vec![Cause::BitLockerConverting { encrypting: true }]
        );
        assert_eq!(
            code("4"),
            vec![Cause::BitLockerConverting { encrypting: false }]
        );
        assert!(code("1").is_empty());
        // A standard user reads 0 for every state: that is no answer, and the cause is the right.
        assert_eq!(
            causes(disk_encryption, "admin\t0\nbitlocker\t0\n"),
            vec![Cause::NeedsAdmin]
        );
    }

    #[test]
    fn a_startup_pin_that_fails_says_whether_a_pin_exists_beside_the_tpm_protector() {
        let preboot = |raw: &str| causes(preboot_auth, &format!("admin\t1\npreboot\t{raw}\n"));
        // The state of the drive is no answer: the cause stays open, not "off".
        assert!(preboot("0|").is_empty());
        // A drive that is encrypted with its protection suspended reads "0|" too. That is no BitLocker
        // that is off, and the PIN may be there: the cause says suspended.
        assert_eq!(
            causes(preboot_auth, "admin\t1\npreboot\t0|\nbitlocker\t5\n"),
            vec![Cause::BitLockerSuspended { home: false }]
        );
        assert_eq!(
            causes(preboot_auth, "admin\t1\npreboot\t0|\nbitlocker\t2\n"),
            vec![Cause::BitLockerOff { home: false }]
        );
        // A drive that is still encrypting (or decrypting) reads 0 too: it is working, not off.
        assert_eq!(
            causes(preboot_auth, "admin\t1\npreboot\t0|\nbitlocker\t3\n"),
            vec![Cause::BitLockerConverting { encrypting: true }]
        );
        assert_eq!(
            causes(preboot_auth, "admin\t1\npreboot\t0|\nbitlocker\t4\n"),
            vec![Cause::BitLockerConverting { encrypting: false }]
        );
        // A run that read no policy says unknown.
        assert_eq!(
            preboot("1|1,3"),
            vec![Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::Unknown
            }]
        );
        assert_eq!(
            preboot("1|1,4,3"),
            vec![Cause::TpmOnlyProtector {
                has_pin: true,
                startup_pin: StartupPin::Unknown
            }]
        );
        assert!(preboot("1|4,3").is_empty());
        assert_eq!(
            causes(preboot_auth, "admin\t0\npreboot\tunknown\n"),
            vec![Cause::NeedsAdmin]
        );
    }

    #[test]
    fn a_tpm_only_drive_says_whether_windows_offers_a_startup_pin() {
        const PRO: &str = "os\t26100|24H2|Professional|Client\n";
        let pin = |os: &str, preboot: &str, policy: &str| {
            let batch = format!("admin\t1\n{os}preboot\t{preboot}\nfve_startup\t{policy}\n");
            causes(preboot_auth, &batch)
        };
        let with = |has_pin, startup_pin| {
            vec![Cause::TpmOnlyProtector {
                has_pin,
                startup_pin,
            }]
        };
        assert_eq!(pin(PRO, "1|1,3", "||||"), with(false, StartupPin::NotSet));
        assert_eq!(
            pin(PRO, "1|1,3", "1|2|2|0|0"),
            with(false, StartupPin::Allowed)
        );
        assert_eq!(pin(PRO, "1|1,3", "0||||"), with(false, StartupPin::Blocked));
        assert_eq!(
            pin(PRO, "1|1", "||||"),
            with(false, StartupPin::NoRecoveryKey)
        );
        assert_eq!(pin(PRO, "1|1,3", "||||!"), with(false, StartupPin::Unknown));
        // An edition that could not be read is no evidence that this is not Windows Home: the
        // state is unknown, not "not set", so no button shows.
        assert_eq!(pin("", "1|1,3", "||||"), with(false, StartupPin::Unknown));
        assert_eq!(
            pin("os\t26100|24H2||Client\n", "1|1,3", "||||"),
            with(false, StartupPin::Unknown)
        );
        // Windows Home has no startup PIN, whatever a policy says.
        assert_eq!(
            pin("os\t26100|24H2|Core|Client\n", "1|1,3", "||||"),
            with(false, StartupPin::Home)
        );
        // The PIN beside the TPM protector keeps its own card.
        assert_eq!(pin(PRO, "1|1,4,3", "||||"), with(true, StartupPin::NotSet));
    }

    #[test]
    fn the_firewall_names_each_network_that_is_off() {
        let firewall = |raw: &str| causes(firewall, &format!("firewall\t{raw}\n"));
        assert_eq!(firewall("True True False"), vec![Cause::FirewallPublicOff]);
        assert_eq!(
            firewall("False False True"),
            vec![Cause::FirewallDomainOff, Cause::FirewallPrivateOff]
        );
        assert!(firewall("True True True").is_empty());
        assert!(firewall("garbage").is_empty());
    }

    #[test]
    fn defender_says_why_a_value_fails_or_is_unknown() {
        let realtime = |value: &str, state: &str| {
            causes(
                antimalware_realtime,
                &format!("antimalware_realtime\t{value}\ndefender_state\t{state}\n"),
            )
        };
        assert_eq!(realtime("off", "primary"), vec![Cause::RealtimeOff]);
        let passive = Cause::DefenderNotPrimary {
            mode: "Passive".into(),
        };
        assert_eq!(realtime("unknown", "mode:Passive"), vec![passive.clone()]);
        assert!(realtime("unknown", "unknown").is_empty());
        let threats = |value: &str, state: &str| {
            causes(
                antimalware_active_threats,
                &format!("antimalware_active_threats\t{value}\ndefender_state\t{state}\n"),
            )
        };
        assert_eq!(
            threats("2", "primary"),
            vec![Cause::ActiveThreats { count: 2 }]
        );
        assert!(threats("0", "primary").is_empty());
        assert_eq!(threats("unknown", "mode:Passive"), vec![passive.clone()]);
        let signature = |value: &str, state: &str| {
            causes(
                antimalware_signature_age_days,
                &format!(
                    "signature_days\t{value}\nsignature_date\t2026-12-12\ndefender_state\t{state}\n"
                ),
            )
        };
        assert_eq!(
            signature("3", "primary"),
            vec![Cause::SignaturesFrom {
                date: "2026-12-12".into()
            }]
        );
        assert_eq!(signature("unknown", "mode:Passive"), vec![passive.clone()]);
        let scan = |value: &str, state: &str| {
            causes(
                antimalware_full_scan_age_days,
                &format!(
                    "full_scan_days\t{value}\nfull_scan_date\t2026-12-06\ndefender_state\t{state}\n"
                ),
            )
        };
        assert_eq!(
            scan("9", "primary"),
            vec![Cause::FullScanAt {
                date: "2026-12-06".into()
            }]
        );
        // A primary Defender with no age never finished a full scan. Another one says that.
        assert_eq!(scan("unknown", "primary"), vec![Cause::NoFullScan]);
        assert_eq!(scan("unknown", "mode:Passive"), vec![passive]);
        assert!(scan("unknown", "off").is_empty());
    }

    #[test]
    fn an_antivirus_that_is_off_counts_the_products_that_the_security_center_lists() {
        assert_eq!(
            causes(antimalware_active, "antimalware\t393472 262144\n"),
            vec![Cause::AntivirusOff { count: 2 }]
        );
        assert!(causes(antimalware_active, "antimalware\tdefender=yes\n").is_empty());
    }

    #[test]
    fn automatic_sign_in_and_secure_boot_and_the_account_type_name_their_setting() {
        assert_eq!(
            causes(auto_login, "autologin\t1\n"),
            vec![Cause::AutoAdminLogon]
        );
        assert!(causes(auto_login, "autologin\t0\n").is_empty());
        assert_eq!(
            causes(secure_boot, "secure_boot\t0\n"),
            vec![Cause::SecureBootOff]
        );
        // The state key does not exist on a computer in legacy BIOS mode.
        assert_eq!(
            causes(secure_boot, "secure_boot\t!\n"),
            vec![Cause::LegacyBoot]
        );
        assert!(causes(secure_boot, "secure_boot\t1\n").is_empty());
        assert_eq!(
            causes(work_account, "work_account\tadmin\n"),
            vec![Cause::AdminAccount]
        );
        assert!(causes(work_account, "work_account\tstandard\n").is_empty());
    }

    #[test]
    fn the_uptime_names_the_day_of_the_last_start() {
        // The day comes from the timestamp of the start, so a start at 23:00 the day before the
        // measurement is that day, though the age is 0 whole days.
        assert_eq!(
            causes(uptime_days, "uptime_days\t0\nboot_date\t2026-12-14\n"),
            vec![Cause::BootedAt {
                date: "2026-12-14".into()
            }]
        );
        assert!(causes(uptime_days, "uptime_days\tunknown\nboot_date\t2026-12-14\n").is_empty());
        // A count of days, with no timestamp, names no day.
        assert!(causes(uptime_days, "uptime_days\t12\n").is_empty());
        assert!(causes(uptime_days, "uptime_days\t12\nboot_date\t2026-13-45\n").is_empty());
    }

    #[test]
    fn the_event_logs_name_the_days_that_each_keeps_and_a_clear() {
        let batch = "admin\t1\nlog_retention\t31|12\nlog_oldest_epochs\t1000|1000\nos_install_epoch\t1000\nlog_clear_events\t1102:1792500000\n";
        assert_eq!(
            causes(log_oldest_record_days, batch),
            vec![Cause::LogDays {
                security: 31,
                system: 12,
                oldest: Some(1000),
                files: None
            }]
        );
        // With the files of both logs, the cause holds them.
        let with_files = format!(
            "{batch}log_files\t86400,20971520,20971520,0,0|172800,1000,67108864,3221225472,1\n"
        );
        assert_eq!(
            causes(log_oldest_record_days, &with_files),
            vec![Cause::LogDays {
                security: 31,
                system: 12,
                oldest: Some(1000),
                files: Some(LogFiles {
                    security: LogFile {
                        span_secs: 86_400,
                        used: 20_971_520,
                        max: 20_971_520,
                        policy: None,
                        retain: false
                    },
                    system: LogFile {
                        span_secs: 172_800,
                        used: 1000,
                        max: 67_108_864,
                        policy: Some(3_221_225_472),
                        retain: true
                    }
                })
            }]
        );
        // A line that is unknown, broken or incomplete gives no files, and the cause stays.
        for line in [
            "unknown",
            "",
            "1,2,3,0,0",
            "1,2,3,0,0|4,5,6,0",
            "1,2,3,0,0|4,5,6,0,2",
            "1,2,3,0,0|4,5,6,0,1,7",
            "1,2,x,0,0|4,5,6,0,1",
            "-1,2,3,0,0|4,5,6,0,1",
            "1,2,3,x,0|4,5,6,0,1",
            "1,2,3,0,0|4,5,6,-1,1",
            "1,2,3,1,0|4,5,6",
        ] {
            let broken = format!("{batch}log_files\t{line}\n");
            assert_eq!(
                causes(log_oldest_record_days, &broken),
                vec![Cause::LogDays {
                    security: 31,
                    system: 12,
                    oldest: Some(1000),
                    files: None
                }],
                "{line}"
            );
        }
        // The rule that counts the clear names it too.
        let v3 = with_values(batch, || log_oldest_record_days_v3(true));
        assert_eq!(
            v3.causes,
            vec![
                Cause::LogDays {
                    security: 31,
                    system: 12,
                    oldest: Some(1000),
                    files: None
                },
                Cause::LogCleared {
                    at: "2026-10-20".into()
                }
            ]
        );
        assert_eq!(
            causes(log_oldest_record_days, "admin\t0\nlog_retention\tunknown\n"),
            vec![Cause::NeedsAdmin]
        );
        assert_eq!(
            causes(log_cleared, "admin\t1\nlog_cleared\t2026-10-14T08:00:00Z\n"),
            vec![Cause::LogCleared {
                at: "2026-10-14".into()
            }]
        );
        assert!(causes(log_cleared, "admin\t1\nlog_cleared\tnull\n").is_empty());
    }

    #[test]
    fn process_auditing_names_each_setting_that_is_off() {
        let audit = |raw: &str| causes(process_audit, &format!("admin\t1\nprocess_audit\t{raw}\n"));
        assert_eq!(
            audit("0|"),
            vec![Cause::AuditProcessCreationOff, Cause::AuditCommandLineOff]
        );
        assert_eq!(audit("1|"), vec![Cause::AuditCommandLineOff]);
        assert_eq!(audit("0|1"), vec![Cause::AuditProcessCreationOff]);
        assert!(audit("1|1").is_empty());
        assert_eq!(
            causes(process_audit, "admin\t0\nprocess_audit\tunknown\n"),
            vec![Cause::NeedsAdmin]
        );
    }

    #[test]
    fn script_block_logging_says_whether_it_is_unset_or_turned_off() {
        let logging =
            |raw: &str| causes(powershell_logging, &format!("powershell_logging\t{raw}\n"));
        // The default of a computer that nobody set: nothing at all.
        assert_eq!(logging("|"), vec![Cause::ScriptBlockLoggingNotSet]);
        assert_eq!(logging("|;"), vec![Cause::ScriptBlockLoggingNotSet]);
        assert_eq!(
            logging("0|"),
            vec![Cause::ScriptBlockLoggingOff { machine: true }]
        );
        assert_eq!(
            logging("|0"),
            vec![Cause::ScriptBlockLoggingOff { machine: false }]
        );
        assert!(logging("1|").is_empty());
    }

    #[test]
    fn the_password_length_names_its_number_and_an_unreadable_one_has_no_cause() {
        let length = |data: &str| {
            read(
                password_min_length,
                &format!("password_min_length\t{data}\n"),
            )
        };
        let none = length("0");
        assert_eq!(none.value, "none");
        assert_eq!(none.causes, vec![Cause::PasswordMinimum { chars: 0 }]);
        for chars in [8, 12] {
            let reading = length(&chars.to_string());
            assert_eq!(reading.value, ControlValue::Integer(chars));
            assert_eq!(
                reading.causes,
                vec![Cause::PasswordMinimum {
                    chars: chars as u32
                }]
            );
        }
        for unreadable in ["", "!", "many"] {
            let reading = length(unreadable);
            assert_eq!(reading.value, "unknown", "{unreadable}");
            assert!(reading.causes.is_empty(), "{unreadable}");
        }
    }

    #[test]
    fn the_new_reads_change_no_value() {
        // The causes come from the raw reads of the batch. The values stay the ones of the parsers.
        assert_eq!(read(firewall, "firewall\tTrue False True\n").value, "off");
        assert_eq!(read(disk_encryption, "bitlocker\t5\n").value, "none");
        assert_eq!(read(secure_boot, "secure_boot\t!\n").value, "unknown");
        assert_eq!(
            read(uptime_days, "uptime_days\t7\n").value,
            ControlValue::Integer(7)
        );
    }
}
