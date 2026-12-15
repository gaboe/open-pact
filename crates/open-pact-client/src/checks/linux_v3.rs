use std::fs::File;
use std::io::Read;

use open_pact_core::ControlValue;
use serde_json::Value;
use time::OffsetDateTime;

use super::common::bounded_age;
use super::exec::run_status;
use super::{Cause, Reading};

/// The four units that install updates automatically, in the order the checks read them.
const UPDATE_UNITS: [&str; 4] = [
    "apt-daily-upgrade.timer",
    "dnf-automatic.timer",
    "dnf-automatic-install.timer",
    "dnf5-automatic.timer",
];

pub fn os_auto_updates_reading() -> Reading {
    let units = UPDATE_UNITS;
    let states: Vec<_> = units
        .iter()
        .map(|unit| {
            let result = run_status(
                "systemctl",
                &[
                    "show",
                    unit,
                    "--property=LoadState,UnitFileState,ActiveState",
                    "--no-pager",
                ],
            );
            result.filter(|r| r.success).map(|r| r.text)
        })
        .collect();
    let apt_config = run_status(
        "apt-config",
        &[
            "shell",
            "AUTO",
            "APT::Periodic::Unattended-Upgrade",
            "ENABLE",
            "APT::Periodic::Enable",
        ],
    )
    .filter(|r| r.success)
    .map(|r| r.text);
    let dnf_config = std::fs::read_to_string("/etc/dnf/automatic.conf").ok();
    parse_update_sources(&states, apt_config.as_deref(), dnf_config.as_deref())
}

fn parse_update_sources(
    states: &[Option<String>],
    apt_config: Option<&str>,
    dnf_config: Option<&str>,
) -> Reading {
    let installation = [
        apt_config.map(parse_apt_auto),
        dnf_config.map(parse_dnf_auto),
        Some("on".into()),
        dnf5_auto(),
    ];
    let effective: Vec<_> = states
        .iter()
        .cloned()
        .zip(installation)
        .map(|(state, install)| {
            state.map(|s| {
                format!(
                    "{s}\nInstallUpdates={}",
                    install.unwrap_or_else(|| "unknown".into())
                )
            })
        })
        .collect();
    parse_update_units(&UPDATE_UNITS, &effective)
}
fn dnf5_auto() -> Option<ControlValue> {
    let mut config = String::new();
    for path in [
        "/usr/share/dnf5/dnf5-plugins/automatic.conf",
        "/etc/dnf/automatic.conf",
    ] {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                config.push_str(&text);
                config.push('\n');
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return None,
        }
    }
    Some(parse_dnf_auto(&config))
}

fn parse_apt_auto(text: &str) -> ControlValue {
    let mut interval = "0";
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some((key, value)) = line.split_once('=') else {
            return "unknown".into();
        };
        let Some(value) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) else {
            return "unknown".into();
        };
        match key {
            "ENABLE" if value == "0" => return "off".into(),
            "ENABLE" => {
                if value.parse::<u32>().is_err() {
                    return "unknown".into();
                }
            }
            "AUTO" => interval = value,
            _ => return "unknown".into(),
        }
    }
    if interval == "always" {
        return "on".into();
    }
    let number = interval
        .strip_suffix(['s', 'm', 'h', 'd'])
        .unwrap_or(interval);
    match number.parse::<u32>() {
        Ok(0) => "off",
        Ok(_) => "on",
        Err(_) => "unknown",
    }
    .into()
}

fn parse_dnf_auto(text: &str) -> ControlValue {
    let mut commands = false;
    let mut value = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.starts_with(';'))
    {
        if line.starts_with('[') {
            commands = line == "[commands]";
        } else if commands
            && let Some((key, v)) = line.split_once('=')
            && key.trim() == "apply_updates"
        {
            value = Some(v.trim().to_ascii_lowercase());
        }
    }
    match value.as_deref() {
        Some("yes" | "true" | "1") => "on",
        Some("no" | "false" | "0") | None => "off",
        _ => "unknown",
    }
    .into()
}
/// `units` names the states in order. The causes name each unit that holds the value off.
fn parse_update_units(units: &[&str], states: &[Option<String>]) -> Reading {
    let mut unknown = false;
    let mut causes = Vec::new();
    for (unit, state) in units.iter().zip(states) {
        let Some(state) = state else {
            unknown = true;
            continue;
        };
        let fields: std::collections::BTreeMap<_, _> =
            state.lines().filter_map(|l| l.split_once('=')).collect();
        if fields.get("LoadState") == Some(&"not-found") {
            continue;
        }
        if fields.get("LoadState") != Some(&"loaded") {
            unknown = true;
            continue;
        }
        match (fields.get("UnitFileState"), fields.get("ActiveState")) {
            (Some(&"enabled"), Some(&"active")) => match fields.get("InstallUpdates") {
                Some(&"on") => return Reading::from(ControlValue::from("on")),
                Some(&"off") => causes.push(Cause::UpdatesDownloadOnly {
                    unit: (*unit).to_owned(),
                }),
                _ => unknown = true,
            },
            (Some(&"disabled" | &"masked"), _) | (_, Some(&"inactive" | &"failed")) => {
                causes.push(Cause::UpdateTimerOff {
                    unit: (*unit).to_owned(),
                });
            }
            _ => unknown = true,
        }
    }
    // A unit that was read and holds the value off stays named when another read failed.
    Reading {
        value: ControlValue::from(if unknown { "unknown" } else { "off" }),
        causes,
    }
}
pub fn work_account_reading() -> Reading {
    account_reading(work_account_value())
}

/// `admin` names the one cause of the value.
fn account_reading(value: ControlValue) -> Reading {
    let causes = if value == "admin" {
        vec![Cause::AdminAccount]
    } else {
        Vec::new()
    };
    Reading { value, causes }
}

fn work_account_value() -> ControlValue {
    let Ok(output) = super::exec::capture(
        "getent",
        &["group", "sudo", "wheel", "root"],
        super::exec::TIMEOUT,
    ) else {
        return "unknown".into();
    };
    if output.timed_out
        || !output.stderr.is_empty()
        || !matches!(output.status.and_then(|s| s.code()), Some(0 | 2))
    {
        return "unknown".into();
    }
    let Some(admins) = parse_admin_gids(&output.stdout) else {
        return "unknown".into();
    };
    run_status("id", &["-G"]).filter(|r| r.success).map_or_else(
        || "unknown".into(),
        |r| super::common::parse_groups(&r.text, &admins),
    )
}
fn parse_admin_gids(text: &str) -> Option<Vec<u32>> {
    text.lines()
        .map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            if fields.len() != 4 || !["sudo", "wheel", "root"].contains(&fields[0]) {
                return None;
            }
            fields[2].parse().ok()
        })
        .collect()
}

pub fn uptime_days_reading() -> Reading {
    std::fs::read_to_string("/proc/uptime").ok().map_or_else(
        || Reading::from(ControlValue::from("unknown")),
        |s| parse_uptime_reading(&s, OffsetDateTime::now_utc()),
    )
}

/// The whole days since the boot, and the date of the boot as its cause.
fn parse_uptime_reading(text: &str, now: OffsetDateTime) -> Reading {
    let seconds = text
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n >= 0.0 && *n / 86400.0 <= f64::from(i32::MAX));
    let Some(seconds) = seconds else {
        return Reading::from(ControlValue::from("unknown"));
    };
    let value: ControlValue = ((seconds / 86400.0).floor() as i32).into();
    let boot = now.checked_sub(time::Duration::seconds_f64(seconds));
    Reading {
        value,
        causes: boot
            .map(|boot| Cause::BootedAt { date: ymd(boot) })
            .into_iter()
            .collect(),
    }
}

#[cfg(test)]
fn parse_uptime(text: &str) -> ControlValue {
    parse_uptime_reading(text, OffsetDateTime::now_utc()).value
}

/// The calendar date of `date`, as YYYY-MM-DD.
fn ymd(date: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

const PWQUALITY_CONF: &str = "/etc/security/pwquality.conf";
const PWQUALITY_DIR: &str = "/etc/security/pwquality.conf.d";

pub fn password_min_length() -> ControlValue {
    let mut texts = Vec::new();
    match std::fs::read_to_string(PWQUALITY_CONF) {
        Ok(text) => texts.push(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return "unknown".into(),
    }
    match std::fs::read_dir(PWQUALITY_DIR) {
        Ok(entries) => {
            let mut paths = Vec::new();
            for entry in entries {
                let Ok(entry) = entry else {
                    return "unknown".into();
                };
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "conf") {
                    paths.push(path);
                }
            }
            paths.sort();
            for path in paths {
                match std::fs::read_to_string(path) {
                    Ok(text) => texts.push(text),
                    Err(_) => return "unknown".into(),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return "unknown".into(),
    }
    parse_pwquality_minlen(&texts)
}

/// `texts` holds the main file, then the drop-in files by name. The last `minlen` wins.
fn parse_pwquality_minlen(texts: &[String]) -> ControlValue {
    let mut minlen = None;
    for line in texts.iter().flat_map(|text| text.lines()) {
        let line = line.split('#').next().unwrap_or_default();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "minlen" {
            continue;
        }
        let value = value.trim();
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return "unknown".into();
        }
        let Ok(length) = value.parse::<i32>() else {
            return "unknown".into();
        };
        minlen = Some(length);
    }
    match minlen {
        None | Some(0) => "none".into(),
        Some(length) => length.into(),
    }
}

pub fn antimalware_signature_age_days_reading() -> Reading {
    signature_reading(signature_last_date(), OffsetDateTime::now_utc())
}

/// `found` is the newest database date, `Ok(None)` when no database is installed.
fn signature_reading(found: Result<Option<OffsetDateTime>, ()>, now: OffsetDateTime) -> Reading {
    match found {
        Err(()) => Reading::from(ControlValue::from("unknown")),
        Ok(None) => Reading {
            value: ControlValue::from("unknown"),
            causes: vec![Cause::ClamavNoDatabase],
        },
        Ok(Some(last)) => Reading {
            value: super::buckets::elapsed_age_days(last, now, 3650),
            causes: vec![Cause::ClamavDatabaseFrom { date: ymd(last) }],
        },
    }
}

fn signature_last_date() -> Result<Option<OffsetDateTime>, ()> {
    for root in ["/var/lib/clamav", "/usr/local/share/clamav"] {
        let mut dates = vec![];
        for extension in ["cld", "cvd"] {
            let path = format!("{root}/daily.{extension}");
            let mut file = match File::open(path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(()),
            };
            let mut header = [0; 512];
            if file.read_exact(&mut header).is_err() {
                return Err(());
            }
            let Some(date) = parse_cvd_header(&header) else {
                return Err(());
            };
            dates.push(date);
        }
        if let Some(last) = dates.into_iter().max() {
            return Ok(Some(last));
        }
    }
    Ok(None)
}

fn parse_cvd_header(bytes: &[u8]) -> Option<OffsetDateTime> {
    let text = std::str::from_utf8(bytes).ok()?;
    let fields: Vec<_> = text.trim().split(':').collect();
    if fields.first() != Some(&"ClamAV-VDB") || fields.len() != 9 {
        return None;
    }
    OffsetDateTime::from_unix_timestamp(fields[8].trim().parse().ok()?).ok()
}

pub fn log_oldest_record_days_reading() -> Reading {
    let Some(output) = run_status(
        "journalctl",
        &[
            "--system",
            "--no-pager",
            "--output=json",
            "--output-fields=__REALTIME_TIMESTAMP",
            "--lines=+1",
        ],
    ) else {
        return Reading::from(ControlValue::from("unknown"));
    };
    if !output.success {
        // A run that failed gives no value. A refusal of the whole journal still tells why.
        return Reading {
            value: ControlValue::from("unknown"),
            causes: journal_access_causes(&output.text),
        };
    }
    parse_journal_reading(&output.text, OffsetDateTime::now_utc())
}

/// `NeedsAdmin` when the text of journalctl says that the account may read none or part of the
/// system journal.
fn journal_access_causes(text: &str) -> Vec<Cause> {
    if text.contains("not seeing messages") || text.contains("insufficient permissions") {
        vec![Cause::NeedsAdmin]
    } else {
        Vec::new()
    }
}

fn parse_journal_reading(text: &str, now: OffsetDateTime) -> Reading {
    // Do not suppress journalctl warnings: a permission warning means partial visibility.
    let mut causes = journal_access_causes(text);
    let unknown = |causes: Vec<Cause>| Reading {
        value: ControlValue::from("unknown"),
        causes,
    };
    let Some(micros) = serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v["__REALTIME_TIMESTAMP"].as_str()?.parse::<i64>().ok())
    else {
        return unknown(causes);
    };
    let Some(oldest) = open_pact_core::timestamp::from_unix_micros(micros) else {
        return unknown(causes);
    };
    if oldest > now {
        return unknown(causes);
    }
    causes.push(Cause::JournalOldest { date: ymd(oldest) });
    Reading {
        value: bounded_age((now - oldest).whole_days(), i32::MAX),
        causes,
    }
}

#[cfg(test)]
fn parse_journal_age(text: &str, now: OffsetDateTime) -> ControlValue {
    parse_journal_reading(text, now).value
}

pub(super) fn event_markers() -> super::EventMarkerReads {
    let detection = super::exec::capture(
        "journalctl",
        &[
            "--system",
            "--no-pager",
            "--output=json",
            "--reverse",
            "--lines=1",
            "--grep= FOUND$",
            "_COMM=clamonacc",
            "+",
            "_COMM=clamd",
        ],
        super::exec::TIMEOUT,
    )
    .ok()
    .filter(|r| !r.timed_out && r.stderr.is_empty())
    .map_or(super::EventMarkerRead::Unknown, |r| {
        parse_detection_status(
            r.status.and_then(|s| s.code()),
            &r.stdout,
            OffsetDateTime::now_utc(),
        )
    });
    super::EventMarkerReads {
        security_log_cleared: super::EventMarkerRead::Unknown,
        antimalware_detection: detection,
    }
}

fn parse_detection_status(
    code: Option<i32>,
    text: &str,
    now: OffsetDateTime,
) -> super::EventMarkerRead {
    match code {
        Some(0) => parse_detection_journal(text, now),
        Some(1) if text.trim().is_empty() => super::EventMarkerRead::Read(None),
        _ => super::EventMarkerRead::Unknown,
    }
}

fn parse_detection_journal(text: &str, now: OffsetDateTime) -> super::EventMarkerRead {
    use super::EventMarkerRead::{Read, Unknown};
    if text.trim().is_empty() {
        return Read(None);
    }
    let Ok(entry) = serde_json::from_str::<Value>(text) else {
        return Unknown;
    };
    if !matches!(entry["_COMM"].as_str(), Some("clamonacc" | "clamd"))
        || !entry["MESSAGE"]
            .as_str()
            .is_some_and(|m| m.ends_with(" FOUND"))
    {
        return Unknown;
    }
    let Some(micros) = entry["__REALTIME_TIMESTAMP"]
        .as_str()
        .and_then(|s| s.parse::<i64>().ok())
    else {
        return Unknown;
    };
    if micros < 0 || micros > now.unix_timestamp() * 1_000_000 + i64::from(now.microsecond()) {
        return Unknown;
    }
    Read(Some(micros))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn daily_database_uses_embedded_timestamp_not_file_mtime() {
        let text = "ClamAV-VDB:14 Oct 2026 08-00 +0000:28000:3000000:90:00000000000000000000000000000000:fictional-signature:fictional-builder:1791964800";
        assert_eq!(
            parse_cvd_header(text.as_bytes()).unwrap().unix_timestamp(),
            1791964800
        );
        assert!(parse_cvd_header(b"not a database").is_none());
        assert!(parse_cvd_header(b"ClamAV-VDB:date:1:2:3:hash:sig:builder:no-date").is_none());
    }
    #[test]
    fn oldest_readable_system_entry_and_permission_warnings() {
        let now = OffsetDateTime::from_unix_timestamp(1791964800)
            .ok()
            .unwrap();
        let text = format!(
            "{{\"__REALTIME_TIMESTAMP\":\"{}\"}}\n",
            (now.unix_timestamp() - 10 * 86400) * 1_000_000
        );
        assert_eq!(parse_journal_age(&text, now), ControlValue::Integer(10));
        assert_eq!(
            parse_journal_age(
                &(text.clone() + "Hint: You are currently not seeing messages from other users.\n"),
                now
            ),
            "unknown"
        );
        assert_eq!(parse_journal_age("-- No entries --", now), "unknown");
        assert_eq!(
            parse_journal_age(&text, now - time::Duration::days(11)),
            "unknown"
        );
    }
}

#[cfg(test)]
mod v31_tests {
    use super::*;
    #[test]
    fn automatic_installation_needs_enabled_active_timer_and_config() {
        for (state, expected) in [
            (
                "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nInstallUpdates=on",
                "on",
            ),
            (
                "LoadState=loaded\nUnitFileState=disabled\nActiveState=active\nInstallUpdates=on",
                "off",
            ),
            (
                "LoadState=loaded\nUnitFileState=enabled\nActiveState=inactive\nInstallUpdates=on",
                "off",
            ),
            (
                "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nInstallUpdates=off",
                "off",
            ),
            ("LoadState=not-found", "off"),
            ("Permission denied", "unknown"),
        ] {
            assert_eq!(
                parse_update_units(&UPDATE_UNITS, &[Some(state.into())]).value,
                expected
            );
        }
        assert_eq!(parse_update_units(&UPDATE_UNITS, &[None]).value, "unknown");
        assert_eq!(parse_apt_auto("AUTO='1'\n"), "on");
        assert_eq!(parse_apt_auto("AUTO='0'"), "off");
        assert_eq!(parse_apt_auto("bad"), "unknown");
        assert_eq!(parse_dnf_auto("[commands]\napply_updates = yes"), "on");
        assert_eq!(parse_dnf_auto("[commands]\napply_updates = no"), "off");
        assert_eq!(parse_dnf_auto("[commands]\napply_updates = bad"), "unknown");
    }
    #[test]
    fn apt_global_switch_and_supported_intervals() {
        for interval in ["1", "always", "12h", "30m", "1d", "60s"] {
            assert_eq!(
                parse_apt_auto(&format!("AUTO='{interval}'\nENABLE='0'")),
                "off"
            );
            assert_eq!(
                parse_apt_auto(&format!("AUTO='{interval}'\nENABLE='1'")),
                "on"
            );
        }
        assert_eq!(parse_apt_auto("ENABLE='0'\nAUTO='1'"), "off");
        for interval in ["0", "0h"] {
            assert_eq!(parse_apt_auto(&format!("AUTO='{interval}'")), "off");
        }
        for interval in ["bad", "12x", "-1h", "h"] {
            assert_eq!(parse_apt_auto(&format!("AUTO='{interval}'")), "unknown");
        }
        let installation = parse_apt_auto("AUTO='1'\nENABLE='0'");
        assert_eq!(
            parse_update_units(&UPDATE_UNITS, &[Some(format!(
                "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nInstallUpdates={installation}"
            ))])
            .value,
            "off"
        );
    }
    #[test]
    fn dnf_documented_boolean_spellings() {
        for (values, expected) in [
            (["True", "TRUE", "yes", "YeS", "1"], "on"),
            (["False", "FALSE", "no", "No", "0"], "off"),
        ] {
            for value in values {
                assert_eq!(
                    parse_dnf_auto(&format!("[commands]\napply_updates = {value}")),
                    expected
                );
            }
        }
    }
    #[test]
    fn account_uses_group_ids_not_display_names() {
        let admins = parse_admin_gids("sudo:x:27:\nwheel:x:10:\nroot:x:0:\n").unwrap();
        // These IDs belong to nogroup and the unrelated group named project sudo.
        assert_eq!(
            super::super::common::parse_groups("65534 12345", &admins),
            "standard"
        );
        assert_eq!(
            super::super::common::parse_groups("1000 27 12345", &admins),
            "admin"
        );
        assert!(parse_admin_gids("project sudo:x:12345:").is_none());
        assert!(parse_admin_gids("sudo:x:bad:").is_none());
    }
    #[test]
    fn account_and_uptime_fixtures() {
        for (groups, expected) in [
            ("1000 27", "admin"),
            ("1000 10", "admin"),
            ("1000 12345", "standard"),
            ("", "unknown"),
        ] {
            assert_eq!(
                super::super::common::parse_groups(groups, &[27, 10]),
                expected
            );
        }
        assert_eq!(
            parse_uptime("172800.50 100000.25"),
            ControlValue::Integer(2)
        );
        assert_eq!(parse_uptime("0.5 0"), ControlValue::Integer(0));
        for text in ["unknown", "", "-1 0", "NaN", "inf"] {
            assert_eq!(parse_uptime(text), "unknown");
        }
    }
}

#[cfg(test)]
#[path = "../../tests/contracts/adapters/linux_v3.rs"]
pub(super) mod contract_adapter;
#[cfg(test)]
mod detection_tests {
    use super::super::EventMarkerRead::{Read, Unknown};
    use super::*;
    #[test]
    fn trusted_journal_detection_keeps_microseconds_and_rejects_partial_reads() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)
            .ok()
            .unwrap();
        let entry = r#"{"_COMM":"clamonacc","MESSAGE":"/fictional/sample: Fictional.Test FOUND","__REALTIME_TIMESTAMP":"1799999999123456"}"#;
        assert_eq!(
            parse_detection_journal(entry, now),
            Read(Some(1_799_999_999_123_456))
        );
        assert_eq!(parse_detection_journal("", now), Read(None));
        assert_eq!(
            parse_detection_journal(&(entry.to_owned() + "\nHint: permission denied"), now),
            Unknown
        );
        assert_eq!(
            parse_detection_journal(&entry.replace("clamonacc", "logger"), now),
            Unknown
        );
        assert_eq!(
            parse_detection_journal(&entry.replace(" FOUND", " OK"), now),
            Unknown
        );
        assert_eq!(
            parse_detection_journal(entry, now - time::Duration::days(1)),
            Unknown
        );
    }

    #[test]
    fn journal_grep_no_match_establishes_an_empty_baseline() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(parse_detection_status(Some(1), "", now), Read(None));
        assert_eq!(
            parse_detection_status(Some(1), "permission denied", now),
            Unknown
        );
        assert_eq!(parse_detection_status(Some(2), "", now), Unknown);
        assert_eq!(parse_detection_status(None, "", now), Unknown);
    }

    #[test]
    #[ignore]
    fn print_linux_detection_marker() {
        println!(
            "linux_detection_marker = {:?}",
            event_markers().antimalware_detection
        );
    }
}

#[cfg(test)]
mod cause_tests {
    use super::*;
    use open_pact_core::ControlValue;

    fn at(year: i32, month: time::Month, day: u8) -> OffsetDateTime {
        time::Date::from_calendar_date(year, month, day)
            .unwrap()
            .with_hms(0, 0, 0)
            .unwrap()
            .assume_utc()
    }

    #[test]
    fn a_disabled_or_download_only_update_unit_is_named() {
        let download_only =
            "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nInstallUpdates=off";
        let reading = parse_update_units(&UPDATE_UNITS, &[Some(download_only.into())]);
        assert_eq!(reading.value, "off");
        assert_eq!(
            reading.causes,
            vec![Cause::UpdatesDownloadOnly {
                unit: "apt-daily-upgrade.timer".into()
            }]
        );
        let disabled =
            "LoadState=loaded\nUnitFileState=disabled\nActiveState=active\nInstallUpdates=on";
        let reading = parse_update_units(
            &UPDATE_UNITS,
            &[Some("LoadState=not-found".into()), Some(disabled.into())],
        );
        assert_eq!(reading.value, "off");
        assert_eq!(
            reading.causes,
            vec![Cause::UpdateTimerOff {
                unit: "dnf-automatic.timer".into()
            }]
        );
        // A read that failed leaves the value unknown, and the unit that was read stays named.
        let reading = parse_update_units(&UPDATE_UNITS, &[None, Some(disabled.into())]);
        assert_eq!(reading.value, "unknown");
        assert_eq!(
            reading.causes,
            vec![Cause::UpdateTimerOff {
                unit: "dnf-automatic.timer".into()
            }]
        );
        let on = "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nInstallUpdates=on";
        let reading = parse_update_units(&UPDATE_UNITS, &[Some(on.into())]);
        assert_eq!(reading.value, "on");
        assert!(reading.causes.is_empty());
    }

    #[test]
    fn a_missing_or_old_clamav_database_is_named() {
        let now = at(2026, time::Month::December, 6);
        let none = signature_reading(Ok(None), now);
        assert_eq!(none.value, "unknown");
        assert_eq!(none.causes, vec![Cause::ClamavNoDatabase]);
        let stale = signature_reading(Ok(Some(at(2026, time::Month::December, 1))), now);
        assert_ne!(stale.value, "unknown");
        assert_eq!(
            stale.causes,
            vec![Cause::ClamavDatabaseFrom {
                date: "2026-12-01".into()
            }]
        );
        let unreadable = signature_reading(Err(()), now);
        assert_eq!(unreadable.value, "unknown");
        assert!(unreadable.causes.is_empty());
    }

    #[test]
    fn the_boot_date_and_the_administrator_account_are_named() {
        let now = at(2026, time::Month::December, 10) + time::Duration::hours(12);
        let reading = parse_uptime_reading("172800.50 100000.25", now);
        assert_eq!(reading.value, ControlValue::Integer(2));
        assert_eq!(
            reading.causes,
            vec![Cause::BootedAt {
                date: "2026-12-08".into()
            }]
        );
        assert_eq!(parse_uptime_reading("unknown", now).value, "unknown");
        assert_eq!(
            account_reading("admin".into()).causes,
            vec![Cause::AdminAccount]
        );
        assert!(account_reading("standard".into()).causes.is_empty());
    }

    #[test]
    fn an_old_journal_entry_is_dated_and_a_permission_hint_is_named() {
        let now = OffsetDateTime::from_unix_timestamp(1_791_964_800).unwrap();
        let micros = (now.unix_timestamp() - 10 * 86400) * 1_000_000;
        let text = format!("{{\"__REALTIME_TIMESTAMP\":\"{micros}\"}}\n");
        let reading = parse_journal_reading(&text, now);
        assert_eq!(reading.value, ControlValue::Integer(10));
        assert_eq!(
            reading.causes,
            vec![Cause::JournalOldest {
                date: "2026-10-04".into()
            }]
        );
        let hinted = parse_journal_reading(
            &(text + "Hint: You are currently not seeing messages from other users.\n"),
            now,
        );
        assert_eq!(hinted.value, "unknown");
        assert_eq!(hinted.causes, vec![Cause::NeedsAdmin]);
    }

    #[test]
    fn a_refusal_of_the_whole_journal_is_a_missing_right_and_no_other_failure_is() {
        assert_eq!(
            journal_access_causes(
                "No journal files were opened due to insufficient permissions.\n"
            ),
            vec![Cause::NeedsAdmin]
        );
        for text in ["", "Failed to open journal: No such file or directory\n"] {
            assert!(journal_access_causes(text).is_empty(), "{text}");
        }
    }
}
