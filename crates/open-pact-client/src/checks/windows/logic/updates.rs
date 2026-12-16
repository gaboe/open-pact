//! The Windows Update reads of windows.ps1: `os_auto_updates`, which weighs the update policy, and
//! `patch_date`, which picks the newest cumulative update that the running build has.

use super::cim::unix_seconds;

const AU_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
const UX_SETTINGS: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
const EFFECTIVE_SETTINGS: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings";
const PAUSE_ROOTS: [&str; 3] = [
    r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
    r"SOFTWARE\Microsoft\PolicyManager\current\device\Update",
    r"SOFTWARE\Microsoft\PolicyManager\default\Update",
];
const PAUSE_DAYS: i64 = 35;

/// What `os_auto_updates` reads. A registry lookup is `PolicyValue`: `""` for a missing key or value,
/// `!` for one that cannot be read.
pub(crate) struct Sources<'a> {
    /// `PolicyValue` of a value of a key below `HKLM`.
    pub(crate) policy: &'a dyn Fn(&str, &str) -> String,
    /// `Settings.NotificationLevel` of the Windows Update agent; `None` when it cannot be read.
    pub(crate) notification_level: &'a dyn Fn() -> Option<i32>,
    /// Unix seconds.
    pub(crate) now: i64,
    /// Local time to UTC, for a time text that names no offset.
    pub(crate) local_to_utc: &'a dyn Fn(i64) -> Option<i64>,
}

/// `os_auto_updates`: `off`, `on` or `unknown`. Any value that is not understood is `unknown`.
#[cfg(test)]
pub(crate) fn auto_updates(sources: &Sources) -> &'static str {
    auto_updates_with_why(sources).0
}

/// `os_auto_updates` and `os_auto_updates_why`: why the value is `off`. `policy` when a policy
/// turns the updates off, `paused` or `paused|<day>` when they are paused, `agent` when the
/// agent has them off. Empty for any other value.
pub(crate) fn auto_updates_with_why(sources: &Sources) -> (&'static str, String) {
    auto_updates_checked(sources).unwrap_or(("unknown", String::new()))
}

/// The day of a time in Unix seconds, as `YYYY-MM-DD` in UTC.
fn day(unix: i64) -> Option<String> {
    let date = time::OffsetDateTime::from_unix_timestamp(unix).ok()?.date();
    Some(format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    ))
}

fn auto_updates_checked(sources: &Sources) -> Option<(&'static str, String)> {
    let policy = sources.policy;
    let time = |text: &str| parse_time(text, sources.local_to_utc);
    let disabled = policy(AU_POLICY, "NoAutoUpdate");
    if !matches!(disabled.as_str(), "" | "0" | "1") {
        return None;
    }
    let mut paused = false;
    // The latest end of a pause that the settings name.
    let mut until: Option<i64> = None;
    let expiry = policy(UX_SETTINGS, "PauseUpdatesExpiryTime");
    if expiry == "!" {
        return None;
    }
    for kind in ["Feature", "Quality"] {
        let status = policy(EFFECTIVE_SETTINGS, &format!("Paused{kind}Status"));
        if !matches!(status.as_str(), "" | "0" | "1" | "2") {
            return None;
        }
        let mut policy_paused = false;
        let mut undated_pause = false;
        for (index, root) in PAUSE_ROOTS.iter().enumerate() {
            let flag_name = format!("Pause{kind}Updates");
            let start_name = format!("{flag_name}StartTime");
            let (flag, start) = if index == PAUSE_ROOTS.len() - 1 {
                (
                    policy(&format!("{root}\\{flag_name}"), "value"),
                    policy(&format!("{root}\\{start_name}"), "value"),
                )
            } else {
                (policy(root, &flag_name), policy(root, &start_name))
            };
            if !matches!(flag.as_str(), "" | "0" | "1") || start == "!" {
                return None;
            }
            if !start.is_empty() {
                let date = time(&start)?;
                if date <= sources.now && date + PAUSE_DAYS * 86_400 > sources.now {
                    policy_paused = true;
                }
            } else if flag == "1" {
                undated_pause = true;
            }
        }
        let end = policy(UX_SETTINGS, &format!("Pause{kind}UpdatesEndTime"));
        if end == "!" {
            return None;
        }
        for text in [&expiry, &end] {
            if let Some(at) = time(text.as_str()).filter(|at| !text.is_empty() && *at > sources.now)
            {
                until = until.max(Some(at));
            }
        }
        if status == "1" {
            paused = true;
        } else if status.is_empty() {
            if undated_pause {
                return None;
            }
            if policy_paused {
                paused = true;
            }
            for until in [&expiry, &end] {
                if !until.is_empty() && time(until)? > sources.now {
                    paused = true;
                }
            }
        }
    }
    if disabled == "1" {
        return Some(("off", "policy".to_owned()));
    }
    if paused {
        let why = until
            .and_then(day)
            .map_or_else(|| "paused".to_owned(), |day| format!("paused|{day}"));
        return Some(("off", why));
    }
    match (sources.notification_level)()? {
        1 => Some(("off", "agent".to_owned())),
        2..=4 => Some(("on", String::new())),
        _ => Some(("unknown", String::new())),
    }
}

/// `[DateTimeOffset]::Parse($text, InvariantCulture).UtcDateTime` for the forms that Windows
/// writes: `2026-12-01T00:00:00Z` with up to 7 fraction digits, an offset or none, the same with a
/// space for the `T`, a date alone, and `M/d/yyyy H:mm:ss` with an optional `AM` or `PM`. A text
/// without an offset is local time. Any other text gives `None`, as a refused text threw.
pub(crate) fn parse_time(text: &str, local_to_utc: &dyn Fn(i64) -> Option<i64>) -> Option<i64> {
    let text = text.trim();
    let (naive, zone) = parse_iso(text).or_else(|| parse_us(text))?;
    match zone {
        Zone::Utc => Some(naive),
        Zone::Offset(minutes) => Some(naive - minutes * 60),
        Zone::Local => local_to_utc(naive),
    }
}

enum Zone {
    Utc,
    /// Minutes east of UTC.
    Offset(i64),
    Local,
}

fn digits(text: &str, length: usize) -> Option<(i64, &str)> {
    let head = text.get(..length)?;
    if !head.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((head.parse().ok()?, &text[length..]))
}

fn parse_iso(text: &str) -> Option<(i64, Zone)> {
    let (year, rest) = digits(text, 4)?;
    let rest = rest.strip_prefix('-')?;
    let (month, rest) = digits(rest, 2)?;
    let rest = rest.strip_prefix('-')?;
    let (day, rest) = digits(rest, 2)?;
    if rest.is_empty() {
        return Some((unix_seconds(year, month, day, 0, 0, 0)?, Zone::Local));
    }
    let rest = rest.strip_prefix(['T', ' '])?;
    let (hour, rest) = digits(rest, 2)?;
    let (minute, rest) = digits(rest.strip_prefix(':')?, 2)?;
    let (second, rest) = match rest.strip_prefix(':') {
        Some(rest) => digits(rest, 2)?,
        None => (0, rest),
    };
    let rest = match rest.strip_prefix('.') {
        Some(fraction) => {
            let length = fraction.bytes().take_while(u8::is_ascii_digit).count();
            if !(1..=7).contains(&length) {
                return None;
            }
            &fraction[length..]
        }
        None => rest,
    };
    let zone = match rest {
        "" => Zone::Local,
        "Z" | "z" => Zone::Utc,
        _ => {
            let (sign, offset) = match rest.split_at_checked(1)? {
                ("+", offset) => (1, offset),
                ("-", offset) => (-1, offset),
                _ => return None,
            };
            let (hours, rest) = digits(offset, 2)?;
            let minutes = match rest.strip_prefix(':') {
                Some(rest) => {
                    let (minutes, rest) = digits(rest, 2)?;
                    rest.is_empty().then_some(minutes)?
                }
                None => rest.is_empty().then_some(0)?,
            };
            if hours > 14 || minutes > 59 {
                return None;
            }
            Zone::Offset(sign * (hours * 60 + minutes))
        }
    };
    Some((unix_seconds(year, month, day, hour, minute, second)?, zone))
}

fn parse_us(text: &str) -> Option<(i64, Zone)> {
    let (date, time) = match text.split_once(' ') {
        Some((date, time)) => (date, Some(time.trim())),
        None => (text, None),
    };
    let mut parts = date.split('/');
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let year: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || date.len() > 10 {
        return None;
    }
    let (mut hour, mut minute, mut second) = (0, 0, 0);
    if let Some(time) = time {
        let (clock, meridian) = match time.split_once(' ') {
            Some((clock, meridian)) => (clock, Some(meridian.trim())),
            None => (time, None),
        };
        let mut fields = clock.split(':');
        hour = fields.next()?.parse().ok()?;
        minute = fields.next()?.parse().ok()?;
        if let Some(field) = fields.next() {
            second = field.parse().ok()?;
        }
        if fields.next().is_some() {
            return None;
        }
        match meridian {
            None => {}
            Some(mark) if mark.eq_ignore_ascii_case("AM") && (1..=12).contains(&hour) => {
                hour %= 12;
            }
            Some(mark) if mark.eq_ignore_ascii_case("PM") && (1..=12).contains(&hour) => {
                hour = hour % 12 + 12;
            }
            Some(_) => return None,
        }
    }
    Some((
        unix_seconds(year, month, day, hour, minute, second)?,
        Zone::Local,
    ))
}

/// `DismPackageFeatureState`.
pub(crate) const STATE_NOT_PRESENT: i32 = 0;
pub(crate) const STATE_INSTALLED: i32 = 4;

/// A package of `Get-WindowsPackage -Online`.
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) state: i32,
    /// `InstallTime`, or `None` when the package has none.
    pub(crate) installed: Option<Stamp>,
}

/// A date and time in two views.
pub(crate) struct Stamp {
    /// The year of the local time.
    pub(crate) year: i64,
    /// Unix seconds.
    pub(crate) utc: i64,
}

/// `^Package_for_RollupFix~31bf3856ad364e35~(amd64|arm64|x86)~~[0-9.]+$`, without regard to case.
fn is_rollup(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("package_for_rollupfix~31bf3856ad364e35~") else {
        return false;
    };
    ["amd64", "arm64", "x86"].iter().any(|architecture| {
        rest.strip_prefix(architecture)
            .and_then(|version| version.strip_prefix("~~"))
            .is_some_and(|version| {
                !version.is_empty() && version.bytes().all(|c| c.is_ascii_digit() || c == b'.')
            })
    })
}

/// The UBR of a rollup: the second field of its version, `5200` in `26100.5200.1.1`. The build
/// before it is not compared, because 25H2 and 26H2 keep the 26100 rollups.
fn rollup_ubr(name: &str) -> Option<&str> {
    let (_, version) = name.split_once("~~")?;
    version.split('.').nth(1)
}

/// `patch_date`: the UTC date, `yyyy-MM-dd`, of the newest cumulative update of the running build,
/// `""` for none, and `None` when a package has a date that cannot be a patch date. `ubr` is `UBR`.
/// Between Patch Tuesday and the restart no package is installed, and the package of the running
/// build still decides: it is `UninstallPending`.
pub(crate) fn patch_date(packages: &[Package], ubr: &str, now: i64) -> Option<String> {
    let rollups: Vec<&Package> = packages.iter().filter(|p| is_rollup(&p.name)).collect();
    let number = |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    let mut chosen: Vec<&Package> = if number(ubr) {
        rollups
            .iter()
            .copied()
            .filter(|p| p.state != STATE_NOT_PRESENT && rollup_ubr(&p.name) == Some(ubr))
            .collect()
    } else {
        Vec::new()
    };
    if chosen.is_empty() {
        chosen = rollups
            .iter()
            .copied()
            .filter(|p| p.state == STATE_INSTALLED)
            .collect();
    }
    let mut selected: Option<i64> = None;
    for package in chosen {
        let stamp = package.installed.as_ref()?;
        if stamp.year < 2000 || stamp.utc > now {
            return None;
        }
        selected = selected.max(Some(stamp.utc));
    }
    let Some(utc) = selected else {
        return Some(String::new());
    };
    let date = time::OffsetDateTime::from_unix_timestamp(utc).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const NOW: i64 = 1_796_884_222;
    const GPO: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    const CURRENT: &str = r"SOFTWARE\Microsoft\PolicyManager\current\device\Update";
    const MDM: &str = r"SOFTWARE\Microsoft\PolicyManager\default\Update";

    fn iso(unix: i64) -> String {
        let time = time::OffsetDateTime::from_unix_timestamp(unix).expect("valid time");
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.0000000Z",
            time.year(),
            u8::from(time.month()),
            time.day(),
            time.hour(),
            time.minute(),
            time.second()
        )
    }

    /// The cases of windows_update_tests.ps1, which fed `PolicyValue` from a table.
    fn check(values: &[(&str, &str, String)], level: i32) -> &'static str {
        let table: HashMap<(String, String), String> = values
            .iter()
            .map(|(key, name, value)| ((key.to_string(), name.to_string()), value.clone()))
            .collect();
        let lookup = |key: &str, name: &str| {
            table
                .get(&(key.to_owned(), name.to_owned()))
                .cloned()
                .unwrap_or_default()
        };
        auto_updates(&Sources {
            policy: &lookup,
            notification_level: &|| Some(level),
            now: NOW,
            local_to_utc: &|naive| Some(naive),
        })
    }

    type Values = Vec<(String, String, String)>;

    fn v(key: &str, name: &str, value: &str) -> (String, String, String) {
        (key.to_owned(), name.to_owned(), value.to_owned())
    }

    fn run(values: Values) -> &'static str {
        let table: Vec<(&str, &str, String)> = values
            .iter()
            .map(|(key, name, value)| (key.as_str(), name.as_str(), value.clone()))
            .collect();
        check(&table, 4)
    }

    #[test]
    fn an_unpaused_computer_with_automatic_updates_is_on() {
        assert_eq!(run(vec![]), "on");
    }

    #[test]
    fn both_kinds_of_pause_are_read_from_every_source() {
        let recent = iso(NOW - 86_400);
        let old = iso(NOW - 40 * 86_400);
        let future = iso(NOW + 5 * 86_400);
        for kind in ["Feature", "Quality"] {
            let status = format!("Paused{kind}Status");
            let flag = format!("Pause{kind}Updates");
            let start = format!("Pause{kind}UpdatesStartTime");
            let end = format!("Pause{kind}UpdatesEndTime");
            let mdm_flag = format!("{MDM}\\{flag}");
            let mdm_start = format!("{MDM}\\{start}");
            let effective = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings";
            let ux = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
            let cases: Vec<(&str, &str, Values)> = vec![
                ("effective pause", "off", vec![v(effective, &status, "1")]),
                (
                    "resumed",
                    "on",
                    vec![
                        v(effective, &status, "2"),
                        v(GPO, &flag, "1"),
                        v(GPO, &start, &recent),
                        v(ux, &end, &future),
                    ],
                ),
                (
                    "not paused",
                    "on",
                    vec![v(effective, &status, "0"), v(GPO, &flag, "1")],
                ),
                (
                    "expired policy",
                    "on",
                    vec![v(GPO, &flag, "1"), v(GPO, &start, &old)],
                ),
                (
                    "active policy",
                    "off",
                    vec![v(GPO, &flag, "1"), v(GPO, &start, &recent)],
                ),
                ("undated policy", "unknown", vec![v(GPO, &flag, "1")]),
                ("mdm policy", "off", vec![v(&mdm_start, "value", &recent)]),
                ("mdm current", "off", vec![v(CURRENT, &start, &recent)]),
                (
                    "denied effective",
                    "unknown",
                    vec![v(effective, &status, "!")],
                ),
                ("denied mdm", "unknown", vec![v(&mdm_start, "value", "!")]),
                ("denied gpo", "unknown", vec![v(GPO, &start, "!")]),
                (
                    "invalid effective",
                    "unknown",
                    vec![v(effective, &status, "3")],
                ),
                (
                    "unreadable mdm flag",
                    "unknown",
                    vec![v(&mdm_flag, "value", "!")],
                ),
            ];
            for (label, expected, values) in cases {
                assert_eq!(run(values), expected, "{kind} {label}");
            }
        }
    }

    #[test]
    fn the_shared_pause_values_and_the_agent_settings_count() {
        let ux = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
        let effective = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings";
        let future = iso(NOW + 5 * 86_400);
        assert_eq!(run(vec![v(ux, "PauseUpdatesExpiryTime", &future)]), "off");
        assert_eq!(run(vec![v(ux, "PauseUpdatesExpiryTime", "!")]), "unknown");
        assert_eq!(
            run(vec![
                v(effective, "PausedFeatureStatus", "2"),
                v(effective, "PausedQualityStatus", "1"),
            ]),
            "off"
        );
        let aud = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
        assert_eq!(run(vec![v(aud, "NoAutoUpdate", "1")]), "off");
        assert_eq!(run(vec![v(aud, "NoAutoUpdate", "7")]), "unknown");
        assert_eq!(check(&[], 1), "off");
        assert_eq!(check(&[], 0), "unknown");
        assert_eq!(check(&[], 3), "on");
    }

    fn check_with_refused_agent(policy: &dyn Fn(&str, &str) -> String) -> &'static str {
        auto_updates(&Sources {
            policy,
            notification_level: &|| None,
            now: NOW,
            local_to_utc: &|naive| Some(naive),
        })
    }

    #[test]
    fn a_pause_reads_off_when_the_agent_is_refused() {
        let ux = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
        let future = iso(NOW + 5 * 86_400);
        let paused = |key: &str, name: &str| {
            if key == ux && name == "PauseUpdatesExpiryTime" {
                future.clone()
            } else {
                String::new()
            }
        };
        assert_eq!(check_with_refused_agent(&paused), "off");
        assert_eq!(check_with_refused_agent(&|_, _| String::new()), "unknown");
    }

    #[test]
    fn the_agent_level_is_read_last() {
        // A disabled policy decides before the agent is asked.
        let aud = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
        let lookup = |key: &str, name: &str| {
            if key == aud && name == "NoAutoUpdate" {
                "1".to_owned()
            } else {
                String::new()
            }
        };
        let answer = auto_updates(&Sources {
            policy: &lookup,
            notification_level: &|| None,
            now: NOW,
            local_to_utc: &|naive| Some(naive),
        });
        assert_eq!(answer, "off");
        let answer = auto_updates(&Sources {
            policy: &|_, _| String::new(),
            notification_level: &|| None,
            now: NOW,
            local_to_utc: &|naive| Some(naive),
        });
        assert_eq!(answer, "unknown");
    }

    #[test]
    fn times_are_read_as_dotnet_reads_them() {
        let utc = |text: &str| parse_time(text, &|naive| Some(naive + 3_600));
        // 2026-12-10 06:30:22 UTC.
        assert_eq!(utc("2026-12-10T06:30:22Z"), Some(NOW));
        assert_eq!(utc("2026-12-10T06:30:22.1234567Z"), Some(NOW));
        assert_eq!(utc("2026-12-10T07:30:22+01:00"), Some(NOW));
        assert_eq!(utc("2026-12-10T07:30:22+01"), Some(NOW));
        assert_eq!(utc("2026-12-09T23:30:22-07:00"), Some(NOW));
        assert_eq!(utc(" 2026-12-10T06:30:22Z "), Some(NOW));
        // No offset: local time, which the closure puts one hour ahead.
        assert_eq!(utc("2026-12-10 05:30:22"), Some(NOW));
        assert_eq!(
            utc("2026-12-10"),
            Some(NOW - (6 * 3_600 + 30 * 60 + 22) + 3_600)
        );
        assert_eq!(utc("12/10/2026 5:30:22 AM"), Some(NOW));
        assert_eq!(utc("12/10/2026 5:30 PM"), utc("12/10/2026 17:30:00"));
        for text in [
            "",
            "yesterday",
            "2026-13-01",
            "2026-02-30",
            "2026-12-10T25:00:00Z",
            "2026-12-10T06:30:22Q",
            "2026-12-10T06:30:22.12345678Z",
            "12/10/2026 13:00 PM",
        ] {
            assert_eq!(utc(text), None, "{text}");
        }
        assert_eq!(parse_time("2026-12-10", &|_| None), None);
    }

    fn package(name: &str, state: i32, days_ago: Option<i64>) -> Package {
        Package {
            name: name.to_owned(),
            state,
            installed: days_ago.map(|days| Stamp {
                year: 2026,
                utc: NOW - days * 86_400,
            }),
        }
    }

    const ROLLUP: &str = "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.33650.1.0";

    #[test]
    fn unrelated_packages_never_give_a_patch_date() {
        // windows_fix_tests.ps1, case 1.
        for name in [
            "Package_for_DotNetRollup~31bf3856ad364e35~amd64~~1.0",
            "Package_for_KB890830",
            "Package_for_Defender",
            "Package_for_Office",
            "Package_for_Driver",
        ] {
            let found = patch_date(&[package(name, STATE_INSTALLED, Some(7))], "", NOW);
            assert_eq!(found.as_deref(), Some(""), "{name}");
        }
    }

    #[test]
    fn an_installed_rollup_gives_its_date_without_a_known_kb() {
        let found = patch_date(
            &[package(
                "Package_for_RollupFix~31bf3856ad364e35~amd64~~14393.9612.1.0",
                STATE_INSTALLED,
                Some(7),
            )],
            "",
            NOW,
        );
        // 7 days before 2026-12-10 06:30:22 UTC.
        assert_eq!(found.as_deref(), Some("2026-12-03"));
    }

    #[test]
    fn a_timestamp_in_the_future_or_missing_is_unknown() {
        let future = Package {
            name: ROLLUP.to_owned(),
            state: STATE_INSTALLED,
            installed: Some(Stamp {
                year: 2026,
                utc: NOW + 120,
            }),
        };
        assert_eq!(patch_date(&[future], "", NOW), None);
        assert_eq!(
            patch_date(&[package(ROLLUP, STATE_INSTALLED, None)], "", NOW),
            None
        );
        let old = Package {
            name: ROLLUP.to_owned(),
            state: STATE_INSTALLED,
            installed: Some(Stamp {
                year: 1999,
                utc: NOW - 86_400,
            }),
        };
        assert_eq!(patch_date(&[old], "", NOW), None);
    }

    #[test]
    fn only_installed_rollups_count_without_a_running_build() {
        for state in [2, 5, 1, STATE_NOT_PRESENT] {
            let found = patch_date(&[package(ROLLUP, state, Some(7))], "1", NOW);
            assert_eq!(found.as_deref(), Some(""), "state {state}");
        }
    }

    #[test]
    fn the_running_build_decides_while_a_restart_waits() {
        let packages = [
            package(
                "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9711.1.0",
                1,
                Some(20),
            ),
            package(
                "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9800.1.0",
                5,
                Some(1),
            ),
        ];
        // 20 days before 2026-12-10 is 2026-11-20.
        assert_eq!(
            patch_date(&packages, "9711", NOW).as_deref(),
            Some("2026-11-20")
        );
        // A pending newer build alone is not the running build.
        assert_eq!(patch_date(&packages[1..], "9711", NOW).as_deref(), Some(""));
        // A removed running build is not either.
        let removed = package(
            "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9711.1.0",
            STATE_NOT_PRESENT,
            Some(1),
        );
        assert_eq!(patch_date(&[removed], "9711", NOW).as_deref(), Some(""));
    }

    #[test]
    fn the_newest_of_the_matching_rollups_wins() {
        let packages = [
            package(
                "Package_for_RollupFix~31bf3856ad364e35~arm64~~26100.9711.1.0",
                STATE_INSTALLED,
                Some(20),
            ),
            package(
                "Package_for_RollupFix~31bf3856ad364e35~arm64~~26100.9711.2.0",
                STATE_INSTALLED,
                Some(3),
            ),
        ];
        assert_eq!(
            patch_date(&packages, "9711", NOW).as_deref(),
            Some("2026-12-07")
        );
    }

    fn stamp_2026(month: i64, day: i64, hour: i64, minute: i64, second: i64) -> Option<Stamp> {
        Some(Stamp {
            year: 2026,
            utc: unix_seconds(2026, month, day, hour, minute, second)?,
        })
    }

    /// A fictional 26H2 package list between the download and the restart. 26100.1742 is the base package every 24H2-based install keeps as Staged.
    /// `running` is the state of 5200; 5300 is the newer update that waits to install.
    fn rollups_between_download_and_restart(running: i32) -> Vec<Package> {
        let rollup = |version: &str, state: i32, installed: Option<Stamp>| Package {
            name: format!("Package_for_RollupFix~31bf3856ad364e35~amd64~~{version}"),
            state,
            installed,
        };
        vec![
            rollup("26100.5100.1.1", 6, stamp_2026(11, 11, 9, 0, 0)),
            rollup("26100.5180.1.1", 6, stamp_2026(11, 18, 9, 0, 0)),
            rollup("26100.5200.1.1", running, stamp_2026(11, 20, 9, 0, 0)),
            rollup("26100.5300.1.1", 5, stamp_2026(12, 1, 9, 0, 0)),
            rollup(
                "26100.1742.1.10",
                2,
                Some(Stamp {
                    year: 1,
                    utc: -62_135_596_800,
                }),
            ),
        ]
    }

    #[test]
    fn a_26h2_device_finds_the_rollup_of_its_running_ubr() {
        // 2026-12-16 12:00 UTC, after the download.
        let now = unix_seconds(2026, 12, 16, 12, 0, 0).expect("a valid time");
        // Restart pending: 5200 is UninstallPending, and the build is 26300, not 26100. The UBR
        // alone picks 5200, so the date is its date, not the date of the waiting 5300.
        assert_eq!(
            patch_date(&rollups_between_download_and_restart(1), "5200", now).as_deref(),
            Some("2026-11-20")
        );
        // Before the download: 5200 is Installed and 5300 does not exist.
        let mut before = rollups_between_download_and_restart(STATE_INSTALLED);
        before.retain(|p| !p.name.contains("~~26100.5300."));
        assert_eq!(
            patch_date(&before, "5200", now).as_deref(),
            Some("2026-11-20")
        );
    }

    #[test]
    fn rollup_names_follow_the_pattern() {
        assert!(is_rollup(ROLLUP));
        assert!(is_rollup("PACKAGE_FOR_ROLLUPFIX~31BF3856AD364E35~X86~~1.2"));
        for name in [
            "Package_for_RollupFix~31bf3856ad364e35~amd64~~",
            "Package_for_RollupFix~31bf3856ad364e35~ia64~~1.0",
            "Package_for_RollupFix~31bf3856ad364e35~amd64~1.0",
            "Package_for_RollupFix~31bf3856ad364e35~amd64~~1.0x",
            "Package_for_RollupFix~31bf3856ad364e35~amd64~~1.0~x",
            "x",
        ] {
            assert!(!is_rollup(name), "{name}");
        }
    }
}

#[cfg(test)]
mod why_tests {
    use super::*;
    use std::collections::HashMap;

    const NOW: i64 = 1_796_884_222;
    const UX: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
    const EFFECTIVE: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings";

    fn why(values: &[(&str, &str, &str)], level: i32) -> (&'static str, String) {
        let table: HashMap<(String, String), String> = values
            .iter()
            .map(|(key, name, value)| ((key.to_string(), name.to_string()), value.to_string()))
            .collect();
        let lookup = |key: &str, name: &str| {
            table
                .get(&(key.to_owned(), name.to_owned()))
                .cloned()
                .unwrap_or_default()
        };
        auto_updates_with_why(&Sources {
            policy: &lookup,
            notification_level: &|| Some(level),
            now: NOW,
            local_to_utc: &|naive| Some(naive),
        })
    }

    #[test]
    fn a_policy_that_turns_updates_off_is_named_before_a_pause() {
        let off = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
        assert_eq!(
            why(
                &[
                    (off, "NoAutoUpdate", "1"),
                    (EFFECTIVE, "PausedQualityStatus", "1")
                ],
                4
            ),
            ("off", "policy".to_owned())
        );
    }

    #[test]
    fn a_pause_names_its_end_day_when_the_settings_have_one() {
        let end = iso_day(NOW + 5 * 86_400);
        let until = format!("{end}T00:00:00Z");
        let dated = why(
            &[
                (EFFECTIVE, "PausedQualityStatus", "1"),
                (UX, "PauseUpdatesExpiryTime", &until),
            ],
            4,
        );
        assert_eq!(dated, ("off", format!("paused|{end}")));
        // A pause with no end in the settings is still a pause.
        assert_eq!(
            why(&[(EFFECTIVE, "PausedFeatureStatus", "1")], 4),
            ("off", "paused".to_owned())
        );
        // An end in the past is no pause.
        let past = iso_day(NOW - 5 * 86_400);
        assert_eq!(
            why(
                &[(UX, "PauseUpdatesExpiryTime", &format!("{past}T00:00:00Z"))],
                4
            ),
            ("on", String::new())
        );
    }

    #[test]
    fn the_agent_that_has_updates_off_is_named_last_and_a_working_one_has_no_reason() {
        assert_eq!(why(&[], 1), ("off", "agent".to_owned()));
        assert_eq!(why(&[], 4), ("on", String::new()));
        assert_eq!(why(&[], 0), ("unknown", String::new()));
        assert_eq!(
            auto_updates(&Sources {
                policy: &|_, _| String::new(),
                notification_level: &|| Some(4),
                now: NOW,
                local_to_utc: &|naive| Some(naive),
            }),
            "on"
        );
    }

    fn iso_day(unix: i64) -> String {
        day(unix).expect("a day")
    }
}
