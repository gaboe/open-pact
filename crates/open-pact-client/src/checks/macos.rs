#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
use super::buckets::{self, Lock};
use super::cause::Cause;
use super::exec::{Ran, run, run_status};
use super::{Reading, failing_for, unknown_reading};
use time::Date;

const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const CSRUTIL: &str = "/usr/bin/csrutil";
const SPCTL: &str = "/usr/sbin/spctl";
const INSTALL_HISTORY: &str = "/Library/Receipts/InstallHistory.plist";
/// The screen saver idle time the installed macOS uses when the user and a profile set none.
const SAVER_ENGINE_DEFAULTS: &str =
    "/System/Library/Frameworks/ScreenSaver.framework/Versions/A/Resources/EngineDefaults.plist";
const RELEASED_MAJORS: &[u32] = &[11, 12, 13, 14, 15, 26];

pub fn disk_encryption() -> Reading {
    disk_encryption_from(run("fdesetup", &["status"]).as_deref())
}

/// `disk_encryption` for the output of `fdesetup status`; `None` when it did not run.
fn disk_encryption_from(out: Option<&str>) -> Reading {
    failing_for(
        out.map_or("unknown", parse_fdesetup),
        "none",
        Cause::FileVaultOff,
    )
}

pub fn firewall() -> Reading {
    firewall_from(run(SOCKETFILTERFW, &["--getglobalstate"]).as_deref())
}

/// `firewall` for the output of `socketfilterfw --getglobalstate`; `None` when it did not run.
fn firewall_from(out: Option<&str>) -> Reading {
    failing_for(
        out.map_or("unknown", parse_firewall),
        "off",
        Cause::FirewallOff,
    )
}

/// `sip_enabled@1`: System Integrity Protection, as `csrutil status` reports it.
pub fn sip_enabled() -> Reading {
    sip_from(run_status(CSRUTIL, &["status"]).as_ref())
}

fn sip_from(ran: Option<&Ran>) -> Reading {
    let value = ran.map_or("unknown", sip_result);
    let causes = match ran {
        Some(ran) if value == "off" => vec![sip_cause(&ran.text)],
        _ => Vec::new(),
    };
    Reading {
        value: value.into(),
        causes,
    }
}

/// The cause of an "off" status: one protection that a custom configuration turns off while the
/// status says enabled, or else System Integrity Protection itself.
fn sip_cause(out: &str) -> Cause {
    match disabled_protection(out) {
        Some(protection) if sip_status(out) == Some("enabled.") => {
            Cause::SipPartlyOff { protection }
        }
        _ => Cause::SipOff,
    }
}

/// A failed `csrutil status` gives unknown, whatever it printed.
fn sip_result(ran: &Ran) -> &'static str {
    if ran.success {
        parse_sip_enabled(&ran.text)
    } else {
        "unknown"
    }
}

/// `gatekeeper@1`: whether Gatekeeper assessments are enabled, as `spctl --status` reports it.
pub fn gatekeeper() -> Reading {
    gatekeeper_from(run_status(SPCTL, &["--status"]).as_ref())
}

fn gatekeeper_from(ran: Option<&Ran>) -> Reading {
    failing_for(
        ran.map_or("unknown", gatekeeper_result),
        "off",
        Cause::GatekeeperOff,
    )
}

/// `spctl --status` exits 1 when assessments are disabled, so only that text may come with a
/// failed exit.
fn gatekeeper_result(ran: &Ran) -> &'static str {
    match parse_gatekeeper(&ran.text) {
        "on" if ran.success => "on",
        "off" => "off",
        _ => "unknown",
    }
}

/// `screen_lock@1`: the password delay only, as `sysadminctl -screenLock` reports it. It does not
/// read what starts the screen saver or turns the display off.
pub fn screen_lock() -> &'static str {
    password_delay().bucket()
}

/// `screen_lock@2`: the time from the last input to a locked screen, in whole minutes. That is
/// the shorter of the screen saver idle time and the display sleep time, plus the password delay.
pub fn screen_lock_minutes() -> open_pact_core::ControlValue {
    screen_lock_parts().total.minutes()
}

/// The idle trigger that fires first on a Mac.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleTrigger {
    ScreenSaver,
    Display,
}

/// The parts of the time to a locked screen, as the measurement read them. `screen_lock@2` is
/// `total`; the parts say which setting to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScreenLockParts {
    /// The screen saver idle time. `None` means the screen saver never starts.
    pub saver: Lock,
    /// The display sleep time. `None` means the display never turns off.
    pub display: Lock,
    /// Which of the two starts first. `None` when neither runs, or one cannot be read.
    pub first: Option<IdleTrigger>,
    /// The time after that trigger until a password is needed. `None` means no password is
    /// required.
    pub password: Lock,
    pub total: Lock,
    /// The display sleep time of each power source, when `pmset` lists both and the longer one is
    /// `display`. `None` otherwise.
    pub sources: Option<DisplaySources>,
    /// Whether `saver` is the default of the installed macOS: the user and the profiles set no
    /// screen saver time.
    pub saver_default: bool,
}

/// The display sleep time on the power adapter and on the battery, and on a UPS when `pmset`
/// lists that profile too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplaySources {
    pub adapter: Lock,
    pub battery: Lock,
    pub ups: Option<Lock>,
}

impl DisplaySources {
    /// The display sleep time that counts, as `parse_display_sleep` takes it: the weakest source.
    fn weakest(&self) -> Lock {
        let both = self.adapter.weaker(self.battery);
        self.ups.map_or(both, |ups| both.weaker(ups))
    }
}

impl ScreenLockParts {
    pub fn new(saver: Lock, display: Lock, password: Lock) -> Self {
        let first = match (saver, display) {
            (Lock::Seconds(s), Lock::Seconds(d)) => Some(if s < d {
                IdleTrigger::ScreenSaver
            } else {
                IdleTrigger::Display
            }),
            (Lock::Seconds(_), Lock::None) => Some(IdleTrigger::ScreenSaver),
            (Lock::None, Lock::Seconds(_)) => Some(IdleTrigger::Display),
            _ => None,
        };
        Self {
            saver,
            display,
            first,
            password,
            total: total_lock(password, first_idle_trigger(saver, display)),
            sources: None,
            saver_default: false,
        }
    }

    /// The same parts with the display sleep time of each power source. They count only when the
    /// longer of them is the display sleep time the total uses.
    pub fn with_sources(mut self, sources: Option<DisplaySources>) -> Self {
        self.sources = sources.filter(|s| s.weakest() == self.display);
        self
    }
}

/// Measures every part of `screen_lock@2` once.
pub fn screen_lock_parts() -> ScreenLockParts {
    let configured = saver_setting(run_status(
        "defaults",
        &["-currentHost", "read", "com.apple.screensaver", "idleTime"],
    ));
    let saver_default = saver_is_default(configured);
    let saver = saver_idle(configured, || {
        run_status(
            "plutil",
            &[
                "-extract",
                "idleTime",
                "raw",
                "-o",
                "-",
                SAVER_ENGINE_DEFAULTS,
            ],
        )
        .filter(|ran| ran.success)
        .map_or(Lock::Unknown, |ran| parse_saver_idle(&ran.text))
    });
    let pmset = run("pmset", &["-g", "custom"]);
    let display = pmset.as_deref().map_or(Lock::Unknown, parse_display_sleep);
    let sources = pmset.as_deref().and_then(parse_display_sources);
    ScreenLockParts {
        saver_default,
        ..ScreenLockParts::new(saver, display, password_delay()).with_sources(sources)
    }
}

fn password_delay() -> Lock {
    run("sysadminctl", &["-screenLock", "status"])
        .map_or(Lock::Unknown, |t| parse_password_delay(&t))
}

pub fn os_supported() -> Reading {
    os_supported_from(run("sw_vers", &["-productVersion"]).as_deref())
}

fn os_supported_from(text: Option<&str>) -> Reading {
    match text {
        Some(text) => failing_for(
            parse_os_supported(text),
            "no",
            Cause::MacVersion {
                version: text.trim().to_owned(),
            },
        ),
        None => unknown_reading(),
    }
}

pub fn os_patch_age_days() -> Reading {
    os_patch_age_from(
        history_text(run_status("plutil", &["-p", INSTALL_HISTORY])).as_deref(),
        time::OffsetDateTime::now_utc().date(),
    )
}

/// The text of the install history, when `plutil` read it. A failed read has no text: its error
/// message is no history, so it must not read as a history with no macOS update.
fn history_text(ran: Option<Ran>) -> Option<String> {
    ran.filter(|ran| ran.success).map(|ran| ran.text)
}

/// `os_patch_age_days` for the output of `plutil -p` on the install history, judged on `today`.
/// `None` when it did not run.
fn os_patch_age_from(plist: Option<&str>, today: Date) -> Reading {
    let Some(plist) = plist else {
        return unknown_reading();
    };
    match parse_last_macos_release(plist) {
        Some((name, date)) => Reading {
            value: buckets::patch_age(date, today),
            causes: vec![Cause::MacUpdateAt {
                name,
                date: date.to_string(),
            }],
        },
        None => Reading {
            value: "unknown".into(),
            causes: vec![Cause::NoMacUpdateEntry],
        },
    }
}

pub fn auto_login() -> Reading {
    auto_login_from(
        run(
            "defaults",
            &[
                "read",
                "/Library/Preferences/com.apple.loginwindow",
                "autoLoginUser",
            ],
        )
        .as_deref(),
    )
}

fn auto_login_from(text: Option<&str>) -> Reading {
    match text {
        Some(text) => failing_for(
            parse_auto_login(text),
            "on",
            Cause::AutoLoginUser {
                user: text.trim().to_owned(),
            },
        ),
        None => unknown_reading(),
    }
}

pub fn antimalware_active() -> Reading {
    super::macos_v3::antimalware_active()
}

pub fn parse_fdesetup(out: &str) -> &'static str {
    if out.contains("FileVault is On") {
        "full"
    } else if out.contains("FileVault is Off") {
        "none"
    } else {
        "unknown"
    }
}

pub fn parse_firewall(out: &str) -> &'static str {
    if out.contains("is enabled") {
        "on"
    } else if out.contains("is disabled") {
        "off"
    } else {
        "unknown"
    }
}

/// A protection that a custom configuration turns off, shown as `Name: disabled`, makes the
/// result off even when the status line says enabled.
pub fn parse_sip_enabled(out: &str) -> &'static str {
    let Some(status) = sip_status(out) else {
        return "unknown";
    };
    let protection_off = disabled_protection(out).is_some();
    match status {
        "enabled." if !protection_off => "on",
        "enabled." | "disabled." | "unknown (Custom Configuration)." => "off",
        _ => "unknown",
    }
}

/// The status words of `csrutil status`: the first line after its fixed prefix.
fn sip_status(out: &str) -> Option<&str> {
    out.lines()
        .find(|line| !line.trim().is_empty())
        .map(str::trim)
        .and_then(|line| line.strip_prefix("System Integrity Protection status: "))
}

/// The name of the first protection under the "Configuration:" heading that is turned off. Only the
/// indented lines right after that heading name protections. The first unindented line ends the
/// block, so a later diagnostic line does not count.
fn disabled_protection(out: &str) -> Option<String> {
    out.lines()
        .filter(|line| !line.trim().is_empty())
        .skip_while(|line| line.trim() != "Configuration:")
        .skip(1)
        .take_while(|line| line.starts_with([' ', '\t']))
        .find_map(|line| line.trim().strip_suffix(": disabled").map(str::to_owned))
}

pub fn parse_gatekeeper(out: &str) -> &'static str {
    match out.trim() {
        "assessments enabled" => "on",
        "assessments disabled" => "off",
        _ => "unknown",
    }
}

#[cfg(test)]
pub fn parse_screen_lock(out: &str) -> &'static str {
    parse_password_delay(out).bucket()
}

/// The password delay in `sysadminctl -screenLock status`. `None` when no password is required.
pub fn parse_password_delay(out: &str) -> Lock {
    if out.contains("screenLock is off") {
        return Lock::None;
    }
    if out.contains("delay is immediate") {
        return Lock::Seconds(0);
    }
    let mut words = out
        .split("delay is ")
        .nth(1)
        .map(|rest| rest.split_whitespace())
        .into_iter()
        .flatten();
    let Some(n) = words.next().and_then(|n| n.parse::<u64>().ok()) else {
        return Lock::Unknown;
    };
    let seconds = match words.next() {
        Some(unit) if unit.starts_with("min") => n.saturating_mul(60),
        _ => n,
    };
    Lock::Seconds(seconds)
}

/// The screen saver idle time in seconds, from `defaults read com.apple.screensaver idleTime`.
/// Zero means the screen saver never starts. A key that is not set cannot be read here; see
/// `saver_idle`.
pub fn parse_saver_idle(out: &str) -> Lock {
    match out.trim().parse::<u64>() {
        Ok(0) => Lock::None,
        Ok(seconds) => Lock::Seconds(seconds),
        Err(_) => Lock::Unknown,
    }
}

/// What `defaults read com.apple.screensaver idleTime` says. `None` only when the key is truly
/// unset: the command ran and reported that the pair does not exist, or that its domain was never
/// written. A command that cannot start,
/// times out, fails for another reason, or prints something else is `Some(Lock::Unknown)`,
/// because the user's setting may exist and must not be replaced by a default.
pub fn saver_setting(ran: Option<Ran>) -> Option<Lock> {
    match ran {
        Some(Ran {
            success: false,
            text,
        }) if is_unset_message(&text) => None,
        Some(Ran {
            success: true,
            text,
        }) => Some(parse_saver_idle(&text)),
        Some(_) | None => Some(Lock::Unknown),
    }
}

/// The text `defaults` prints for a key that was never set. macOS 27 names the domain instead of the
/// pair when the domain was never written.
fn is_unset_message(text: &str) -> bool {
    text.contains("does not exist") || (text.contains("Domain") && text.contains("not found"))
}

/// Whether the screen saver time is the installed default: no key is set. `setting` is what
/// `saver_setting` read.
pub fn saver_is_default(setting: Option<Lock>) -> bool {
    setting.is_none()
}

/// The screen saver idle time that applies: the one the user or a profile set, else the default of
/// the installed macOS when the key is unset (`None`). A setting that could not be read stays
/// unknown. The default is read only when the key is unset.
pub fn saver_idle(setting: Option<Lock>, installed_default: impl FnOnce() -> Lock) -> Lock {
    setting.unwrap_or_else(installed_default)
}

/// The display sleep time from `pmset -g custom`, which lists minutes for each power source.
/// Zero means never. The longest source decides, because the device can run on any of them.
pub fn parse_display_sleep(out: &str) -> Lock {
    let mut found: Option<Lock> = None;
    for line in out.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("displaysleep") {
            continue;
        }
        let lock = match words.next().and_then(|n| n.parse::<u64>().ok()) {
            Some(0) => Lock::None,
            Some(minutes) => Lock::Seconds(minutes.saturating_mul(60)),
            None => Lock::Unknown,
        };
        found = Some(found.map_or(lock, |earlier| earlier.weaker(lock)));
    }
    found.unwrap_or(Lock::Unknown)
}

/// The display sleep time of the power adapter, the battery and a UPS, from the sections of
/// `pmset -g custom`. `None` when the adapter or the battery section, or its `displaysleep` line,
/// is missing. The UPS section is optional.
pub fn parse_display_sources(out: &str) -> Option<DisplaySources> {
    let (mut adapter, mut battery, mut ups) = (None, None, None);
    let mut section = None;
    for line in out.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_suffix(':').filter(|_| !line.starts_with(' ')) {
            section = Some(name);
            continue;
        }
        let mut words = trimmed.split_whitespace();
        if words.next() != Some("displaysleep") {
            continue;
        }
        let lock = match words.next().and_then(|n| n.parse::<u64>().ok()) {
            Some(0) => Lock::None,
            Some(minutes) => Lock::Seconds(minutes.saturating_mul(60)),
            None => Lock::Unknown,
        };
        match section {
            Some("AC Power") => adapter = Some(lock),
            Some("Battery Power") => battery = Some(lock),
            Some("UPS Power") => ups = Some(lock),
            _ => {}
        }
    }
    Some(DisplaySources {
        adapter: adapter?,
        battery: battery?,
        ups,
    })
}

/// Whichever of the two idle triggers fires first. One that is off leaves the other.
pub fn first_idle_trigger(saver: Lock, display: Lock) -> Lock {
    match (saver, display) {
        (Lock::Unknown, _) | (_, Lock::Unknown) => Lock::Unknown,
        (Lock::None, other) | (other, Lock::None) => other,
        (Lock::Seconds(a), Lock::Seconds(b)) => Lock::Seconds(a.min(b)),
    }
}

/// The time from the last input to a locked screen. Without a trigger or without a password
/// requirement nothing locks the screen. An unreadable part makes the total unknown.
pub fn total_lock(password: Lock, idle: Lock) -> Lock {
    match (password, idle) {
        (Lock::None, _) | (_, Lock::None) => Lock::None,
        (Lock::Unknown, _) | (_, Lock::Unknown) => Lock::Unknown,
        (Lock::Seconds(delay), Lock::Seconds(idle)) => Lock::Seconds(idle.saturating_add(delay)),
    }
}

pub fn parse_os_supported(version: &str) -> &'static str {
    let Some(major) = version
        .trim()
        .split('.')
        .next()
        .and_then(|m| m.parse::<u32>().ok())
    else {
        return "unknown";
    };
    let supported = &RELEASED_MAJORS[RELEASED_MAJORS.len() - 3..];
    if supported.contains(&major) || major > RELEASED_MAJORS[RELEASED_MAJORS.len() - 1] {
        "yes"
    } else {
        "no"
    }
}

/// The newest macOS release in the install history, with the name that the history gives it.
pub fn parse_last_macos_release(plist: &str) -> Option<(String, Date)> {
    let mut date = None;
    let mut latest: Option<(String, Date)> = None;
    for line in plist.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("\"date\" => ") {
            date = rest
                .split_whitespace()
                .next()
                .and_then(open_pact_core::timestamp::parse_date);
        } else if let Some(name) = line.strip_prefix("\"displayName\" => \"") {
            let is_release = name.starts_with("macOS ") && name.chars().any(|c| c.is_ascii_digit());
            if is_release
                && let Some(day) = date
                && latest.as_ref().is_none_or(|(_, last)| day > *last)
            {
                latest = Some((name.trim_end_matches('"').to_owned(), day));
            }
            date = None;
        }
    }
    latest
}

pub fn parse_auto_login(out: &str) -> &'static str {
    if out.contains("does not exist") {
        "off"
    } else if out.trim().is_empty() {
        "unknown"
    } else {
        "on"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdesetup() {
        assert_eq!(parse_fdesetup("FileVault is On.\n"), "full");
        assert_eq!(parse_fdesetup("FileVault is Off.\n"), "none");
        assert_eq!(parse_fdesetup("Error: unexpected"), "unknown");
    }

    #[test]
    fn firewall() {
        assert_eq!(parse_firewall("Firewall is enabled. (State = 1)"), "on");
        assert_eq!(parse_firewall("Firewall is disabled. (State = 0)"), "off");
        assert_eq!(parse_firewall(""), "unknown");
    }

    #[test]
    fn sip_enabled() {
        assert_eq!(
            parse_sip_enabled("System Integrity Protection status: enabled.\n"),
            "on"
        );
        assert_eq!(
            parse_sip_enabled("System Integrity Protection status: disabled.\n"),
            "off"
        );
        assert_eq!(
            parse_sip_enabled(
                "System Integrity Protection status: unknown (Custom Configuration).\n"
            ),
            "off"
        );
        assert_eq!(
            parse_sip_enabled(
                "System Integrity Protection status: enabled.\n\nConfiguration:\n\tKext Signing: disabled\n"
            ),
            "off"
        );
        assert_eq!(
            parse_sip_enabled(
                "System Integrity Protection status: enabled.\n\nConfiguration:\n\tKext Signing: enabled\n\ncsrutil: diagnostic logging: disabled\n"
            ),
            "on"
        );
        assert_eq!(parse_sip_enabled(""), "unknown");
        assert_eq!(parse_sip_enabled("garbage"), "unknown");
        assert_eq!(
            parse_sip_enabled("csrutil: failed to read Custom Configuration\n"),
            "unknown"
        );
    }

    #[test]
    fn sip_is_unknown_after_a_failed_exit() {
        let ran = |success: bool| Ran {
            success,
            text: "System Integrity Protection status: enabled.\n".to_owned(),
        };
        assert_eq!(sip_result(&ran(true)), "on");
        assert_eq!(sip_result(&ran(false)), "unknown");
    }

    #[test]
    fn sip_reads_disabled_protections_only_under_configuration() {
        assert_eq!(
            parse_sip_enabled(
                "System Integrity Protection status: enabled.\ncsrutil: diagnostic logging: disabled\n"
            ),
            "on"
        );
    }

    #[test]
    fn gatekeeper_trusts_only_disabled_text_on_a_failed_exit() {
        let ran = |success: bool, text: &str| Ran {
            success,
            text: text.to_owned(),
        };
        assert_eq!(gatekeeper_result(&ran(true, "assessments enabled\n")), "on");
        assert_eq!(
            gatekeeper_result(&ran(false, "assessments enabled\n")),
            "unknown"
        );
        assert_eq!(
            gatekeeper_result(&ran(false, "assessments disabled\n")),
            "off"
        );
        assert_eq!(
            gatekeeper_result(&ran(true, "assessments disabled\n")),
            "off"
        );
        assert_eq!(gatekeeper_result(&ran(false, "")), "unknown");
    }

    #[test]
    fn gatekeeper() {
        assert_eq!(parse_gatekeeper("assessments enabled\n"), "on");
        assert_eq!(parse_gatekeeper("assessments disabled\n"), "off");
        assert_eq!(parse_gatekeeper(""), "unknown");
        assert_eq!(parse_gatekeeper("garbage"), "unknown");
        assert_eq!(
            parse_gatekeeper("spctl: unable to determine whether assessments enabled\n"),
            "unknown"
        );
    }

    #[test]
    fn saver_is_default_only_when_no_key_is_set() {
        let unset = Ran {
            success: false,
            text: "The domain com.apple.screensaver does not exist".into(),
        };
        assert!(saver_is_default(saver_setting(Some(unset))));
        let set = Ran {
            success: true,
            text: "300\n".into(),
        };
        assert!(!saver_is_default(saver_setting(Some(set))));
    }

    #[test]
    fn screen_lock() {
        let line = |s: &str| format!("2026-01-01 09:00:00.000 sysadminctl[1234:1] screenLock {s}");
        assert_eq!(parse_screen_lock(&line("delay is immediate")), "le_5min");
        assert_eq!(parse_screen_lock(&line("delay is 300 seconds")), "le_5min");
        assert_eq!(parse_screen_lock(&line("delay is 600 seconds")), "le_15min");
        assert_eq!(parse_screen_lock(&line("delay is 15 minutes")), "le_15min");
        assert_eq!(
            parse_screen_lock(&line("delay is 3600 seconds")),
            "gt_15min"
        );
        assert_eq!(parse_screen_lock(&line("is off")), "none");
        assert_eq!(parse_screen_lock("garbage"), "unknown");
    }

    #[test]
    fn the_saver_idle_time_is_seconds_and_zero_means_never() {
        assert_eq!(parse_saver_idle("600\n"), Lock::Seconds(600));
        assert_eq!(parse_saver_idle("0\n"), Lock::None);
        for text in [
            "",
            "The domain/default pair of (com.apple.screensaver, idleTime) does not exist",
            "-5",
        ] {
            assert_eq!(parse_saver_idle(text), Lock::Unknown, "{text}");
        }
    }

    fn ran(success: bool, text: &str) -> Option<Ran> {
        Some(Ran {
            success,
            text: text.to_owned(),
        })
    }

    #[test]
    fn an_unset_saver_idle_time_uses_the_default_of_the_installed_macos() {
        let unset = saver_setting(ran(
            false,
            "The domain/default pair of (com.apple.screensaver, idleTime) does not exist",
        ));
        assert_eq!(unset, None);
        // `plutil -extract idleTime raw -o -` on the installed EngineDefaults.plist.
        let engine_default = || parse_saver_idle("1200\n");
        assert_eq!(saver_idle(unset, engine_default), Lock::Seconds(1200));
        // A set value, even zero, is never replaced by the default.
        let set = saver_setting(ran(true, "300\n"));
        assert_eq!(saver_idle(set, || panic!("not read")), Lock::Seconds(300));
        let never = saver_setting(ran(true, "0\n"));
        assert_eq!(saver_idle(never, || panic!("not read")), Lock::None);
        // The key is unset and the default cannot be read.
        assert_eq!(saver_idle(unset, || Lock::Unknown), Lock::Unknown);
        // With display sleep of 10 minutes and a password at once: 600 seconds, so 10 minutes.
        let display = parse_display_sleep(" displaysleep 10\n");
        let total = total_lock(
            parse_password_delay("delay is immediate"),
            first_idle_trigger(saver_idle(unset, engine_default), display),
        );
        assert_eq!(total, Lock::Seconds(600));
        assert_eq!(total.minutes(), open_pact_core::ControlValue::from(10));
    }

    #[test]
    fn a_saver_domain_that_was_never_written_is_unset_too() {
        // macOS 27 prints this for a domain that has never been written.
        let never_written = saver_setting(ran(false, "Domain 'com.apple.screensaver' not found."));
        assert_eq!(never_written, None);
        let engine_default = || parse_saver_idle("1200\n");
        assert_eq!(
            saver_idle(never_written, engine_default),
            Lock::Seconds(1200)
        );
    }

    /// A read that fails is not an unset key: the user's setting may be 60 minutes, so the
    /// installed default (20 minutes) must not stand in for it.
    #[test]
    fn a_failed_saver_idle_read_is_unknown_and_never_the_default() {
        for failed in [
            None,
            ran(false, "defaults: command failed"),
            ran(false, ""),
            ran(true, "not a number"),
            ran(true, ""),
        ] {
            let setting = saver_setting(failed);
            assert_eq!(setting, Some(Lock::Unknown));
            assert_eq!(
                saver_idle(setting, || panic!("the default is not read")),
                Lock::Unknown
            );
            let total = total_lock(
                parse_password_delay("delay is immediate"),
                first_idle_trigger(saver_idle(setting, || Lock::Seconds(1200)), Lock::None),
            );
            assert_eq!(total, Lock::Unknown);
        }
    }

    #[test]
    fn the_display_sleep_time_is_the_longest_of_the_power_sources() {
        let pmset = |battery: &str, ac: &str| {
            format!(
                "Battery Power:\n sleep                1\n displaysleep         {battery}\nAC Power:\n sleep                0\n displaysleep         {ac} (display sleep prevented by powerd)\n"
            )
        };
        assert_eq!(parse_display_sleep(&pmset("2", "10")), Lock::Seconds(600));
        assert_eq!(parse_display_sleep(&pmset("2", "0")), Lock::None);
        assert_eq!(parse_display_sleep(&pmset("x", "10")), Lock::Unknown);
        assert_eq!(parse_display_sleep("sleep 1\n"), Lock::Unknown);
        assert_eq!(parse_display_sleep(""), Lock::Unknown);
    }

    #[test]
    fn the_display_sleep_of_each_power_source_is_read_from_its_section() {
        let pmset = |battery: &str, ac: &str| {
            format!(
                "Battery Power:\n sleep                1\n displaysleep         {battery}\nAC Power:\n sleep                0\n displaysleep         {ac} (display sleep prevented by powerd)\n"
            )
        };
        assert_eq!(
            parse_display_sources(&pmset("15", "5")),
            Some(DisplaySources {
                adapter: Lock::Seconds(300),
                battery: Lock::Seconds(900),
                ups: None,
            })
        );
        assert_eq!(
            parse_display_sources(&pmset("0", "5")).map(|s| s.battery),
            Some(Lock::None)
        );
        assert_eq!(parse_display_sources(" displaysleep 10\n"), None);
        assert_eq!(parse_display_sources("AC Power:\n displaysleep 10\n"), None);
        // A UPS profile is the third source.
        let with_ups = format!("{}UPS Power:\n displaysleep         20\n", pmset("15", "5"));
        assert_eq!(
            parse_display_sources(&with_ups),
            Some(DisplaySources {
                adapter: Lock::Seconds(300),
                battery: Lock::Seconds(900),
                ups: Some(Lock::Seconds(1200)),
            })
        );
        // The sources count only when the longer one is the display time the total uses.
        let sources = parse_display_sources(&pmset("15", "5"));
        let parts =
            ScreenLockParts::new(Lock::Seconds(600), Lock::Seconds(900), Lock::Seconds(300))
                .with_sources(sources);
        assert_eq!(parts.sources, sources);
        let other =
            ScreenLockParts::new(Lock::Seconds(600), Lock::Seconds(1200), Lock::Seconds(300))
                .with_sources(sources);
        assert_eq!(other.sources, None);
    }

    #[test]
    fn the_total_lock_is_the_first_idle_trigger_plus_the_password_delay() {
        use Lock::{None as Off, Seconds, Unknown};
        for (saver, display, idle) in [
            (Seconds(600), Seconds(300), Seconds(300)),
            (Seconds(120), Seconds(300), Seconds(120)),
            (Off, Seconds(300), Seconds(300)),
            (Seconds(300), Off, Seconds(300)),
            (Off, Off, Off),
            (Unknown, Seconds(300), Unknown),
            (Seconds(300), Unknown, Unknown),
        ] {
            assert_eq!(first_idle_trigger(saver, display), idle);
        }
        for (password, idle, total) in [
            (Seconds(0), Seconds(300), Seconds(300)),
            (Seconds(60), Seconds(300), Seconds(360)),
            (Off, Seconds(300), Off),
            (Seconds(60), Off, Off),
            (Unknown, Off, Off),
            (Off, Unknown, Off),
            (Unknown, Seconds(300), Unknown),
            (Seconds(60), Unknown, Unknown),
        ] {
            assert_eq!(total_lock(password, idle), total, "{password:?} {idle:?}");
        }
        assert_eq!(
            total_lock(Seconds(1), Seconds(300)).minutes(),
            open_pact_core::ControlValue::Integer(6),
            "301 seconds round up to 6 minutes"
        );
    }

    #[test]
    fn the_parts_add_up_to_the_total_that_screen_lock_reports() {
        use Lock::{None as Off, Seconds, Unknown};
        // The case of a user: display off after 5 min, password 5 min after that.
        let real = ScreenLockParts::new(Off, Seconds(300), Seconds(300));
        assert_eq!(real.first, Some(IdleTrigger::Display));
        assert_eq!(real.total, Seconds(600));
        assert_eq!(real.total.minutes(), open_pact_core::ControlValue::from(10));
        for (saver, display, password, first) in [
            (
                Seconds(600),
                Seconds(300),
                Seconds(0),
                Some(IdleTrigger::Display),
            ),
            (
                Seconds(120),
                Seconds(300),
                Seconds(60),
                Some(IdleTrigger::ScreenSaver),
            ),
            (
                Seconds(300),
                Off,
                Seconds(5),
                Some(IdleTrigger::ScreenSaver),
            ),
            (Off, Off, Seconds(0), None),
            (Unknown, Seconds(300), Seconds(0), None),
            (Seconds(300), Seconds(300), Off, Some(IdleTrigger::Display)),
        ] {
            let parts = ScreenLockParts::new(saver, display, password);
            assert_eq!(parts.first, first, "{saver:?} {display:?}");
            assert_eq!(
                parts.total,
                total_lock(password, first_idle_trigger(saver, display)),
                "{saver:?} {display:?} {password:?}"
            );
        }
    }

    #[test]
    fn os_supported() {
        assert_eq!(parse_os_supported("26.0.1\n"), "yes");
        assert_eq!(parse_os_supported("15.8\n"), "yes");
        assert_eq!(parse_os_supported("14.6.1"), "yes");
        assert_eq!(parse_os_supported("13.7"), "no");
        assert_eq!(parse_os_supported("10.15.7"), "no");
        assert_eq!(parse_os_supported(""), "unknown");
    }

    #[test]
    fn last_update_ignores_non_os_entries() {
        let plist = r#"[
  0 => {
    "date" => 2025-03-01 10:00:00 +0000
    "displayName" => "macOS 15.3"
    "displayVersion" => "15.3"
    "processName" => "softwareupdated"
  }
  1 => {
    "date" => 2025-09-01 10:00:00 +0000
    "displayName" => "Command Line Tools for Xcode"
    "displayVersion" => "16.0"
    "processName" => "softwareupdated"
  }
  2 => {
    "date" => 2025-06-10 10:00:00 +0000
    "displayName" => "macOS Sequoia 15.5"
    "displayVersion" => "15.5"
    "processName" => "softwareupdated"
  }
  3 => {
    "date" => 2025-12-01 10:00:00 +0000
    "displayName" => "Setup macOS Recovery Dependencies"
    "displayVersion" => ""
    "processName" => "installer"
  }
]"#;
        assert_eq!(
            parse_last_macos_release(plist).map(|(_, date)| date),
            open_pact_core::timestamp::ymd(2025, 6, 10)
        );
        assert_eq!(parse_last_macos_release("[]").map(|(_, date)| date), None);
    }

    #[test]
    fn auto_login() {
        let absent = "2026-01-01 09:00:00.000 defaults[1234:1] \nThe domain/default pair of (/Library/Preferences/com.apple.loginwindow, autoLoginUser) does not exist\n";
        assert_eq!(parse_auto_login(absent), "off");
        assert_eq!(parse_auto_login("alice\n"), "on");
        assert_eq!(parse_auto_login(""), "unknown");
    }
}

#[cfg(test)]
#[path = "../../tests/contracts/adapters/macos.rs"]
pub(super) mod contract_adapter;

#[cfg(test)]
mod cause_tests {
    use super::*;
    use open_pact_core::ControlValue;

    #[test]
    fn filevault_off_gives_the_value_none_and_the_cause_filevault_off() {
        let off = disk_encryption_from(Some("FileVault is Off."));
        assert_eq!(off.value, ControlValue::from("none"));
        assert_eq!(off.causes, vec![Cause::FileVaultOff]);
        assert!(
            disk_encryption_from(Some("FileVault is On."))
                .causes
                .is_empty()
        );
    }

    #[test]
    fn a_disabled_firewall_is_its_cause() {
        let off = firewall_from(Some("Firewall is disabled. (State = 0)"));
        assert_eq!(off.causes, vec![Cause::FirewallOff]);
        assert!(
            firewall_from(Some("Firewall is enabled. (State = 1)"))
                .causes
                .is_empty()
        );
    }

    #[test]
    fn a_disabled_system_integrity_protection_is_its_cause() {
        let ran = Ran {
            success: true,
            text: "System Integrity Protection status: disabled.\n".to_owned(),
        };
        assert_eq!(sip_from(Some(&ran)).causes, vec![Cause::SipOff]);
    }

    #[test]
    fn disabled_gatekeeper_assessments_are_their_cause() {
        let ran = Ran {
            success: false,
            text: "assessments disabled\n".to_owned(),
        };
        assert_eq!(
            gatekeeper_from(Some(&ran)).causes,
            vec![Cause::GatekeeperOff]
        );
    }

    #[test]
    fn an_unsupported_release_names_its_version_as_the_cause() {
        let old = os_supported_from(Some("13.7.8\n"));
        assert_eq!(old.value, ControlValue::from("no"));
        assert_eq!(
            old.causes,
            vec![Cause::MacVersion {
                version: "13.7.8".to_owned()
            }]
        );
        assert!(os_supported_from(Some("15.6")).causes.is_empty());
    }

    #[test]
    fn a_protection_that_a_configuration_turns_off_is_the_cause_while_the_status_says_enabled() {
        let partly = "System Integrity Protection status: enabled.\n\nConfiguration:\n    Apple Internal: enabled\n    Kext Signing: disabled\n";
        let ran = Ran {
            success: true,
            text: partly.to_owned(),
        };
        assert_eq!(
            sip_from(Some(&ran)).causes,
            vec![Cause::SipPartlyOff {
                protection: "Kext Signing".to_owned()
            }]
        );
        let whole = Ran {
            success: true,
            text: "System Integrity Protection status: disabled.\n".to_owned(),
        };
        assert_eq!(sip_from(Some(&whole)).causes, vec![Cause::SipOff]);
        let enabled = Ran {
            success: true,
            text: "System Integrity Protection status: enabled.\n".to_owned(),
        };
        assert!(sip_from(Some(&enabled)).causes.is_empty());
    }

    #[test]
    fn the_last_macos_release_names_its_install_date_as_the_cause() {
        let plist = "[\n  {\n    \"date\" => 2026-09-14 10:00:00 +0000\n    \"displayName\" => \"macOS Sequoia 15.6\"\n  },\n  {\n    \"date\" => 2026-10-02 10:00:00 +0000\n    \"displayName\" => \"Command Line Tools\"\n  }\n]";
        let today = Date::from_calendar_date(2026, time::Month::December, 15).unwrap();
        let reading = os_patch_age_from(Some(plist), today);
        assert_eq!(reading.value, ControlValue::from(92));
        assert_eq!(
            reading.causes,
            vec![Cause::MacUpdateAt {
                name: "macOS Sequoia 15.6".to_owned(),
                date: "2026-09-14".to_owned(),
            }]
        );
        let none = os_patch_age_from(Some("[]"), today);
        assert_eq!(none.value, ControlValue::from("unknown"));
        assert_eq!(none.causes, vec![Cause::NoMacUpdateEntry]);
        assert!(os_patch_age_from(None, today).causes.is_empty());
    }

    #[test]
    fn a_failed_history_read_is_no_history_with_no_update() {
        let failed = Ran {
            success: false,
            text: "/Library/Receipts/InstallHistory.plist: Property List error".to_owned(),
        };
        assert_eq!(history_text(Some(failed)), None);
        let read = Ran {
            success: true,
            text: "[]".to_owned(),
        };
        assert_eq!(history_text(Some(read)).as_deref(), Some("[]"));
        assert_eq!(history_text(None), None);
    }

    #[test]
    fn automatic_login_names_its_account_as_the_cause() {
        let on = auto_login_from(Some("alice\n"));
        assert_eq!(on.value, ControlValue::from("on"));
        assert_eq!(
            on.causes,
            vec![Cause::AutoLoginUser {
                user: "alice".to_owned()
            }]
        );
        let off = auto_login_from(Some("The domain/default pair of (x, y) does not exist"));
        assert!(off.causes.is_empty());
    }
}
