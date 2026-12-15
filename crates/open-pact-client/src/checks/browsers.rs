#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
#[cfg(any(target_os = "macos", target_os = "linux", test))]
use std::fs;
#[cfg(any(target_os = "macos", target_os = "linux", test))]
use std::io::ErrorKind;
#[cfg(any(target_os = "macos", target_os = "linux", test))]
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

#[cfg(any(target_os = "linux", test))]
use super::Reading;
#[cfg(any(target_os = "macos", test))]
use super::Run;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux", test))]
use super::cause::Cause;
#[cfg(any(target_os = "macos", target_os = "linux", test))]
use super::exec::run_status;
#[cfg(any(target_os = "linux", test))]
use open_pact_core::ControlValue;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protection {
    On,
    Off,
    Unknown,
}

fn merge(states: &[Protection]) -> Protection {
    if states.contains(&Protection::Off) {
        Protection::Off
    } else if states.is_empty() || states.contains(&Protection::Unknown) {
        Protection::Unknown
    } else {
        Protection::On
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn parse_json(text: &str) -> Result<Value, ()> {
    let json: Value = serde_json::from_str(text).map_err(|_| ())?;
    if json.is_object() { Ok(json) } else { Err(()) }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn optional_json(path: &Path, plist: bool) -> Result<Value, ()> {
    match fs::metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Value::Object(Map::new())),
        Err(_) => return Err(()),
        Ok(_) => (),
    }
    let text = if plist {
        let path = path.to_str().ok_or(())?;
        run_status("/usr/bin/plutil", &["-convert", "json", "-o", "-", path])
            .filter(|r| r.success)
            .ok_or(())?
            .text
    } else {
        fs::read_to_string(path).map_err(|_| ())?
    };
    parse_json(&text)
}

#[cfg(any(target_os = "macos", test))]
fn required_json(path: &Path) -> Result<Value, ()> {
    parse_json(&fs::read_to_string(path).map_err(|_| ())?)
}

fn flag(value: Option<&Value>) -> Protection {
    match value {
        None | Some(Value::Bool(true)) => Protection::On,
        Some(Value::Bool(false)) => Protection::Off,
        _ => Protection::Unknown,
    }
}

fn chromium_policy(policy: &Value, edge: bool) -> Option<Protection> {
    if !edge && let Some(level) = policy.get("SafeBrowsingProtectionLevel") {
        return Some(protection_level(level));
    }
    let key = if edge {
        "SmartScreenEnabled"
    } else {
        "SafeBrowsingEnabled"
    };
    policy.get(key).map(|value| flag(Some(value)))
}

fn chromium(prefs: &Value, policy: &Value, recommended: &Value, edge: bool) -> Protection {
    if let Some(state) = chromium_policy(policy, edge) {
        return state;
    }
    let key = if edge {
        "SmartScreenEnabled"
    } else {
        "SafeBrowsingEnabled"
    };
    let pointer = if edge {
        "/edge/smartscreen/enabled"
    } else {
        "/safebrowsing/enabled"
    };
    if let Some(value) = prefs.pointer(pointer) {
        return flag(Some(value));
    }
    if !edge && let Some(level) = recommended.get("SafeBrowsingProtectionLevel") {
        return protection_level(level);
    }
    recommended
        .get(key)
        .map_or(Protection::On, |v| flag(Some(v)))
}

fn chromium_with_recommendation(
    prefs: &Value,
    policy: &Value,
    recommended: Option<&Value>,
    edge: bool,
) -> Protection {
    let empty = Value::Object(Map::new());
    chromium(prefs, policy, recommended.unwrap_or(&empty), edge)
}

#[cfg(any(target_os = "macos", test))]
fn merge_chromium_profiles(states: &[Protection]) -> Protection {
    if states.contains(&Protection::Off) {
        Protection::Off
    } else if states.contains(&Protection::On) {
        Protection::On
    } else {
        Protection::Unknown
    }
}

#[cfg(any(target_os = "macos", test))]
fn chromium_without_profiles(
    policy: &Value,
    recommended: Option<&Value>,
    edge: bool,
) -> Protection {
    let Some(recommended) = recommended else {
        return Protection::Unknown;
    };
    let has_setting = if edge {
        recommended.get("SmartScreenEnabled").is_some()
    } else {
        recommended.get("SafeBrowsingEnabled").is_some()
            || recommended.get("SafeBrowsingProtectionLevel").is_some()
    };
    if has_setting {
        chromium(&Value::Object(Map::new()), policy, recommended, edge)
    } else {
        Protection::Unknown
    }
}

fn protection_level(value: &Value) -> Protection {
    match value.as_i64() {
        Some(0) => Protection::Off,
        Some(1 | 2) => Protection::On,
        _ => Protection::Unknown,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn profiles(root: &Path, firefox: bool) -> Result<Vec<PathBuf>, ()> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        Err(_) => return Err(()),
    };
    let canonical_root = root.canonicalize().map_err(|_| ())?;
    let mut found = vec![];
    for entry in entries {
        let entry = entry.map_err(|_| ())?;
        let kind = entry.file_type().map_err(|_| ())?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_symlink() {
            let path = entry.path();
            let Ok(target) = fs::metadata(&path) else {
                continue;
            };
            if !target.is_dir() {
                continue;
            }
            let profile = firefox
                || name == "Default"
                || name.starts_with("Profile ")
                || name == "Guest Profile";
            if profile || path.join("Preferences").try_exists().map_err(|_| ())? {
                let target = path.canonicalize().map_err(|_| ())?;
                if !target.starts_with(&canonical_root) {
                    return Err(());
                }
                found.push(path);
            }
            continue;
        }
        if !kind.is_dir() {
            continue;
        }
        let profile =
            firefox || name == "Default" || name.starts_with("Profile ") || name == "Guest Profile";
        if profile
            || entry
                .path()
                .join("Preferences")
                .try_exists()
                .map_err(|_| ())?
        {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// Where a Mac keeps its settings: the folder of the user, the system folder and the name of the
/// user. A test points all three at a temporary folder, so that the settings of the real Mac
/// change no result.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy)]
struct Machine<'a> {
    home: &'a Path,
    root: &'a Path,
    user: Option<&'a std::ffi::OsStr>,
}

#[cfg(test)]
impl<'a> Machine<'a> {
    /// A machine with no system folder and no user name, for a test of one browser.
    fn isolated(home: &'a Path) -> Machine<'a> {
        Machine {
            home,
            root: Path::new("/nonexistent-system-root"),
            user: None,
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn managed(domain: &str, machine: Machine<'_>) -> Result<Value, ()> {
    let mut result = Map::new();
    let system = machine.root.join("Library/Managed Preferences");
    let mut files = vec![system.join(format!("{domain}.plist"))];
    if let Some(user) = machine.user {
        files.push(system.join(user).join(format!("{domain}.plist")));
    }
    files.push(
        machine
            .home
            .join(format!("Library/Managed Preferences/{domain}.plist")),
    );
    for path in files {
        let value = optional_json(&path, true)?;
        for (key, value) in value.as_object().ok_or(())? {
            if result.get(key).is_some_and(|old| old != value) {
                return Err(());
            }
            result.insert(key.clone(), value.clone());
        }
    }
    Ok(Value::Object(result))
}

#[cfg(any(target_os = "macos", test))]
fn recommended(domain: &str, machine: Machine<'_>) -> Result<Value, ()> {
    let mut result = optional_json(
        &machine
            .root
            .join(format!("Library/Preferences/{domain}.plist")),
        true,
    )?;
    let user = optional_json(
        &machine
            .home
            .join(format!("Library/Preferences/{domain}.plist")),
        true,
    )?;
    for (key, value) in user.as_object().ok_or(())? {
        result[key] = value.clone();
    }
    Ok(result)
}

/// The managed policy of a Chromium browser, and the state that this policy decides alone. `None`
/// as the second part: the policy says nothing, so the profile of the user decides.
#[cfg(any(target_os = "macos", test))]
fn chromium_managed(
    machine: Machine<'_>,
    domain: &str,
    edge: bool,
) -> Result<(Value, Option<Protection>), ()> {
    let policy = managed(domain, machine)?;
    let decided = chromium_policy(&policy, edge)
        .is_some()
        .then(|| chromium_with_recommendation(&Value::Object(Map::new()), &policy, None, edge));
    Ok((policy, decided))
}

#[cfg(any(target_os = "macos", test))]
fn chromium_browser(machine: Machine<'_>, data: &str, domain: &str, edge: bool) -> Protection {
    let (policy, decided) = match chromium_managed(machine, domain, edge) {
        Ok(managed) => managed,
        Err(()) => return Protection::Unknown,
    };
    if let Some(mandatory) = decided {
        return mandatory;
    }
    let recommended = recommended(domain, machine);
    let Ok(dirs) = profiles(
        &machine.home.join("Library/Application Support").join(data),
        false,
    ) else {
        return Protection::Unknown;
    };
    if dirs.is_empty() {
        return chromium_without_profiles(&policy, recommended.as_ref().ok(), edge);
    }
    let states: Vec<_> = dirs
        .iter()
        .map(|dir| {
            required_json(&dir.join("Preferences")).map_or(Protection::Unknown, |v| {
                chromium_with_recommendation(&v, &policy, recommended.as_ref().ok(), edge)
            })
        })
        .collect();
    merge_chromium_profiles(&states)
}

const FIREFOX_KEYS: &[&str] = &[
    "browser.safebrowsing.malware.enabled",
    "browser.safebrowsing.phishing.enabled",
];

fn firefox_prefs(text: &str) -> Result<Map<String, Value>, ()> {
    let mut prefs = Map::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with("//") || line.is_empty() {
            continue;
        }
        for key in FIREFOX_KEYS {
            let prefix = format!("user_pref(\"{key}\"");
            if line.starts_with(&prefix) {
                let rest = line[prefix.len()..]
                    .trim_start()
                    .strip_prefix(',')
                    .ok_or(())?
                    .trim();
                let value = rest.strip_suffix(");").ok_or(())?.trim();
                prefs.insert(
                    (*key).into(),
                    Value::Bool(match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err(()),
                    }),
                );
            } else if line.contains(key) {
                return Err(());
            }
        }
    }
    Ok(prefs)
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn firefox_state(prefs: &Map<String, Value>, policy: &Value) -> Protection {
    firefox_state_source(prefs, policy).0
}

/// The state of Firefox, and whether a locked value of the policy decides a key that is off. A
/// default or user value of the policy is only a starting value: the profile can change it, so it
/// does not count as the policy's.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux", test))]
fn firefox_state_source(prefs: &Map<String, Value>, policy: &Value) -> (Protection, bool) {
    let keys: Vec<(Protection, bool)> = FIREFOX_KEYS
        .iter()
        .map(|key| {
            let managed = policy
                .pointer("/policies/Preferences")
                .and_then(|p| p.get(*key));
            let (value, from_policy) = match managed {
                Some(Value::Object(entry)) => {
                    let Some(value) = entry.get("Value") else {
                        return (Protection::Unknown, false);
                    };
                    match entry
                        .get("Status")
                        .and_then(Value::as_str)
                        .unwrap_or("default")
                    {
                        "locked" => (Some(value), true),
                        "user" | "default" => match prefs.get(*key) {
                            Some(own) => (Some(own), false),
                            None => (Some(value), false),
                        },
                        _ => return (Protection::Unknown, false),
                    }
                }
                Some(other) => (Some(other), true),
                None => (prefs.get(*key), false),
            };
            (firefox_flag(value), from_policy)
        })
        .collect();
    let states: Vec<_> = keys.iter().map(|(state, _)| *state).collect();
    let policy_decides = keys
        .iter()
        .any(|(state, from_policy)| *state == Protection::Off && *from_policy);
    (merge(&states), policy_decides)
}

fn firefox_flag(value: Option<&Value>) -> Protection {
    match value.and_then(Value::as_i64) {
        Some(0) => Protection::Off,
        Some(1) => Protection::On,
        _ => flag(value),
    }
}

#[cfg(any(target_os = "macos", test))]
fn standard_firefox_profiles(ini: &str) -> bool {
    ini.lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("Path="))
        .all(|path| path.starts_with("Profiles/") && !path.split('/').any(|part| part == ".."))
}

/// The Firefox policy of a Mac: the file in the app and the managed preferences. `Err`: they
/// cannot be read or they conflict.
#[cfg(any(target_os = "macos", test))]
fn firefox_policy(machine: Machine<'_>, app: &Path) -> Result<Value, ()> {
    let mut policy = optional_json(
        &app.join("Contents/Resources/distribution/policies.json"),
        false,
    )?;
    let plist_policy = managed("org.mozilla.firefox", machine)?;
    if !plist_policy.as_object().is_some_and(Map::is_empty) {
        // Conflicting policy providers need the browser to resolve precedence.
        if policy.get("policies").is_some() {
            return Err(());
        }
        policy = serde_json::json!({"policies": plist_policy});
    }
    Ok(policy)
}

/// What the policy alone says about one Firefox key. `None`: the profile of the user decides.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn firefox_policy_state(policy: &Value, key: &str) -> Option<Protection> {
    match policy
        .pointer("/policies/Preferences")
        .and_then(|p| p.get(key))
    {
        Some(Value::Object(entry)) => {
            let Some(value) = entry.get("Value") else {
                return Some(Protection::Unknown);
            };
            match entry
                .get("Status")
                .and_then(Value::as_str)
                .unwrap_or("default")
            {
                "locked" => Some(firefox_flag(Some(value))),
                "user" | "default" => None,
                _ => Some(Protection::Unknown),
            }
        }
        Some(other) => Some(firefox_flag(Some(other))),
        None => None,
    }
}

/// The state that the policy decides alone for Firefox. `None`: a key is left to the profile, and
/// no key is off by policy.
#[cfg(any(target_os = "macos", test))]
fn firefox_decided_by_policy(policy: &Value) -> Option<Protection> {
    let states: Vec<_> = FIREFOX_KEYS
        .iter()
        .map(|key| firefox_policy_state(policy, key))
        .collect();
    if states.contains(&Some(Protection::Off)) {
        return Some(Protection::Off);
    }
    // An invalid mandatory value decides: it is unknown, and no remembered value covers it.
    if states.contains(&Some(Protection::Unknown)) {
        return Some(Protection::Unknown);
    }
    let states = states.into_iter().collect::<Option<Vec<_>>>()?;
    Some(merge(&states))
}

#[cfg(any(target_os = "macos", test))]
fn firefox(machine: Machine<'_>, app: &Path) -> Protection {
    let home = machine.home;
    match fs::read_to_string(home.join("Library/Application Support/Firefox/profiles.ini")) {
        Ok(ini) if !standard_firefox_profiles(&ini) => return Protection::Unknown,
        Err(e) if e.kind() != ErrorKind::NotFound => return Protection::Unknown,
        _ => (),
    }
    let Ok(policy) = firefox_policy(machine, app) else {
        return Protection::Unknown;
    };
    let Ok(dirs) = profiles(
        &home.join("Library/Application Support/Firefox/Profiles"),
        true,
    ) else {
        return Protection::Unknown;
    };
    if dirs.is_empty() {
        return firefox_state(&Map::new(), &policy);
    }
    let states: Vec<_> = dirs
        .iter()
        .map(|dir| {
            let mut prefs = Map::new();
            for file in ["prefs.js", "user.js"] {
                let text = match fs::read_to_string(dir.join(file)) {
                    Ok(s) => s,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(_) => return Protection::Unknown,
                };
                let Ok(values) = firefox_prefs(&text) else {
                    return Protection::Unknown;
                };
                prefs.extend(values);
            }
            firefox_state(&prefs, &policy)
        })
        .collect();
    merge(&states)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn web_protection(states: &[Protection]) -> &'static str {
    if states.is_empty() {
        return "n/a";
    }
    match merge(states) {
        Protection::On => "on",
        Protection::Off => "off",
        Protection::Unknown => "unknown",
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_policy(root: &Path) -> Result<Value, ()> {
    let files = match fs::read_dir(root) {
        Ok(files) => files,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Value::Object(Map::new())),
        Err(_) => return Err(()),
    };
    let mut policy = Map::new();
    for file in files {
        let path = file.map_err(|_| ())?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let value = optional_json(&path, false)?;
        for (key, value) in value.as_object().ok_or(())? {
            if policy.get(key).is_some_and(|previous| previous != value) {
                return Err(());
            }
            policy.insert(key.clone(), value.clone());
        }
    }
    Ok(Value::Object(policy))
}

#[cfg(any(target_os = "linux", test))]
fn linux_chromium_causes(
    data: &Path,
    policy_root: &Path,
    browser: &str,
    causes: &mut Vec<Cause>,
) -> Protection {
    let Ok(policy) = linux_policy(&policy_root.join("managed")) else {
        return Protection::Unknown;
    };
    let policy_decides = chromium_policy(&policy, false).is_some();
    let recommendation = linux_policy(&policy_root.join("recommended"));
    let named_profile_symlink_unreadable = fs::read_dir(data).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let named_profile =
                name == "Default" || name.starts_with("Profile ") || name == "Guest Profile";
            named_profile
                && entry.file_type().is_ok_and(|kind| kind.is_symlink())
                && fs::metadata(entry.path()).is_err()
        })
    });
    if named_profile_symlink_unreadable {
        return Protection::Unknown;
    }
    let Ok(dirs) = profiles(data, false) else {
        return Protection::Unknown;
    };
    let mut states = Vec::new();
    for dir in dirs {
        let Ok(prefs) = optional_json(&dir.join("Preferences"), false) else {
            return Protection::Unknown;
        };
        let recommendation_is_required = chromium_policy(&policy, false).is_none()
            && prefs.pointer("/safebrowsing/enabled").is_none();
        let state = if recommendation.is_err() && recommendation_is_required {
            Protection::Unknown
        } else {
            chromium_with_recommendation(&prefs, &policy, recommendation.as_ref().ok(), false)
        };
        if state == Protection::Off {
            let profile = dir
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            causes.push(browser_off(browser, &profile, policy_decides));
        }
        states.push(state);
    }
    if states.is_empty() {
        if recommendation.is_err() && chromium_policy(&policy, false).is_none() {
            return Protection::Unknown;
        }
        let state = chromium_with_recommendation(
            &Value::Object(Map::new()),
            &policy,
            recommendation.as_ref().ok(),
            false,
        );
        if state == Protection::Off {
            causes.push(browser_off(browser, "Default", policy_decides));
        }
        return state;
    }
    merge(&states)
}

#[cfg(any(target_os = "linux", test))]
fn browser_off(browser: &str, profile: &str, policy: bool) -> Cause {
    Cause::BrowserOff {
        browser: browser.to_owned(),
        // A policy decides for every profile, so it names none.
        profile: (!policy).then(|| profile.to_owned()),
        policy,
    }
}

#[cfg(test)]
fn linux_chromium(data: &Path, policy_root: &Path) -> Protection {
    linux_chromium_causes(data, policy_root, "Chromium", &mut Vec::new())
}

#[cfg(any(target_os = "linux", test))]
fn linux_firefox_causes(
    root: &Path,
    app: &Path,
    system_policy: &Path,
    causes: &mut Vec<Cause>,
) -> Protection {
    let Ok(system) = optional_json(system_policy, false) else {
        return Protection::Unknown;
    };
    let Ok(local) = optional_json(&app.join("distribution/policies.json"), false) else {
        return Protection::Unknown;
    };
    if system.get("policies").is_some() && local.get("policies").is_some() {
        return Protection::Unknown;
    }
    let policy = if system.get("policies").is_some() {
        system
    } else {
        local
    };
    let ini = match fs::read_to_string(root.join("profiles.ini")) {
        Ok(ini) => ini,
        Err(e) if e.kind() == ErrorKind::NotFound => return Protection::Unknown,
        Err(_) => return Protection::Unknown,
    };
    if ini.lines().any(|line| line.trim() == "IsRelative=0") {
        return Protection::Unknown;
    }
    let mut states = Vec::new();
    for path in ini
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("Path="))
    {
        let relative = Path::new(path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Protection::Unknown;
        }
        let mut prefs = Map::new();
        for name in ["prefs.js", "user.js"] {
            match fs::read_to_string(root.join(relative).join(name)) {
                Ok(text) => match firefox_prefs(&text) {
                    Ok(values) => prefs.extend(values),
                    Err(_) => return Protection::Unknown,
                },
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(_) => return Protection::Unknown,
            }
        }
        let (state, policy_decides) = firefox_state_source(&prefs, &policy);
        if state == Protection::Off {
            causes.push(browser_off("Firefox", path, policy_decides));
        }
        states.push(state);
    }
    merge(&states)
}

#[cfg(test)]
fn linux_firefox(root: &Path, app: &Path, system_policy: &Path) -> Protection {
    linux_firefox_causes(root, app, system_policy, &mut Vec::new())
}

#[cfg(any(target_os = "linux", test))]
pub fn linux_reading() -> Reading {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return unknown_reading();
    };
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    if !config.is_absolute() {
        return unknown_reading();
    }
    linux_at_reading(&home, &config, Path::new("/"))
}

#[cfg(any(target_os = "linux", test))]
fn unknown_reading() -> Reading {
    Reading::from(ControlValue::from("unknown"))
}

/// A state of one browser, and the cause when the client cannot read it.
#[cfg(any(target_os = "linux", test))]
fn note_state(
    states: &mut Vec<Protection>,
    causes: &mut Vec<Cause>,
    state: Protection,
    browser: &str,
) {
    if state == Protection::Unknown {
        causes.push(Cause::BrowserUnreadable {
            browser: browser.to_owned(),
        });
    }
    states.push(state);
}

#[cfg(any(target_os = "linux", test))]
fn linux_at_reading(home: &Path, config: &Path, root: &Path) -> Reading {
    let mut causes = Vec::new();
    let mut states = Vec::new();
    for (binary, data, policy, browser) in [
        (
            "/opt/google/chrome/chrome",
            "google-chrome",
            "/etc/opt/chrome/policies",
            "Google Chrome",
        ),
        (
            "/usr/lib/chromium/chromium",
            "chromium",
            "/etc/chromium/policies",
            "Chromium",
        ),
        (
            "/usr/lib64/chromium-browser/chromium-browser",
            "chromium",
            "/etc/chromium/policies",
            "Chromium",
        ),
    ] {
        match root.join(binary.trim_start_matches('/')).try_exists() {
            Ok(true) => {
                let state = linux_chromium_causes(
                    &config.join(data),
                    &root.join(policy.trim_start_matches('/')),
                    browser,
                    &mut causes,
                );
                note_state(&mut states, &mut causes, state, browser);
            }
            Ok(false) => (),
            Err(_) => note_state(&mut states, &mut causes, Protection::Unknown, browser),
        }
    }
    for (app, binary) in [
        ("usr/lib/firefox", "firefox"),
        ("usr/lib/firefox-esr", "firefox-esr"),
        ("usr/lib/firefox-esr", "firefox"),
        ("usr/lib64/firefox", "firefox"),
    ] {
        let app = root.join(app);
        match app.join(binary).try_exists() {
            Ok(true) => {
                let state = linux_firefox_causes(
                    &home.join(".mozilla/firefox"),
                    &app,
                    &root.join("etc/firefox/policies/policies.json"),
                    &mut causes,
                );
                note_state(&mut states, &mut causes, state, "Firefox");
            }
            Ok(false) => (),
            Err(_) => note_state(&mut states, &mut causes, Protection::Unknown, "Firefox"),
        }
    }
    // Sandboxed packages use separate policy and profile locations, which the client does not read.
    for (packaging, present) in [
        ("Flatpak", home.join(".var/app").exists()),
        (
            "Snap",
            root.join("snap/firefox").exists() || root.join("snap/chromium").exists(),
        ),
    ] {
        if present {
            states.push(Protection::Unknown);
            causes.push(Cause::SandboxedBrowser {
                browser: packaging.to_owned(),
            });
        }
    }
    if states.is_empty() {
        causes.push(Cause::NoBrowser);
        return Reading {
            value: ControlValue::from("unknown"),
            causes,
        };
    }
    let value = web_protection(&states);
    // The causes explain the value: an unreadable browser does not explain "off", and a browser that
    // is off does not explain "unknown".
    match value {
        "on" => causes.clear(),
        "off" => causes.retain(|cause| matches!(cause, Cause::BrowserOff { .. })),
        _ => causes.retain(|cause| !matches!(cause, Cause::BrowserOff { .. })),
    }
    Reading {
        value: ControlValue::from(value),
        causes,
    }
}

#[cfg(test)]
fn linux_at(home: &Path, config: &Path, root: &Path) -> ControlValue {
    linux_at_reading(home, config, root).value
}

/// The state of an earlier foreground run, as a state of this one. A value that says nothing
/// about the browsers now, such as `n/a`, is unknown.
#[cfg(any(target_os = "macos", test))]
fn remembered_state(value: &str) -> Protection {
    match value {
        "on" => Protection::On,
        "off" => Protection::Off,
        _ => Protection::Unknown,
    }
}

/// What the policy files alone say about one installed browser in the background job. `None`: the
/// profile of the user would decide, and macOS blocks a job that reads the data of other apps.
#[cfg(any(target_os = "macos", test))]
fn background_state(
    name: &str,
    machine: Machine<'_>,
    app: &Path,
    domain: &str,
    edge: bool,
) -> Option<Protection> {
    if name == "Firefox" {
        match firefox_policy(machine, app) {
            Ok(policy) => firefox_decided_by_policy(&policy),
            Err(()) => Some(Protection::Unknown),
        }
    } else {
        match chromium_managed(machine, domain, edge) {
            Ok((_, decided)) => decided,
            Err(()) => Some(Protection::Unknown),
        }
    }
}

/// `web_protection` on a Mac. A foreground run reads the profiles of the browsers. The background
/// job reads only the company policy: macOS shows "tried to access your data from other apps"
/// when a job reads the data folder of another app. Where the policy does not decide, the job
/// reports the value that the app measured last (`Run::Background`), or unknown.
#[cfg(any(target_os = "macos", test))]
pub fn macos(run: Run<'_>) -> (&'static str, Vec<Cause>) {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return ("unknown", Vec::new());
    };
    let user = std::env::var_os("USER");
    let machine = Machine {
        home: &home,
        root: Path::new("/"),
        user: user.as_deref(),
    };
    macos_at(machine, run)
}

/// `macos` for the folders and the user name of `machine`. The causes name each browser that is
/// off, each one that cannot be read, and the scheduled run that has no value of its own to reuse.
#[cfg(any(target_os = "macos", test))]
fn macos_at(machine: Machine<'_>, run: Run<'_>) -> (&'static str, Vec<Cause>) {
    let Machine { home, root, .. } = machine;
    let mut states = vec![];
    let mut causes = vec![];
    // Browsers that only their profile can decide, in the background job.
    let mut left_to_profile = vec![];
    // The app has a remembered `off` for those browsers.
    let mut stored_off = false;
    for (name, data, domain, edge) in [
        ("Google Chrome", "Google/Chrome", "com.google.Chrome", false),
        (
            "Microsoft Edge",
            "Microsoft Edge",
            "com.microsoft.Edge",
            true,
        ),
        (
            "Brave Browser",
            "BraveSoftware/Brave-Browser",
            "com.brave.Browser",
            false,
        ),
        ("Firefox", "", "", false),
    ] {
        let candidates = [
            root.join(format!("Applications/{name}.app")),
            home.join(format!("Applications/{name}.app")),
            root.join(format!("System/Applications/{name}.app")),
        ];
        for app in candidates {
            match fs::metadata(&app) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(_) => {
                    states.push(Protection::Unknown);
                    causes.push(Cause::BrowserUnreadable {
                        browser: name.to_owned(),
                    });
                    continue;
                }
                Ok(_) => (),
            }
            let state = match run {
                Run::Foreground if name == "Firefox" => Some(firefox(machine, &app)),
                Run::Foreground => Some(chromium_browser(machine, data, domain, edge)),
                Run::Background { .. } => background_state(name, machine, &app, domain, edge),
            };
            match state {
                Some(state) => {
                    match state {
                        Protection::Off => {
                            // A policy that decides alone cannot be changed in the browser.
                            let by_policy = matches!(run, Run::Background { .. })
                                || background_state(name, machine, &app, domain, edge)
                                    == Some(Protection::Off);
                            let browser = name.to_owned();
                            causes.push(if by_policy {
                                Cause::BrowserPolicyOff { browser }
                            } else {
                                Cause::MacBrowserOff { browser }
                            });
                        }
                        Protection::Unknown => {
                            eprintln!(
                                "web_protection: {name} settings are unreadable or unsupported"
                            );
                            causes.push(Cause::BrowserUnreadable {
                                browser: name.to_owned(),
                            });
                        }
                        Protection::On => {}
                    }
                    states.push(state);
                }
                None => left_to_profile.push(name),
            }
        }
    }
    if !left_to_profile.is_empty() {
        let remembered = match run {
            Run::Background { web_protection } => web_protection,
            Run::Foreground => None,
        };
        let state = remembered.map_or(Protection::Unknown, remembered_state);
        match state {
            Protection::Unknown => {
                for name in left_to_profile {
                    eprintln!(
                        "web_protection: {name} settings are not read in the background, and the app has no recent value"
                    );
                }
                causes.push(Cause::NeedsForegroundCheck);
            }
            // The remembered value covers every browser that the profile decides, so it names none.
            // It is the only evidence of the `off`, so a fresh check comes before the steps of
            // a browser that cannot be read.
            Protection::Off => {
                causes.push(Cause::NeedsForegroundCheck);
                stored_off = true;
            }
            Protection::On => {}
        }
        states.push(state);
    }
    // The steps of the first cause that has any decide, so a browser that is off comes before one
    // that cannot be read, and a stored `off` that needs a fresh check comes before both.
    causes.sort_by_key(|cause| match cause {
        Cause::MacBrowserOff { .. } | Cause::BrowserPolicyOff { .. } => 0,
        Cause::NeedsForegroundCheck if stored_off => 1,
        _ => 2,
    });
    (web_protection(&states), causes)
}

#[cfg(any(target_os = "windows", test))]
fn smartscreen(text: &str) -> Protection {
    let Some((policy, local)) = text.split_once('|') else {
        return Protection::Unknown;
    };
    match policy {
        "0" => Protection::Off,
        "1" => Protection::On,
        "" => match local {
            "Off" => Protection::Off,
            // No value means the Windows default, which is on.
            "" | "Warn" | "RequireAdmin" => Protection::On,
            _ => Protection::Unknown,
        },
        _ => Protection::Unknown,
    }
}

#[cfg(any(target_os = "windows", test))]
fn windows_browser(browser: &Value) -> Protection {
    let Some(policy) = browser.get("policy").filter(|v| v.is_object()) else {
        return Protection::Unknown;
    };
    if browser.get("unreadable").is_some() {
        return match browser.get("kind").and_then(Value::as_str) {
            Some("firefox") => {
                let mut missing = Map::new();
                for key in FIREFOX_KEYS {
                    missing.insert(key.to_string(), Value::Null);
                }
                firefox_state(&missing, policy)
            }
            Some(kind @ ("chrome" | "brave" | "edge")) => {
                chromium_policy(policy, kind == "edge").unwrap_or(Protection::Unknown)
            }
            _ => Protection::Unknown,
        };
    }
    match browser.get("kind").and_then(Value::as_str) {
        Some("firefox") => {
            if policy.get("policies").is_some_and(|v| !v.is_object())
                || policy
                    .pointer("/policies/Preferences")
                    .is_some_and(|v| !v.is_object())
            {
                return Protection::Unknown;
            }
            let prefs = browser
                .get("prefs")
                .and_then(Value::as_str)
                .and_then(|text| firefox_prefs(text).ok())
                .unwrap_or_else(|| {
                    FIREFOX_KEYS
                        .iter()
                        .map(|key| (key.to_string(), Value::Null))
                        .collect()
                });
            firefox_state(&prefs, policy)
        }
        Some(kind @ ("chrome" | "brave" | "edge")) => {
            let Some(prefs) = browser.get("prefs").filter(|v| v.is_object()) else {
                return Protection::Unknown;
            };
            let recommended = browser.get("recommended").filter(|v| v.is_object());
            chromium_with_recommendation(prefs, policy, recommended, kind == "edge")
        }
        _ => Protection::Unknown,
    }
}

#[cfg(any(target_os = "windows", test))]
pub fn windows(screen: &str, text: &str) -> &'static str {
    let mut states = vec![smartscreen(screen)];
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(browsers)) => {
            states.extend(browsers.iter().map(windows_browser));
        }
        _ => states.push(Protection::Unknown),
    }
    match merge(&states) {
        Protection::On => "on",
        Protection::Off => "off",
        Protection::Unknown => "unknown",
    }
}

/// Whether a policy, not a setting of the user, turns off the protection of a Windows browser.
#[cfg(any(target_os = "windows", test))]
fn windows_off_by_policy(browser: &Value) -> bool {
    let Some(policy) = browser.get("policy").filter(|v| v.is_object()) else {
        return false;
    };
    match browser.get("kind").and_then(Value::as_str) {
        Some("firefox") => FIREFOX_KEYS
            .iter()
            .any(|key| firefox_policy_state(policy, key) == Some(Protection::Off)),
        Some(kind @ ("chrome" | "brave" | "edge")) => {
            chromium_policy(policy, kind == "edge") == Some(Protection::Off)
        }
        _ => false,
    }
}

/// The causes of a Windows web protection: SmartScreen and each browser that is off, with the
/// reach of a policy. When nothing is off, the browsers that could not be read.
#[cfg(any(target_os = "windows", test))]
pub fn windows_causes(screen: &str, text: &str) -> Vec<Cause> {
    let mut causes = Vec::new();
    if smartscreen(screen) == Protection::Off {
        causes.push(Cause::SmartScreenOff {
            policy: screen.starts_with("0|"),
        });
    }
    let Ok(Value::Array(browsers)) = serde_json::from_str::<Value>(text) else {
        return causes;
    };
    let kind = |browser: &Value| {
        browser
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut browsers_off = Vec::new();
    let mut unreadable = Vec::new();
    for browser in &browsers {
        match windows_browser(browser) {
            Protection::Off => {
                let policy = windows_off_by_policy(browser);
                browsers_off.push(Cause::BrowserOff {
                    browser: kind(browser),
                    policy,
                    // A policy decides for every profile, so it names none.
                    profile: browser
                        .get("profile")
                        .and_then(Value::as_str)
                        .filter(|_| !policy)
                        .map(str::to_owned),
                });
            }
            Protection::Unknown => unreadable.push(Cause::BrowserUnreadable {
                browser: kind(browser),
            }),
            Protection::On => {}
        }
    }
    // A browser that cannot be read matters only when nothing is known to be off.
    if browsers_off.is_empty() && causes.is_empty() {
        browsers_off = unreadable;
    }
    for cause in browsers_off {
        if !causes.contains(&cause) {
            causes.push(cause);
        }
    }
    causes
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn windows_firefox_mandatory_policy_survives_malformed_preferences() {
        let policy = json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":0}}});
        assert_eq!(
            windows_browser(
                &json!({"kind":"firefox","policy":policy,"prefs":"user_pref(\"browser.safebrowsing.malware.enabled\", broken);"})
            ),
            Protection::Off
        );
        let locked = json!({"policies":{"Preferences":{
            "browser.safebrowsing.malware.enabled":{"Value":true,"Status":"locked"},
            "browser.safebrowsing.phishing.enabled":{"Value":true,"Status":"locked"}
        }}});
        assert_eq!(
            windows_browser(&json!({"kind":"firefox","policy":locked,"unreadable":true})),
            Protection::On
        );
        let unlocked = json!({"policies":{"Preferences":{
            "browser.safebrowsing.malware.enabled":{"Value":true,"Status":"default"},
            "browser.safebrowsing.phishing.enabled":{"Value":true,"Status":"user"}
        }}});
        assert_eq!(
            windows_browser(&json!({"kind":"firefox","policy":unlocked,"unreadable":true})),
            Protection::Unknown
        );
    }

    #[test]
    fn windows_mandatory_policy_survives_profile_read_failure() {
        for (kind, policy, expected) in [
            (
                "chrome",
                json!({"SafeBrowsingProtectionLevel":0}),
                Protection::Off,
            ),
            (
                "chrome",
                json!({"SafeBrowsingProtectionLevel":2}),
                Protection::On,
            ),
            ("edge", json!({"SmartScreenEnabled":true}), Protection::On),
            (
                "firefox",
                json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":0}}}),
                Protection::Off,
            ),
            (
                "firefox",
                json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":1,"browser.safebrowsing.phishing.enabled":1}}}),
                Protection::On,
            ),
        ] {
            let browser = json!({"kind":kind,"policy":policy,"unreadable":true});
            assert_eq!(windows_browser(&browser), expected, "{browser}");
        }
        assert_eq!(
            windows_browser(&json!({"kind":"chrome","policy":{},"unreadable":true})),
            Protection::Unknown
        );
        assert_eq!(
            windows_browser(
                &json!({"kind":"firefox","policy":{"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":1}}},"unreadable":true})
            ),
            Protection::Unknown
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn steer_003_macos_mandatory_policy_survives_malformed_recommendation() {
        let home = tempfile::tempdir().unwrap();
        for folder in ["Library/Managed Preferences", "Library/Preferences"] {
            fs::create_dir_all(home.path().join(folder)).unwrap();
        }
        fs::write(home.path().join("Library/Managed Preferences/org.openpact.fictional-precedence.plist"),
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>SafeBrowsingProtectionLevel</key><integer>0</integer></dict></plist>").unwrap();
        fs::write(
            home.path()
                .join("Library/Preferences/org.openpact.fictional-precedence.plist"),
            "malformed plist",
        )
        .unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                "org.openpact.fictional-precedence",
                false
            ),
            Protection::Off
        );
    }

    #[test]
    fn steer_003_mandatory_policy_survives_unreadable_recommendation() {
        let mandatory_off = json!({"kind":"chrome","policy":{"SafeBrowsingProtectionLevel":0},"recommended":null,"prefs":{}});
        assert_eq!(windows_browser(&mandatory_off), Protection::Off);
        let mandatory_on = json!({"kind":"edge","policy":{"SmartScreenEnabled":true},"recommended":null,"prefs":{}});
        assert_eq!(windows_browser(&mandatory_on), Protection::On);
        let explicit_off = json!({"kind":"chrome","policy":{},"recommended":null,"prefs":{"safebrowsing":{"enabled":false}}});
        assert_eq!(windows_browser(&explicit_off), Protection::Off);
        let absent = json!({"kind":"brave","policy":{},"recommended":null,"prefs":{}});
        assert_eq!(windows_browser(&absent), Protection::On);
        let edge_default = json!({"kind":"edge","policy":{},"recommended":null,"prefs":{}});
        assert_eq!(windows_browser(&edge_default), Protection::On);
        let unreadable = json!({"kind":"chrome","policy":{},"unreadable":true});
        assert_eq!(windows_browser(&unreadable), Protection::Unknown);
        let malformed = json!({"kind":"chrome","policy":{},"prefs":"invalid JSON"});
        assert_eq!(windows_browser(&malformed), Protection::Unknown);
    }

    #[test]
    fn chromium_profiles_use_defaults_and_ignore_unreadable_profiles_when_possible() {
        let home = tempfile::tempdir().unwrap();
        let domain = "org.openpact.fictional-profile-default";
        let recommended = home
            .path()
            .join("Library/Preferences")
            .join(format!("{domain}.plist"));
        fs::create_dir_all(recommended.parent().unwrap()).unwrap();
        fs::write(&recommended, "malformed plist").unwrap();
        let root = home
            .path()
            .join("Library/Application Support/FictionalBrowser");
        let default = root.join("Default");
        fs::create_dir_all(&default).unwrap();
        fs::write(default.join("Preferences"), "{}").unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                domain,
                false
            ),
            Protection::On
        );

        let second = root.join("Profile 1");
        fs::create_dir_all(&second).unwrap();
        fs::write(second.join("Preferences"), "invalid JSON").unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                domain,
                false
            ),
            Protection::On
        );

        fs::write(
            second.join("Preferences"),
            r#"{"safebrowsing":{"enabled":false}}"#,
        )
        .unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                domain,
                false
            ),
            Protection::Off
        );

        fs::write(default.join("Preferences"), "invalid JSON").unwrap();
        fs::write(second.join("Preferences"), "invalid JSON").unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                domain,
                false
            ),
            Protection::Unknown
        );
    }

    #[cfg(unix)]
    #[test]
    fn chromium_skips_symlink_loop_and_uses_readable_profile() {
        use std::os::unix::fs::symlink;

        let home = tempfile::tempdir().unwrap();
        let domain = "org.openpact.fictional-symlink-loop";
        let root = home
            .path()
            .join("Library/Application Support/FictionalBrowser");
        let default = root.join("Default");
        fs::create_dir_all(&default).unwrap();
        fs::write(default.join("Preferences"), "{}").unwrap();
        symlink(root.join("SingletonCookie"), root.join("SingletonCookie")).unwrap();

        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                domain,
                false
            ),
            Protection::On
        );
    }

    #[cfg(unix)]
    #[test]
    fn chromium_skips_profile_named_symlink_to_file() {
        use std::os::unix::fs::symlink;

        let home = tempfile::tempdir().unwrap();
        let domain = "org.openpact.fictional-profile-symlink-file";
        let root = home
            .path()
            .join("Library/Application Support/FictionalBrowser");
        let default = root.join("Default");
        fs::create_dir_all(&default).unwrap();
        fs::write(default.join("Preferences"), "{}").unwrap();
        let file = root.join("ordinary-file");
        fs::write(&file, "not a profile directory").unwrap();
        symlink(file, root.join("Profile 9")).unwrap();

        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                domain,
                false
            ),
            Protection::On
        );
    }

    #[test]
    fn chromium_profile_with_missing_preferences_is_unknown() {
        let home = tempfile::tempdir().unwrap();
        let domain = "org.openpact.fictional-missing-preferences";
        let profile = home
            .path()
            .join("Library/Application Support/FictionalBrowser/Default");
        fs::create_dir_all(&profile).unwrap();

        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                domain,
                false
            ),
            Protection::Unknown
        );
    }

    #[test]
    fn chromium_recommendation_is_used_only_when_no_profiles_exist() {
        let empty = json!({});
        assert_eq!(
            chromium_without_profiles(&empty, None, false),
            Protection::Unknown
        );
        assert_eq!(
            chromium_without_profiles(&empty, Some(&json!({})), false),
            Protection::Unknown
        );
        assert_eq!(
            chromium_without_profiles(&empty, Some(&json!({"SafeBrowsingEnabled":false})), false),
            Protection::Off
        );
        assert_eq!(
            chromium_without_profiles(&empty, Some(&json!({"SafeBrowsingEnabled":true})), false),
            Protection::On
        );
        assert_eq!(
            chromium_without_profiles(&empty, Some(&json!({"SmartScreenEnabled":false})), true),
            Protection::Off
        );
        assert_eq!(
            chromium_with_recommendation(&empty, &empty, None, false),
            Protection::On
        );
        assert_eq!(
            chromium_with_recommendation(
                &json!({"safebrowsing":{"enabled":true}}),
                &json!({"SafeBrowsingEnabled":false}),
                None,
                false,
            ),
            Protection::Off
        );
    }

    #[test]
    fn windows_web_protection_names_smartscreen_and_each_browser_that_is_off() {
        let chrome_user = json!({"kind":"chrome","policy":{},"recommended":{},"prefs":{"safebrowsing":{"enabled":false}}});
        let edge_policy = json!({"kind":"edge","policy":{"SmartScreenEnabled":false},"recommended":{},"prefs":{}});
        let firefox_policy = json!({"kind":"firefox","policy":{"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":{"Value":false,"Status":"locked"}}}},"prefs":""});
        let on = json!({"kind":"brave","policy":{},"recommended":{},"prefs":{}});
        let text = |items: &[&serde_json::Value]| serde_json::to_string(items).unwrap();
        // SmartScreen: off by the setting of the user, or by a policy.
        assert_eq!(
            windows_causes("|Off", &text(&[&on])),
            vec![Cause::SmartScreenOff { policy: false }]
        );
        assert_eq!(
            windows_causes("0|", &text(&[&on])),
            vec![Cause::SmartScreenOff { policy: true }]
        );
        // Each browser that is off, with the reach of a policy. A browser that is on is no cause.
        assert_eq!(
            windows_causes(
                "1|",
                &text(&[&chrome_user, &edge_policy, &firefox_policy, &on])
            ),
            vec![
                Cause::BrowserOff {
                    browser: "chrome".into(),
                    policy: false,
                    profile: None
                },
                Cause::BrowserOff {
                    browser: "edge".into(),
                    policy: true,
                    profile: None
                },
                Cause::BrowserOff {
                    browser: "firefox".into(),
                    policy: true,
                    profile: None
                },
            ]
        );
        // The same browser in two profiles that are the same is one cause.
        assert_eq!(
            windows_causes("1|", &text(&[&chrome_user, &chrome_user])),
            vec![Cause::BrowserOff {
                browser: "chrome".into(),
                policy: false,
                profile: None
            }]
        );
    }

    #[test]
    fn windows_web_protection_names_the_profile_that_is_off() {
        let on = json!({"kind":"brave","policy":{},"recommended":{},"prefs":{}});
        let profile = |name: &str, enabled: bool| json!({"kind":"chrome","profile":name,"policy":{},"recommended":{},"prefs":{"safebrowsing":{"enabled":enabled}}});
        let (default, second) = (profile("Default", true), profile("Profile 1", false));
        let text = |items: &[&serde_json::Value]| serde_json::to_string(items).unwrap();
        // The default profile is on and the second is off: the cause names the second.
        assert_eq!(
            windows_causes("1|", &text(&[&default, &second])),
            vec![Cause::BrowserOff {
                browser: "chrome".into(),
                policy: false,
                profile: Some("Profile 1".into())
            }]
        );
        // A policy decides for every profile, so the cause names none.
        let by_policy = json!({"kind":"chrome","profile":"Default","policy":{"SafeBrowsingProtectionLevel":0},"recommended":{},"prefs":{}});
        assert_eq!(
            windows_causes("1|", &text(&[&by_policy, &by_policy])),
            vec![Cause::BrowserOff {
                browser: "chrome".into(),
                policy: true,
                profile: None
            }]
        );
        assert!(windows_causes("1|", &text(&[&on])).is_empty());
    }

    #[test]
    fn windows_web_protection_names_an_unreadable_browser_only_when_nothing_is_off() {
        let unreadable = json!({"kind":"firefox","unreadable":true});
        let chrome_user = json!({"kind":"chrome","policy":{},"recommended":{},"prefs":{"safebrowsing":{"enabled":false}}});
        let text = |items: &[&serde_json::Value]| serde_json::to_string(items).unwrap();
        assert_eq!(
            windows_causes("1|", &text(&[&unreadable])),
            vec![Cause::BrowserUnreadable {
                browser: "firefox".into()
            }]
        );
        assert_eq!(
            windows_causes("1|", &text(&[&unreadable, &chrome_user])),
            vec![Cause::BrowserOff {
                browser: "chrome".into(),
                policy: false,
                profile: None
            }]
        );
        // A read that is no list names nothing.
        assert!(windows_causes("1|", "garbage").is_empty());
    }

    #[test]
    fn windows_always_requires_smartscreen_and_every_browser() {
        let on = json!({"kind":"chrome","policy":{},"recommended":{},"prefs":{}});
        let off = json!({"kind":"edge","policy":{},"recommended":{},"prefs":{"edge":{"smartscreen":{"enabled":false}}}});
        let unreadable = json!({"kind":"firefox","unreadable":true});
        for (screen, browsers, expected) in [
            ("|Warn", json!([]), "on"),
            ("|Off", json!([]), "off"),
            ("|", json!([]), "on"),
            ("|!", json!([]), "unknown"),
            ("|Block", json!([]), "unknown"),
            ("1|Off", json!([on.clone()]), "on"),
            ("0|Warn", json!([on.clone()]), "off"),
            ("|RequireAdmin", json!([on.clone()]), "on"),
            ("|Warn", json!([on.clone(), off.clone()]), "off"),
            ("|Warn", json!([on.clone(), unreadable.clone()]), "unknown"),
            ("|Warn", json!([off.clone(), unreadable.clone()]), "off"),
            ("!|Warn", json!([on.clone()]), "unknown"),
            ("|Warn", json!([{"kind":"unsupported"}]), "unknown"),
        ] {
            assert_eq!(windows(screen, &browsers.to_string()), expected);
        }
        assert_eq!(windows("|Warn", "invalid"), "unknown");
        assert_eq!(windows("|Off", "invalid"), "off");
        assert_eq!(windows("|Warn", "{}"), "unknown");
        assert_eq!(windows("2|Warn", "[]"), "unknown");
    }

    #[test]
    fn windows_browser_policies_and_user_overrides() {
        for kind in ["chrome", "brave"] {
            let mut item = json!({"kind":kind,"policy":{"SafeBrowsingProtectionLevel":0},"recommended":{},"prefs":{}});
            assert_eq!(windows_browser(&item), Protection::Off);
            item["policy"] = json!({});
            item["recommended"] = json!({"SafeBrowsingProtectionLevel":0});
            assert_eq!(windows_browser(&item), Protection::Off);
            item["prefs"] = json!({"safebrowsing":{"enabled":true}});
            assert_eq!(windows_browser(&item), Protection::On);
            item["policy"] = json!({"SafeBrowsingEnabled":false});
            assert_eq!(windows_browser(&item), Protection::Off);
        }
        let mut edge = json!({"kind":"edge","policy":{},"recommended":{"SmartScreenEnabled":false},"prefs":{}});
        assert_eq!(windows_browser(&edge), Protection::Off);
        edge["prefs"] = json!({"edge":{"smartscreen":{"enabled":true}}});
        assert_eq!(windows_browser(&edge), Protection::On);
        edge["policy"] = json!({"SmartScreenEnabled":false});
        assert_eq!(windows_browser(&edge), Protection::Off);
        let mut firefox = json!({"kind":"firefox","policy":{},"prefs":"user_pref(\"browser.safebrowsing.phishing.enabled\", false);"});
        assert_eq!(windows_browser(&firefox), Protection::Off);
        firefox["policy"] = json!({"policies":{"Preferences":{"browser.safebrowsing.phishing.enabled":{"Value":1,"Status":"locked"}}}});
        assert_eq!(windows_browser(&firefox), Protection::On);
        firefox["policy"]["policies"]["Preferences"]["browser.safebrowsing.phishing.enabled"]["Status"] =
            json!("user");
        assert_eq!(windows_browser(&firefox), Protection::Off);
        firefox["policy"] = json!({"policies":{"Preferences":false}});
        assert_eq!(windows_browser(&firefox), Protection::Unknown);
        firefox["policy"] = json!({"policies":false});
        assert_eq!(windows_browser(&firefox), Protection::Unknown);
        firefox["policy"] = json!({});
        firefox["prefs"] = json!("user_pref(\"browser.safebrowsing.phishing.enabled\", bad);");
        assert_eq!(windows_browser(&firefox), Protection::Unknown);
    }

    #[test]
    fn chromium_defaults_and_policy_precedence() {
        assert_eq!(
            chromium(&json!({}), &json!({}), &json!({}), false),
            Protection::On
        );
        let off = json!({"safebrowsing":{"enabled":false}});
        assert_eq!(
            chromium(&off, &json!({}), &json!({}), false),
            Protection::Off
        );
        assert_eq!(
            chromium(
                &off,
                &json!({"SafeBrowsingEnabled":true}),
                &json!({}),
                false
            ),
            Protection::On
        );
        assert_eq!(
            chromium(
                &json!({}),
                &json!({"SafeBrowsingEnabled":true,"SafeBrowsingProtectionLevel":0}),
                &json!({}),
                false
            ),
            Protection::Off
        );
        assert_eq!(
            chromium(
                &json!({}),
                &json!({"SafeBrowsingProtectionLevel":3}),
                &json!({}),
                false
            ),
            Protection::Unknown
        );
        assert_eq!(
            chromium(
                &json!({"edge":{"smartscreen":{"enabled":false}}}),
                &json!({}),
                &json!({}),
                true
            ),
            Protection::Off
        );
    }
    #[test]
    fn firefox_defaults_overrides_and_malformed_values() {
        let text = "// Mozilla User Preferences\nuser_pref(\"browser.safebrowsing.malware.enabled\", false);\nuser_pref(\"browser.safebrowsing.phishing.enabled\", true);\n";
        let prefs = firefox_prefs(text).unwrap();
        assert_eq!(firefox_state(&Map::new(), &json!({})), Protection::On);
        assert_eq!(firefox_state(&prefs, &json!({})), Protection::Off);
        assert_eq!(
            firefox_state(
                &prefs,
                &json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":{"Value":true,"Status":"locked"}}}})
            ),
            Protection::On
        );
        assert!(firefox_prefs("user_pref(\"browser.safebrowsing.malware.enabled\", 0);").is_err());
    }
    #[test]
    fn every_browser_must_be_known_and_on() {
        assert_eq!(merge(&[Protection::On, Protection::Off]), Protection::Off);
        assert_eq!(
            merge(&[Protection::On, Protection::Unknown]),
            Protection::Unknown
        );
        assert_eq!(
            merge(&[Protection::Off, Protection::Unknown]),
            Protection::Off
        );
        assert_eq!(merge(&[]), Protection::Unknown);
        assert_eq!(flag(Some(&json!("false"))), Protection::Unknown);
    }

    #[test]
    fn safari_only_is_not_applicable() {
        assert_eq!(web_protection(&[]), "n/a");
    }

    #[test]
    fn safari_and_chrome_on_is_on() {
        assert_eq!(web_protection(&[Protection::On]), "on");
    }

    #[test]
    fn safari_and_firefox_off_is_off() {
        assert_eq!(web_protection(&[Protection::Off]), "off");
    }
    #[test]
    fn managed_defaults_do_not_hide_a_disabled_firefox_preference() {
        let prefs =
            firefox_prefs("user_pref(\"browser.safebrowsing.malware.enabled\", false);").unwrap();
        assert_eq!(
            firefox_state(
                &prefs,
                &json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":{"Value":true,"Status":"default"}}}})
            ),
            Protection::Off
        );
        assert_eq!(
            firefox_state(
                &Map::new(),
                &json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":{"Status":"locked"}}}})
            ),
            Protection::Unknown
        );
        assert!(standard_firefox_profiles(
            "[Profile0]\nPath=Profiles/fictional.default\n"
        ));
        assert!(!standard_firefox_profiles(
            "[Profile0]\nPath=/fictional/external\nIsRelative=0\n"
        ));
    }

    #[test]
    fn user_firefox_policy_does_not_hide_current_disabled_preference() {
        let prefs =
            firefox_prefs("user_pref(\"browser.safebrowsing.malware.enabled\", false);").unwrap();
        let policy = json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":{"Value":true,"Status":"user"}}}});
        assert_eq!(firefox_state(&prefs, &policy), Protection::Off);
    }

    #[test]
    fn numeric_firefox_policy_values_are_booleans() {
        let actual: Vec<_> = [0, 1]
            .into_iter()
            .map(|value| {
                let policy = json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":{"Value":value,"Status":"locked"}}}});
                firefox_state(&Map::new(), &policy)
            })
            .collect();
        assert_eq!(actual, vec![Protection::Off, Protection::On]);
    }

    #[test]
    fn file_reader_distinguishes_absence_from_unreadable_or_malformed() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            optional_json(&root.path().join("missing"), false).unwrap(),
            json!({})
        );
        assert!(optional_json(root.path(), false).is_err());
        let file = root.path().join("Preferences");
        fs::write(&file, "{truncated").unwrap();
        assert!(optional_json(&file, false).is_err());
        fs::write(&file, r#"{"safebrowsing":{"enabled":false}}"#).unwrap();
        assert_eq!(
            chromium(
                &optional_json(&file, false).unwrap(),
                &json!({}),
                &json!({}),
                false
            ),
            Protection::Off
        );
    }
    #[test]
    #[cfg(unix)]
    fn chrome_lock_symlink_does_not_hide_a_profile() {
        let home = tempfile::tempdir().unwrap();
        let root = home
            .path()
            .join("Library/Application Support/FictionalBrowser");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("fictional-cookie"), "fixture").unwrap();
        std::os::unix::fs::symlink("fictional-cookie", root.join("SingletonCookie")).unwrap();
        let profile = root.join("Default");
        fs::create_dir(&profile).unwrap();
        fs::write(
            profile.join("Preferences"),
            r#"{"safebrowsing":{"enabled":false}}"#,
        )
        .unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                "org.openpact.fictional-lock-links",
                false
            ),
            Protection::Off
        );
        std::os::unix::fs::symlink(&profile, root.join("Profile 1")).unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                "org.openpact.fictional-lock-links",
                false
            ),
            Protection::Off
        );
    }

    #[test]
    #[cfg(unix)]
    fn custom_profile_symlink_inside_data_root_is_discovered() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("FictionalStorage/Custom");
        fs::create_dir_all(&target).unwrap();
        fs::write(
            target.join("Preferences"),
            r#"{"safebrowsing":{"enabled":false}}"#,
        )
        .unwrap();
        let link = root.path().join("Custom");
        std::os::unix::fs::symlink("FictionalStorage/Custom", &link).unwrap();
        assert_eq!(profiles(root.path(), false).unwrap(), vec![link]);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn chromium_recommended_policy_applies_below_user_preferences() {
        let home = tempfile::tempdir().unwrap();
        let prefs_dir = home.path().join("Library/Preferences");
        fs::create_dir_all(&prefs_dir).unwrap();
        fs::write(
            prefs_dir.join("org.openpact.fictional-browser.plist"),
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>SafeBrowsingProtectionLevel</key><integer>0</integer></dict></plist>",
        )
        .unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                "org.openpact.fictional-browser",
                false,
            ),
            Protection::Off
        );

        let profile = home
            .path()
            .join("Library/Application Support/FictionalBrowser/Default");
        fs::create_dir_all(&profile).unwrap();
        fs::write(
            profile.join("Preferences"),
            r#"{"safebrowsing":{"enabled":true}}"#,
        )
        .unwrap();
        assert_eq!(
            chromium_browser(
                Machine::isolated(home.path()),
                "FictionalBrowser",
                "org.openpact.fictional-browser",
                false,
            ),
            Protection::On
        );
    }
}

#[cfg(test)]
#[path = "../../tests/contracts/adapters/browsers.rs"]
pub(super) mod contract_adapter;
#[cfg(test)]
mod linux_tests {
    use super::*;

    #[test]
    fn linux_mandatory_policy_overrides_profile_and_conflicts_are_unknown() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data/Default");
        let managed = root.path().join("policy/managed");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&managed).unwrap();
        fs::write(
            data.join("Preferences"),
            r#"{"safebrowsing":{"enabled":false}}"#,
        )
        .unwrap();
        assert_eq!(
            linux_chromium(&root.path().join("data"), &root.path().join("policy")),
            Protection::Off
        );
        fs::write(
            managed.join("fictional.json"),
            r#"{"SafeBrowsingProtectionLevel":1}"#,
        )
        .unwrap();
        assert_eq!(
            linux_chromium(&root.path().join("data"), &root.path().join("policy")),
            Protection::On
        );
        fs::write(
            managed.join("conflict.json"),
            r#"{"SafeBrowsingProtectionLevel":0}"#,
        )
        .unwrap();
        assert_eq!(
            linux_chromium(&root.path().join("data"), &root.path().join("policy")),
            Protection::Unknown
        );
        fs::write(managed.join("conflict.json"), "{broken").unwrap();
        assert!(linux_policy(&managed).is_err());
    }

    #[test]
    fn linux_recommended_policy_read_failure_is_unknown_when_needed() {
        let root = tempfile::tempdir().unwrap();
        let recommended = root.path().join("policy/recommended");
        fs::create_dir_all(&recommended).unwrap();
        fs::write(recommended.join("fictional.json"), "{broken").unwrap();

        assert_eq!(
            linux_chromium(&root.path().join("data"), &root.path().join("policy")),
            Protection::Unknown
        );

        let managed = root.path().join("policy/managed");
        fs::create_dir_all(&managed).unwrap();
        fs::write(
            managed.join("fictional.json"),
            r#"{"SafeBrowsingProtectionLevel":1}"#,
        )
        .unwrap();
        assert_eq!(
            linux_chromium(&root.path().join("data"), &root.path().join("policy")),
            Protection::On
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_unreadable_named_profile_symlink_is_unknown() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let default = data.join("Default");
        fs::create_dir_all(&default).unwrap();
        fs::write(default.join("Preferences"), "{}").unwrap();
        symlink(root.path().join("missing-target"), data.join("Profile 1")).unwrap();

        assert_eq!(
            linux_chromium(&data, &root.path().join("policy")),
            Protection::Unknown
        );
    }
}

#[cfg(test)]
mod linux_package_tests {
    use super::*;

    #[test]
    fn fedora_chromium_is_included_with_enabled_chrome() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home/fictional");
        let config = home.join(".config");
        for (binary, policy, enabled) in [
            (
                "opt/google/chrome/chrome",
                "etc/opt/chrome/policies/managed",
                true,
            ),
            (
                "usr/lib64/chromium-browser/chromium-browser",
                "etc/chromium/policies/managed",
                false,
            ),
        ] {
            let binary = root.path().join(binary);
            fs::create_dir_all(binary.parent().unwrap()).unwrap();
            fs::write(binary, "").unwrap();
            let policy = root.path().join(policy);
            fs::create_dir_all(&policy).unwrap();
            fs::write(
                policy.join("fictional.json"),
                format!(r#"{{"SafeBrowsingEnabled":{enabled}}}"#),
            )
            .unwrap();
        }
        assert_eq!(linux_at(&home, &config, root.path()), "off");
    }

    #[test]
    fn packaged_firefox_is_included_with_enabled_chrome() {
        for binary in [
            "usr/lib64/firefox/firefox",
            "usr/lib/firefox-esr/firefox-esr",
        ] {
            let root = tempfile::tempdir().unwrap();
            let home = root.path().join("home/fictional");
            let config = home.join(".config");
            for file in ["opt/google/chrome/chrome", binary] {
                let path = root.path().join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, "").unwrap();
            }
            let policy = root.path().join("etc/opt/chrome/policies/managed");
            fs::create_dir_all(&policy).unwrap();
            fs::write(
                policy.join("fictional.json"),
                r#"{"SafeBrowsingEnabled":true}"#,
            )
            .unwrap();
            let profile = home.join(".mozilla/firefox/fictional");
            fs::create_dir_all(&profile).unwrap();
            fs::write(
                profile.parent().unwrap().join("profiles.ini"),
                "[Profile0]\nPath=fictional\nIsRelative=1\n",
            )
            .unwrap();
            fs::write(profile.join("prefs.js"), "user_pref(\"browser.safebrowsing.malware.enabled\", false);\nuser_pref(\"browser.safebrowsing.phishing.enabled\", false);\n").unwrap();
            assert_eq!(linux_at(&home, &config, root.path()), "off", "{binary}");
        }
    }
}

#[cfg(test)]
mod missed_mutant_tests {
    use super::*;
    use serde_json::json;

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn owned_non_directory_paths_are_errors() {
        let root = tempfile::tempdir().unwrap();
        let blocker = root.path().join("blocker");
        fs::write(&blocker, "fixture").unwrap();
        let child = blocker.join("child");

        assert!(optional_json(&child, false).is_err());
        assert!(profiles(&blocker, false).is_err());
        assert!(linux_policy(&blocker).is_err());
    }

    #[test]
    fn missing_linux_policy_is_empty() {
        let root = tempfile::tempdir().unwrap();

        assert_eq!(linux_policy(&root.path().join("missing")), Ok(json!({})));
    }

    #[test]
    fn named_directories_are_profiles_without_preferences() {
        for (name, firefox, expected) in [
            ("Default", false, true),
            ("Profile 1", false, true),
            ("Guest Profile", false, true),
            ("Other", false, false),
            ("Other", true, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let profile = root.path().join(name);
            fs::create_dir(&profile).unwrap();

            assert_eq!(
                profiles(root.path(), firefox),
                Ok(if expected { vec![profile] } else { vec![] })
            );
        }
    }

    #[test]
    fn custom_directory_preferences_make_a_profile() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("Custom");
        fs::create_dir(&profile).unwrap();
        write(&profile.join("Preferences"), "{}");

        assert_eq!(profiles(root.path(), false), Ok(vec![profile]));
    }

    #[test]
    #[cfg(unix)]
    fn named_symlinks_are_profiles_without_preferences() {
        for (name, firefox, expected) in [
            ("Default", false, true),
            ("Profile 1", false, true),
            ("Guest Profile", false, true),
            ("Other", false, false),
            ("Other", true, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let inner = root.path().join("Storage/inner");
            fs::create_dir_all(&inner).unwrap();
            let link = root.path().join(name);
            std::os::unix::fs::symlink("Storage/inner", &link).unwrap();

            let mut actual = profiles(root.path(), firefox).unwrap();
            let mut expected_paths = if expected { vec![link] } else { vec![] };
            if firefox {
                expected_paths.push(root.path().join("Storage"));
            }
            actual.sort();
            expected_paths.sort();
            assert_eq!(actual, expected_paths);
        }
    }

    #[test]
    fn commented_firefox_preference_does_not_disable_protection() {
        let text = "// user_pref(\"browser.safebrowsing.malware.enabled\", false);";

        assert_eq!(firefox_prefs(text), Ok(Map::new()));
        assert_eq!(
            firefox_state(&firefox_prefs(text).unwrap(), &json!({})),
            Protection::On
        );
    }

    #[test]
    #[cfg(unix)]
    fn unrelated_dangling_symlink_does_not_make_chromium_unknown() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        std::os::unix::fs::symlink("absent-cookie", data.join("SingletonCookie")).unwrap();

        assert_eq!(
            linux_chromium(&data, &root.path().join("policy")),
            Protection::On
        );
    }

    #[test]
    fn ordinary_profile_uses_enabled_default() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data/Default");
        write(&data.join("Preferences"), "{}");

        assert_eq!(
            linux_chromium(&root.path().join("data"), &root.path().join("policy")),
            Protection::On
        );
    }

    #[test]
    fn mandatory_policy_does_not_require_recommendation_for_profile() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data/Default");
        write(&data.join("Preferences"), "{}");
        write(
            &root.path().join("policy/managed/a.json"),
            r#"{"SafeBrowsingEnabled":true}"#,
        );
        write(&root.path().join("policy/recommended/a.json"), "{broken");

        assert_eq!(
            linux_chromium(&root.path().join("data"), &root.path().join("policy")),
            Protection::On
        );
    }

    #[test]
    fn one_linux_firefox_policy_provider_is_supported() {
        for (system, local) in [(false, true), (true, false)] {
            let root = tempfile::tempdir().unwrap();
            let profiles = root.path().join("profiles");
            let app = root.path().join("app");
            let system_policy = root.path().join("system-policy.json");
            write(
                &profiles.join("profiles.ini"),
                "[Profile0]\nPath=fictional\nIsRelative=1\n",
            );
            let policy = r#"{"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":{"Value":false,"Status":"locked"}}}}"#;
            if local {
                write(&app.join("distribution/policies.json"), policy);
            }
            if system {
                write(&system_policy, policy);
            }

            assert_eq!(
                linux_firefox(&profiles, &app, &system_policy),
                Protection::Off
            );
        }
    }

    #[test]
    fn parent_relative_linux_firefox_profile_is_unknown() {
        let root = tempfile::tempdir().unwrap();
        let profiles = root.path().join("profiles");
        let app = root.path().join("app");
        let system_policy = root.path().join("system-policy.json");
        fs::create_dir_all(&profiles).unwrap();
        fs::create_dir(root.path().join("outside")).unwrap();
        write(
            &profiles.join("profiles.ini"),
            "[Profile0]\nPath=../outside\nIsRelative=1\n",
        );

        assert_eq!(
            linux_firefox(&profiles, &app, &system_policy),
            Protection::Unknown
        );
    }

    #[test]
    #[cfg(unix)]
    fn non_notfound_firefox_preference_error_is_unknown() {
        let root = tempfile::tempdir().unwrap();
        let profiles = root.path().join("profiles");
        let profile = profiles.join("fictional");
        let app = root.path().join("app");
        let system_policy = root.path().join("system-policy.json");
        fs::create_dir_all(&profile).unwrap();
        write(
            &profiles.join("profiles.ini"),
            "[Profile0]\nPath=fictional\nIsRelative=1\n",
        );
        std::os::unix::fs::symlink("prefs.js", profile.join("prefs.js")).unwrap();

        assert_eq!(
            linux_firefox(&profiles, &app, &system_policy),
            Protection::Unknown
        );
    }

    #[test]
    fn each_sandbox_package_keeps_linux_result_unknown() {
        for marker in ["home/fictional/.var/app", "snap/firefox", "snap/chromium"] {
            let root = tempfile::tempdir().unwrap();
            let home = root.path().join("home/fictional");
            let config = home.join(".config");
            write(&root.path().join("opt/google/chrome/chrome"), "");
            write(
                &root.path().join("etc/opt/chrome/policies/managed/a.json"),
                r#"{"SafeBrowsingEnabled":true}"#,
            );

            assert_eq!(linux_at(&home, &config, root.path()), "on");
            fs::create_dir_all(root.path().join(marker)).unwrap();
            assert_eq!(linux_at(&home, &config, root.path()), "unknown");
        }
    }

    #[test]
    fn any_flatpak_folder_keeps_the_value_the_same_as_on_main() {
        // The value rule is the one of main: a folder in ~/.var/app makes the result unknown.
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home/fictional");
        let config = home.join(".config");
        write(&root.path().join("opt/google/chrome/chrome"), "");
        write(
            &root.path().join("etc/opt/chrome/policies/managed/a.json"),
            r#"{"SafeBrowsingEnabled":true}"#,
        );
        assert_eq!(linux_at(&home, &config, root.path()), "on");
        fs::create_dir_all(home.join(".var/app/org.gimp.GIMP")).unwrap();
        assert_eq!(linux_at(&home, &config, root.path()), "unknown");
    }

    #[test]
    fn the_causes_follow_the_value_they_explain() {
        // Chrome cannot be read, and Firefox is off: the value is off, and the cause is Firefox.
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home/fictional");
        let config = home.join(".config");
        write(&root.path().join("opt/google/chrome/chrome"), "");
        write(
            &config.join("google-chrome/Default/Preferences"),
            "not json",
        );
        write(&root.path().join("usr/lib/firefox/firefox"), "");
        write(
            &home.join(".mozilla/firefox/profiles.ini"),
            "[Profile0]\nPath=p.default\nIsRelative=1\n",
        );
        write(
            &home.join(".mozilla/firefox/p.default/prefs.js"),
            "user_pref(\"browser.safebrowsing.malware.enabled\", false);\n",
        );
        let reading = linux_at_reading(&home, &config, root.path());
        assert_eq!(reading.value, "off");
        assert!(
            reading
                .causes
                .iter()
                .all(|cause| matches!(cause, Cause::BrowserOff { browser, policy: false, .. } if browser == "Firefox")),
            "{:?}",
            reading.causes
        );
    }

    #[test]
    fn a_policy_that_sets_another_preference_does_not_decide_the_protection() {
        let mut prefs = Map::new();
        prefs.insert(
            "browser.safebrowsing.malware.enabled".to_owned(),
            Value::Bool(false),
        );
        let other = json!({"policies":{"Preferences":{"browser.startup.page":1}}});
        assert_eq!(
            firefox_state_source(&prefs, &other),
            (Protection::Off, false)
        );
        // A locked value of the policy decides.
        let locked = json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":
            {"Value":false,"Status":"locked"}}}});
        assert_eq!(
            firefox_state_source(&Map::new(), &locked),
            (Protection::Off, true)
        );
        // A default value of the policy does not decide when the profile sets the key.
        let default = json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":
            {"Value":true,"Status":"default"}}}});
        assert_eq!(
            firefox_state_source(&prefs, &default),
            (Protection::Off, false)
        );
        // A default or user value of the policy that the profile does not override is still the
        // user's to change, so the policy does not decide.
        let off_default = json!({"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":
            {"Value":false,"Status":"default"}}}});
        assert_eq!(
            firefox_state_source(&Map::new(), &off_default),
            (Protection::Off, false)
        );
    }
}

#[cfg(test)]
mod background_tests {
    use super::*;

    const REMEMBERED_ON: Run<'static> = Run::Background {
        web_protection: Some("on"),
    };
    const NOTHING_REMEMBERED: Run<'static> = Run::Background {
        web_protection: None,
    };

    struct Mac {
        root: tempfile::TempDir,
    }

    impl Mac {
        fn new() -> Mac {
            Mac {
                root: tempfile::tempdir().unwrap(),
            }
        }

        fn home(&self) -> PathBuf {
            self.root.path().join("Users/fictional")
        }

        fn at(&self, run: Run<'_>) -> &'static str {
            let home = self.home();
            let machine = Machine {
                home: &home,
                root: self.root.path(),
                user: Some(std::ffi::OsStr::new("fictional")),
            };
            macos_at(machine, run).0
        }

        fn install(&self, name: &str) -> PathBuf {
            let app = self.root.path().join(format!("Applications/{name}.app"));
            fs::create_dir_all(&app).unwrap();
            app
        }

        /// A Chrome profile that switches Safe Browsing off.
        fn chrome_profile_off(&self) {
            let preferences = self
                .home()
                .join("Library/Application Support/Google/Chrome/Default/Preferences");
            fs::create_dir_all(preferences.parent().unwrap()).unwrap();
            fs::write(preferences, r#"{"safebrowsing":{"enabled":false}}"#).unwrap();
        }

        /// A Firefox profile that switches Safe Browsing off.
        fn firefox_profile_off(&self) {
            let support = self.home().join("Library/Application Support/Firefox");
            fs::create_dir_all(support.join("Profiles/fictional.default")).unwrap();
            fs::write(
                support.join("profiles.ini"),
                "[Profile0]\nPath=Profiles/fictional.default\n",
            )
            .unwrap();
            fs::write(
                support.join("Profiles/fictional.default/prefs.js"),
                "user_pref(\"browser.safebrowsing.malware.enabled\", false);\nuser_pref(\"browser.safebrowsing.phishing.enabled\", false);\n",
            )
            .unwrap();
        }

        /// The policy file of the Firefox app: both Safe Browsing keys with `status`.
        fn firefox_policy(&self, app: &Path, value: bool, status: &str) {
            let file = app.join("Contents/Resources/distribution/policies.json");
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            let entry = json!({"Value": value, "Status": status});
            fs::write(
                file,
                json!({"policies": {"Preferences": {
                    "browser.safebrowsing.malware.enabled": entry,
                    "browser.safebrowsing.phishing.enabled": entry,
                }}})
                .to_string(),
            )
            .unwrap();
        }
    }

    use serde_json::json;

    impl Mac {
        fn causes(&self, run: Run<'_>) -> Vec<Cause> {
            let home = self.home();
            let machine = Machine {
                home: &home,
                root: self.root.path(),
                user: Some(std::ffi::OsStr::new("fictional")),
            };
            macos_at(machine, run).1
        }
    }

    #[test]
    fn a_browser_that_is_off_or_unreadable_or_waits_for_the_foreground_is_its_cause() {
        let chrome = |name: &str| {
            vec![Cause::MacBrowserOff {
                browser: name.to_owned(),
            }]
        };
        let mac = Mac::new();
        mac.install("Google Chrome");
        mac.chrome_profile_off();
        assert_eq!(mac.causes(Run::Foreground), chrome("Google Chrome"));
        // The scheduled run reads no profile, so a browser that only its profile decides has no value.
        let waiting = Mac::new();
        waiting.install("Google Chrome");
        assert_eq!(
            waiting.causes(NOTHING_REMEMBERED),
            vec![Cause::NeedsForegroundCheck]
        );
        assert!(waiting.causes(REMEMBERED_ON).is_empty());
        // A profile that is not JSON cannot be read.
        let broken = Mac::new();
        broken.install("Google Chrome");
        let preferences = broken
            .home()
            .join("Library/Application Support/Google/Chrome/Default/Preferences");
        fs::create_dir_all(preferences.parent().unwrap()).unwrap();
        fs::write(preferences, "not json").unwrap();
        assert_eq!(
            broken.causes(Run::Foreground),
            vec![Cause::BrowserUnreadable {
                browser: "Google Chrome".to_owned()
            }]
        );
    }

    #[test]
    fn the_foreground_reads_the_profiles() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        mac.chrome_profile_off();
        assert_eq!(mac.at(Run::Foreground), "off");
    }

    #[test]
    fn the_background_never_reads_a_chromium_profile() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        mac.chrome_profile_off();
        // The profile says off. A run that read it could not report on or unknown.
        assert_eq!(mac.at(REMEMBERED_ON), "on");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "unknown");
    }

    #[test]
    fn the_background_never_reads_a_firefox_profile() {
        let mac = Mac::new();
        mac.install("Firefox");
        mac.firefox_profile_off();
        assert_eq!(mac.at(Run::Foreground), "off");
        assert_eq!(mac.at(REMEMBERED_ON), "on");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "unknown");
    }

    #[test]
    fn the_background_does_not_look_for_a_profile_folder() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        // A file where the data folder of Chrome would be: a read of the folder fails, and the
        // foreground reports unknown for it. The background reports what it remembers.
        let data = mac.home().join("Library/Application Support/Google");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("Chrome"), "not a folder").unwrap();
        assert_eq!(mac.at(Run::Foreground), "unknown");
        assert_eq!(mac.at(REMEMBERED_ON), "on");
    }

    #[test]
    fn a_policy_decides_in_the_background_whatever_is_remembered() {
        let mac = Mac::new();
        let app = mac.install("Firefox");
        mac.firefox_profile_off();
        mac.firefox_policy(&app, true, "locked");
        let off = Run::Background {
            web_protection: Some("off"),
        };
        assert_eq!(mac.at(REMEMBERED_ON), "on");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "on");
        assert_eq!(mac.at(off), "on");
        mac.firefox_policy(&app, false, "locked");
        assert_eq!(mac.at(REMEMBERED_ON), "off");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "off");
    }

    #[test]
    fn a_policy_that_leaves_the_choice_to_the_user_does_not_decide() {
        let mac = Mac::new();
        let app = mac.install("Firefox");
        mac.firefox_policy(&app, true, "default");
        assert_eq!(mac.at(REMEMBERED_ON), "on");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "unknown");
    }

    #[test]
    fn a_disabling_policy_wins_over_a_remembered_value_for_another_browser() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        let firefox = mac.install("Firefox");
        mac.firefox_policy(&firefox, false, "locked");
        assert_eq!(mac.at(REMEMBERED_ON), "off");
    }

    #[test]
    fn a_remembered_value_covers_the_browsers_that_a_policy_leaves_open() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        let firefox = mac.install("Firefox");
        mac.firefox_policy(&firefox, true, "locked");
        assert_eq!(mac.at(REMEMBERED_ON), "on");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "unknown");
        let off = Run::Background {
            web_protection: Some("off"),
        };
        assert_eq!(mac.at(off), "off");
    }

    #[test]
    fn a_remembered_value_that_names_no_browser_is_unknown() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        for value in ["n/a", "unknown", "other"] {
            let run = Run::Background {
                web_protection: Some(value),
            };
            assert_eq!(mac.at(run), "unknown", "{value}");
        }
    }

    #[test]
    fn no_browser_is_not_applicable_in_every_run() {
        let mac = Mac::new();
        assert_eq!(mac.at(Run::Foreground), "n/a");
        assert_eq!(mac.at(REMEMBERED_ON), "n/a");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "n/a");
    }

    /// An invalid mandatory value is unknown, whatever the app remembers.
    #[test]
    fn an_invalid_mandatory_value_is_unknown_whatever_is_remembered() {
        let mac = Mac::new();
        let app = mac.install("Firefox");
        let file = app.join("Contents/Resources/distribution/policies.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        // One key is invalid and locked. The other key is left to the profile.
        fs::write(
            &file,
            json!({"policies": {"Preferences": {
                "browser.safebrowsing.malware.enabled": {"Value": "invalid", "Status": "locked"},
            }}})
            .to_string(),
        )
        .unwrap();
        assert_eq!(mac.at(REMEMBERED_ON), "unknown");
        assert_eq!(mac.at(NOTHING_REMEMBERED), "unknown");
        // The same value for both keys was unknown before.
        let entry = json!({"Value": "invalid", "Status": "locked"});
        fs::write(
            &file,
            json!({"policies": {"Preferences": {
                "browser.safebrowsing.malware.enabled": entry,
                "browser.safebrowsing.phishing.enabled": entry,
            }}})
            .to_string(),
        )
        .unwrap();
        assert_eq!(mac.at(REMEMBERED_ON), "unknown");
    }

    #[test]
    fn a_disabling_policy_still_wins_over_an_invalid_value_for_another_key() {
        let mac = Mac::new();
        let app = mac.install("Firefox");
        let file = app.join("Contents/Resources/distribution/policies.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(
            &file,
            json!({"policies": {"Preferences": {
                "browser.safebrowsing.malware.enabled": {"Value": "invalid", "Status": "locked"},
                "browser.safebrowsing.phishing.enabled": {"Value": false, "Status": "locked"},
            }}})
            .to_string(),
        )
        .unwrap();
        assert_eq!(mac.at(REMEMBERED_ON), "off");
    }

    #[test]
    fn a_policy_that_cannot_be_read_is_unknown_in_the_background() {
        let mac = Mac::new();
        let app = mac.install("Firefox");
        let file = app.join("Contents/Resources/distribution/policies.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "not json").unwrap();
        assert_eq!(mac.at(REMEMBERED_ON), "unknown");
    }

    #[test]
    fn a_remembered_off_names_no_browser_and_asks_for_a_check_in_the_app() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        mac.install("Firefox");
        let off = Run::Background {
            web_protection: Some("off"),
        };
        assert_eq!(mac.at(off), "off");
        assert_eq!(mac.causes(off), vec![Cause::NeedsForegroundCheck]);
    }

    #[test]
    fn a_remembered_off_asks_for_a_check_before_an_unreadable_browser_sends_the_user_away() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        let app = mac.install("Firefox");
        let file = app.join("Contents/Resources/distribution/policies.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "not json").unwrap();
        let off = Run::Background {
            web_protection: Some("off"),
        };
        assert_eq!(
            mac.causes(off),
            vec![
                Cause::NeedsForegroundCheck,
                Cause::BrowserUnreadable {
                    browser: "Firefox".to_owned()
                },
            ]
        );
        // With nothing remembered, the unreadable browser keeps its own steps first.
        assert_eq!(
            mac.causes(NOTHING_REMEMBERED),
            vec![
                Cause::BrowserUnreadable {
                    browser: "Firefox".to_owned()
                },
                Cause::NeedsForegroundCheck,
            ]
        );
    }

    #[test]
    fn a_policy_that_turns_it_off_is_not_a_setting_of_the_browser() {
        let mac = Mac::new();
        let app = mac.install("Firefox");
        mac.firefox_profile_off();
        mac.firefox_policy(&app, false, "locked");
        let policy = vec![Cause::BrowserPolicyOff {
            browser: "Firefox".to_owned(),
        }];
        assert_eq!(mac.causes(Run::Foreground), policy);
        assert_eq!(mac.causes(NOTHING_REMEMBERED), policy);
        // Without the policy, the profile of the user is the cause.
        let user = Mac::new();
        user.install("Firefox");
        user.firefox_profile_off();
        assert_eq!(
            user.causes(Run::Foreground),
            vec![Cause::MacBrowserOff {
                browser: "Firefox".to_owned()
            }]
        );
    }

    #[test]
    fn a_browser_that_is_off_comes_before_a_browser_that_cannot_be_read() {
        let mac = Mac::new();
        mac.install("Google Chrome");
        mac.install("Firefox");
        let preferences = mac
            .home()
            .join("Library/Application Support/Google/Chrome/Default/Preferences");
        fs::create_dir_all(preferences.parent().unwrap()).unwrap();
        fs::write(preferences, "not json").unwrap();
        mac.firefox_profile_off();
        assert_eq!(mac.at(Run::Foreground), "off");
        assert_eq!(
            mac.causes(Run::Foreground),
            vec![
                Cause::MacBrowserOff {
                    browser: "Firefox".to_owned()
                },
                Cause::BrowserUnreadable {
                    browser: "Google Chrome".to_owned()
                },
            ]
        );
    }

    #[test]
    fn what_a_firefox_policy_decides_alone_matches_the_full_reading() {
        let both_keys = |entry: &Value| {
            let mut preferences = Map::new();
            for key in FIREFOX_KEYS {
                preferences.insert((*key).into(), entry.clone());
            }
            json!({"policies": {"Preferences": preferences}})
        };
        let profile = |enabled: bool| -> Map<String, Value> {
            FIREFOX_KEYS
                .iter()
                .map(|key| ((*key).into(), Value::Bool(enabled)))
                .collect()
        };
        for entry in [
            json!({"Value": true, "Status": "locked"}),
            json!({"Value": false, "Status": "locked"}),
            json!({"Value": 0, "Status": "locked"}),
            json!({"Value": true, "Status": "other"}),
            json!({"Status": "locked"}),
            json!(false),
            json!(1),
            json!({"Value": true}),
            json!({"Value": true, "Status": "user"}),
        ] {
            let policy = both_keys(&entry);
            match firefox_decided_by_policy(&policy) {
                // The policy decides alone: the profile changes nothing.
                Some(state) => {
                    assert_eq!(firefox_state(&Map::new(), &policy), state, "{entry}");
                    assert_eq!(firefox_state(&profile(false), &policy), state, "{entry}");
                    assert_eq!(firefox_state(&profile(true), &policy), state, "{entry}");
                }
                // The policy leaves the key to the profile: a profile that says off turns it off.
                None => assert_eq!(
                    firefox_state(&profile(false), &policy),
                    Protection::Off,
                    "{entry}"
                ),
            }
        }
        assert_eq!(firefox_decided_by_policy(&json!({})), None);
    }
}

#[cfg(test)]
mod linux_cause_tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn no_browser_and_a_sandboxed_browser_are_named() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let config = home.path().join(".config");
        let none = linux_at_reading(home.path(), &config, root.path());
        assert_eq!(none.value, "unknown");
        assert_eq!(none.causes, vec![Cause::NoBrowser]);
        fs::create_dir_all(home.path().join(".var/app/org.mozilla.firefox")).unwrap();
        let flatpak = linux_at_reading(home.path(), &config, root.path());
        assert_eq!(flatpak.value, "unknown");
        assert_eq!(
            flatpak.causes,
            vec![Cause::SandboxedBrowser {
                browser: "Flatpak".into()
            }]
        );
    }

    #[test]
    fn a_chrome_profile_with_safe_browsing_off_names_the_profile() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let config = home.path().join(".config");
        write(&root.path().join("opt/google/chrome/chrome"), "");
        write(
            &config.join("google-chrome/Default/Preferences"),
            r#"{"safebrowsing":{"enabled":false}}"#,
        );
        let reading = linux_at_reading(home.path(), &config, root.path());
        assert_eq!(reading.value, "off");
        assert_eq!(
            reading.causes,
            vec![Cause::BrowserOff {
                browser: "Google Chrome".into(),
                profile: Some("Default".into()),
                policy: false,
            }]
        );
    }

    #[test]
    fn a_policy_that_turns_safe_browsing_off_says_so() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let config = home.path().join(".config");
        write(&root.path().join("opt/google/chrome/chrome"), "");
        write(&config.join("google-chrome/Default/Preferences"), "{}");
        write(
            &root
                .path()
                .join("etc/opt/chrome/policies/managed/policy.json"),
            r#"{"SafeBrowsingEnabled": false}"#,
        );
        let reading = linux_at_reading(home.path(), &config, root.path());
        assert_eq!(reading.value, "off");
        assert_eq!(
            reading.causes,
            vec![Cause::BrowserOff {
                browser: "Google Chrome".into(),
                profile: None,
                policy: true,
            }]
        );
    }

    #[test]
    fn an_unreadable_chrome_profile_is_named_as_unreadable() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let config = home.path().join(".config");
        write(&root.path().join("opt/google/chrome/chrome"), "");
        write(
            &config.join("google-chrome/Default/Preferences"),
            "{ not json",
        );
        let reading = linux_at_reading(home.path(), &config, root.path());
        assert_eq!(reading.value, "unknown");
        assert_eq!(
            reading.causes,
            vec![Cause::BrowserUnreadable {
                browser: "Google Chrome".into()
            }]
        );
    }

    #[test]
    fn a_firefox_profile_with_safe_browsing_off_names_the_profile() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let config = home.path().join(".config");
        write(&root.path().join("usr/lib/firefox/firefox"), "");
        let profiles = home.path().join(".mozilla/firefox");
        write(
            &profiles.join("profiles.ini"),
            "[Profile0]\nIsRelative=1\nPath=abc.default\n",
        );
        write(
            &profiles.join("abc.default/prefs.js"),
            "user_pref(\"browser.safebrowsing.malware.enabled\", false);\n",
        );
        let reading = linux_at_reading(home.path(), &config, root.path());
        assert_eq!(reading.value, "off");
        assert_eq!(
            reading.causes,
            vec![Cause::BrowserOff {
                browser: "Firefox".into(),
                profile: Some("abc.default".into()),
                policy: false,
            }]
        );
    }
}
