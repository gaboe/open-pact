//! The `smartscreen` and `browsers` reads of windows.ps1: which browsers a user has, the policies
//! that govern them, and the preferences of their profiles. The reads go through `Probe`, so the
//! rules run in a test on any machine; `browsers.rs` of the checks reads the JSON that comes out.

use serde_json::{Map, Value, json};

use super::screensaver;

/// A read that failed. The text names the reason, as the `throw` of the script did.
#[derive(Debug, PartialEq)]
pub(crate) struct Failure(pub(crate) &'static str);

/// The registry hive of a user.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Hive {
    Machine,
    CurrentUser,
    /// `HKEY_USERS\<SID>`.
    User(String),
}

/// What the rules read from the machine.
pub(crate) trait Probe {
    /// `PolicyValue`: a value of a key of the hive; `""` for a missing key or value, `!` for a key
    /// that cannot be read.
    fn policy_value(&self, hive: &Hive, key: &str, name: &str) -> String;
    /// Whether the key exists (`Test-Path`); an error when that cannot be told.
    fn key_exists(&self, hive: &Hive, key: &str) -> Result<bool, Failure>;
    /// A value of a key as the text that `-join "\n"` makes of it; `None` for a missing value.
    fn joined_value(&self, hive: &Hive, key: &str, name: &str) -> Result<Option<String>, Failure>;
    /// Whether the path exists (`Test-Path`). A path that cannot be looked at does not exist.
    fn exists(&self, path: &str) -> bool;
    /// Whether the path is a folder.
    fn is_directory(&self, path: &str) -> bool;
    /// Whether the item has the reparse point attribute (`Get-Item -Force`).
    fn is_reparse_point(&self, path: &str) -> Result<bool, Failure>;
    /// The folders in a folder, hidden ones too (`Get-ChildItem -Directory -Force`).
    fn directories(&self, path: &str) -> Result<Vec<Directory>, Failure>;
    /// The text of a user file (`ReadUserText`).
    fn read_text(&self, path: &str) -> Result<String, Failure>;
    /// An environment variable.
    fn env(&self, name: &str) -> Option<String>;
}

/// A folder in a listing.
pub(crate) struct Directory {
    pub(crate) name: String,
    pub(crate) reparse_point: bool,
}

/// A user whose browsers are read.
pub(crate) struct User {
    pub(crate) home: String,
    pub(crate) hive: Hive,
}

struct Browser {
    kind: &'static str,
    exe: &'static str,
    data: &'static str,
    policy: &'static str,
}

const BROWSERS: [Browser; 4] = [
    Browser {
        kind: "chrome",
        exe: r"Google\Chrome\Application\chrome.exe",
        data: r"Google\Chrome\User Data",
        policy: r"Google\Chrome",
    },
    Browser {
        kind: "edge",
        exe: r"Microsoft\Edge\Application\msedge.exe",
        data: r"Microsoft\Edge\User Data",
        policy: r"Microsoft\Edge",
    },
    Browser {
        kind: "brave",
        exe: r"BraveSoftware\Brave-Browser\Application\brave.exe",
        data: r"BraveSoftware\Brave-Browser\User Data",
        policy: r"BraveSoftware\Brave",
    },
    Browser {
        kind: "firefox",
        exe: r"Mozilla Firefox\firefox.exe",
        data: "",
        policy: r"Mozilla\Firefox",
    },
];

const FIREFOX_NAMES: [&str; 2] = [
    "browser.safebrowsing.malware.enabled",
    "browser.safebrowsing.phishing.enabled",
];

/// `smartscreen`: `EnableSmartScreen policy|SmartScreenEnabled setting`.
pub(crate) fn smartscreen(probe: &dyn Probe) -> String {
    let policy = probe.policy_value(
        &Hive::Machine,
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableSmartScreen",
    );
    let local = probe.policy_value(
        &Hive::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    );
    format!("{policy}|{local}")
}

/// `browsers`: the entries of every browser of every user, as the JSON array that
/// `checks/browsers.rs` reads. `Err` makes the value `unknown`.
pub(crate) fn browsers(probe: &dyn Probe, users: &[User]) -> Result<Value, Failure> {
    let mut items = Vec::new();
    for user in users {
        let local = join(&user.home, r"AppData\Local")?;
        for browser in &BROWSERS {
            let apps = installed(probe, browser, &local);
            if apps.is_empty() {
                continue;
            }
            if browser.kind == "firefox" {
                for app in &apps {
                    items.extend(firefox(probe, &user.home, app, &user.hive));
                }
            } else {
                items.extend(chromium(probe, browser, &local, &user.hive));
            }
        }
    }
    Ok(Value::Array(items))
}

/// The installed copies of a browser: in Program Files, Program Files (x86) and the user's local
/// folder.
fn installed(probe: &dyn Probe, browser: &Browser, local: &str) -> Vec<String> {
    [
        probe.env("ProgramFiles"),
        probe.env("ProgramFiles(x86)"),
        Some(local.to_owned()),
    ]
    .into_iter()
    .flatten()
    .filter(|root| !root.is_empty())
    .filter_map(|root| join(&root, browser.exe).ok())
    .filter(|candidate| probe.exists(candidate))
    .collect()
}

/// `Join-Path`.
fn join(base: &str, child: &str) -> Result<String, Failure> {
    if base.is_empty() {
        return Err(Failure("empty path"));
    }
    Ok(format!(
        "{}\\{}",
        base.trim_end_matches('\\'),
        child.trim_start_matches('\\')
    ))
}

/// `Split-Path`: the part before the last separator.
fn parent(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(parent, _)| parent)
}

/// The name of the last folder of a path: the folder of a profile, which a card names.
fn folder_name(path: &str) -> &str {
    path.rsplit_once('\\').map_or(path, |(_, name)| name)
}

/// A property of a JSON object by name; PowerShell finds a property without regard to case.
fn property<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    object.get(name).or_else(|| {
        object
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    })
}

/// `ConvertFrom-Json` of a text that must be an object.
fn parse_object(text: &str) -> Result<Map<String, Value>, Failure> {
    match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) {
        Ok(Value::Object(object)) => Ok(object),
        _ => Err(Failure("Invalid JSON object")),
    }
}

/// `ReadJson`: the object in a file, an empty one for a missing file.
fn read_json(probe: &dyn Probe, path: &str) -> Result<Map<String, Value>, Failure> {
    if !probe.exists(path) {
        return Ok(Map::new());
    }
    parse_object(&probe.read_text(path)?)
}

/// A property that, when it is there, must hold an object.
fn object_property<'a>(
    object: &'a Map<String, Value>,
    name: &str,
    refusal: &'static str,
) -> Result<Option<&'a Map<String, Value>>, Failure> {
    match property(object, name) {
        None => Ok(None),
        Some(Value::Object(inner)) => Ok(Some(inner)),
        Some(_) => Err(Failure(refusal)),
    }
}

/// `BrowserPolicy`: the Chromium policies, the machine's before the user's. The protection
/// level, which decides alone, is read first.
fn policy(
    probe: &dyn Probe,
    key: &str,
    user: &Hive,
    names: &[&str],
) -> Result<Map<String, Value>, Failure> {
    let mut result = Map::new();
    let mut ordered: Vec<&str> = names.to_vec();
    ordered.sort_by_key(|name| u8::from(*name != "SafeBrowsingProtectionLevel"));
    for name in ordered {
        let mut value = probe.policy_value(&Hive::Machine, key, name);
        if value == "!" {
            return Err(Failure("Unreadable policy"));
        }
        if value.is_empty() {
            value = probe.policy_value(user, key, name);
        }
        if value == "!" {
            return Err(Failure("Unreadable policy"));
        }
        if value.is_empty() {
            continue;
        }
        if name == "SafeBrowsingProtectionLevel" {
            let level = match value.as_str() {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return Err(Failure("Invalid protection level")),
            };
            result.insert(name.to_owned(), json!(level));
            return Ok(result);
        }
        match value.as_str() {
            "0" => result.insert(name.to_owned(), json!(false)),
            "1" => result.insert(name.to_owned(), json!(true)),
            _ => return Err(Failure("Invalid policy flag")),
        };
    }
    Ok(result)
}

/// `BrowserDirs`: the profile folders of a data folder. A link in place of a profile, or of the data
/// folder, is refused.
fn profile_dirs(probe: &dyn Probe, root: &str, firefox: bool) -> Result<Vec<String>, Failure> {
    if !probe.exists(root) {
        return Ok(Vec::new());
    }
    if probe.is_reparse_point(root)? {
        return Err(Failure("External profile root"));
    }
    let mut found = Vec::new();
    for dir in probe.directories(root)? {
        let lower = dir.name.to_ascii_lowercase();
        let is_profile = firefox
            || lower == "default"
            || lower.starts_with("profile ")
            || lower == "guest profile";
        let path = join(root, &dir.name)?;
        let has_preferences = probe.exists(&join(&path, "Preferences")?);
        if is_profile || has_preferences {
            if dir.reparse_point {
                return Err(Failure("External profile"));
            }
            found.push(path);
        }
    }
    Ok(found)
}

/// `ChromiumPrefs`: the Safe Browsing or SmartScreen preference of one profile.
fn chromium_prefs(probe: &dyn Probe, path: &str, edge: bool) -> Result<Value, Failure> {
    let prefs = read_json(probe, path)?;
    if edge {
        let Some(edge) = object_property(&prefs, "edge", "Invalid Edge preferences")? else {
            return Ok(json!({}));
        };
        let Some(screen) = object_property(edge, "smartscreen", "Invalid SmartScreen preferences")?
        else {
            return Ok(json!({}));
        };
        return Ok(match property(screen, "enabled") {
            Some(enabled) => json!({"edge": {"smartscreen": {"enabled": enabled}}}),
            None => json!({}),
        });
    }
    let Some(safe) = object_property(&prefs, "safebrowsing", "Invalid Safe Browsing preferences")?
    else {
        return Ok(json!({}));
    };
    Ok(match property(safe, "enabled") {
        Some(enabled) => json!({"safebrowsing": {"enabled": enabled}}),
        None => json!({}),
    })
}

/// `ChromiumBrowser`. A read that fails ends the entries of this browser with an `unreadable` one, and
/// keeps the policy that it read before.
fn chromium(probe: &dyn Probe, browser: &Browser, local: &str, user: &Hive) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut known = Map::new();
    if chromium_entries(probe, browser, local, user, &mut known, &mut entries).is_err() {
        entries.push(json!({"kind": browser.kind, "policy": known, "unreadable": true}));
    }
    entries
}

fn chromium_entries(
    probe: &dyn Probe,
    browser: &Browser,
    local: &str,
    user: &Hive,
    known: &mut Map<String, Value>,
    entries: &mut Vec<Value>,
) -> Result<(), Failure> {
    let suffix = format!(r"SOFTWARE\Policies\{}", browser.policy);
    let edge = browser.kind == "edge";
    let names: &[&str] = if edge {
        &["SmartScreenEnabled"]
    } else {
        &["SafeBrowsingProtectionLevel", "SafeBrowsingEnabled"]
    };
    let policies = policy(probe, &suffix, user, names)?;
    *known = policies.clone();
    if let Hive::User(_) = user
        && !probe.key_exists(user, "")?
    {
        return Err(Failure("Unloaded user policy hive"));
    }
    let recommended = policy(probe, &format!(r"{suffix}\Recommended"), user, names)
        .map_or(Value::Null, Value::Object);
    let mut data_root = join(local, browser.data)?;
    let mut over = probe.policy_value(&Hive::Machine, &suffix, "UserDataDir");
    if over.is_empty() {
        over = probe.policy_value(user, &suffix, "UserDataDir");
    }
    if over == "!" {
        return Err(Failure("Unreadable user-data policy"));
    }
    if !over.is_empty() {
        let profile = parent(parent(local));
        let roaming = join(parent(local), "Roaming").unwrap_or_default();
        let windir = probe.env("windir").unwrap_or_default();
        for (variable, value) in [
            ("${local_app_data}", local),
            ("${roaming_app_data}", roaming.as_str()),
            ("${profile}", profile),
            ("${windows}", windir.as_str()),
        ] {
            if !value.is_empty() {
                over = over.replace(variable, value);
            }
        }
        if !screensaver::is_rooted(&over).map_err(Failure)?
            || over.contains("${")
            || over.contains('%')
        {
            return Err(Failure("Unsupported user-data policy variable"));
        }
        if !probe.is_directory(&over) {
            return Err(Failure("Missing user-data policy directory"));
        }
        data_root = over;
    }
    let dirs = profile_dirs(probe, &data_root, false)?;
    if dirs.is_empty() {
        entries.push(json!({"kind": browser.kind, "policy": policies, "recommended": recommended, "prefs": {}}));
        return Ok(());
    }
    for dir in dirs {
        let prefs = chromium_prefs(probe, &join(&dir, "Preferences")?, edge)?;
        entries.push(json!({"kind": browser.kind, "profile": folder_name(&dir), "policy": policies, "recommended": recommended, "prefs": prefs}));
    }
    Ok(())
}

/// `FirefoxRegistry`: the two Safe Browsing preferences that the Firefox policy of a registry hive
/// sets, from its `Preferences` value or from the `Preferences` key of old-style policies.
fn firefox_registry(probe: &dyn Probe, hive: &Hive) -> Result<Map<String, Value>, Failure> {
    let key = r"SOFTWARE\Policies\Mozilla\Firefox";
    let mut result = Map::new();
    if !probe.key_exists(hive, key)? {
        return Ok(result);
    }
    if let Some(raw) = probe.joined_value(hive, key, "Preferences")? {
        let parsed = parse_object(&raw).map_err(|_| Failure("Invalid Firefox policy"))?;
        for name in FIREFOX_NAMES {
            if let Some(value) = property(&parsed, name) {
                result.insert(name.to_owned(), value.clone());
            }
        }
    }
    let old_key = format!(r"{key}\Preferences");
    for name in FIREFOX_NAMES {
        let old = probe.policy_value(hive, &old_key, name);
        if old == "!" {
            return Err(Failure("Unreadable Firefox policy"));
        }
        if old.is_empty() {
            continue;
        }
        if result.contains_key(name) {
            return Err(Failure("Conflicting Firefox policy formats"));
        }
        match old.as_str() {
            "0" => result.insert(name.to_owned(), json!(0)),
            "1" => result.insert(name.to_owned(), json!(1)),
            _ => return Err(Failure("Invalid Firefox policy")),
        };
    }
    Ok(result)
}

/// The lines of a text, split at `\n` or `\r\n`.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// `FirefoxBrowser`. One entry per profile; a read that fails adds an `unreadable` entry and keeps the
/// policy that was read before.
fn firefox(probe: &dyn Probe, home: &str, app: &str, user: &Hive) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut policy = json!({});
    if firefox_entries(probe, home, app, user, &mut policy, &mut entries).is_err() {
        entries.push(json!({"kind": "firefox", "policy": policy, "unreadable": true}));
    }
    entries
}

fn firefox_entries(
    probe: &dyn Probe,
    home: &str,
    app: &str,
    user: &Hive,
    policy: &mut Value,
    entries: &mut Vec<Value>,
) -> Result<(), Failure> {
    let mut machine = firefox_registry(probe, &Hive::Machine)?;
    *policy = json!({"policies": {"Preferences": machine}});
    if let Hive::User(_) = user
        && !probe.key_exists(user, "")?
    {
        return Err(Failure("Unloaded user policy hive"));
    }
    for (name, value) in firefox_registry(probe, user)? {
        machine.entry(name).or_insert(value);
    }
    *policy = json!({"policies": {"Preferences": machine}});
    if machine.is_empty() {
        let distribution = join(parent(app), r"distribution\policies.json")?;
        *policy = Value::Object(read_json(probe, &distribution)?);
    }
    let root = join(home, r"AppData\Roaming\Mozilla\Firefox")?;
    let ini = join(&root, "profiles.ini")?;
    if probe.exists(&ini) {
        for line in lines(&probe.read_text(&ini)?) {
            let line = line.trim();
            if line
                .get(..5)
                .is_some_and(|head| head.eq_ignore_ascii_case("Path="))
            {
                let relative = line[5..].replace('\\', "/");
                if !relative.starts_with("Profiles/")
                    || relative.split('/').any(|part| part == "..")
                {
                    return Err(Failure("External Firefox profile"));
                }
            }
            if line.eq_ignore_ascii_case("IsRelative=0") {
                return Err(Failure("Absolute Firefox profile"));
            }
        }
    }
    let dirs = profile_dirs(probe, &join(&root, "Profiles")?, true)?;
    if dirs.is_empty() {
        entries.push(json!({"kind": "firefox", "policy": policy, "prefs": ""}));
        return Ok(());
    }
    for dir in dirs {
        let mut matching: Vec<String> = Vec::new();
        for file in ["prefs.js", "user.js"] {
            let path = join(&dir, file)?;
            if probe.exists(&path) {
                matching.extend(
                    lines(&probe.read_text(&path)?)
                        .filter(|line| {
                            let lower = line.to_ascii_lowercase();
                            FIREFOX_NAMES.iter().any(|name| lower.contains(name))
                        })
                        .map(str::to_owned),
                );
            }
        }
        entries.push(json!({"kind": "firefox", "profile": folder_name(&dir), "policy": policy, "prefs": matching.join("\n")}));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;

    /// A machine in memory. Paths and registry names ignore case, as Windows does.
    #[derive(Default)]
    struct Fake {
        /// `hive|key|name` to value; a key without values is `hive|key|`.
        registry: HashMap<String, String>,
        /// Keys whose read fails.
        broken_keys: HashSet<String>,
        files: HashMap<String, String>,
        /// Lower case path to the path as written.
        folders: HashMap<String, String>,
        reparse: HashSet<String>,
        variables: HashMap<String, String>,
        /// Users whose hive is not loaded.
        unloaded: HashSet<String>,
    }

    fn lower(text: &str) -> String {
        text.to_ascii_lowercase()
    }

    fn name(hive: &Hive) -> String {
        match hive {
            Hive::Machine => "machine".to_owned(),
            Hive::CurrentUser => "user".to_owned(),
            Hive::User(sid) => format!("sid:{sid}"),
        }
    }

    impl Fake {
        fn value(&mut self, hive: &Hive, key: &str, value_name: &str, value: &str) {
            self.registry.insert(
                lower(&format!("{}|{key}|{value_name}", name(hive))),
                value.to_owned(),
            );
            // The key and every key above it exist.
            let mut ancestor = key;
            while !ancestor.is_empty() {
                self.registry
                    .insert(lower(&format!("{}|{ancestor}|", name(hive))), String::new());
                ancestor = parent(ancestor);
            }
        }

        fn file(&mut self, path: &str, text: &str) {
            self.files.insert(lower(path), text.to_owned());
            self.folder(parent(path));
        }

        fn folder(&mut self, path: &str) {
            let mut folder = path;
            while !folder.is_empty() {
                self.folders.insert(lower(folder), folder.to_owned());
                folder = parent(folder);
            }
        }
    }

    impl Probe for Fake {
        fn policy_value(&self, hive: &Hive, key: &str, value_name: &str) -> String {
            let id = lower(&format!("{}|{key}|", name(hive)));
            if self.broken_keys.contains(&id) {
                return "!".to_owned();
            }
            self.registry
                .get(&format!("{id}{}", lower(value_name)))
                .cloned()
                .unwrap_or_default()
        }

        fn key_exists(&self, hive: &Hive, key: &str) -> Result<bool, Failure> {
            let id = lower(&format!("{}|{key}|", name(hive)));
            if self.broken_keys.contains(&id) {
                return Err(Failure("unreadable key"));
            }
            if let Hive::User(sid) = hive
                && key.is_empty()
            {
                return Ok(!self.unloaded.contains(sid));
            }
            Ok(self.registry.contains_key(&id))
        }

        fn joined_value(
            &self,
            hive: &Hive,
            key: &str,
            value_name: &str,
        ) -> Result<Option<String>, Failure> {
            Ok(self
                .registry
                .get(&lower(&format!("{}|{key}|{value_name}", name(hive))))
                .cloned())
        }

        fn exists(&self, path: &str) -> bool {
            let path = lower(path);
            self.files.contains_key(&path) || self.folders.contains_key(&path)
        }

        fn is_directory(&self, path: &str) -> bool {
            self.folders.contains_key(&lower(path))
        }

        fn is_reparse_point(&self, path: &str) -> Result<bool, Failure> {
            Ok(self.reparse.contains(&lower(path)))
        }

        fn directories(&self, path: &str) -> Result<Vec<Directory>, Failure> {
            let mut found: Vec<Directory> = self
                .folders
                .iter()
                .filter(|(_, folder)| lower(parent(folder)) == lower(path))
                .map(|(key, folder)| Directory {
                    name: folder.rsplit('\\').next().unwrap_or_default().to_owned(),
                    reparse_point: self.reparse.contains(key),
                })
                .collect();
            found.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(found)
        }

        fn read_text(&self, path: &str) -> Result<String, Failure> {
            self.files
                .get(&lower(path))
                .cloned()
                .ok_or(Failure("missing file"))
        }

        fn env(&self, variable: &str) -> Option<String> {
            self.variables.get(variable).cloned()
        }
    }

    const HOME: &str = r"C:\Users\fictional";
    const CHROME_POLICY: &str = r"SOFTWARE\Policies\Google\Chrome";
    const FIREFOX_POLICY: &str = r"SOFTWARE\Policies\Mozilla\Firefox";

    fn user() -> Vec<User> {
        vec![User {
            home: HOME.to_owned(),
            hive: Hive::CurrentUser,
        }]
    }

    fn machine_with_chrome() -> Fake {
        let mut fake = Fake::default();
        fake.variables
            .insert("ProgramFiles".to_owned(), r"C:\Program Files".to_owned());
        fake.file(r"C:\Program Files\Google\Chrome\Application\chrome.exe", "");
        fake
    }

    fn prefs_path(profile: &str) -> String {
        format!(r"{HOME}\AppData\Local\Google\Chrome\User Data\{profile}\Preferences")
    }

    #[test]
    fn the_unselected_prefs_are_left_out() {
        let mut fake = machine_with_chrome();
        let path = prefs_path("Default");
        fake.file(
            &path,
            r#"{"safebrowsing":{"enabled":false},"fictional_unrelated":"excluded"}"#,
        );
        assert_eq!(
            chromium_prefs(&fake, &path, false),
            Ok(json!({"safebrowsing": {"enabled": false}}))
        );
        fake.file(&path, "{truncated");
        assert!(chromium_prefs(&fake, &path, false).is_err());
        fake.file(&path, "[]");
        assert!(chromium_prefs(&fake, &path, false).is_err());
        fake.file(&path, r#"{"safebrowsing":[]}"#);
        assert!(chromium_prefs(&fake, &path, false).is_err());
        fake.file(&path, r#"{"safebrowsing":{}}"#);
        assert_eq!(chromium_prefs(&fake, &path, false), Ok(json!({})));
        fake.file(&path, r#"{"edge":{"smartscreen":{"enabled":true}}}"#);
        assert_eq!(
            chromium_prefs(&fake, &path, true),
            Ok(json!({"edge": {"smartscreen": {"enabled": true}}}))
        );
        fake.file(&path, r#"{"edge":{"smartscreen":3}}"#);
        assert!(chromium_prefs(&fake, &path, true).is_err());
        assert_eq!(chromium_prefs(&fake, "C:\\none", false), Ok(json!({})));
    }

    #[test]
    fn the_default_profile_and_hidden_profiles_are_found() {
        // windows_browser_tests.ps1 and case 4 of windows_fix_tests.ps1.
        let mut fake = Fake::default();
        let data = r"C:\Data\UserData";
        fake.file(&format!(r"{data}\Default\Preferences"), "{}");
        assert_eq!(
            profile_dirs(&fake, data, false),
            Ok(vec![format!(r"{data}\Default")])
        );
        for firefox in [false, true] {
            let mut hidden = Fake::default();
            hidden.file(&format!(r"{data}\.fictional-hidden\Preferences"), "{}");
            assert_eq!(
                profile_dirs(&hidden, data, firefox).map(|dirs| dirs.len()),
                Ok(1),
                "firefox {firefox}"
            );
        }
        let mut other = Fake::default();
        other.folder(&format!(r"{data}\Crashpad"));
        other.folder(&format!(r"{data}\Profile 2"));
        other.folder(&format!(r"{data}\Guest Profile"));
        assert_eq!(
            profile_dirs(&other, data, false).map(|dirs| dirs.len()),
            Ok(2)
        );
        assert_eq!(
            profile_dirs(&other, data, true).map(|dirs| dirs.len()),
            Ok(3)
        );
        assert_eq!(profile_dirs(&other, r"C:\missing", false), Ok(Vec::new()));
    }

    #[test]
    fn a_link_as_a_profile_or_a_data_folder_is_refused() {
        let mut fake = Fake::default();
        let data = r"C:\Data\UserData";
        fake.file(&format!(r"{data}\Default\Preferences"), "{}");
        fake.reparse.insert(lower(&format!(r"{data}\Default")));
        assert_eq!(
            profile_dirs(&fake, data, false),
            Err(Failure("External profile"))
        );
        fake.reparse.insert(lower(data));
        assert_eq!(
            profile_dirs(&fake, data, false),
            Err(Failure("External profile root"))
        );
    }

    #[test]
    fn machine_policy_precedes_user_policy() {
        let mut fake = Fake::default();
        fake.value(&Hive::Machine, "p", "SafeBrowsingProtectionLevel", "0");
        fake.value(&Hive::CurrentUser, "p", "SafeBrowsingProtectionLevel", "2");
        fake.value(&Hive::CurrentUser, "p", "SafeBrowsingEnabled", "1");
        let both = ["SafeBrowsingProtectionLevel", "SafeBrowsingEnabled"];
        let hive = Hive::CurrentUser;
        assert_eq!(
            policy(&fake, "p", &hive, &both),
            Ok(serde_json::from_value(json!({"SafeBrowsingProtectionLevel": 0})).expect("map"))
        );
        assert_eq!(
            policy(&fake, "p", &hive, &["SafeBrowsingEnabled"]),
            Ok(serde_json::from_value(json!({"SafeBrowsingEnabled": true})).expect("map"))
        );
    }

    #[test]
    fn an_unreadable_lower_priority_value_matters_only_when_nothing_above_it_is_known() {
        let mut fake = Fake::default();
        fake.value(&Hive::Machine, "p", "SafeBrowsingProtectionLevel", "0");
        fake.broken_keys.insert(lower("user|p|"));
        let hive = Hive::CurrentUser;
        // Cases 10 of windows_fix_tests.ps1 and of windows_browser_tests.ps1.
        let both = ["SafeBrowsingEnabled", "SafeBrowsingProtectionLevel"];
        assert!(policy(&fake, "p", &hive, &both).is_ok());
        assert!(policy(&fake, "p", &hive, &["SafeBrowsingProtectionLevel"]).is_ok());
        let mut open = Fake::default();
        open.broken_keys.insert(lower("user|p|"));
        assert_eq!(
            policy(&open, "p", &hive, &["SafeBrowsingProtectionLevel"]),
            Err(Failure("Unreadable policy"))
        );
        let mut bad = Fake::default();
        bad.value(&Hive::Machine, "p", "SafeBrowsingProtectionLevel", "3");
        assert!(policy(&bad, "p", &hive, &["SafeBrowsingProtectionLevel"]).is_err());
        let mut flag = Fake::default();
        flag.value(&Hive::Machine, "p", "SafeBrowsingEnabled", "2");
        assert!(policy(&flag, "p", &hive, &["SafeBrowsingEnabled"]).is_err());
    }

    #[test]
    fn chromium_honors_the_policy_user_data_directory() {
        // Case 5 of windows_fix_tests.ps1.
        let mut fake = machine_with_chrome();
        fake.value(
            &Hive::Machine,
            CHROME_POLICY,
            "UserDataDir",
            r"C:\ExternalData",
        );
        fake.file(
            r"C:\ExternalData\Default\Preferences",
            r#"{"safebrowsing":{"enabled":false}}"#,
        );
        let found = browsers(&fake, &user()).expect("read");
        assert_eq!(found[0]["prefs"]["safebrowsing"]["enabled"], json!(false));
        assert_eq!(found[0]["kind"], json!("chrome"));
        // The entry names the folder of its profile, so that a card can say which one is off.
        assert_eq!(found[0]["profile"], json!("Default"));
        let mut gone = machine_with_chrome();
        gone.value(
            &Hive::Machine,
            CHROME_POLICY,
            "UserDataDir",
            r"C:\ExternalData",
        );
        let found = browsers(&gone, &user()).expect("read");
        assert_eq!(found[0]["unreadable"], json!(true));
    }

    #[test]
    fn user_data_variables_are_expanded_and_others_refused() {
        let mut fake = machine_with_chrome();
        fake.value(
            &Hive::Machine,
            CHROME_POLICY,
            "UserDataDir",
            "${profile}\\Other",
        );
        fake.file(&format!(r"{HOME}\Other\Default\Preferences"), "{}");
        let found = browsers(&fake, &user()).expect("read");
        assert_eq!(found[0]["prefs"], json!({}));
        assert!(found[0].get("unreadable").is_none());
        for refused in ["relative\\dir", "%APPDATA%\\x", "C:\\${unknown}"] {
            let mut bad = machine_with_chrome();
            bad.value(&Hive::Machine, CHROME_POLICY, "UserDataDir", refused);
            let found = browsers(&bad, &user()).expect("read");
            assert_eq!(found[0]["unreadable"], json!(true), "{refused}");
        }
    }

    #[test]
    fn a_mandatory_policy_survives_a_malformed_profile() {
        // Case 10 of windows_fix_tests.ps1.
        let mut fake = machine_with_chrome();
        fake.value(
            &Hive::Machine,
            CHROME_POLICY,
            "SafeBrowsingProtectionLevel",
            "0",
        );
        fake.file(&prefs_path("Default"), "{broken");
        let found = browsers(&fake, &user()).expect("read");
        let entries = found.as_array().expect("array");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["unreadable"], json!(true));
        assert_eq!(
            entries[0]["policy"]["SafeBrowsingProtectionLevel"],
            json!(0)
        );
    }

    #[test]
    fn a_profile_read_before_the_failure_stays_in_the_list() {
        let mut fake = machine_with_chrome();
        fake.file(
            &prefs_path("Default"),
            r#"{"safebrowsing":{"enabled":true}}"#,
        );
        fake.file(&prefs_path("Profile 1"), "{broken");
        let found = browsers(&fake, &user()).expect("read");
        let entries = found.as_array().expect("array");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["prefs"]["safebrowsing"]["enabled"], json!(true));
        assert_eq!(entries[0]["profile"], json!("Default"));
        assert_eq!(entries[1]["unreadable"], json!(true));
    }

    #[test]
    fn a_browser_without_profiles_gets_empty_prefs_and_the_recommended_policy() {
        let mut fake = machine_with_chrome();
        fake.value(
            &Hive::Machine,
            &format!(r"{CHROME_POLICY}\Recommended"),
            "SafeBrowsingEnabled",
            "0",
        );
        let found = browsers(&fake, &user()).expect("read");
        assert_eq!(
            found,
            json!([{"kind": "chrome", "policy": {}, "recommended": {"SafeBrowsingEnabled": false}, "prefs": {}}])
        );
        // No browser installed: no entry.
        assert_eq!(browsers(&Fake::default(), &user()), Ok(json!([])));
    }

    #[test]
    fn an_unloaded_user_hive_makes_the_browser_unreadable() {
        let mut fake = machine_with_chrome();
        fake.unloaded.insert("S-1-5-21-1".to_owned());
        let users = vec![User {
            home: HOME.to_owned(),
            hive: Hive::User("S-1-5-21-1".to_owned()),
        }];
        let found = browsers(&fake, &users).expect("read");
        assert_eq!(found[0]["unreadable"], json!(true));
    }

    fn firefox_machine() -> Fake {
        let mut fake = Fake::default();
        fake.variables
            .insert("ProgramFiles".to_owned(), r"C:\Firefox".to_owned());
        fake.file(r"C:\Firefox\Mozilla Firefox\firefox.exe", "");
        fake
    }

    fn firefox_root() -> String {
        format!(r"{HOME}\AppData\Roaming\Mozilla\Firefox")
    }

    #[test]
    fn firefox_collects_prefs_and_user_js_in_order_and_the_machine_policy_wins() {
        let mut fake = firefox_machine();
        let key = format!(r"{FIREFOX_POLICY}\Preferences");
        fake.value(
            &Hive::Machine,
            &key,
            "browser.safebrowsing.phishing.enabled",
            "0",
        );
        fake.value(
            &Hive::CurrentUser,
            &key,
            "browser.safebrowsing.phishing.enabled",
            "1",
        );
        let root = firefox_root();
        fake.file(
            &format!(r"{root}\profiles.ini"),
            "[Profile0]\r\nPath=Profiles/fictional.default\r\nIsRelative=1",
        );
        let profile = format!(r"{root}\Profiles\fictional.default");
        fake.file(
            &format!(r"{profile}\prefs.js"),
            "// x\nuser_pref(\"browser.safebrowsing.phishing.enabled\", false);\n",
        );
        fake.file(
            &format!(r"{profile}\user.js"),
            "user_pref(\"browser.safebrowsing.phishing.enabled\", true);",
        );
        let found = browsers(&fake, &user()).expect("read");
        let entries = found.as_array().expect("array");
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0]["policy"]["policies"]["Preferences"]["browser.safebrowsing.phishing.enabled"],
            json!(0)
        );
        let prefs = entries[0]["prefs"].as_str().expect("text");
        assert!(
            prefs.find("false").expect("false") < prefs.find("true").expect("true"),
            "{prefs}"
        );
    }

    #[test]
    fn firefox_policy_survives_an_unreadable_user_provider_and_an_external_profile() {
        // Cases 10 of windows_fix_tests.ps1 and of windows_browser_tests.ps1.
        let mut fake = firefox_machine();
        fake.value(
            &Hive::Machine,
            &format!(r"{FIREFOX_POLICY}\Preferences"),
            "browser.safebrowsing.malware.enabled",
            "0",
        );
        let mut broken = fake_with_same_machine(&fake);
        broken
            .broken_keys
            .insert(lower(&format!("user|{FIREFOX_POLICY}|")));
        let found = browsers(&broken, &user()).expect("read");
        assert_eq!(found[0]["unreadable"], json!(true));
        assert_eq!(
            found[0]["policy"]["policies"]["Preferences"]["browser.safebrowsing.malware.enabled"],
            json!(0)
        );
        let root = firefox_root();
        fake.file(
            &format!(r"{root}\profiles.ini"),
            "[Profile0]\nPath=C:\\fictional\\external\nIsRelative=0",
        );
        let found = browsers(&fake, &user()).expect("read");
        assert_eq!(found[0]["unreadable"], json!(true));
        assert_eq!(
            found[0]["policy"]["policies"]["Preferences"]["browser.safebrowsing.malware.enabled"],
            json!(0)
        );
    }

    fn fake_with_same_machine(source: &Fake) -> Fake {
        Fake {
            registry: source.registry.clone(),
            files: source.files.clone(),
            folders: source.folders.clone(),
            variables: source.variables.clone(),
            ..Fake::default()
        }
    }

    #[test]
    fn firefox_policy_formats_are_checked() {
        let key = FIREFOX_POLICY;
        let mut fake = firefox_machine();
        fake.value(
            &Hive::Machine,
            key,
            "Preferences",
            r#"{"browser.safebrowsing.malware.enabled":{"Value":true,"Status":"locked"}}"#,
        );
        let found = browsers(&fake, &user()).expect("read");
        assert_eq!(
            found[0]["policy"]["policies"]["Preferences"]["browser.safebrowsing.malware.enabled"],
            json!({"Value": true, "Status": "locked"})
        );
        assert_eq!(found[0]["prefs"], json!(""));
        // Both formats at once are refused, as is a value that is no flag.
        fake.value(
            &Hive::Machine,
            &format!(r"{key}\Preferences"),
            "browser.safebrowsing.malware.enabled",
            "1",
        );
        assert_eq!(
            browsers(&fake, &user()).expect("read")[0]["unreadable"],
            json!(true)
        );
        let mut flag = firefox_machine();
        flag.value(
            &Hive::Machine,
            &format!(r"{key}\Preferences"),
            "browser.safebrowsing.malware.enabled",
            "2",
        );
        assert_eq!(
            browsers(&flag, &user()).expect("read")[0]["unreadable"],
            json!(true)
        );
    }

    #[test]
    fn without_registry_policy_firefox_reads_the_distribution_file() {
        let mut fake = firefox_machine();
        fake.file(
            r"C:\Firefox\Mozilla Firefox\distribution\policies.json",
            r#"{"policies":{"Preferences":{"browser.safebrowsing.malware.enabled":false}}}"#,
        );
        let found = browsers(&fake, &user()).expect("read");
        assert_eq!(
            found[0]["policy"],
            json!({"policies": {"Preferences": {"browser.safebrowsing.malware.enabled": false}}})
        );
    }

    #[test]
    fn the_profile_list_of_firefox_stays_below_profiles() {
        for ini in [
            "Path=../Elsewhere",
            "Path=Profiles/../x",
            "Path=Other/x",
            "path=C:\\x",
            "IsRelative=0",
            "isrelative=0",
        ] {
            let mut fake = firefox_machine();
            fake.file(&format!(r"{}\profiles.ini", firefox_root()), ini);
            let found = browsers(&fake, &user()).expect("read");
            assert_eq!(found[0]["unreadable"], json!(true), "{ini}");
        }
        let mut fine = firefox_machine();
        fine.file(
            &format!(r"{}\profiles.ini", firefox_root()),
            "Path=Profiles\\fictional.default\nIsRelative=1",
        );
        let found = browsers(&fine, &user()).expect("read");
        assert_eq!(found[0]["prefs"], json!(""));
        assert!(found[0].get("unreadable").is_none());
    }

    #[test]
    fn a_multibyte_character_in_the_profile_list_does_not_panic() {
        // Byte 5 of each line is inside a multibyte character, as in `Pathé` and `Namé`.
        for ini in [
            "Pathé=x",
            "Namé=x\nPath=Profiles/fictional.default",
            "ééé",
            "Path",
            "Péth=é",
        ] {
            let mut fake = firefox_machine();
            fake.file(&format!(r"{}\profiles.ini", firefox_root()), ini);
            let found = browsers(&fake, &user()).expect("read");
            assert!(found[0].get("unreadable").is_none(), "{ini}");
        }
    }

    #[test]
    fn smartscreen_joins_the_policy_and_the_setting() {
        let mut fake = Fake::default();
        assert_eq!(smartscreen(&fake), "|");
        fake.value(
            &Hive::Machine,
            r"SOFTWARE\Policies\Microsoft\Windows\System",
            "EnableSmartScreen",
            "1",
        );
        fake.value(
            &Hive::Machine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
            "SmartScreenEnabled",
            "Warn",
        );
        assert_eq!(smartscreen(&fake), "1|Warn");
    }

    #[test]
    fn paths_are_joined_and_split_as_powershell_does() {
        assert_eq!(join(r"C:\a\", r"\b\c").as_deref(), Ok(r"C:\a\b\c"));
        assert!(join("", "x").is_err());
        assert_eq!(parent(r"C:\a\b"), r"C:\a");
        assert_eq!(parent("x"), "");
        assert_eq!(
            lines("a\r\nb\nc\rd").collect::<Vec<_>>(),
            ["a", "b", "c\rd"]
        );
    }
}
