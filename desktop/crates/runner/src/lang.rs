//! The language of the desktop apps. The client app shows Czech or English. The first start follows
//! the system language, and a choice made in the app is saved and wins over the system from then on.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::file_lock;
use crate::theme::ThemeChoice;
use crate::words::{self, Words};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    En,
    Cs,
}

impl Lang {
    /// Every language of the app.
    pub const ALL: [Lang; 2] = [Lang::En, Lang::Cs];

    /// The language of the first tag whose primary subtag is `cs` or `sk` (Czech) or `en`
    /// (English). Other tags are skipped, and a list with none of them gives English.
    pub fn from_tags<I, S>(tags: I) -> Lang
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        tags.into_iter()
            .find_map(|tag| {
                let primary = tag.as_ref().split(['-', '_']).next()?.to_ascii_lowercase();
                match primary.as_str() {
                    "cs" | "sk" => Some(Lang::Cs),
                    "en" => Some(Lang::En),
                    _ => None,
                }
            })
            .unwrap_or(Lang::En)
    }

    pub fn system() -> Lang {
        Self::from_tags(sys_locale::get_locales())
    }

    pub fn words(self) -> &'static Words {
        match self {
            Self::En => &words::EN,
            Self::Cs => &words::CS,
        }
    }
}

/// What the app keeps between starts. Only an explicit choice is stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Settings {
    pub language: Option<Lang>,
    /// Light, Dark or System. A missing or unknown value is System.
    pub theme: ThemeChoice,
    /// The version that the app started with last. A first start has none, so a fresh install
    /// shows no "What's new" notice. A value that is not a string is none, so a damaged version
    /// never costs the language or the theme.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_version: Option<String>,
    /// Whether the menu bar item shows. A missing or unknown value shows it.
    pub menu_bar: MenuBar,
}

/// Whether the menu bar item of the client shows. Shown is the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MenuBar {
    #[default]
    Shown,
    Hidden,
}

/// `open-pact-app/settings.json` in the OS config folder, such as `~/Library/Application Support`.
pub fn settings_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("open-pact-app").join("settings.json"))
}

/// The saved settings. Only a missing file gives the defaults. The whole file must be UTF-8 JSON
/// with a language this version knows, or the result is `Failure::Damaged`. Any other read error
/// is `Failure::Read`.
pub fn load(path: &Path) -> Result<Settings, Failure> {
    match retry_busy(&[ERROR_SHARING_VIOLATION], || std::fs::read_to_string(path)) {
        Ok(text) => {
            let fields = fields_in(&text).ok_or(Failure::Damaged)?;
            if !language_is_known(&fields) {
                return Err(Failure::Damaged);
            }
            Ok(settings_from(&fields))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => Err(Failure::Damaged),
        Err(error) => Err(Failure::Read(error.to_string())),
    }
}

/// Writes the settings through a file of its own in the same folder, then renames it over the old
/// one. Two running copies never share a staged file, and an app crash never leaves half a file.
/// The file is not synced: SMB volumes on macOS refuse the full sync that `sync_all` asks for, so
/// a power loss can still undo a save.
pub fn save(path: &Path, settings: &Settings) -> Result<(), String> {
    let text = serde_json::to_string(settings).map_err(|e| e.to_string())?;
    let folder = path
        .parent()
        .ok_or_else(|| format!("{} has no folder", path.display()))?;
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    let (staged_path, mut staged) = create_staged(folder)?;
    let written = staged.write_all(text.as_bytes());
    drop(staged);
    if let Err(error) = written {
        let _ = std::fs::remove_file(&staged_path);
        return Err(error.to_string());
    }
    // std::fs adds the long-path prefix on Windows, so a deep %APPDATA% path still works.
    retry_busy(&[ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION], || {
        std::fs::rename(&staged_path, path)
    })
    .map_err(|error| {
        let _ = std::fs::remove_file(&staged_path);
        error.to_string()
    })
}

/// Windows error codes that mean another process holds the file for a moment.
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Runs `op`. On Windows, an error whose code is in `codes` runs `op` again, up to 5 times with
/// 20 ms between the tries. Other platforms run `op` once.
#[cfg(windows)]
fn retry_busy<T>(codes: &[i32], mut op: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut retries = 0;
    loop {
        match op() {
            Err(error)
                if retries < 5
                    && error
                        .raw_os_error()
                        .is_some_and(|code| codes.contains(&code)) =>
            {
                retries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

#[cfg(not(windows))]
fn retry_busy<T>(_codes: &[i32], mut op: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    op()
}

/// Creates a new file in `folder` under a name no other save uses. `create_new` never opens an
/// existing file, so a name clash with another save tries the next name.
fn create_staged(folder: &Path) -> Result<(PathBuf, std::fs::File), String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    for _ in 0..8 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = folder.join(format!(
            "settings.json.{}-{nanos}-{count}.tmp",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Err(format!("no free staging name in {}", folder.display()))
}

/// Why a language setting could not be read or saved. The reason is kept as a value, and
/// `text` words it when it is shown, so a banner follows the language the window shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The OS gave no config folder, so there is no place for the file.
    FolderUnknown,
    /// The file could not be read. The text is the OS error.
    Read(String),
    /// The file is not complete, valid UTF-8 JSON with a language this version knows.
    Damaged,
    /// The file could not be written. The text is the OS error.
    Write(String),
}

impl Failure {
    /// The reason in the words of `words`. An OS error keeps the text the OS gave.
    pub fn text(&self, words: &Words) -> String {
        match self {
            Self::FolderUnknown => words.chrome.settings_folder_unknown.to_owned(),
            Self::Damaged => words.chrome.settings_damaged.to_owned(),
            Self::Read(error) | Self::Write(error) => error.clone(),
        }
    }
}

/// The fields of a settings file, each still as its raw JSON text. None when the text is not one
/// JSON object. A key that appears twice keeps its last value.
fn fields_in(text: &str) -> Option<BTreeMap<String, &RawValue>> {
    serde_json::from_str(text).ok()
}

/// The settings in the fields of a file. Each field falls back alone, so a value that does not
/// parse never costs the other fields: an unknown language gives none, a theme that is not a
/// string is System, and only the string "hidden" hides the menu bar item.
fn settings_from(fields: &BTreeMap<String, &RawValue>) -> Settings {
    Settings {
        language: field(fields, "language"),
        theme: field::<String>(fields, "theme")
            .map_or(ThemeChoice::System, |text| ThemeChoice::parse(&text)),
        last_seen_version: field(fields, "last_seen_version"),
        menu_bar: match field::<String>(fields, "menu_bar") {
            Some(text) if text == "hidden" => MenuBar::Hidden,
            _ => MenuBar::Shown,
        },
    }
}

/// The settings in the text of a file, or None when the text is not one JSON object.
fn settings_in(text: &str) -> Option<Settings> {
    fields_in(text).map(|fields| settings_from(&fields))
}

/// One field read as `T`, or None when the field is missing or does not parse as `T`.
fn field<T: DeserializeOwned>(fields: &BTreeMap<String, &RawValue>, key: &str) -> Option<T> {
    serde_json::from_str(fields.get(key)?.get()).ok()
}

/// False only when the language field is present and is not a language this version knows. A
/// missing or null language is fine.
fn language_is_known(fields: &BTreeMap<String, &RawValue>) -> bool {
    fields
        .get("language")
        .is_none_or(|raw| serde_json::from_str::<Option<Lang>>(raw.get()).is_ok())
}

/// The settings that a save keeps. A missing or damaged file keeps the defaults. A file that exists
/// but cannot be read is no reason to replace it: the save refuses, as the administrator app does,
/// so that the other choice in the file is not lost.
fn kept_settings(path: &Path) -> Result<Settings, Failure> {
    match retry_busy(&[ERROR_SHARING_VIOLATION], || std::fs::read_to_string(path)) {
        Ok(text) => Ok(settings_in(&text).unwrap_or_default()),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::InvalidData) => {
            Ok(Settings::default())
        }
        Err(error) => Err(Failure::Read(error.to_string())),
    }
}

/// Saves `lang` as the choice at `path`. `None` means that the save worked.
pub fn save_choice(path: Option<&Path>, lang: Lang) -> Option<Failure> {
    let Some(path) = path else {
        return Some(Failure::FolderUnknown);
    };
    // The file also holds the theme, so the save keeps the theme that is stored. The read and
    // the write run under one lock, so a save of the theme by another copy is never undone.
    let _lock = match file_lock::lock(path) {
        Ok(lock) => lock,
        Err(error) => return Some(Failure::Write(error)),
    };
    let kept = match kept_settings(path) {
        Ok(kept) => kept,
        Err(failure) => return Some(failure),
    };
    save(
        path,
        &Settings {
            language: Some(lang),
            theme: kept.theme,
            last_seen_version: kept.last_seen_version,
            menu_bar: kept.menu_bar,
        },
    )
    .err()
    .map(Failure::Write)
}

/// Saves `choice` as the theme at `path` and keeps the stored language. `None` means that the
/// save worked.
pub fn save_theme(path: Option<&Path>, choice: ThemeChoice) -> Option<Failure> {
    let Some(path) = path else {
        return Some(Failure::FolderUnknown);
    };
    let _lock = match file_lock::lock(path) {
        Ok(lock) => lock,
        Err(error) => return Some(Failure::Write(error)),
    };
    let kept = match kept_settings(path) {
        Ok(kept) => kept,
        Err(failure) => return Some(failure),
    };
    save(
        path,
        &Settings {
            language: kept.language,
            theme: choice,
            last_seen_version: kept.last_seen_version,
            menu_bar: kept.menu_bar,
        },
    )
    .err()
    .map(Failure::Write)
}

/// Saves `choice` as the menu bar choice at `path` and keeps the other settings. `None` means that
/// the save worked.
pub fn save_menu_bar(path: Option<&Path>, choice: MenuBar) -> Option<Failure> {
    let Some(path) = path else {
        return Some(Failure::FolderUnknown);
    };
    let _lock = match file_lock::lock(path) {
        Ok(lock) => lock,
        Err(error) => return Some(Failure::Write(error)),
    };
    let kept = match kept_settings(path) {
        Ok(kept) => kept,
        Err(failure) => return Some(failure),
    };
    save(
        path,
        &Settings {
            menu_bar: choice,
            ..kept
        },
    )
    .err()
    .map(Failure::Write)
}

/// The menu bar choice at start. It reads the file without the language check, so a file that
/// `load` refuses still says whether the item hides. A missing file or no settings folder shows the
/// item. A file that cannot be read, or is not JSON, hides it: the owner's choice cannot be proven.
pub fn start_menu_bar(path: Option<&Path>) -> MenuBar {
    let Some(path) = path else {
        return MenuBar::Shown;
    };
    match retry_busy(&[ERROR_SHARING_VIOLATION], || std::fs::read_to_string(path)) {
        Ok(text) => menu_bar_in(&text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => MenuBar::Shown,
        Err(_) => MenuBar::Hidden,
    }
}

/// The menu bar choice in the text of a settings file. A text that is not JSON hides the item. The
/// other fields do not count, so a value that no other field can read cannot hide the item either.
fn menu_bar_in(text: &str) -> MenuBar {
    if serde_json::from_str::<IgnoredAny>(text).is_err() {
        return MenuBar::Hidden;
    }
    settings_in(text).map_or(MenuBar::Shown, |settings| settings.menu_bar)
}

/// The version that the app started with last, or None when nothing is saved or the file cannot
/// be read.
pub fn start_last_seen(path: Option<&Path>) -> Option<String> {
    path.and_then(|path| load(path).ok())
        .and_then(|settings| settings.last_seen_version)
}

/// Saves `version` as the version that the app started with last, and keeps the other settings.
/// `None` means that the save worked.
pub fn save_last_seen(path: Option<&Path>, version: &str) -> Option<Failure> {
    let Some(path) = path else {
        return Some(Failure::FolderUnknown);
    };
    let _lock = match file_lock::lock(path) {
        Ok(lock) => lock,
        Err(error) => return Some(Failure::Write(error)),
    };
    // A damaged file is kept as it is: the language start shows its damage, and the user repairs it.
    let kept = match load(path) {
        Ok(kept) => kept,
        Err(failure) => return Some(failure),
    };
    save(
        path,
        &Settings {
            language: kept.language,
            theme: kept.theme,
            last_seen_version: Some(version.to_owned()),
            menu_bar: kept.menu_bar,
        },
    )
    .err()
    .map(Failure::Write)
}

/// The saved theme, or System when nothing is saved or the file cannot be read. The language
/// start reports an unreadable file, so the theme says nothing more about it.
pub fn start_theme(path: Option<&Path>) -> ThemeChoice {
    path.and_then(|path| load(path).ok())
        .map_or(ThemeChoice::System, |settings| settings.theme)
}

/// The language at start: the saved choice, else the system language. When the saved choice
/// cannot be read, or the settings folder is unknown, the system language is used and the reason
/// comes back for the client to show. A missing file is no failure.
pub fn start_language(path: Option<&Path>) -> (Lang, Option<Failure>) {
    let Some(path) = path else {
        return (Lang::system(), Some(Failure::FolderUnknown));
    };
    match load(path) {
        Err(failure) => (Lang::system(), Some(failure)),
        Ok(settings) => (settings.language.unwrap_or_else(Lang::system), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_known_language_of_the_list_wins() {
        assert_eq!(Lang::from_tags(["cs-CZ"]), Lang::Cs);
        assert_eq!(Lang::from_tags(["cs_CZ.UTF-8"]), Lang::Cs);
        assert_eq!(Lang::from_tags(["en-US", "cs-CZ"]), Lang::En);
        assert_eq!(Lang::from_tags(["de-DE", "cs"]), Lang::Cs);
        assert_eq!(Lang::from_tags(["sk-SK"]), Lang::Cs);
        assert_eq!(Lang::from_tags(["fr-FR"]), Lang::En);
        assert_eq!(Lang::from_tags(Vec::<&str>::new()), Lang::En);
    }

    #[test]
    fn a_stored_choice_wins_over_the_system() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open-pact-app").join("settings.json");
        save(
            &path,
            &Settings {
                language: Some(Lang::Cs),
                ..Settings::default()
            },
        )
        .unwrap();
        assert_eq!(start_language(Some(&path)).0, Lang::Cs);
    }

    #[test]
    fn the_theme_is_saved_beside_the_language_and_neither_save_drops_the_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open-pact-app").join("settings.json");
        assert_eq!(start_theme(Some(&path)), ThemeChoice::System);
        assert_eq!(save_theme(Some(&path), ThemeChoice::Dark), None);
        assert_eq!(save_choice(Some(&path), Lang::Cs), None);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(r#""theme":"dark""#), "{text}");
        assert_eq!(
            load(&path),
            Ok(Settings {
                language: Some(Lang::Cs),
                theme: ThemeChoice::Dark,
                last_seen_version: None,
                menu_bar: MenuBar::Shown,
            })
        );
        assert_eq!(save_theme(Some(&path), ThemeChoice::Light), None);
        assert_eq!(start_language(Some(&path)).0, Lang::Cs);
        assert_eq!(start_theme(Some(&path)), ThemeChoice::Light);
        assert_eq!(
            save_theme(None, ThemeChoice::Dark),
            Some(Failure::FolderUnknown)
        );
    }

    #[test]
    fn an_unknown_theme_is_system_and_does_not_damage_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for text in [
            r#"{"language":"cs","theme":"sepia"}"#,
            r#"{"language":"cs","theme":7}"#,
            r#"{"language":"cs"}"#,
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(
                load(&path),
                Ok(Settings {
                    menu_bar: MenuBar::Shown,
                    language: Some(Lang::Cs),
                    theme: ThemeChoice::System,
                    last_seen_version: None,
                }),
                "{text}"
            );
        }
    }

    #[test]
    fn a_missing_file_gives_the_system_language_without_a_notice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        assert_eq!(load(&path), Ok(Settings::default()));
        assert_eq!(start_language(Some(&path)), (Lang::system(), None));
    }

    #[test]
    fn a_damaged_or_unknown_file_is_reported_with_the_system_language() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for text in [
            "{not json",
            r#"{"language":"cs""#,
            r#"{"language":"fr"}"#,
            r#"{"language":"cs"} x"#,
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(load(&path), Err(Failure::Damaged), "{text}");
            assert_eq!(
                start_language(Some(&path)),
                (Lang::system(), Some(Failure::Damaged)),
                "{text}"
            );
        }
    }

    #[test]
    fn a_file_that_is_not_utf8_is_reported_as_damaged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, [0xff_u8, 0xfe, 0x00]).unwrap();
        assert_eq!(load(&path), Err(Failure::Damaged));
        assert_eq!(
            start_language(Some(&path)),
            (Lang::system(), Some(Failure::Damaged))
        );
    }

    #[test]
    fn a_save_refuses_when_the_file_exists_but_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        // A folder in the place of the file: it exists, and reading it fails with an error that
        // is neither "not found" nor "not UTF-8".
        let path = dir.path().join("settings.json");
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            save_theme(Some(&path), ThemeChoice::Dark),
            Some(Failure::Read(_))
        ));
        assert!(matches!(
            save_choice(Some(&path), Lang::Cs),
            Some(Failure::Read(_))
        ));
        assert!(path.is_dir(), "the unreadable file is left as it is");
        assert!(
            names_in(dir.path())
                .iter()
                .all(|name| !name.to_string_lossy().ends_with(".tmp")),
            "no staged file is left"
        );
    }

    #[test]
    fn an_unknown_settings_folder_is_reported_with_the_system_language() {
        assert_eq!(
            start_language(None),
            (Lang::system(), Some(Failure::FolderUnknown))
        );
    }

    #[test]
    fn a_failure_is_worded_in_the_language_it_is_shown_in() {
        let damaged = Failure::Damaged;
        assert_eq!(damaged.text(&words::CS), words::CS.chrome.settings_damaged);
        assert_eq!(damaged.text(&words::EN), words::EN.chrome.settings_damaged);
        let folder = Failure::FolderUnknown.text(&words::CS);
        let banner = (words::CS.chrome.load_failed)(&folder);
        assert!(banner.contains(words::CS.chrome.settings_folder_unknown));
        assert!(!banner.contains(words::EN.chrome.settings_folder_unknown));
    }

    #[test]
    fn an_os_error_keeps_its_own_text_in_every_language() {
        let read = Failure::Read("permission denied".to_owned());
        assert_eq!(read.text(&words::CS), "permission denied");
        assert_eq!(read.text(&words::EN), "permission denied");
    }

    #[test]
    fn a_save_keeps_the_other_fields_when_the_language_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let damaged =
            r#"{"language":"xx","theme":"dark","last_seen_version":"0.13.0","menu_bar":"hidden"}"#;
        std::fs::write(&path, damaged).unwrap();
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Hidden);
        assert_eq!(save_theme(Some(&path), ThemeChoice::Light), None);
        let saved = saved_fields(&path);
        assert_eq!(saved["theme"], "light");
        assert_eq!(saved["last_seen_version"], "0.13.0");
        assert_eq!(saved["menu_bar"], "hidden");

        std::fs::write(&path, damaged).unwrap();
        assert_eq!(save_choice(Some(&path), Lang::Cs), None);
        let saved = saved_fields(&path);
        assert_eq!(saved["language"], "cs");
        assert_eq!(saved["theme"], "dark");
        assert_eq!(saved["last_seen_version"], "0.13.0");
        assert_eq!(saved["menu_bar"], "hidden");

        std::fs::write(&path, damaged).unwrap();
        assert_eq!(save_menu_bar(Some(&path), MenuBar::Shown), None);
        let saved = saved_fields(&path);
        assert_eq!(saved["theme"], "dark");
        assert_eq!(saved["last_seen_version"], "0.13.0");
        assert_eq!(saved["menu_bar"], "shown");
    }

    #[test]
    fn a_foreign_field_does_not_stop_a_save_from_keeping_the_theme() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"{"theme":"dark","other":1e400}"#).unwrap();
        assert_eq!(save_choice(Some(&path), Lang::Cs), None);
        let saved = saved_fields(&path);
        assert_eq!(saved["theme"], "dark");
        assert_eq!(saved["language"], "cs");
    }

    #[test]
    fn a_foreign_field_or_unknown_value_never_hides_the_menu_bar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for (text, expected) in [
            (
                r#"{"language":"cs","menu_bar":"shown","other":1e400}"#,
                MenuBar::Shown,
            ),
            (r#"{"menu_bar":"hidden","other":1e400}"#, MenuBar::Hidden),
            (r#"{"menu_bar":1e400}"#, MenuBar::Shown),
            (r#"{"menu_bar":"sepia"}"#, MenuBar::Shown),
            (r#"{"language":"xx","menu_bar":"hidden"}"#, MenuBar::Hidden),
            ("{not json", MenuBar::Hidden),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(start_menu_bar(Some(&path)), expected, "{text}");
        }
    }

    #[test]
    fn a_menu_bar_object_does_not_hide_the_item() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"{"language":"cs","menu_bar":{"hidden":null}}"#).unwrap();
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Shown);
        assert_eq!(load(&path).unwrap().menu_bar, MenuBar::Shown);
        assert_eq!(save_choice(Some(&path), Lang::En), None);
        assert_eq!(saved_fields(&path)["menu_bar"], "shown");
    }

    #[test]
    fn a_json_array_does_not_hide_the_item() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"["cs","dark","v","hidden"]"#).unwrap();
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Shown);
    }

    #[test]
    fn a_duplicate_key_keeps_its_last_value_for_the_menu_bar() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for (text, expected) in [
            (
                r#"{"theme":"dark","theme":"light","menu_bar":"hidden"}"#,
                MenuBar::Hidden,
            ),
            (
                r#"{"menu_bar":"shown","menu_bar":"hidden"}"#,
                MenuBar::Hidden,
            ),
            (
                r#"{"menu_bar":"hidden","menu_bar":"shown"}"#,
                MenuBar::Shown,
            ),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(start_menu_bar(Some(&path)), expected, "{text}");
        }
    }

    #[test]
    fn a_theme_object_is_saved_as_system() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"{"language":"cs","theme":{"dark":null}}"#).unwrap();
        assert_eq!(load(&path).unwrap().theme, ThemeChoice::System);
        assert_eq!(save_choice(Some(&path), Lang::En), None);
        assert_eq!(saved_fields(&path)["theme"], "system");
    }

    #[test]
    fn a_number_in_the_menu_bar_does_not_stop_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            r#"{"language":"cs","theme":"dark","menu_bar":1e400}"#,
        )
        .unwrap();
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Shown);
        assert_eq!(
            load(&path),
            Ok(Settings {
                language: Some(Lang::Cs),
                theme: ThemeChoice::Dark,
                last_seen_version: None,
                menu_bar: MenuBar::Shown,
            })
        );
    }

    fn saved_fields(path: &Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn names_in(folder: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    #[test]
    fn save_then_load_round_trips_and_leaves_no_staged_file() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("open-pact-app");
        let path = folder.join("settings.json");
        let settings = Settings {
            menu_bar: MenuBar::Shown,
            language: Some(Lang::En),
            theme: ThemeChoice::System,
            last_seen_version: None,
        };
        save(&path, &settings).unwrap();
        assert_eq!(load(&path), Ok(settings));
        assert_eq!(
            names_in(&folder),
            [std::ffi::OsString::from("settings.json")]
        );
    }

    #[test]
    fn a_later_choice_replaces_an_earlier_one() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("open-pact-app");
        let path = folder.join("settings.json");
        save(
            &path,
            &Settings {
                menu_bar: MenuBar::Shown,
                language: Some(Lang::En),
                theme: ThemeChoice::System,
                last_seen_version: None,
            },
        )
        .unwrap();
        save(
            &path,
            &Settings {
                menu_bar: MenuBar::Shown,
                language: Some(Lang::Cs),
                theme: ThemeChoice::System,
                last_seen_version: None,
            },
        )
        .unwrap();
        assert_eq!(load(&path).unwrap().language, Some(Lang::Cs));
        assert_eq!(
            names_in(&folder),
            [std::ffi::OsString::from("settings.json")]
        );
    }

    #[test]
    fn simultaneous_saves_leave_one_valid_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::thread::scope(|scope| {
            for n in 0..8 {
                let path = path.clone();
                scope.spawn(move || {
                    let language = if n % 2 == 0 { Lang::En } else { Lang::Cs };
                    for _ in 0..50 {
                        save(
                            &path,
                            &Settings {
                                menu_bar: MenuBar::Shown,
                                language: Some(language),
                                theme: ThemeChoice::System,
                                last_seen_version: None,
                            },
                        )
                        .unwrap();
                    }
                });
            }
        });
        assert!(load(&path).unwrap().language.is_some());
        assert_eq!(
            names_in(dir.path()),
            [std::ffi::OsString::from("settings.json")]
        );
    }

    #[test]
    fn a_directory_at_the_target_leaves_no_staged_file() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("open-pact-app");
        let path = folder.join("settings.json");
        std::fs::create_dir_all(&path).unwrap();
        let settings = Settings {
            menu_bar: MenuBar::Shown,
            language: Some(Lang::Cs),
            theme: ThemeChoice::System,
            last_seen_version: None,
        };
        assert!(save(&path, &settings).is_err());
        assert_eq!(
            names_in(&folder),
            [std::ffi::OsString::from("settings.json")]
        );
    }

    #[test]
    fn an_unreadable_saved_choice_is_reported_with_the_system_language() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::create_dir(&path).unwrap();
        let (lang, error) = start_language(Some(&path));
        assert_eq!(lang, Lang::system());
        assert!(matches!(error, Some(Failure::Read(_))));
    }

    #[test]
    fn a_failed_save_then_a_good_one_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("a-file");
        std::fs::write(&blocker, "not a folder").unwrap();
        let blocked = blocker.join("open-pact-app").join("settings.json");
        let good = dir.path().join("open-pact-app").join("settings.json");
        assert!(matches!(
            save_choice(Some(&blocked), Lang::Cs),
            Some(Failure::Write(_))
        ));
        assert_eq!(save_choice(Some(&good), Lang::En), None);
        assert_eq!(load(&good).unwrap().language, Some(Lang::En));
        assert_eq!(save_choice(None, Lang::En), Some(Failure::FolderUnknown));
    }

    #[test]
    fn a_language_save_and_a_theme_save_from_two_copies_lose_neither() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open-pact-app").join("settings.json");
        let language = std::thread::spawn({
            let path = path.clone();
            move || {
                for _ in 0..25 {
                    assert_eq!(save_choice(Some(&path), Lang::Cs), None);
                }
            }
        });
        let theme = std::thread::spawn({
            let path = path.clone();
            move || {
                for _ in 0..25 {
                    assert_eq!(save_theme(Some(&path), ThemeChoice::Dark), None);
                }
            }
        });
        language.join().unwrap();
        theme.join().unwrap();
        let stored = load(&path).unwrap();
        assert_eq!(stored.language, Some(Lang::Cs));
        assert_eq!(stored.theme, ThemeChoice::Dark);
    }
}

#[cfg(test)]
mod last_seen_tests {
    use super::*;

    #[test]
    fn a_file_without_the_version_loads_none_and_a_later_save_keeps_the_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open-pact-app").join("settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, r#"{"language":"cs"}"#).unwrap();
        assert_eq!(start_last_seen(Some(&path)), None);
        assert_eq!(save_last_seen(Some(&path), "0.12.0"), None);
        assert_eq!(start_last_seen(Some(&path)).as_deref(), Some("0.12.0"));
        assert_eq!(save_theme(Some(&path), ThemeChoice::Dark), None);
        let stored = load(&path).unwrap();
        assert_eq!(stored.last_seen_version.as_deref(), Some("0.12.0"));
        assert_eq!(stored.language, Some(Lang::Cs));
        assert_eq!(stored.theme, ThemeChoice::Dark);
    }

    #[test]
    fn a_damaged_version_keeps_the_language_and_the_theme() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        for damaged in ["123", "null", "[]", "{}", "true"] {
            std::fs::write(
                &path,
                format!(r#"{{"language":"cs","theme":"dark","last_seen_version":{damaged}}}"#),
            )
            .unwrap();
            let stored = load(&path).unwrap();
            assert_eq!(stored.language, Some(Lang::Cs), "{damaged}");
            assert_eq!(stored.theme, ThemeChoice::Dark, "{damaged}");
            assert_eq!(stored.last_seen_version, None, "{damaged}");
            assert_eq!(start_last_seen(Some(&path)), None, "{damaged}");
            // The next save of either choice keeps the other one, and the version heals.
            assert_eq!(save_choice(Some(&path), Lang::En), None);
            let stored = load(&path).unwrap();
            assert_eq!(stored.theme, ThemeChoice::Dark, "{damaged}");
            assert_eq!(save_last_seen(Some(&path), "0.12.0"), None);
            assert_eq!(start_last_seen(Some(&path)).as_deref(), Some("0.12.0"));
        }
    }

    #[test]
    fn a_damaged_file_gives_no_version_and_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(start_last_seen(Some(&path)), None);
        assert!(save_last_seen(Some(&path), "0.12.0").is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
    }

    #[test]
    fn the_menu_bar_choice_survives_every_other_save_and_is_saved_beside_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open-pact-app").join("settings.json");
        assert_eq!(save_choice(Some(&path), Lang::Cs), None);
        assert_eq!(save_theme(Some(&path), ThemeChoice::Dark), None);
        assert_eq!(save_menu_bar(Some(&path), MenuBar::Hidden), None);
        assert_eq!(save_last_seen(Some(&path), "0.13.0"), None);
        assert_eq!(save_choice(Some(&path), Lang::En), None);
        assert_eq!(save_theme(Some(&path), ThemeChoice::Light), None);
        assert_eq!(save_last_seen(Some(&path), "0.13.1"), None);
        assert_eq!(
            load(&path),
            Ok(Settings {
                language: Some(Lang::En),
                theme: ThemeChoice::Light,
                last_seen_version: Some("0.13.1".to_owned()),
                menu_bar: MenuBar::Hidden,
            })
        );
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Hidden);
        assert_eq!(save_menu_bar(Some(&path), MenuBar::Shown), None);
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Shown);
        assert_eq!(start_language(Some(&path)).0, Lang::En);
        assert_eq!(
            save_menu_bar(None, MenuBar::Hidden),
            Some(Failure::FolderUnknown)
        );
    }

    #[test]
    fn the_menu_bar_is_shown_unless_the_file_hides_it_or_cannot_be_read_as_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        assert_eq!(start_menu_bar(None), MenuBar::Shown);
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Shown);
        std::fs::write(&path, r#"{"language":"cs","menu_bar":"sometimes"}"#).unwrap();
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Shown);
        assert_eq!(
            load(&path),
            Ok(Settings {
                language: Some(Lang::Cs),
                ..Settings::default()
            })
        );
        std::fs::write(&path, r#"{"menu_bar":"hidden"}"#).unwrap();
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Hidden);
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(start_menu_bar(Some(&path)), MenuBar::Hidden);
    }
}
