//! The language of the desktop apps. The client app shows Czech or English. The first start follows
//! the system language, and a choice made in the app is saved and wins over the system from then on.

use crate::words::{self, Words};
use serde::{Deserialize, Serialize};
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
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub language: Option<Lang>,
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
        Ok(text) => serde_json::from_str::<Settings>(&text).map_err(|_| Failure::Damaged),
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

/// Saves `lang` as the choice at `path`. `None` means that the save worked.
pub fn save_choice(path: Option<&Path>, lang: Lang) -> Option<Failure> {
    let Some(path) = path else {
        return Some(Failure::FolderUnknown);
    };
    save(
        path,
        &Settings {
            language: Some(lang),
        },
    )
    .err()
    .map(Failure::Write)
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
            },
        )
        .unwrap();
        assert_eq!(start_language(Some(&path)).0, Lang::Cs);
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
            language: Some(Lang::En),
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
                language: Some(Lang::En),
            },
        )
        .unwrap();
        save(
            &path,
            &Settings {
                language: Some(Lang::Cs),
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
                                language: Some(language),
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
            language: Some(Lang::Cs),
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
}
