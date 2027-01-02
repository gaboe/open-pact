//! Apple's last clear answer about XProtect updates, kept for the scheduled job.
//!
//! Each `softwareupdate --list` makes macOS do a full update scan, so the job does not ask at every
//! check. It reuses a clear answer for the same XProtect version for up to 6 hours. A run that a
//! person starts always asks, and its answer replaces the stored one.

/// The file in the client home.
pub(crate) const FILE: &str = "xprotect-update.json";

#[cfg(any(target_os = "macos", test))]
mod cached {
    use super::FILE;
    use crate::home::Home;
    use anyhow::Result;
    use serde::{Deserialize, Serialize};

    /// How long the job reuses an answer.
    pub(crate) const MAX_AGE_SECONDS: i64 = 6 * 60 * 60;

    #[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
    #[serde(deny_unknown_fields, rename_all = "snake_case")]
    pub(crate) enum Answer {
        NonePending,
        Pending { label: String },
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Stored {
        answer: Answer,
        /// The installed XProtect version when Apple was asked.
        version: String,
        /// When the query started, in seconds since 1970.
        asked_at: i64,
    }

    /// Keeps Apple's answer in place of the previous one.
    pub(crate) fn store(home: &Home, answer: Answer, version: &str, asked_at: i64) -> Result<()> {
        let stored = Stored {
            answer,
            version: version.to_owned(),
            asked_at,
        };
        home.write(FILE, &serde_json::to_vec_pretty(&stored)?)?;
        Ok(())
    }

    /// The stored answer, when it is for `version`, younger than 6 hours and not from the future.
    /// `None` in every other case, also when the file does not read.
    pub(crate) fn recent(home: &Home, version: &str, now: i64) -> Option<Answer> {
        let stored: Stored = home.read_json(FILE).ok()??;
        let age = now.checked_sub(stored.asked_at)?;
        (stored.version == version && (0..MAX_AGE_SECONDS).contains(&age)).then_some(stored.answer)
    }
}

#[cfg(test)]
pub(crate) use cached::MAX_AGE_SECONDS;
#[cfg(any(target_os = "macos", test))]
pub(crate) use cached::{Answer, recent, store};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home::Home;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        (dir, home)
    }

    #[test]
    fn reuses_only_a_recent_answer_for_the_same_version() {
        let (_dir, home) = home();
        store(&home, Answer::NonePending, "5367", 1_000).unwrap();
        assert_eq!(recent(&home, "5367", 1_000), Some(Answer::NonePending));
        assert_eq!(
            recent(&home, "5367", 1_000 + MAX_AGE_SECONDS - 1),
            Some(Answer::NonePending)
        );
        assert_eq!(recent(&home, "5367", 1_000 + MAX_AGE_SECONDS), None);
        assert_eq!(recent(&home, "5368", 1_001), None);
        assert_eq!(recent(&home, "5367", 999), None);
    }

    #[test]
    fn missing_damaged_and_unknown_fields_are_not_reused() {
        let (dir, home) = home();
        assert_eq!(recent(&home, "5367", 1_000), None);
        std::fs::write(dir.path().join(FILE), "not json").unwrap();
        assert_eq!(recent(&home, "5367", 1_000), None);
        std::fs::write(
            dir.path().join(FILE),
            r#"{"answer":"none_pending","version":"5367","asked_at":1000,"extra":true}"#,
        )
        .unwrap();
        assert_eq!(recent(&home, "5367", 1_000), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home) = home();
        store(&home, Answer::NonePending, "5367", 1_000).unwrap();
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [FILE]);
    }
}
