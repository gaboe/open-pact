pub(crate) const FILE: &str = "xprotect-update.json";

#[cfg(any(target_os = "macos", test))]
use crate::home::Home;
#[cfg(any(target_os = "macos", test))]
use anyhow::Result;
#[cfg(any(target_os = "macos", test))]
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "macos", test))]
pub(crate) const MAX_AGE_SECONDS: i64 = 6 * 60 * 60;

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) enum Answer {
    NonePending,
    Pending { label: String },
}

#[cfg(any(target_os = "macos", test))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    answer: Answer,
    version: String,
    asked_at: i64,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn store(home: &Home, answer: Answer, version: &str, asked_at: i64) -> Result<()> {
    let stored = Stored {
        answer,
        version: version.to_owned(),
        asked_at,
    };
    home.write(FILE, &serde_json::to_vec_pretty(&stored)?)?;
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn recent(home: &Home, version: &str, now: i64) -> Option<Answer> {
    let stored: Stored = home.read_json(FILE).ok()??;
    let age = now.checked_sub(stored.asked_at)?;
    (stored.version == version && (0..MAX_AGE_SECONDS).contains(&age)).then_some(stored.answer)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
