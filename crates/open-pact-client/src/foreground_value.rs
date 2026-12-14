//! The `web_protection` value that a run in the foreground measured, kept for the scheduled job.
//!
//! macOS blocks a background job that reads the data folders of other apps, such as browser
//! profiles, and tells the user so. The job reads only the company policy for that check, and
//! where the policy does not decide it reports the value from here: what the app or a command of
//! the user measured, while it is recent enough for a claim.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::home::Home;

/// The file in the client home.
pub(crate) const FILE: &str = "web-protection.json";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Measured {
    value: String,
    /// When the foreground run measured it, in seconds since 1970.
    measured_at: i64,
}

/// Keeps `value`, measured at `now`, in place of the one before. The file is replaced in one step
/// and only its owner can read it.
pub(crate) fn store(home: &Home, value: &str, now: i64) -> Result<()> {
    let measured = Measured {
        value: value.to_owned(),
        measured_at: now,
    };
    home.write(FILE, &serde_json::to_vec_pretty(&measured)?)?;
    Ok(())
}

/// The stored value, when it is younger than `max_age` and not from the future. `None` when there
/// is none, it is too old, the file does not read, or the manifest has no age to compare with.
pub(crate) fn recent(home: &Home, max_age: Option<time::Duration>, now: i64) -> Option<String> {
    let max_age = max_age?;
    let measured: Measured = home.read_json(FILE).ok()??;
    let age = now.checked_sub(measured.measured_at)?;
    (0 <= age && age < max_age.whole_seconds()).then_some(measured.value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        (dir, home)
    }

    const DAY: time::Duration = time::Duration::hours(24);

    #[test]
    fn a_stored_value_is_reused_while_it_is_younger_than_the_age() {
        let (_dir, home) = home();
        store(&home, "on", 1_000).unwrap();
        assert_eq!(recent(&home, Some(DAY), 1_000).as_deref(), Some("on"));
        assert_eq!(
            recent(&home, Some(DAY), 1_000 + 86_399).as_deref(),
            Some("on")
        );
    }

    #[test]
    fn a_stale_value_is_not_reused() {
        let (_dir, home) = home();
        store(&home, "on", 1_000).unwrap();
        assert_eq!(recent(&home, Some(DAY), 1_000 + 86_400), None);
        assert_eq!(recent(&home, Some(DAY), 1_000 + 90_000), None);
    }

    #[test]
    fn a_value_from_the_future_or_without_an_age_is_not_reused() {
        let (_dir, home) = home();
        store(&home, "off", 5_000).unwrap();
        assert_eq!(recent(&home, Some(DAY), 4_999), None);
        assert_eq!(recent(&home, None, 5_000), None);
    }

    #[test]
    fn a_missing_or_damaged_file_gives_no_value() {
        let (dir, home) = home();
        assert_eq!(recent(&home, Some(DAY), 1_000), None);
        std::fs::write(dir.path().join(FILE), "not json").unwrap();
        assert_eq!(recent(&home, Some(DAY), 1_000), None);
    }

    #[test]
    fn a_new_value_replaces_the_old_one() {
        let (_dir, home) = home();
        store(&home, "on", 1_000).unwrap();
        store(&home, "off", 2_000).unwrap();
        assert_eq!(recent(&home, Some(DAY), 2_000).as_deref(), Some("off"));
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home) = home();
        store(&home, "on", 1_000).unwrap();
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // The temporary file of the write does not stay.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [FILE]);
    }
}
