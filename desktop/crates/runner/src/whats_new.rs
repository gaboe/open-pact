//! The "What's new" notice: the release notes of an offered update, and the decision at start whether
//! the app has just been updated.

use crate::update::{self, Platform, newer};
use std::path::Path;
use std::process::Stdio;

/// What the app does at start, given the version that it started with last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Start {
    /// A first start, or a start after a downgrade: the current version is recorded, and nothing shows.
    Record,
    /// The app runs a newer version than it last started with: the notice shows this version.
    Updated(String),
    /// The same version as last time: nothing changes.
    Nothing,
}

pub fn at_start(last_seen: Option<&str>, current: &str) -> Start {
    match last_seen {
        None => Start::Record,
        Some(seen) if seen == current => Start::Nothing,
        Some(seen) if newer(current, seen) => Start::Updated(current.to_owned()),
        Some(_) => Start::Record,
    }
}

/// The page of the release `version` on GitHub.
pub fn release_page(version: &str) -> String {
    format!(
        "https://github.com/{}/releases/tag/v{version}",
        update::REPOSITORY
    )
}

/// The notes of the release `version`, fetched with curl. An error when the call fails, or when the
/// notes are empty. Runs off the window thread.
pub fn fetch_notes(version: &str) -> Result<String, String> {
    let call = update::notes_invocation(Platform::current(), version);
    let output = crate::command(Path::new(&call.program))
        .args(&call.args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!("the notes call ended with {}", output.status));
    }
    let text = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
    if text.trim().is_empty() {
        return Err("the notes are empty".to_owned());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_start_records_the_version_and_shows_nothing() {
        assert_eq!(at_start(None, "0.12.0"), Start::Record);
    }

    #[test]
    fn a_newer_version_than_the_last_seen_one_is_the_update_notice() {
        assert_eq!(
            at_start(Some("0.11.0"), "0.12.0"),
            Start::Updated("0.12.0".into())
        );
    }

    #[test]
    fn a_prerelease_of_the_same_version_counts_as_an_older_one() {
        assert_eq!(
            at_start(Some("0.12.0-rc.1"), "0.12.0"),
            Start::Updated("0.12.0".into())
        );
    }

    #[test]
    fn the_same_version_shows_nothing() {
        assert_eq!(at_start(Some("0.12.0"), "0.12.0"), Start::Nothing);
    }

    #[test]
    fn a_downgrade_records_without_a_notice() {
        assert_eq!(at_start(Some("0.12.0"), "0.11.0"), Start::Record);
    }

    #[test]
    fn an_unreadable_last_seen_version_records_without_a_notice() {
        assert_eq!(at_start(Some("not a version"), "0.12.0"), Start::Record);
    }

    #[test]
    fn the_notes_come_from_the_tag_of_their_version() {
        let call = update::notes_invocation(Platform::Mac, "0.12.1");
        assert_eq!(
            call.args.last().map(String::as_str),
            Some(
                format!(
                    "https://raw.githubusercontent.com/{}/v0.12.1/docs/release-notes/v0.12.1.md",
                    update::REPOSITORY
                )
                .as_str()
            )
        );
    }

    #[test]
    fn the_release_page_is_the_tag_page() {
        assert!(release_page("0.12.1").ends_with("/releases/tag/v0.12.1"));
    }
}
