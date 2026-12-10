//! The "What's new" notice: the release notes of an offered update, and the decision at start whether
//! the app has just been updated.

use crate::client::version_key;
use crate::update::{self, Platform};
use std::path::Path;
use std::process::Stdio;

/// What the app does at start, given the version that it started with last.
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    /// A first start, or a saved version that is not a version: the current version is recorded,
    /// and nothing shows.
    Record,
    /// The app runs a newer version than it last started with: the notice shows.
    Updated,
    /// The same version as last time, or an older one after a downgrade: nothing changes, so the
    /// saved version stays and the notice that the user closed does not come back.
    Nothing,
}

/// Compares by semver precedence, prerelease part included.
pub fn at_start(last_seen: Option<&str>, current: &str) -> Start {
    let Some(seen) = last_seen.and_then(version_key) else {
        return Start::Record;
    };
    match version_key(current) {
        Some(current) if current > seen => Start::Updated,
        _ => Start::Nothing,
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
        assert_eq!(at_start(Some("0.11.0"), "0.12.0"), Start::Updated);
    }

    #[test]
    fn a_prerelease_of_the_same_version_counts_as_an_older_one() {
        assert_eq!(at_start(Some("0.12.0-rc.1"), "0.12.0"), Start::Updated);
    }

    #[test]
    fn the_next_prerelease_of_the_same_version_is_the_update_notice() {
        assert_eq!(at_start(Some("0.13.0-rc.1"), "0.13.0-rc.2"), Start::Updated);
        assert_eq!(
            at_start(Some("0.13.0-rc.9"), "0.13.0-rc.10"),
            Start::Updated
        );
    }

    #[test]
    fn the_same_version_shows_nothing() {
        assert_eq!(at_start(Some("0.12.0"), "0.12.0"), Start::Nothing);
    }

    #[test]
    fn a_downgrade_leaves_the_saved_version_alone() {
        assert_eq!(at_start(Some("0.12.0"), "0.11.0"), Start::Nothing);
        assert_eq!(at_start(Some("0.13.0-rc.2"), "0.13.0-rc.1"), Start::Nothing);
        assert_eq!(at_start(Some("0.13.0"), "0.13.0-rc.2"), Start::Nothing);
    }

    #[test]
    fn a_version_that_differs_only_in_the_build_part_shows_nothing() {
        assert_eq!(
            at_start(Some("0.12.0+build.1"), "0.12.0+build.2"),
            Start::Nothing
        );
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
