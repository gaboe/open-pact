//! The English words of the administrator app. The app keeps its own texts: it takes the client
//! words for everything but the terminal strip, the command log and the update line, which read as
//! they did before the client texts changed.

use runner::words::{ChromeWords, EN, IssueWords, UpdateWords, Words};

pub static ADMIN: Words = Words {
    chrome: ChromeWords {
        terminal: "TERMINAL",
        show: "show",
        hide: "hide",
        copy: "Copy",
        copied: "Copied",
        copy_failed: "Copy failed",
        no_operations: "No commands yet.",
        running: "running…",
        exit_code: |code| format!("Exit {code}"),
        exit_killed: "Exit: killed",
        exit_signal: "Exit: ended by a signal",
        not_started: "Not started",
        failed: "failed:",
        working: "Working…",
        waiting_for_job: "Waiting for the scheduled job…",
        old_zip_copy: |path: &str| {
            format!(
                "An older copy of open-pact is at {path}. Quit it, then move it to the Trash: opened again, it moves the scheduled job back to the command line tool in ~/.local/bin, which package updates do not renew."
            )
        },
        language_label: "Language",
        save_failed: |error: &str| format!("The language choice could not be saved: {error}"),
        load_failed: |error: &str| format!("The saved language choice could not be read: {error}"),
        settings_folder_unknown: "the settings folder is unknown",
        settings_damaged: "the settings file is damaged",
        busy: "Wait until the current step ends.",
        background_stopped: "The background task stopped.",
        runtime_failed: |error: &str| format!("Cannot start the background runtime: {error}"),
        operations: &[],
    },
    update: UpdateWords {
        available: |version: &str| format!("open-pact desktop {version} is available"),
        running: |version: &str| format!("Updating open-pact desktop to {version}"),
        failed: |version: &str, error: &str| format!("Update to {version} failed: {error}"),
        done: |version: &str| {
            format!("open-pact desktop {version} is installed. Reopen the app to use it.")
        },
        update_button: "Update",
        retry_button: "Try again",
        cli_available: |latest: &str| format!("Command line tool {latest} is available"),
        app_update_brings_cli: ". The app update brings it.",
        no_usable_version: "The release has no usable version",
        no_installer: "There is no installer for this system",
        ..EN.update
    },
    issue: IssueWords {
        library: &[],
        ..EN.issue
    },
    ..EN
};

#[cfg(test)]
mod tests {
    use super::*;
    use runner::update::UpdateState;

    #[test]
    fn the_admin_app_keeps_the_texts_it_had_before_the_client_texts_changed() {
        let w = &ADMIN;
        // Every text below is copied from origin/main, where the admin app showed it. A changed
        // text fails this test.
        let chrome = &w.chrome;
        assert_eq!(chrome.terminal, "TERMINAL");
        assert_eq!(chrome.show, "show");
        assert_eq!(chrome.hide, "hide");
        assert_eq!(chrome.no_operations, "No commands yet.");
        assert_eq!(chrome.running, "running…");
        assert_eq!((chrome.exit_code)(2), "Exit 2");
        assert_eq!(chrome.exit_killed, "Exit: killed");
        assert_eq!(chrome.exit_signal, "Exit: ended by a signal");
        assert_eq!(chrome.not_started, "Not started");
        assert_eq!(chrome.failed, "failed:");
        assert_eq!(chrome.working, "Working…");
        assert_eq!(chrome.waiting_for_job, "Waiting for the scheduled job…");
        assert_eq!(
            (chrome.old_zip_copy)("/opt/fictional/open-pact"),
            "An older copy of open-pact is at /opt/fictional/open-pact. Quit it, then move it to the Trash: opened again, it moves the scheduled job back to the command line tool in ~/.local/bin, which package updates do not renew."
        );
        assert_eq!(
            (chrome.save_failed)("disk full"),
            "The language choice could not be saved: disk full"
        );
        assert_eq!(
            (chrome.load_failed)("bad file"),
            "The saved language choice could not be read: bad file"
        );
        assert_eq!(
            chrome.settings_folder_unknown,
            "the settings folder is unknown"
        );
        assert_eq!(chrome.settings_damaged, "the settings file is damaged");
        assert_eq!(chrome.busy, "Wait until the current step ends.");
        assert_eq!(chrome.background_stopped, "The background task stopped.");
        assert_eq!(
            (chrome.runtime_failed)("no threads"),
            "Cannot start the background runtime: no threads"
        );
        assert!(chrome.operations.is_empty());
        assert_eq!(w.update.update_button, "Update");
        assert_eq!(w.update.retry_button, "Try again");
        let available = UpdateState::Available("0.1.1".into());
        assert_eq!(
            available.text(w).as_deref(),
            Some("open-pact desktop 0.1.1 is available")
        );
        let failed = UpdateState::Failed("0.1.1".into(), "no network".into());
        assert_eq!(
            failed.text(w).as_deref(),
            Some("Update to 0.1.1 failed: no network")
        );
        assert_eq!(
            UpdateState::Running("0.1.1".into()).text(w).as_deref(),
            Some("Updating open-pact desktop to 0.1.1")
        );
        assert_eq!(
            UpdateState::Done("0.1.1".into()).text(w).as_deref(),
            Some("open-pact desktop 0.1.1 is installed. Reopen the app to use it.")
        );
        assert_eq!(
            w.update.no_usable_version,
            "The release has no usable version"
        );
        assert_eq!(
            w.update.no_installer,
            "There is no installer for this system"
        );
        let (title, _) = runner::update::cli_notice(w, "0.6.1", None);
        assert_eq!(
            title,
            "Command line tool 0.6.1 is available. The app update brings it."
        );
        // A text the client library writes in English reaches the command log as it is.
        let stderr = "/opt/fictional/bin/open-pact-client is the copy that the scheduled job runs, so it is not removed.";
        assert_eq!(runner::words::library_text(w, stderr), stderr);
    }
}
