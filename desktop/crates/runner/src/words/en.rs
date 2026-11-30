//! English wording: the texts the apps showed before the language choice existed.

use super::{ChromeWords, FailingWords, LinkWords, MenuWords, TimeWords, UpdateWords, Words};
use time::macros::format_description;

pub const WORDS: Words = Words {
    menu: MenuWords {
        quit: |name: &str| format!("Quit {name}"),
        window: "Window",
        minimize: "Minimize",
        close_window: "Close Window",
    },
    chrome: ChromeWords {
        terminal: "TERMINAL",
        show: "show",
        hide: "hide",
        no_operations: "No operations yet.",
        running: "running…",
        failed: "failed:",
        working: "Working…",
        waiting_for_job: "Waiting for the scheduled job…",
        old_zip_copy: |path: &str| {
            format!(
                "An older copy of open-pact is at {path}. Quit it, then move it to the Trash: opened again, it moves the scheduled job back to the command line tool in ~/.local/bin, which package updates do not renew."
            )
        },
        save_failed: |error: &str| format!("The language choice could not be saved: {error}"),
        load_failed: |error: &str| format!("The saved language choice could not be read: {error}"),
        settings_folder_unknown: "the settings folder is unknown",
        settings_damaged: "the settings file is damaged",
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
    },
    link: LinkWords {
        not_join: "The link is not an open-pact join link.",
        no_invitation: "The link has no invitation.",
        too_long: "The link is too long.",
        invalid: |why: &str| format!("The link holds no valid invitation: {why}"),
        gateway: |host: &str| format!("Gateway {host}"),
        unreadable_address: "an address that the app cannot read",
        already_joined: "This device already joined a company. The join link was not used.",
        unreadable_title: "This device cannot be read",
        unreadable_body: "The app cannot tell whether this device already joined a company, because its saved state cannot be read. The reason is below. Fix it, or ask IT, then check again.",
        check_again: "Check again",
        unreadable: |why: &str| format!("The saved state of this device could not be read: {why}"),
        changed_while_read: "the saved state changed while it was read; check again",
        link_unused_unreadable: |why: &str| {
            format!(
                "The join link was not used, because the saved state of this device could not be read: {why}"
            )
        },
        reopens_with_invitation: "The app reopens with your invitation.",
        invitation_instruction: "Paste the invitation line that IT sent you. It starts with opi1: and works once.",
    },
    failing: FailingWords {
        label: "Failing controls",
        line: |control: &str, since: &str, elapsed: Option<&str>, deadline: &str| {
            let elapsed = elapsed.map_or_else(String::new, |text| format!(" ({text})"));
            format!("{control}: Failing since {since}{elapsed} · Deadline {deadline}")
        },
        // The non-breaking spaces keep "(3 d 4 h)" on one line in the detail.
        elapsed: |days: i64, hours: i64| format!("{days}\u{a0}d\u{a0}{hours}\u{a0}h"),
        no_deadline: "–",
    },
    time: TimeWords {
        date_time: |time| {
            time.format(format_description!(
                "[day padding:none] [month repr:short] [year], [hour]:[minute]"
            ))
            .ok()
        },
        duration: |number: &str, unit: &str| match unit {
            "s" => Some(format!("{number} s")),
            "m" => Some(format!("{number} min")),
            "h" => Some(format!("{number} h")),
            "d" => Some(format!("{number} days")),
            _ => None,
        },
        offset: super::utc_offset,
    },
};
