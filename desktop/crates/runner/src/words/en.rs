//! English wording: the texts the apps showed before the language choice existed.

use super::{
    ChromeWords, FailingWords, LinkWords, MenuWords, NoteWords, RemoveWords, SetupWords, TimeWords,
    UpdateWords, Words,
};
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
    remove: RemoveWords {
        button: "Remove open-pact",
        title: "Remove open-pact from this computer",
        intro: "This removes what your own client put on this computer. It never asks for administrator rights. The company is not told. Ask IT to revoke this device.",
        nothing_left: "Nothing of open-pact is left to remove for this account.",
        list_heading: "Removing does all of this",
        cancel: "Cancel",
        run: "Remove everything",
        lost_title: "Removing open-pact stopped",
        lost_body: |error: &str| {
            format!(
                "{error}. The app cannot tell what is left. Make a new list before you remove anything else."
            )
        },
        new_list: "Make a new list",
        done_heading: "Done",
        left_heading: "Still here after the removal",
        close: "Close",
        unconfirmed: "The removal ran. The result is not confirmed.",
        removed: "open-pact is removed.",
        partly_removed: "Some of open-pact is still here.",
        kept: |path: &str| {
            format!("Kept {path}: it is not the folder of the list you approved anymore.")
        },
        read_again_failed: |error: &str| {
            format!("Could not read the computer again, so the result is not confirmed: {error}")
        },
    },
    notes: NoteWords {
        scoop: "To remove the app, run scoop uninstall open-pact-desktop. It removes both apps, the client app and the admin app.",
        windows_installer: "To remove the app, uninstall open-pact client in Windows Settings, Apps, Installed apps. It asks for an administrator. The release MSI holds the machine client and this app, so the uninstall removes both. The admin app is not in the MSI and stays. Before IT uninstalls that MSI, IT removes the SYSTEM job: see docs/windows-machine-install.md, section Remove the package.",
        windows_folder: |folder: &str| {
            format!(
                "To remove the app, quit it and delete these files from {folder}: open-pact.exe, open-pact-admin.exe and open-pact-client.exe. Leave every other file in that folder. The admin app goes with them."
            )
        },
        mac_bundle: |app: &str| {
            format!(
                "To remove the app, quit it and move {app} to the Trash. The admin app is a separate app and stays."
            )
        },
        mac_package: |app: &str, paths: &str, receipt: &str| {
            format!(
                "A package installed this app. To remove it, quit it and run these two commands as an administrator: sudo rm -rf {app} {paths} and sudo pkgutil --forget {receipt}. The admin app is a separate package and stays."
            )
        },
        other: |path: &str| {
            format!("The app runs from {path}. Delete it yourself when you no longer need it.")
        },
        cli_copy: |path: &str| {
            format!(
                "The command line tool copy {path} stays. Delete it when you no longer need it."
            )
        },
        path_windows: |folder: &str| {
            format!(
                "If you let the app add {folder} to your PATH, remove it in Windows Settings, System, About, Advanced system settings, Environment Variables."
            )
        },
        path_line: |comment: &str, profile: &str| {
            format!(
                "The line that ends with {comment} in {profile} adds it to your PATH. Delete that line when you no longer need it."
            )
        },
    },
    setup: SetupWords {
        plan_heading: "Signing does all of this",
        schedule_note: |policy: &str| {
            format!("{policy} You can turn automatic sending off later on the status screen.")
        },
        no_schedule: "The company did not define automatic sending. You send results by hand with Check now.",
        approve_title: "Finish setting up this device",
        approve_body: "IT approved this device. The steps that come next were not approved together with the signature, so approve them now. Nothing was done yet.",
        approve_heading: "Doing all of this",
        approve_later: "Not now",
        approve_run: "Do all of this",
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
