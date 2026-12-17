//! English wording: the texts the apps showed before the language choice existed.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use super::{CONNECT_WAIT_MINUTES, Clause, Policy, Probe};
use super::{
    CheckWords, ChromeWords, EngineWords, EntraWords, FailingWords, FleetWords, IssueWords,
    LinkWords, MenuWords, NoteWords, OpenStep, RemoveWords, ScheduleWords, ScreenWords, SentWords,
    SetupWords, StatusWords, ThemeWords, TimeWords, TrayWords, UpdateWords, Words,
};
use crate::lang::Lang;
use time::macros::format_description;

pub const WORDS: Words = Words {
    lang: Lang::En,
    tray: TrayWords {
        state_ok: "Automatic checks run",
        state_not_responding: "Automatic checks do not run",
        state_turned_off: "Automatic checks are off",
        state_not_set_up: "Not set up",
        state_blocked: "The gateway refused this device",
        last_check: |when: &str| format!("Last check: {when}"),
        last_check_unknown: "Last check: unknown time",
        no_check_yet: "No check yet",
        check_now: "Check now",
        checking: "Checking…",
        open_app: "Open OpenPact",
        hide: "Hide menu bar icon",
    },
    entra: EntraWords {
        on: |tenant: &str, auto_approve: bool| {
            let approval = if auto_approve {
                "devices approved automatically"
            } else {
                "devices wait for approval"
            };
            format!("Company sign-in: on · tenant {tenant}… · {approval}")
        },
        off: "Company sign-in: off",
        unknown: "Company sign-in: unknown (gateway does not report it)",
        copy_join_link: "Copy join link",
    },
    sent: SentWords {
        link: "Show what was sent",
        title: "Sent data",
        sent_to: |gateway: &str| format!("Sent to: {gateway}"),
        empty: "Nothing was sent yet.",
        damaged: "Part of the log could not be read. The sends below are the ones that could be read.",
        checks: |count: usize| match count {
            1 => "1 check".to_owned(),
            count => format!("{count} checks"),
        },
        accepted: "Accepted",
        denied: "Denied",
        no_verdict: "Answer not confirmed",
        what_sent: "What was sent",
        gateway_answer: "Gateway answer",
        raw_form: "Raw form",
        fingerprint: "Fingerprint (sha256)",
        unreadable: "The result in this send could not be verified. Its raw form is below.",
        show_older: "Show older",
        unknown_destination: "unknown",
        foreign_claim: "The result in this send is not from this device's identity, so it is not shown. Its raw form is below.",
        earlier_identity: "Signed with a different device key than the one registered now.",
        no_enrolment: "This computer is not registered, so the result in this send is not matched to it and is not shown. Its raw form is below.",
    },
    menu: MenuWords {
        check_updates: "Check for Updates…",
        quit: |name: &str| format!("Quit {name}"),
        window: "Window",
        minimize: "Minimize",
        close_window: "Close Window",
    },
    theme: ThemeWords {
        label: "Appearance",
        light: "Light",
        dark: "Dark",
        system: "System",
        save_failed: |error: &str| {
            format!("The app could not save your appearance choice: {error}")
        },
    },
    chrome: ChromeWords {
        terminal: "DETAILS FOR IT",
        show: "show",
        hide: "hide",
        copy: "Copy",
        copied: "Copied",
        copy_failed: "Copy failed",
        no_operations: "Nothing has run yet.",
        running: "running…",
        exit_code: |code| format!("Exit {code}"),
        exit_killed: "Exit: stopped by the app",
        exit_signal: "Exit: ended by a signal",
        not_started: "Not started",
        failed: "failed:",
        working: "Working…",
        waiting_for_job: "Waiting for the automatic check…",
        old_zip_copy: |path: &str| {
            format!(
                "An older copy of open-pact is at {path}. Quit it and move it to the Trash. If you open it again, the automatic checks stop getting updates."
            )
        },
        language_label: "Language",
        save_failed: |error: &str| format!("The app could not save your language choice: {error}"),
        load_failed: |error: &str| {
            format!("The app could not read your saved language choice: {error}")
        },
        settings_folder_unknown: "the settings folder is unknown",
        settings_damaged: "the settings file is damaged",
        busy: "Wait until the current step ends.",
        background_stopped: "The app stopped working in the background. Quit and open it again.",
        runtime_failed: |error: &str| {
            format!(
                "The app cannot start: {error}. Quit and open it again. If this repeats, tell IT."
            )
        },
        operations: &[
            ("Join preview", "Read the invitation"),
            ("Join", "Register"),
            ("Resume join", "Continue registration"),
            ("Company rules version", "Version of the company rules"),
            ("Accept preview", "Read the new rules"),
            ("Accept", "Agree to the new rules"),
            ("Schedule on", "Turn on automatic checks"),
            ("Schedule off", "Turn off automatic checks"),
            ("Update the command line tool", "Update the helper program"),
            ("Remove preview", "List what to remove"),
            ("Menu bar item", "Menu bar icon"),
            (
                "Replace the installed command line tool",
                "Replace the helper program",
            ),
            (
                "Move the scheduled job to the installed command line tool",
                "Move the background task",
            ),
            (
                "Move the scheduled task to the job program",
                "Move the background task",
            ),
            (
                "Install the command line tool",
                "Install the helper program",
            ),
            (
                "Schedule on --system (administrator)",
                "Install the computer-wide task (administrator)",
            ),
            (
                "Register the restart after an upgrade",
                "Reopen after updates",
            ),
        ],
    },
    update: UpdateWords {
        available: |version: &str| format!("A new version of open-pact ({version}) is available"),
        running: |version: &str| format!("Updating open-pact to {version}…"),
        still_running: |version: &str| {
            format!(
                "The installer for open-pact {version} is still running. This can take a few minutes. The app shows the result when it ends."
            )
        },
        failed: |version: &str, error: &str| {
            format!("The update to {version} did not work: {error}")
        },
        done: |version: &str| format!("open-pact {version} is installed."),
        restart_windows: |version: &str| {
            format!("open-pact {version} is installed. Restart Windows to finish the update.")
        },
        elevated: |version: &str| {
            format!(
                "open-pact {version} is available. This app runs as administrator and does not update itself. Close it and open it again without administrator rights."
            )
        },
        scoop_global: |version: &str| {
            format!(
                "open-pact {version} is available. This is a global Scoop install, so the app cannot update it. Run \"scoop update open-pact-desktop --global\" in PowerShell as administrator."
            )
        },
        update_button: "Update",
        whats_new_button: "What's new",
        whats_new_title: |version| format!("What's new in {version}"),
        updated: |version| format!("Updated to {version}"),
        close_button: "Close",
        notes_loading: "Loading the release notes…",
        notes_unavailable: "The release notes are unavailable.",
        release_page_button: "Open the release page",
        retry_button: "Try again",
        restart_button: "Restart open-pact",
        check_newer: |version: &str| format!("open-pact {version} is available."),
        check_newer_detail: |current: &str| format!("You have {current}."),
        check_later_button: "Later",
        check_installed: |version: &str| {
            format!("open-pact {version} is installed. Reopen the app to use it.")
        },
        check_current: "open-pact is up to date.",
        check_current_detail: |current: &str| format!("You have version {current}."),
        check_failed: "Cannot check for updates.",
        check_ok_button: "OK",
        cli_available: |latest: &str| {
            format!("A new version of the helper program ({latest}) is available")
        },
        app_update_brings_cli: ". Update the app to get it.",
        no_usable_version: "No update was found. Try again later.",
        no_installer: "This computer cannot be updated from the app. Ask IT for the new version.",
        uac_cancelled: "the administrator confirmation was cancelled, so nothing was installed",
        not_recorded: "the result could not be recorded",
        uac_cancelled_task: "the administrator confirmation was cancelled, so the task for the whole computer was not set up",
        not_published: "Scoop kept the old version, probably because the package is not published yet. Try again later",
    },
    link: LinkWords {
        not_join: "This link is not an open-pact invitation.",
        no_invitation: "The link has no invitation in it. Ask IT for a new link.",
        too_long: "The link is too long. Ask IT for a new link.",
        invalid: |why: &str| {
            format!("The invitation in this link does not work: {why}. Ask IT for a new one.")
        },
        gateway: |host: &str| format!("Company server: {host}"),
        unreadable_address: "unknown address",
        already_joined: "This computer is already registered with a company, so the app did not use the link.",
        unreadable_title: "The app cannot read its saved data",
        unreadable_body: "The app cannot tell if this computer is already registered, because it cannot read its saved data. The reason is below. Press Check again. If the problem stays, tell IT.",
        check_again: "Check again",
        unreadable: |why: &str| format!("The app could not read its saved data: {why}"),
        changed_while_read: "the saved data changed while the app read it; check again",
        link_unused_unreadable: |why: &str| {
            format!(
                "The app did not use the invitation link, because it could not read its saved data: {why}"
            )
        },
        reopens_with_invitation: "The app opens again with your invitation.",
        invitation_instruction: "Open the join link that IT sent you in your browser and sign in. The page opens open-pact with your invitation.",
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
        detail: |since: &str, elapsed: Option<&str>, deadline: &str| {
            let elapsed = elapsed.map_or_else(String::new, |text| format!(" ({text})"));
            format!("Failing since {since}{elapsed} · Deadline {deadline}")
        },
    },
    fleet: FleetWords {
        devices_heading: "Devices",
        compliant: "Compliant",
        in_grace: "In grace",
        non_compliant: "Non-compliant",
        inactive: "Inactive",
        waiting: "Waiting",
        no_waiting: "No device waits for approval.",
        latest_results: "Latest results",
        no_results: "No results yet.",
        no_failing: "No device fails a control.",
        time_over: "Time to fix is over",
        deadline: |time: &str| format!("Deadline {time}"),
        fail: "Fail",
        grace: "Grace",
        more: |count: usize| format!("{count} more"),
        show_all: |count: usize| format!("Show all {count}"),
        close: "Close",
    },
    remove: RemoveWords {
        button: "Remove open-pact",
        title: "Remove open-pact from this computer",
        intro: "This removes open-pact from your user account on this computer. You do not need administrator rights. Removing does not tell your company: ask IT to remove this computer from the company list too.",
        nothing_left: "There is nothing of open-pact left to remove for your account.",
        list_heading: "Removing does these steps",
        cancel: "Cancel",
        run: "Remove everything",
        lost_title: "Removing open-pact stopped",
        lost_body: |error: &str| {
            format!(
                "{}. The app cannot tell what is still here. Press Make a new list before you remove anything else.",
                error.trim_end_matches('.')
            )
        },
        new_list: "Make a new list",
        done_heading: "Done",
        left_heading: "Still on this computer",
        close: "Close",
        unconfirmed: "Removing ran, but the app cannot confirm the result.",
        removed: "open-pact is removed.",
        partly_removed: "Some of open-pact is still here.",
        kept: |path: &str| format!("Kept {path}: it is not the folder from the list you approved."),
        read_again_failed: |error: &str| {
            format!(
                "The app could not check this computer again, so the result is not confirmed: {error}"
            )
        },
    },
    notes: NoteWords {
        scoop: "To remove the app, run scoop uninstall open-pact-desktop. This removes the open-pact app and the IT admin app.",
        windows_installer: "To remove the app, open Windows Settings > Apps > Installed apps and uninstall open-pact client. Windows asks for an administrator. Tell IT first: IT must remove the computer-wide background task before the uninstall (docs/windows-machine-install.md, section Remove the package).",
        windows_folder: |folder: &str| {
            format!(
                "To remove the app, quit it and delete these files from {folder}: open-pact.exe, open-pact-admin.exe, open-pact-client.exe and open-pact-client-job.exe. Do not delete other files in that folder."
            )
        },
        mac_bundle: |app: &str| format!("To remove the app, quit it and move {app} to the Trash."),
        mac_package: |app: &str, paths: &str, receipt: &str| {
            format!(
                "IT installed this app as a package. To remove it, ask IT, or run these two commands as an administrator: sudo rm -rf {app} {paths} and sudo pkgutil --forget {receipt}."
            )
        },
        other: |path: &str| {
            format!("The app runs from {path}. Delete it when you no longer need it.")
        },
        cli_copy: |path: &str| {
            format!("The helper program {path} stays. Delete it when you no longer need it.")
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
        plan_heading: "When you press Agree and join, the app will:",
        schedule_note: |policy: &str| {
            format!("{policy} Your agreement includes these automatic checks.")
        },
        no_schedule: "Your company did not turn on automatic checks. Press Check now to send a result.",
        approve_title: "Finish setting up this computer",
        approve_body: "IT approved this computer. A few setup steps still need your OK. Nothing has been done yet.",
        approve_heading: "The app will:",
        approve_later: "Not now",
        approve_run: "Do these steps",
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
            "d" if number == "1" => Some("1 day".to_owned()),
            "d" => Some(format!("{number} days")),
            _ => None,
        },
        offset: super::utc_offset,
        short_date_time: |time| {
            time.format(format_description!(
                "[day padding:none] [month repr:short], [hour]:[minute]"
            ))
            .ok()
        },
        date: |time| {
            time.format(format_description!(
                "[day padding:none] [month repr:short] [year]"
            ))
            .ok()
        },
        short_date: |time| {
            time.format(format_description!("[day padding:none] [month repr:short]"))
                .ok()
        },
    },
    status: StatusWords {
        check_now: "Check now",
        checking: "Checking…",
        check_accepted: |at: &str| format!("Checked at {at}. Your company accepted the result."),
        check_rejected: |at: &str| {
            format!(
                "Checked at {at}. Your company did not accept the result; see the items on this screen."
            )
        },
        check_failed: "The check did not finish.",
        check_failed_busy: "The check did not finish. Another task of the app is still running.",
        system_job_works: |at: &str| {
            format!("The background job runs as the system. Last check: {at}.")
        },
        system_job_late: "The background job has not finished its check yet. Refresh the status in a moment.",
        refresh_status: "Refresh status",
        show_every_check: "Show all results",
        hide_every_check: "Hide all results",
        other_systems_rules: |count: i64| {
            format!(
                "+ {count} {} for other systems",
                if count == 1 { "rule" } else { "rules" }
            )
        },
        hide_other_systems: "Hide rules for other systems",
        schedule_details: |policy: &str, on: Option<bool>| {
            format!(
                "Automatic checks: {}. Schedule of the company rules: {}.",
                match on {
                    Some(true) => "on",
                    Some(false) => "off",
                    None => "unknown",
                },
                policy.trim_end_matches('.')
            )
        },
        last_result: "Last result",
        last_scheduled_result: "Last automatic result",
        none_saved_yet: "None yet",
        approval: "IT approval",
        scheduled_job: "Background task",
        menu_bar: "Show in menu bar",
        menu_bar_failed: |error: &str| format!("The menu bar item could not be changed: {error}"),
        install_job_administrator: "Install (needs administrator)",
        what_is_checked: "Company rules",
        signed_by_you: "You agreed to version",
        every_check: "All results",
        remove_copy: "Remove",
        runs: "runs",
        job_runs_stays: |path: &str, stays: &str| {
            format!("The background task runs {path}. It stays {stays}.")
        },
        stays_until_switch: "until the computer-wide task takes over",
        stays_while_job_runs: "while the background task uses it",
        all_users_machine_client: "the computer-wide copy that IT installed",
        other_copy: |copy: &str, runs_only: &str| {
            format!(
                "Another copy of the open-pact helper program is on this computer: {copy}. The background task uses only {runs_only}. Remove the other copy."
            )
        },
        install_for_computer_administrator: "Install for the whole computer (needs administrator)",
        press_install_for_computer: "Press Install for the whole computer (needs administrator) in the Background task row. Windows can ask for an administrator twice: once for the installer and once for the computer-wide task.",
        update_through_msi: "The helper program for the whole computer comes from the open-pact installer (MSI). Update open-pact through the installer.",
        client_by_it: "The helper program for the whole computer is not ready. IT can set it up. The exact steps are in the details for IT.",
        administrator_by_it: "This change needs administrator rights. The script for IT is in the details.",
        machine_copy: |path: &str| format!("Computer-wide copy, managed by IT: {path}"),
        output_of_removal: "What removing did",
        revoked_title: "IT removed this computer",
        revoked_body: "This computer no longer gets VPN access. If this is a mistake, ask IT.",
        rejected_title: "Your company refused the last check",
        rejected_no_reason: |sent: &str| {
            format!("Sent {sent}. Your company gave no reason. Tell IT.")
        },
        rejected_fix: |sent: &str| {
            format!("Sent {sent}. Fix the items below, then press Check now.")
        },
        changed_title: "Your company changed its rules",
        changed_body: "Review the new rules. Agreeing records that you accept them. Then the app checks this computer and sends the result at once.",
        change_names: &[
            ("disclosed_metadata", "What each check sends"),
            ("claim_retention", "How long results are kept"),
            ("claim_recipients", "Who receives the results"),
            ("data_controller", "Who is responsible for the data"),
            ("issuer", "Who issued the rules"),
            ("valid_from", "Rules valid from"),
            ("claim_max_age", "Results valid for"),
            ("unknown_grace", "Time to fix an unknown result"),
            ("min_trust_level", "Minimum protection of the computer key"),
            ("schedule", "Automatic checks"),
            ("log_witnesses", "Who confirms your company's records"),
            ("log_witness_quorum", "How many must confirm the records"),
            (
                "log_allows_split_views",
                "Records may differ between computers",
            ),
            ("log_checkpoint_max_age", "How old the records may be"),
        ],
        new_item: "new",
        was_item: |old: &str| format!("was {old}"),
        removed_item: "removed",
        widened_note: "The new rules change when the app checks or sends results. When automatic checks are on, they follow the new rules once you agree.",
        sending_not_on: "The manifest is signed, but automatic checks did not turn on.",
        widened_on_note: "Agreeing turns automatic checks on with the schedule shown.",
        later: "Later",
        review_and_sign: "Review and agree",
        company_rules: "Company rules",
        rules_title: "Your company's rules",
        rules_current: "Rules you agreed to",
        rules_history: "Earlier versions",
        rules_signed_here: "You signed this",
        rules_accepted_in_log: "Your agreement is in the log",
        rules_published: "Published by the company; this device's agreement is not shown in the log",
        rules_not_in_log: "The gateway's answer carries no log proof for this version",
        rules_not_stored: "Not shown by the gateway",
        rules_failed_unreadable: "Check failed: the text cannot be read",
        rules_failed_hash: "Check failed: the text does not match its fingerprint",
        rules_in_force: "In force per server",
        rules_first_version: "First version",
        rules_no_change: "No change in the rules",
        rules_more: "Older versions are not shown.",
        rules_unavailable: "The company's server does not offer the history yet. Ask IT to update it.",
        rules_alarm_title: "The history failed the log check",
        rules_dates: "Dates, version numbers and the version in force come from the company's server. The log confirms the text, not these.",
        rules_state_in_force: "In force",
        rules_state_waiting: "New version waiting",
        rules_state_unknown: "State unknown",
        rules_unknown_status: "The last status check did not confirm with the company's server that these rules are in force.",
        rules_unknown_differs: "The company's server now reports another version in force. Refresh the status.",
        rules_unknown_other_version: "The last check was for another version of the rules. Run the check again to confirm.",
        rules_split_views: "Your company's log settings allow split views: no independent witness has to sign the log, so this history cannot prove that other devices see the same one.",
        rules_no_earlier: "No earlier verified version shown",
        rules_fingerprint: "Fingerprint",
        rules_waiting_title: "A new version of the rules is waiting",
        rules_waiting_body: "Read what changes, then agree to it.",
        rules_agreed: |number: i64| format!("You agreed to version {number}"),
        rules_agreed_unknown: "Agreed version unknown",
        rules_verified: "Verified",
        rules_card_version: |number: i64| format!("version {number}"),
        rules_valid_from: |date: &str| format!("version from {date} applies"),
        rules_new_version: "New version",
        rules_waiting_pill: "Waiting for your consent",
        rules_waiting_pill_dated: |date: &str| format!("Waiting for your consent · by {date}"),
        pending_notice_title: "Accept the company's new rules.",
        pending_notice_title_dated: |date: &str| format!("Accept the new rules by {date}."),
        pending_notice_body: "Read what changes.",
        rules_checks_heading: "What the company checks",
        rules_col_rule: "Rule",
        rules_col_requires: "Company requires",
        rules_col_fix: "Time to fix",
        rules_this_computer: "this computer",
        rules_count: |count: usize| match count {
            1 => "1 rule".to_owned(),
            count => format!("{count} rules"),
        },
        rules_reference: "Source:",
        rules_no_description: "The company gave no explanation for this rule.",
        rules_none_here: "The company requires nothing for this system.",
        rule_about: &[
            (
                "os_auto_updates",
                "Updates that need a manual start often wait for weeks. Automatic updates add security fixes quickly. This is why the company asks that updates install on their own.",
            ),
            (
                "antimalware_realtime",
                "Without continuous protection, malware is found only when someone starts a scan. Until then it can do harm. This is why the company asks that your antivirus watches your files all the time.",
            ),
            (
                "antimalware_active_threats",
                "A threat that your antivirus found and did not remove is still dangerous. This is why the company asks that no such threat stays on the computer.",
            ),
            (
                "work_account",
                "An account with administrator rights lets malware change the whole system. This is why the company asks you to use an account without those rights for daily work.",
            ),
            (
                "uptime_days",
                "Some updates finish only after a restart. A computer that never restarts misses them. This is why the company asks you to restart the computer regularly.",
            ),
            (
                "disk_encryption",
                "If a lost or stolen computer has an unencrypted disk, whoever finds it can read all its files. This is why the company asks that the disk is encrypted. FileVault on a Mac, BitLocker on Windows and LUKS on Linux do this.",
            ),
            (
                "firewall",
                "A firewall blocks the network connections that the computer should not accept. Without it, anyone on the same network, such as in a café, can reach the computer. This is why the company asks that the firewall is on.",
            ),
            (
                "sip_enabled",
                "System Integrity Protection (SIP) stops programs from changing the most important parts of macOS. Without it, malware can change the system. This is why the company asks that it stays on.",
            ),
            (
                "gatekeeper",
                "Before an app from the internet starts for the first time, Gatekeeper checks that it comes from a known developer and that Apple has checked it. This is why the company asks that Gatekeeper stays on. You can still allow a single app by hand.",
            ),
            (
                "screen_lock",
                "An unlocked computer that nobody watches gives access to anyone nearby. This is why the company asks that the screen locks by itself after a short time.",
            ),
            (
                "os_supported",
                "The maker no longer releases updates for an old system, so nobody fixes its security holes. This is why the company asks you to use a version of the system that is still supported.",
            ),
            (
                "os_patch_age_days",
                "A computer that was not updated for a long time lacks the newest security fixes. This is why the company asks that the system is updated regularly.",
            ),
            (
                "password_set",
                "An account without a password lets in anyone who holds the computer. This is why the company asks that your account has a password.",
            ),
            (
                "auto_login",
                "With automatic sign-in, anyone who turns on the computer can reach your files without a password. This is why the company asks that automatic sign-in is off.",
            ),
            (
                "secure_boot",
                "Secure Boot makes sure that only trusted software loads at start-up. Without it, malware can replace the start-up software before the system runs. This is why the company asks that it is on.",
            ),
            (
                "antimalware_active",
                "A computer without a working antivirus has no defence against known malware. This is why the company asks that an antivirus runs on it.",
            ),
            (
                "preboot_auth",
                "A disk that unlocks by itself protects nothing when someone else holds the computer. This is why the company asks for a password or a PIN before the disk unlocks.",
            ),
            (
                "antimalware_signature_age_days",
                "An antivirus with old virus definitions cannot spot new malware. This is why the company asks that the definitions are updated regularly.",
            ),
            (
                "antimalware_full_scan_age_days",
                "A full scan can find malware that the continuous protection missed. This is why the company asks that it runs regularly.",
            ),
            (
                "web_protection",
                "A browser without protection opens fraud and malware sites. This is why the company asks that your browser has its protection against dangerous websites on.",
            ),
            (
                "log_oldest_record_days",
                "When the event log history is short, nobody can tell what happened on the computer before an incident. This is why the company asks that the log is kept long enough.",
            ),
            (
                "process_audit",
                "Windows can write a record each time a program starts. After an incident it shows what ran on the computer. This is why the company asks that this record is on.",
            ),
            (
                "remote_wipe",
                "A lost computer can be erased from a distance only when this is set up beforehand. This is why the company asks that remote wipe is on. On a Mac it is done through Find My.",
            ),
            (
                "powershell_logging",
                "Malware often runs as PowerShell scripts. A record of these scripts helps to find out what happened after an incident. This is why the company asks that PowerShell logging is on.",
            ),
            (
                "log_cleared",
                "An attacker who clears the event log hides what was done on the computer. This is why the company watches when the log was last cleared.",
            ),
            (
                "password_min_length",
                "Short passwords are easy to guess. This is why the company asks that your password has the required minimum length.",
            ),
        ],
        rules_sent_heading: "What is sent and to whom",
        rules_sent_what: "What is sent",
        rules_sent_to: "Sent to",
        rules_sent_keep: "How long",
        rules_kept_for: |time: &str| format!("the company keeps results for {time}"),
        rules_schedule: |policy: &str| {
            format!("{policy} Your agreement to the rules includes these automatic checks.")
        },
        rules_history_heading: "Version history",
        rules_version_name: |number: i64| format!("Version {number}"),
        rules_version_unknown: "Version unknown",
        rules_against: |number: i64| format!("Compared with version {number}"),
        rules_added: "Added",
        rules_changed: "Changed",
        rules_removed: "Removed",
        rules_remove_hint: "You will need a new invitation from IT to come back.",
        back_to_status: "Back",
        rules_not_checked: |reason: &str| format!("The history could not be checked: {reason}"),
        accepted_result: "accepted",
        denied_result: "denied",
        warnings_result: "accepted with warnings",
    },
    issue: IssueWords {
        last_denied: |at: &str| format!("Your company refused access on {at}."),
        last_accepted: |at: &str| format!("Your company accepted the last check on {at}."),
        last_other: |at: &str, other: &str| format!("Last result {at}: {other}."),
        no_result_yet: "Nothing sent is recorded on this computer yet.",
        all_good: "All good",
        action_needed: "Action needed",
        not_on_vpn: "Not connected to the company VPN",
        fix_one: "Fix 1 thing",
        fix_many: |count: i64| format!("Fix {count} things"),
        ring_rules: |count: i64| if count == 1 { "rule" } else { "rules" },
        ring_things: |count: i64| if count == 1 { "thing" } else { "things" },
        fix_below: "Fix the items below, then press Check now.",
        fix_below_one: "Fix the item below, then press Check now.",
        fix_below_unfixed: "Fix the items not marked Fixed, then press Check now.",
        fix_below_system: "Fix the items below.",
        fix_below_one_system: "Fix the item below.",
        fix_below_unfixed_system: "Fix the items not marked Fixed.",
        connect_vpn: "Connect to the company VPN, so that the next check reaches your company.",
        tell_it_now: "Tell IT now",
        keep_checkpoint: "Something on this computer does not match your company's records. Do not delete or reinstall anything. Tell IT now.",
        not_checked_yet: "Not checked yet",
        press_check_now: "Press Check now to see if this computer meets your company's rules.",
        access_ends: |left: &str, when: &str| {
            format!("Fix by {when} ({left}), or VPN access stops")
        },
        would_also_block: |left: &str, when: &str| {
            format!("Would also block VPN on {when} ({left})")
        },
        also_blocks_since: |when: &str| format!("Would also have blocked VPN since {when}"),
        access_ended: |when: &str| format!("VPN access stopped {when}"),
        refused_by_gateway: |when: &str| format!("Your company refused this on {when}"),
        now_on_device: |value: &str, checked: &str| {
            format!("Now on this computer: {value} (checked {checked})")
        },
        now_read_here: |value: &str| format!("Now on this computer: {value} (read now)"),
        required_row: |required: &str| format!("Required: {required}"),
        lock_sum: |source, first, after: &str, password: Option<&str>, total: &str| {
            use crate::words::{LockFirst, LockSource};
            let start = match (source, first) {
                (Some(LockSource::Battery), LockFirst::Display) => {
                    "On battery: the display turns off first"
                }
                (Some(LockSource::Adapter), LockFirst::Display) => {
                    "On power adapter: the display turns off first"
                }
                (None, LockFirst::Display) => "The display turns off first",
                (Some(LockSource::Battery), LockFirst::ScreenSaver) => {
                    "On battery: the screen saver comes first"
                }
                (Some(LockSource::Adapter), LockFirst::ScreenSaver) => {
                    "On power adapter: the screen saver comes first"
                }
                (None, LockFirst::ScreenSaver) => "The screen saver comes first",
                (Some(LockSource::Ups), LockFirst::Display) => {
                    "On UPS: the display turns off first"
                }
                (Some(LockSource::Ups), LockFirst::ScreenSaver) => {
                    "On UPS: the screen saver comes first"
                }
            };
            let more = password.unwrap_or("0");
            format!("{start}, {after} + password {more} = {total}.")
        },
        lock_now: |text: &str| format!("Your settings now: {text} Press Check now to send it."),
        lock_never_now: |text: &str| {
            format!(
                "Your settings now: {text} Turn on the password after the screen saver or display turns off."
            )
        },
        lock_never: |source| {
            use crate::words::LockSource;
            match source {
                Some(LockSource::Battery) => {
                    "On battery: this Mac does not lock automatically.".into()
                }
                Some(LockSource::Adapter) => {
                    "On power adapter: this Mac does not lock automatically.".into()
                }
                Some(LockSource::Ups) => "On UPS: this Mac does not lock automatically.".into(),
                None => "this Mac does not lock automatically.".into(),
            }
        },
        lock_counted: |minutes: &str| format!("(counted as {minutes})"),
        lock_read_saver: |value: &str, is_default: bool| {
            if is_default {
                format!("Screen saver: {value} (macOS default, not set)")
            } else {
                format!("Screen saver: {value}")
            }
        },
        lock_read_saver_off: "Screen saver: off",
        lock_read_display: |source, value: &str| {
            use crate::words::LockSource;
            match source {
                Some(LockSource::Battery) => format!("Turn display off on battery: {value}"),
                Some(LockSource::Adapter) => format!("Turn display off on power adapter: {value}"),
                Some(LockSource::Ups) => format!("Turn display off on UPS: {value}"),
                None => format!("Turn display off: {value}"),
            }
        },
        lock_read_password: |value: &str| format!("Password delay: {value}"),
        lock_read_immediate: "Immediately",
        lock_read_never: "never",
        lock_fix: |w, steps| {
            use crate::status_text::lock_span;
            use crate::words::{LockFix, LockSource};
            let mut sentences: Vec<String> = steps
                .iter()
                .map(|step| match step {
                    LockFix::Saver(secs) => {
                        let span = lock_span(w, *secs);
                        format!(
                        "Set System Settings > Wallpaper > Screen Saver… > Start Screen Saver… (on macOS 15 and older: System Settings > Lock Screen > Start Screen Saver when inactive) to {span} or less."
                        )
                    }
                    LockFix::Display(source, secs) => {
                        let span = lock_span(w, *secs);
                        let row = match source {
                            Some(LockSource::Battery) => "Turn display off on battery when inactive",
                            Some(LockSource::Adapter) => {
                                "Turn display off on power adapter when inactive"
                            }
                            Some(LockSource::Ups) => "Turn display off on UPS when inactive",
                            None => "Turn display off when inactive",
                        };
                        format!("Set System Settings > Lock Screen > {row} to {span} or less.")
                    }
                    LockFix::Password => "Set System Settings > Lock Screen > Require password after screen saver begins or display is turned off to Immediately.".into(),
                })
                .collect();
            sentences.push("Ask IT for the longest time it allows.".into());
            sentences.join(" ")
        },
        company_rejected: |when: &str| format!("Company check: rejected {when}"),
        company_answered: |when: &str| format!("Company check: answered {when}"),
        fixed_waiting: "Fixed, waiting for the company check",
        to_fix: "To fix",
        needs_admin: "Needs administrator",
        why_label: "Why",
        fix_label: "What to set",
        copy_command: "Copy command",
        run_command: "Run as administrator",
        run_unknown: "Unconfirmed: the app could not tell how the command ended.",
        run_restart: "Restart the computer. The new lock time applies after a restart.",
        run_not_needed: "Nothing was changed: this computer already has its own setting here, and this app keeps it. The check shows whether it is enough.",
        run_could_not_read: "Windows did not let open-pact read the current value, so nothing was changed. Run the command below in PowerShell as administrator.",
        recovery_question: "Is the recovery key of the system drive saved outside this computer? If you forget the PIN, only that key opens the drive.",
        recovery_saved: "Yes, it is saved",
        recovery_not_yet: "Not yet",
        continue_in_bitlocker: "Windows now offers a startup PIN. If you have not set it yet, open BitLocker Drive Encryption, set it there, and run the check again.",
        run_failed: |code: i32| format!("The command ended with exit code {code}."),
        open_settings: "Open settings",
        now_label: "Now on this computer",
        required_label: "Required",
        checked_at: |when: &str| format!("checked {when}"),
        read_now_note: "read now",
        fixes_wait: "Fixes wait for the company check",
        pending_title: "Accept the company's new rules",
        pending_body: "The company requires you to accept them.",
        pending_body_dated: |date: &str| {
            format!(
                "The company requires you to accept them by {date}. After that, access to the company network ends."
            )
        },
        nearest_deadline: |date: &str| format!("Nearest deadline {date}."),
        resolve_many: |count: i64| format!("Resolve {count} things"),
        could_not_be_read: |name: &str| format!("The app could not check {name}"),
        finding: |name: &str, value: &str, required: &str| {
            format!("{name} is {value}, it must be {required}")
        },
        at_least: |sentence: &str, limit: &str| format!("{sentence}, at least {limit} needed"),
        at_most: |sentence: &str, limit: &str| format!("{sentence}, at most {limit} allowed"),
        five_minutes_or_less: "5 minutes or less",
        install_job: "Install",
        turn_off_job: "Remove task",
        retry: "Retry",
        review_changes: "Review new rules",
        set_min_length: |length: &str| format!("Set minimum length to {length}…"),
        not_changed: "Not changed.",
        policy_changed: "The password rule changed while you confirmed. Nothing was changed. Try again.",
        unconfirmed: "Changed, but the app could not confirm it. Press Check now to confirm.",
        result_unknown: "Unconfirmed: the app could not tell whether the rule changed. Press Check now.",
        another_change: "Another change of the password length is running. Try again in a moment.",
        password_hint_no_button: "This is a rule of this computer, not your password. Ask whoever manages this computer, or set it in a configuration profile.",
        job_check: "Background task",
        machine_client: "Computer-wide copy",
        control_names: &[
            ("os_auto_updates", "Automatic updates"),
            ("antimalware_realtime", "Real-time malware protection"),
            ("antimalware_active_threats", "Threats found"),
            ("disk_encryption", "Disk encryption"),
            ("firewall", "Firewall"),
            ("sip_enabled", "System Integrity Protection"),
            ("gatekeeper", "Gatekeeper"),
            ("screen_lock", "Screen lock"),
            ("os_supported", "Supported system version"),
            ("os_patch_age_days", "System updates"),
            ("password_set", "Password"),
            ("password_min_length", "Minimum password length"),
            ("auto_login", "Automatic login"),
            ("secure_boot", "Secure boot"),
            ("antimalware_active", "Antivirus"),
            ("preboot_auth", "Password at startup"),
            ("antimalware_signature_age_days", "Antivirus updates"),
            ("antimalware_full_scan_age_days", "Last full virus scan"),
            ("web_protection", "Safe browsing"),
            ("log_oldest_record_days", "Event log history"),
            ("process_audit", "Process auditing"),
            ("remote_wipe", "Remote wipe"),
            ("powershell_logging", "PowerShell logging"),
            ("log_cleared", "Event log cleared"),
        ],
        measures: &[
            (
                "password_min_length",
                "Passwords can be as short as {} characters",
            ),
            ("os_patch_age_days", "System updates are {} days old"),
            (
                "antimalware_signature_age_days",
                "Antivirus updates are {} days old",
            ),
            (
                "antimalware_full_scan_age_days",
                "The last full virus scan was {} days ago",
            ),
            ("log_oldest_record_days", "The event log covers {} days"),
        ],
        approved: "Approved",
        approved_last_known: "Approved (last known, not checked now)",
        waiting_for_it: "Waiting for IT",
        removed_by_it: "Removed by IT",
        not_enrolled: "Not registered",
        job_turned_off: "Turned off",
        job_not_set_up: "Not set up",
        job_installed_not_checked: "Installed (not checked yet)",
        job_unknown: "Unknown",
        job_needs_update: "Needs repair",
        job_needs_installation: "Not installed",
        job_installed: "Working",
        job_leftover: "Left over (remove it)",
        same_list: "Same as your company's current rules",
        list_differs: "Your company changed the rules",
        library: LIBRARY,
    },
    check: CheckWords {
        translated: true,
        grace_ended: "Time to fix is over",
        grace_ends: |left: &str, when: &str| format!("Fix {left} ({when})"),
        in_days: |days: i64| format!("in {days} days"),
        in_one_day: "in 1 day",
        in_day_and_hours: |hours: i64| format!("in 1 day {hours} h"),
        in_hours: |hours: i64| format!("in {hours} h"),
        in_minutes: |minutes: i64| format!("in {minutes} min"),
        app_version: "App version",
        app_version_detail: "Your company cannot read the app version. Update open-pact or tell IT.",
        version_too_old: |version: &str, minimum: &str| {
            format!("App version {version}; {minimum} or newer is required")
        },
        not_reported_on: |os: &str| format!("Not checked, but required on {os}"),
        new_rule_waits: "New company rule. Review it and agree to it.",
        unreadable_value: "Could not check",
        age_days: |days: i64| format!("{days} {} old", if days == 1 { "day" } else { "days" }),
        days: |days: i64| format!("{days} {}", if days == 1 { "day" } else { "days" }),
        characters: |count: i64| {
            format!(
                "{count} {}",
                if count == 1 {
                    "character"
                } else {
                    "characters"
                }
            )
        },
        minutes: |minutes: i64| {
            format!(
                "{minutes} {}",
                if minutes == 1 { "minute" } else { "minutes" }
            )
        },
        at_most: |limit: &str| format!("at most {limit} allowed"),
        at_least: |limit: &str| format!("at least {limit} needed"),
        must_be: |label: &str, wanted: &str| format!("{label}, must be {wanted}"),
        one_of: |list: &str| format!("one of {list}"),
        or_else: |limit: &str, other: &str| format!("{limit}, or {other}"),
        lines: &[],
        not_required: "not required",
        on_systems: |systems: &str| format!("on {systems}"),
        time_to_fix: |span: &str| format!("time to fix {span}"),
        reports: |values: &str| format!("reports {values}"),
        whole_number: |min: &str, max: &str| format!("whole number {min} to {max}"),
        utc_time: "UTC time",
        check_version: |version: &str| format!("check version {version}"),
        check_name: |name: &str| format!("check {name}"),
        names: &[
            ("Active threats", "Active threats"),
            ("Antimalware active", "Antivirus on"),
            ("Antimalware real-time", "Antimalware real-time"),
            ("Antimalware signatures", "Antivirus updates"),
            ("Automatic login", "Automatic login"),
            ("Automatic OS updates", "Automatic updates"),
            ("Disk encryption", "Disk encryption"),
            ("Firewall", "Firewall"),
            ("Gatekeeper", "Gatekeeper"),
            ("Log cleared", "Event log cleared"),
            ("Malware scan age", "Last full virus scan"),
            ("Oldest log record", "Event log history"),
            ("OS updates", "System updates"),
            ("Password policy", "Minimum password length"),
            ("Password set", "Password"),
            ("PowerShell logging", "PowerShell logging"),
            ("Pre-boot login", "Password at startup"),
            ("Process audit", "Process audit"),
            ("Remote wipe", "Remote wipe"),
            ("Screen lock", "Screen lock"),
            ("Secure boot", "Secure boot"),
            ("Supported OS", "Supported system version"),
            ("System Integrity Protection", "System Integrity Protection"),
            ("Uptime", "Time since restart"),
            ("Web protection", "Safe browsing"),
            ("Work account", "Account type"),
        ],
        values: &[
            ("User secret", "Password or PIN"),
            ("Hardware only", "Chip only, no password"),
            ("Not applicable", "Does not apply"),
            ("n/a", "does not apply"),
        ],
    },
    screen: ScreenWords {
        install_title: "Set up open-pact",
        install_intro: "The app copies its helper program to a fixed place on this computer. The checks then keep working when you move or update the app.",
        bundled_tool: "Included helper program",
        command_line_tool: "Helper program",
        version: "Version",
        system_job_here: "IT set up the automatic checks for the whole computer. This copy does not run them.",
        system_job_elsewhere: "If IT sets up automatic checks for the whole computer, they use IT's copy instead of this one.",
        also_terminal: "Also add it to Terminal (for IT and developers)",
        path_note: "You can skip this. If you turn it on, open a new Terminal window after setup.",
        install_continue: "Set up and continue",
        install_runs: "copies the helper program, then runs",
        join_title: "Join your company",
        invitation_label: "Invitation",
        invitation_disclosure: "I have an invitation line",
        invitation_source: "The IT team of the company you work for sends you the invitation. It is an open-pact://join… link or text that starts with opi1:.",
        continue_button: "Continue",
        and_more: |count: usize| format!("and {count} more"),
        show_all: "Show all",
        asks_to_check: |name: &str| format!("{name} wants to check this computer"),
        company_key: "Company identity",
        key_matches: "matches your invitation",
        key_differs: "does not match your invitation. Do not continue. Tell IT.",
        sent_to_company: |list: &str| format!("Each check sends your company: {list}."),
        cancel: "Cancel",
        sign_and_join: "Agree and join",
        needs_admin_title: "Administrator rights needed",
        needs_admin_body: |tail: &str| {
            format!(
                "To join, Windows needs administrator rights once. Nothing was sent. Press Restart as administrator and sign in with your everyday account. If Windows asks for someone else's password, ask IT. {tail}"
            )
        },
        paste_again: "Then paste the invitation again.",
        restart_as_admin: "Restart as administrator",
        joining_title: "Joining your company",
        closing_safe: "You can close this window. Open the app again later to see if IT approved this computer.",
        device_code: |code: &str| format!("Computer code {code}. Send it to IT."),
        system_wait: "Automatic checks wait for IT. IT must install the computer-wide copy or remove the old task. Then press Install.",
        loading_title: "Opening open-pact",
        open_step: |step: OpenStep| match step {
            OpenStep::Tool => "Checking the helper program",
            OpenStep::Gateway => "Contacting your company and reading this computer's status",
            OpenStep::Job => "Moving the background task",
            OpenStep::Copies => "Looking for other copies of the helper program",
        },
        package_tool_missing: |path: &str| {
            format!(
                "The helper program inside the app is missing: {path}. Install open-pact again."
            )
        },
    },
    engine: EngineWords {
        tool_replaced: |path: &str, version: &str| format!("{path} is now {version}"),
        device_key_file: |path: &str, reason: Option<&str>| {
            let why = match reason {
                Some("no_usable_tpm") => " The reason: no usable TPM was found.",
                Some("software_key_asked") => {
                    " The reason: you asked for a key file (--software-key)."
                }
                Some("existing_file") => " The reason: this computer already had this key file.",
                _ => "",
            };
            format!("The device key is stored in the file {path}.{why}")
        },
        #[cfg(feature = "client")]
        retarget_done: |done: open_pact_client::Retarget| {
            match done {
                open_pact_client::Retarget::Changed => {
                    "The background task now runs the job program."
                }
                open_pact_client::Retarget::NotWindows => {
                    "This is not Windows, so there is no task to move."
                }
                open_pact_client::Retarget::NoTask => "No background task was found for this home.",
                open_pact_client::Retarget::Disabled => {
                    "The background task is turned off, so it was not changed."
                }
                open_pact_client::Retarget::SystemTask => "The computer-wide task stays as it is.",
                open_pact_client::Retarget::NotConsoleClient => {
                    "The background task already runs another program, so it was not changed."
                }
                open_pact_client::Retarget::NoJobProgram => {
                    "The job program is not beside the console client, so the task was not changed."
                }
            }
            .to_owned()
        },
        system_job_finished: "The administrator step finished. The main screen shows if the computer-wide task is working.",
        computer_installed: "open-pact is installed for the whole computer. The main screen shows if the computer-wide task can be set up now.",
        computer_install_restart: "open-pact is installed for the whole computer. Restart Windows to finish it.",
        verdicts: &[("alarm", "serious problem")],
        not_installed: "the helper program is not set up yet",
        accepted: "accepted",
        opened: |verdict: &str, others: usize| {
            format!("{verdict}, other copies of the helper program: {others}")
        },
        preview: |company: &str, matches: bool| {
            format!(
                "{company}, company identity {}",
                if matches { "matches" } else { "does not match" }
            )
        },
        needs_admin: "needs administrator rights; nothing was sent",
        removing_program: "Removing the program…",
        program_left: "Remove the program (MSI)",
        restarted: "the administrator copy of the app started",
        denied: |reasons: &str| format!("denied: {reasons}"),
        check_failed: |why: &str| format!("check failed: {why}"),
        changes: |count: usize| format!("{count} changes"),
        steps_notes: |steps: usize, notes: usize| format!("{steps} steps, {notes} notes"),
        steps_done_left: |done: usize, left: usize| format!("{done} steps done, {left} left"),
        failed: |why: &str| format!("failed: {why}"),
        manifest_changed: "your company changed its rules; you agreed to nothing",
        waits_for_approval: |steps: usize| format!("{steps} steps wait for approval"),
        joined: |approval| {
            use open_pact_core::DeviceStatus;
            match approval {
                Some(DeviceStatus::Approved) => "registered, approved",
                Some(DeviceStatus::Pending) => "registered, waiting for approval",
                Some(DeviceStatus::Revoked) => "registered, revoked",
                None => "registered",
            }
            .into()
        },
        unknown: |why: &str| format!("unknown: {why}"),
    },
    schedule: ScheduleWords {
        prefix: "Automatic checks: ",
        render: Some(policy),
    },
};

/// The words that end a schedule sentence.
const AT_ONCE: &str = "and at once when a result gets worse or a failing rule passes again";

/// "every hour", "every 2 h", "every 55 min": how often, from the minutes.
fn every(minutes: u32) -> String {
    if minutes.is_multiple_of(60) {
        format!("every {} h", minutes / 60)
    } else {
        format!("every {minutes} min")
    }
}

fn probe(probe: &Probe) -> String {
    match probe.name {
        Some(name) => format!("{name} at {}", probe.address),
        None => probe.address.to_owned(),
    }
}

/// The addresses of the VPN part, joined with " or ".
fn probe_list(probes: &[Probe]) -> String {
    probes.iter().map(probe).collect::<Vec<_>>().join(" or ")
}

fn clause(clause: &Clause) -> String {
    match clause {
        Clause::Vpn {
            probes,
            check_minutes,
            send_minutes,
        } => format!(
            "on the company VPN ({}) it checks {}; when it sees that you connected, it runs a check and sends the result at once unless the company answered less than {} min ago; it also sends when a result gets worse or when a failing rule passes again, and at least {}",
            probe_list(probes),
            every(*check_minutes),
            CONNECT_WAIT_MINUTES,
            every(*send_minutes)
        ),
        Clause::Always { minutes } => format!("on any network {}, {AT_ONCE}", every(*minutes)),
    }
}

/// The schedule sentence of a signed manifest, in plain English.
fn policy(policy: &Policy) -> String {
    match policy {
        Policy::Flat {
            probe: Some(place),
            minutes,
        } => format!(
            "{} while you are on the company VPN ({}), {AT_ONCE}",
            every(*minutes),
            probe(place)
        ),
        Policy::Flat {
            probe: None,
            minutes,
        } => format!("{} on any network, {AT_ONCE}", every(*minutes)),
        Policy::Clauses(clauses) => clauses.iter().map(clause).collect::<Vec<_>>().join("; "),
    }
}

/// The plain English text of what the client library sends in English: see
/// `IssueWords::library`. A text that the table does not list stays as the library wrote it.
const LIBRARY: &[(&str, &str)] = &[
    (
        "Sign the manifest {} with your owner key {}.",
        "Record that you agree to your company's rules (version {}, your key {}).",
    ),
    (
        "Create the device key in the Secure Enclave ({} names it). A Mac without one gets a key file instead.",
        "Create a key for this computer in the Mac's security chip ({}). A Mac without one gets a key file instead.",
    ),
    (
        "Create the device key in the TPM ({} names it).",
        "Create a key for this computer in the security chip (TPM, {}).",
    ),
    (
        "Create the device key as a file: {}.",
        "Create a key for this computer in a file: {}.",
    ),
    (
        "Enrol this device at {} and wait until IT approves it.",
        "Register this computer with {} and wait for IT to approve it.",
    ),
    (
        "Enrol this device at {}. This command does not wait for IT to approve it.",
        "Register this computer with {}. IT approves it later.",
    ),
    (
        "After IT approves it, turn on automatic sending. {schedule}. The job is the {}.",
        "After IT approves it, the app starts the checks. {}.",
    ),
    (
        "After IT approves it, stop the job that runs now: turn off automatic sending. The job is the {} (this account cannot read SYSTEM jobs, so it cannot check that job: IT verifies it from an elevated prompt before it is removed).",
        "After IT approves it, turn off the old automatic checks ({}). IT checks the computer-wide task before it is removed.",
    ),
    (
        "After IT approves it, stop the job that runs now: turn off automatic sending. The job is the {}.",
        "After IT approves it, turn off the old automatic checks ({}).",
    ),
    (
        "Run the checks and send the first claim.",
        "Run the first check and send the result.",
    ),
    (
        "Send the first check under the manifest {}.",
        "Send the first result under the rules you agreed to ({}).",
    ),
    (
        "The manifest hash that you gave differs from the signed manifest.",
        "The rules you reviewed are not the rules you agreed to. Review them again.",
    ),
    (
        "You signed it after you approved the first send.",
        "You agreed to them after you approved the first result.",
    ),
    (
        "No approval of the first send is saved for this device.",
        "You have not approved sending the first result.",
    ),
    (
        "What this device would do changed after you read the list. Read the new list and approve it again: {}. Nothing was done.",
        "The steps changed after you read them. Read the new list and approve it again: {}. Nothing was done.",
    ),
    (
        "Review and sign the manifest",
        "Review and agree to the rules",
    ),
    ("Enrol this device", "Register this computer"),
    ("Wait for IT approval", "Wait for IT to approve"),
    ("Set up this device", "Set up this computer"),
    ("First check and claim", "First check"),
    (
        "Waiting for the scheduled job",
        "Waiting for the automatic check",
    ),
    ("manifest_hash", "rule version"),
    (
        "device_pseudonym",
        "a pseudonymous computer ID that your company can link to this computer's record",
    ),
    ("device_key", "computer key"),
    ("nonce", "one-time code"),
    ("client_version", "app version"),
    ("os", "operating system"),
    ("trust_level", "protection level of the computer key"),
    ("vpn_certificate_request", "request for a VPN certificate"),
    ("virtualized", "whether it is a virtual machine"),
    ("log_checkpoint", "position in your company's records"),
    (
        "Saved scheduled log alarm: {}",
        "An automatic check found a problem with your company's records: {}",
    ),
    (
        "This device is not enrolled.",
        "This computer is not registered with your company.",
    ),
    (
        "The signed local manifest is unavailable: {}",
        "The app cannot read the rules you agreed to: {}",
    ),
    (
        "Automatic sending is on, but the signed manifest has no schedule.",
        "Automatic checks are on, but your company's rules do not say when to run them.",
    ),
    (
        "Automatic sending is off, but the signed manifest has a schedule.",
        "Automatic checks are off, but your company's rules set a schedule for them.",
    ),
    ("Turn automatic sending on.", "Turn automatic checks on."),
    (
        "No automatic claim runs until sending is on.",
        "No automatic check runs until you turn them on.",
    ),
    (
        "The OS job could not be inspected.",
        "The app could not check the background task.",
    ),
    (
        "The gateway enforces a manifest you have not signed.",
        "Your company changed its rules. You have not agreed to the new rules yet.",
    ),
    (
        "The signed VPN probe failed.",
        "The app cannot reach your company network.",
    ),
    (
        "Live approval and manifest agreement could not be confirmed.",
        "The app could not reach your company to confirm your status.",
    ),
    (
        "An installation record remains while automatic sending is off.",
        "Automatic checks are off, but their setup is still on this computer.",
    ),
    (
        "The job last reported a changed manifest: {}",
        "The last automatic check found new company rules: {}",
    ),
    (
        "This device waits for IT approval.",
        "This computer is waiting for IT to approve it.",
    ),
    (
        "IT revoked this device. It cannot send claims. Contact IT.",
        "IT removed this computer. It cannot send results. Contact IT.",
    ),
    (
        "The local claim log has {} damaged records; the latest outcome is unknown.",
        "The app's record of sent results is damaged ({} entries). The last result is unknown.",
    ),
    (
        "No claim response is recorded yet.",
        "No answer from your company is recorded yet.",
    ),
    (
        "The last claim response is unconfirmed.",
        "An answer may have come, but the app could not confirm it.",
    ),
    (
        "The gateway denied the last claim without a reason.",
        "Your company refused the last check and gave no reason.",
    ),
    (
        "The saved claim belongs to another device.",
        "The saved result belongs to another computer.",
    ),
    (
        "The recorded claim is stale or has a future time.",
        "The saved result is too old or has a wrong time.",
    ),
    (
        "The saved claim signature could not be verified.",
        "The app could not verify the saved result.",
    ),
    (
        "The machine client is not installed.",
        "The computer-wide copy is not installed.",
    ),
    (
        "The machine client is not protected.",
        "The computer-wide copy is not protected against changes.",
    ),
    (
        "The machine client cannot be read.",
        "The app cannot read the computer-wide copy.",
    ),
    (
        "The machine client is older than this client.",
        "The computer-wide copy is older than this app.",
    ),
    (
        "A SYSTEM task for this home is not the machine client's. open-pact does not change it.",
        "Another computer-wide task for this account is in the way. open-pact does not change it. Tell IT.",
    ),
    (
        "Automatic sending is on, but its job needs installation or update.",
        "Automatic checks are on, but the background task is not installed on this computer.",
    ),
    (
        "A job or saved state remains while automatic sending is off.",
        "Automatic checks are off, but their background task is still on this computer.",
    ),
    (
        "Automatic sending waits for the SYSTEM job.",
        "Automatic checks wait for IT to set up the computer-wide task.",
    ),
    (
        "Keep the last checkpoint and tell IT.",
        "Do not delete or reinstall anything. Tell IT now.",
    ),
    ("Get an invitation from IT.", "Ask IT for an invitation."),
    (
        "Finish the manifest review.",
        "Review the new rules and agree to them.",
    ),
    ("Turn automatic sending off.", "Turn automatic checks off."),
    (
        "Inspect automatic sending before relying on it.",
        "Ask IT to check the automatic checks.",
    ),
    (
        "Review the changes and sign if you agree.",
        "Review the new rules and agree to them if they are acceptable.",
    ),
    (
        "Connect the company network and retry.",
        "Connect to the company network, then press Retry.",
    ),
    (
        "Connect the company VPN, then retry.",
        "Connect to the company VPN, then press Retry.",
    ),
    ("Remove the job and its saved state.", "Press Remove task."),
    (
        "Refresh status online, then review the manifest if it still differs.",
        "Press Retry. If the rules are still different, press Review new rules.",
    ),
    (
        "Continue enrolment and wait for IT.",
        "Finish joining and wait for IT.",
    ),
    (
        "Keep the file and tell IT.",
        "Do not delete the file. Tell IT.",
    ),
    (
        "Keep the log and tell IT.",
        "Do not delete the record. Tell IT.",
    ),
    (
        "Run the signed checks and send the first claim.",
        "Press Check now to send the first result.",
    ),
    (
        "Refresh with a new check. Keep the log if the failure repeats.",
        "Press Check now. If this happens again, do not delete the record. Tell IT.",
    ),
    (
        "Tell IT and retry the check.",
        "Tell IT, then press Check now.",
    ),
    (
        "Check the device clock, then send a new claim.",
        "Check that the computer's date and time are correct, then press Check now.",
    ),
    (
        "From an elevated prompt, install the job for the signed schedule.",
        "Press Install (needs administrator).",
    ),
    (
        "Install the job for the signed schedule.",
        "Install the background task for your company's schedule.",
    ),
    (
        "Fix the reported item. Tell IT if the cause is unclear.",
        "Fix this item. If you do not know how, tell IT.",
    ),
    (
        "Update open-pact-client to the required version or newer.",
        "Update open-pact to the newest version.",
    ),
    ("Review now.", "Do this now."),
    ("Not applicable before enrolment.", ""),
    ("Before the next claim.", "Before the next check."),
    (
        "No automatic claim can run under this manifest.",
        "Automatic checks cannot run until this is fixed.",
    ),
    (
        "Before relying on automatic sending.",
        "Before you rely on automatic checks.",
    ),
    (
        "Unknown; new controls can already be in grace.",
        "Unknown. New rules may already have a deadline.",
    ),
    (
        "Unknown while the consistency proof is unavailable.",
        "Unknown until your company confirms its records.",
    ),
    (
        "No grace deadline follows from the VPN probe.",
        "This does not shorten your time to fix.",
    ),
    (
        "Unknown while the gateway cannot be reached.",
        "Unknown until the app reaches your company.",
    ),
    ("No grace deadline.", "No deadline."),
    (
        "Unknown; the saved job note has no grace deadline.",
        "Unknown.",
    ),
    (
        "IT has not supplied an approval deadline.",
        "IT did not set a deadline.",
    ),
    ("Revoked now.", "Access has stopped."),
    (
        "Revoked now if the saved state is current.",
        "Access has probably stopped.",
    ),
    (
        "Review before trusting this evidence.",
        "Ask IT before you trust this result.",
    ),
    (
        "Review before trusting claim history.",
        "Ask IT before you trust earlier results.",
    ),
    (
        "Unknown until the gateway answers a claim.",
        "Unknown until your company answers a check.",
    ),
    (
        "Unknown; a lost response does not prove rejection.",
        "Unknown. A missing answer does not mean your company refused the check.",
    ),
    (
        "The gateway denied that claim at the recorded time.",
        "Your company refused that check.",
    ),
    (
        "Claim validity ends at {}.",
        "The last result is valid until {}.",
    ),
    (
        "Before the next automatic claim can run.",
        "Do this before the next automatic check.",
    ),
    (
        "Exact deadline unknown; the gateway warning gives no time.",
        "The exact deadline is unknown.",
    ),
    (
        "Exact deadline unknown; the claim time is unreadable.",
        "The exact deadline is unknown.",
    ),
    ("report only", "checked, not required"),
    (
        "unknown without a signed manifest",
        "unknown until you agree to the rules",
    ),
    (
        "none; the signed manifest defines no automatic sending",
        "off: your company did not set automatic checks",
    ),
    (
        "An accepted saved response does not prove a verified certificate install.",
        "An accepted result does not prove that the VPN certificate was installed.",
    ),
    (
        "Exact grace deadlines are unavailable; the gateway returns text, not first-failure times.",
        "The exact deadlines to fix are not known.",
    ),
    (
        "Automatic sending consent is unknown because device.json is damaged.",
        "The app cannot tell if you turned automatic checks on, because a settings file is damaged.",
    ),
    (
        "busy: another command changed this device during status",
        "busy: something else changed open-pact while the app read it; try again",
    ),
    (
        "Local mode makes no network or OS job queries.",
        "The app did not contact your company for this view.",
    ),
    (
        "Approval, manifest agreement, and live VPN state can have changed.",
        "Your approval, the rules and the VPN state may have changed since.",
    ),
    (
        "Gateway refresh failed: {}",
        "The app could not reach your company: {}",
    ),
    (
        "The gateway company key differs from the pinned key.",
        "Your company's key differs from the one saved when you registered. Do not continue. Tell IT.",
    ),
    (
        "The gateway manifest signature did not verify.",
        "The app could not verify the company rules. Tell IT.",
    ),
    (
        "No consistency proof from the gateway: {}",
        "Your company could not confirm its records: {}",
    ),
    (
        "no consistency proof from the gateway: {}",
        "your company could not confirm its records: {}",
    ),
    (
        "the company key changed: pinned {}, gateway now shows {}",
        "your company's identity changed: was {}, now {}",
    ),
    (
        "the log key changed: pinned {}, gateway now shows {}",
        "your company's record key changed: was {}, now {}",
    ),
    (
        "SYSTEM job; installation and protected state not inspected",
        "computer-wide task; not checked",
    ),
    (
        "a SYSTEM task that is not the machine client's; OS checked now",
        "another computer-wide task is in the way",
    ),
    (
        "The scheduled job is out of date. Run `{} schedule on`.",
        "The background task is out of date. Press Install.",
    ),
    (
        "Turn off automatic sending: remove the {}.",
        "Turn off automatic checks: remove the {}.",
    ),
    (
        "Remove the menu bar item ({}).",
        "Remove the icon in the menu bar ({}).",
    ),
    (
        "Delete the device key ({}). This device can no longer sign claims.",
        "Delete this computer's key ({}). This computer can then no longer send results.",
    ),
    (
        "Delete the client files in {}: {}. Then delete the folders {} when they are empty.",
        "Delete the open-pact files in {}: {}. Then delete the empty folders {}.",
    ),
    (
        "Delete the client files in {}: {}.",
        "Delete the open-pact files in {}: {}.",
    ),
    (
        "The lock file {} stays. It is empty. Every command of open-pact for this home uses it, so it is never deleted. Delete it by hand when you do not use open-pact on this computer anymore.",
        "The empty file {} stays. Delete it when you no longer use open-pact on this computer.",
    ),
    (
        "{} still lists this device ({}). It is not revoked. Ask IT to revoke it.",
        "{} still lists this computer ({}). Ask IT to remove it.",
    ),
    (
        "Then remove the program itself: {words}.",
        "Then remove the program: {}.",
    ),
    (
        "The TPM key stays: this account cannot delete it. Only {words} may remove it, with `{} delete-device-key`.",
        "The computer's key in the security chip (TPM) stays, because your account cannot delete it. Ask IT to delete it: {}, `{} delete-device-key`.",
    ),
    (
        "A SYSTEM job ({}) runs for this device.",
        "A computer-wide task ({}) runs for this computer.",
    ),
    (
        "A SYSTEM job runs for this device.",
        "A computer-wide task runs for this computer.",
    ),
    (
        "This client never removes it or its state.",
        "This app does not remove it. IT removes it.",
    ),
    (
        "This account cannot read SYSTEM jobs.",
        "Your account cannot see computer-wide tasks.",
    ),
    (
        "the list names {}, which is not inside the client home",
        "the list names {}, which is outside the open-pact folder",
    ),
    (
        "the list names {}, which is not this client home",
        "the list names {}, which is not this open-pact folder",
    ),
    (
        "A device key is here that the list you approved does not name.",
        "This computer has a key that is not on the list you approved.",
    ),
    (
        "The home folder is not the one in the list you approved.",
        "The open-pact folder is not the one on the list you approved.",
    ),
    (
        "Run uninstall again for a new list.",
        "Press Make a new list.",
    ),
    (
        "read who the home folder is",
        "check who owns the open-pact folder",
    ),
    (
        "{} did not finish within {} seconds and was stopped.",
        "{} took longer than {} seconds, so the app stopped it. Try again.",
    ),
    (
        "Installed CLI version does not match the bundled CLI",
        "The installed helper program is not the version this app needs. Quit the app and open it again.",
    ),
    (
        "Invalid CLI location",
        "The helper program is in an unexpected place",
    ),
    (
        "The profile of the user who runs this app was not found, so the SYSTEM job cannot know whose profile to use.",
        "The app could not find your user profile, so it cannot set up the computer-wide task. Tell IT.",
    ),
    (
        "This app runs as administrator, so it does not install anything for the whole computer. Close it and open it again without administrator rights.",
        "This app runs as administrator, so it does not set up the whole computer. Close it and open it again without administrator rights.",
    ),
    (
        "{} is the copy that the scheduled job runs, so it is not removed.",
        "{} is the copy that the background task uses, so it stays.",
    ),
    (
        "The machine client is managed by an administrator and is not removed here.",
        "IT manages the computer-wide copy, so the app does not remove it.",
    ),
    (
        "The restart as administrator was cancelled or did not start: {words}",
        "The app did not restart as administrator: {}",
    ),
    (
        "The scheduled job still runs {}, not the installed command line tool: {words}",
        "The background task still uses {}, not the installed helper program: {}",
    ),
    (
        "Run the client as a SYSTEM scheduled task or an administrator. Check that the Windows security provider and event logs are available.",
        "This check needs the computer-wide task. Press Install (needs administrator) in the Background task row: Windows asks for an administrator once. If there is no such button, ask IT.",
    ),
    (
        "Run the client as a SYSTEM scheduled task or an administrator, by installing it for the whole computer. Check that the Windows security provider and event logs are available.",
        "This check needs the computer-wide task. Press Install for the whole computer (needs administrator) in the Background task row: Windows can ask for an administrator twice, once for the installer and once for the computer-wide task. If there is no such button, ask IT.",
    ),
    (
        "This platform does not provide a built-in remote erase check.",
        "This system has no built-in remote wipe that the app can check. Tell IT.",
    ),
    (
        "This control applies only to macOS, so it needs no fix on this system.",
        "This rule is only for Macs. You do not need to do anything.",
    ),
    (
        "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
        "This is a rule of this computer, not your password: it still accepts a short password. Press Set minimum length, or ask whoever manages this computer. Your current password stays valid until you change it.",
    ),
    (
        "Enable Secure Boot in the UEFI firmware settings.",
        "Ask IT to turn on Secure Boot.",
    ),
    (
        "Enable Secure Boot in the UEFI firmware settings and use a signed bootloader.",
        "Ask IT to turn on Secure Boot.",
    ),
    (
        "Install macOS security updates and restore the XProtect scan service if it was disabled.",
        "Install macOS updates: System Settings > General > Software Update. If this stays red, tell IT.",
    ),
    (
        "Raise the maximum size of the Security and System event logs in Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size. History that is gone does not come back.",
        "Make the Security and System event logs bigger in Event Viewer: Windows Logs > Security (then System) > Properties > Maximum log size. History that is gone does not come back.",
    ),
    (
        "Enable successful Audit Process Creation and Include command line in process creation events in Group Policy.",
        "Ask IT to turn on auditing of successful and failed process creation in Group Policy, and to record the command line in process creation events.",
    ),
    (
        "Enable Turn on PowerShell Script Block Logging in Group Policy > Windows Components > Windows PowerShell.",
        "Ask IT to turn on PowerShell logging.",
    ),
    (
        "Review Security event 1102 and System event 104 in Event Viewer. Investigate why the logs were cleared.",
        "Someone cleared this computer's event log. Tell IT.",
    ),
    (
        "Review journald storage limits and access to the system journal.",
        "Ask IT to keep more system log history.",
    ),
    (
        "macOS runs this scan on its own. Leave the Mac on and connected to power. Nothing to set.",
        "macOS runs this scan itself. Keep the Mac on and plugged in. Nothing to set.",
    ),
    (
        "Review Windows audit and PowerShell logging policy and event history.",
        "Ask IT to check the Windows logging settings.",
    ),
    (
        "macOS keeps its log by size. No setting changes it. Tell IT.",
        "Ask IT: macOS keeps the system log by size, and no setting changes that.",
    ),
    // The notes of the Terminal strip that the app writes itself.
    (
        "The machine install registers open-pact:// links (HKLM)",
        "The computer-wide install registers open-pact:// links (HKLM)",
    ),
    (
        "Windows reopens this app after an upgrade",
        "Windows opens this app again after an update",
    ),
];
