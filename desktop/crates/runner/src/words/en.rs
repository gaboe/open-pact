//! English wording: the texts the apps showed before the language choice existed.

use super::{
    CheckWords, ChromeWords, EngineWords, FailingWords, IssueWords, LinkWords, MenuWords,
    NoteWords, OpenStep, RemoveWords, ScheduleWords, ScreenWords, SetupWords, StatusWords,
    TimeWords, UpdateWords, Words,
};
use crate::lang::Lang;
use time::macros::format_description;

pub const WORDS: Words = Words {
    lang: Lang::En,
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
        short_date_time: |time| {
            time.format(format_description!(
                "[day padding:none] [month repr:short], [hour]:[minute]"
            ))
            .ok()
        },
    },
    status: StatusWords {
        check_now: "Check now",
        refresh_status: "Refresh status",
        show_every_check: "Show every check",
        hide_every_check: "Hide every check",
        send_results_automatically: "Send results automatically",
        last_result: "Last result",
        last_scheduled_result: "Last scheduled result",
        none_saved_yet: "None saved yet",
        approval: "Approval",
        scheduled_job: "Scheduled job",
        install_job_administrator: "Install job (administrator)",
        what_is_checked: "What is checked",
        signed_by_you: "Signed by you",
        every_check: "Every check",
        remove_copy: "Remove",
        runs: "runs",
        job_runs_stays: |path: &str, stays: &str| {
            format!("The scheduled job runs {path}. It stays {stays}.")
        },
        stays_until_switch: "until the SYSTEM switch succeeds",
        stays_while_job_runs: "while the scheduled job runs it",
        all_users_machine_client: "the machine client for all users",
        other_copy: |copy: &str, runs_only: &str| {
            format!(
                "Another open-pact command line tool is on this computer: {copy}. The scheduled job runs only {runs_only}. Remove the other copy so that it cannot run by itself."
            )
        },
        machine_copy: |path: &str| {
            format!("Machine client for all users, managed by an administrator: {path}")
        },
        output_of_removal: "Output of the removal",
        revoked_title: "IT removed this device",
        revoked_body: "Ask IT if this is a mistake.",
        rejected_title: "The company did not accept the last check",
        rejected_no_reason: |sent: &str| {
            format!("Sent {sent}. The company gave no reason. Tell IT.")
        },
        rejected_fix: |sent: &str| format!("Sent {sent}. Fix these, then press Check now."),
        changed_title: "Your company changed what is checked",
        changed_body: "Review and sign the new list to keep sending results.",
        new_item: "new",
        was_item: |old: &str| format!("was {old}"),
        removed_item: "removed",
        widened_note: "Signing turns automatic sending off until you turn it on again, because the schedule widened.",
        later: "Later",
        review_and_sign: "Review and sign",
        accepted_result: "accepted",
        denied_result: "denied",
        warnings_result: "warnings",
    },
    issue: IssueWords {
        last_denied: |at: &str| format!("The company denied access on {at}."),
        last_accepted: |at: &str| format!("The company accepted the last check on {at}."),
        last_other: |at: &str, other: &str| format!("Last result {at}, {other}."),
        no_result_yet: "No result saved on this device yet.",
        all_good: "All good",
        action_needed: "Action needed",
        not_on_vpn: "Not on the company VPN",
        fix_one: "Fix 1 thing",
        fix_many: |count: i64| format!("Fix {count} things"),
        fix_below: "Fix the items below, then press Check now.",
        fix_below_one: "Fix the item below, then press Check now.",
        fix_below_unfixed: "Fix the items not marked Fixed, then press Check now.",
        connect_vpn: "Connect the company VPN, so that the next check reaches the company.",
        tell_it_now: "Tell IT now",
        keep_checkpoint: "Keep the last checkpoint and tell IT.",
        not_checked_yet: "Not checked yet",
        press_check_now: "Press Check now to see where this device stands.",
        access_ends: |left: &str, when: &str| format!("Access ends {left} ({when}) unless fixed"),
        access_ended: |when: &str| format!("Access ended {when}"),
        refused_by_gateway: |when: &str| format!("Refused by the gateway on {when}"),
        now_on_device: |value: &str, checked: &str| {
            format!("Now on this device: {value} (checked {checked})")
        },
        required_row: |required: &str| format!("Required: {required}"),
        company_rejected: |when: &str| format!("Company check: rejected {when}"),
        company_answered: |when: &str| format!("Company check: answered {when}"),
        fixed_waiting: "Fixed, waiting for the company check",
        fixes_wait: "Fixes wait for the company check",
        could_not_be_read: |name: &str| format!("{name} could not be read"),
        finding: |name: &str, value: &str, required: &str| {
            format!("{name} is {value}, it must be {required}")
        },
        at_least: |sentence: &str, limit: &str| format!("{sentence}, at least {limit} needed"),
        at_most: |sentence: &str, limit: &str| format!("{sentence}, at most {limit} allowed"),
        five_minutes_or_less: "5 minutes or less",
        install_job: "Install job",
        turn_off_job: "Turn off job",
        retry: "Retry",
        review_changes: "Review changes",
        job_check: "Job check",
        machine_client: "Machine client",
        control_names: &[
            ("os_auto_updates", "Automatic updates"),
            ("antimalware_realtime", "Real-time malware protection"),
            ("antimalware_active_threats", "Active threats"),
            ("disk_encryption", "Disk encryption"),
            ("firewall", "Firewall"),
            ("sip_enabled", "System Integrity Protection"),
            ("gatekeeper", "Gatekeeper"),
            ("screen_lock", "Screen lock"),
            ("os_supported", "Operating system support"),
            ("os_patch_age_days", "System update age"),
            ("password_set", "Password"),
            ("password_min_length", "Password length"),
            ("auto_login", "Automatic login"),
            ("secure_boot", "Secure boot"),
            ("antimalware_active", "Malware protection"),
            ("preboot_auth", "Boot-time sign-in"),
            ("antimalware_signature_age_days", "Malware signature age"),
            ("antimalware_full_scan_age_days", "Malware scan age"),
            ("web_protection", "Web protection"),
            ("log_oldest_record_days", "Event log history"),
            ("process_audit", "Process auditing"),
            ("remote_wipe", "Remote wipe"),
            ("powershell_logging", "PowerShell logging"),
            ("log_cleared", "Cleared event log"),
        ],
        measures: &[
            (
                "password_min_length",
                "Password policy allows {} characters",
            ),
            ("os_patch_age_days", "System updates are {} days old"),
            (
                "antimalware_signature_age_days",
                "Antimalware signatures are {} days old",
            ),
            (
                "antimalware_full_scan_age_days",
                "The last malware scan was {} days ago",
            ),
            ("log_oldest_record_days", "The event log covers {} days"),
        ],
        approved: "Approved",
        approved_last_known: "Approved · last known, not confirmed now",
        waiting_for_it: "Waiting for IT to approve",
        removed_by_it: "Removed by IT",
        not_enrolled: "Not enrolled",
        job_not_installed: "Not installed",
        job_installed_not_checked: "Installed · not checked yet",
        job_unknown: "Unknown",
        job_needs_update: "Needs update",
        job_needs_installation: "Needs installation",
        job_installed: "Installed",
        job_leftover: "Leftover job",
        same_list: "Same list as the company",
        list_differs: "The company list is different",
        library: &[],
    },
    check: CheckWords {
        translated: false,
        grace_ended: "Grace ended",
        grace_ends: |left: &str, when: &str| format!("Grace ends {left} ({when})"),
        in_days: |days: i64| format!("in {days} days"),
        in_one_day: "in 1 day",
        in_day_and_hours: |hours: i64| format!("in 1 day {hours} h"),
        in_hours: |hours: i64| format!("in {hours} h"),
        in_minutes: |minutes: i64| format!("in {minutes} min"),
        app_version: "App version",
        app_version_detail: "The company cannot read the version this app sent",
        not_reported_on: |os: &str| format!("Not reported, required on {os}"),
        new_rule_waits: "A new rule waits for you. Review the changes and sign them",
        unreadable_value: "Could not be read",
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
        names: &[],
        values: &[],
        lines: &[],
    },
    screen: ScreenWords {
        install_title: "Set up open-pact on this computer",
        install_intro: "The app puts the small command line tool that comes with it in a fixed place, so the check keeps working when you move or update the app, and keeps it up to date. A scheduled check that runs as you runs this copy and no other.",
        bundled_tool: "Bundled command line tool",
        command_line_tool: "Command line tool",
        version: "Version",
        system_job_here: "This computer runs its scheduled check as SYSTEM, with the machine client for all users: %ProgramFiles%\\open-pact-client\\open-pact-client.exe. This copy does not run it.",
        system_job_elsewhere: "A scheduled check that runs as SYSTEM uses the machine client for all users instead: %ProgramFiles%\\open-pact-client\\open-pact-client.exe, installed by an administrator, IT or the release MSI.",
        also_terminal: "Also use it in Terminal",
        path_note: "Adds the folder to your PATH. You can skip this. Open a new Terminal after installation.",
        install_continue: "Install and continue",
        install_runs: "copies the bundled tool, then runs",
        join_title: "Join your company",
        invitation_label: "Invitation",
        continue_button: "Continue",
        and_more: |count: usize| format!("and {count} more"),
        show_all: "Show all",
        asks_to_check: |name: &str| format!("{name} asks to check this device"),
        company_key: "Company key",
        key_matches: "matches your invitation",
        key_differs: "does not match your invitation",
        sent_to_company: |list: &str| format!("Sent to the company: {list}."),
        cancel: "Cancel",
        sign_and_join: "Sign and join",
        needs_admin_title: "Administrator rights are needed",
        needs_admin_body: |tail: &str| {
            format!(
                "Joining a Windows computer needs administrator rights, so that the device key goes into the TPM and the scheduled job runs as SYSTEM. Nothing was sent. Restart the app as administrator with the account you sign in with every day: the join enrols the account that runs the app. If Windows asks for another person's password, ask IT. {tail}"
            )
        },
        paste_again: "Then paste the invitation again.",
        restart_as_admin: "Restart as administrator",
        joining_title: "Joining your company",
        closing_safe: "Closing the window is safe. Reopen it to check saved status.",
        device_code: |code: &str| format!("Device code {code}. Send it to IT."),
        system_wait: "Automatic sending waits for the SYSTEM job. Install the machine client, or remove the other task, as the notice on this screen says. Then press Install job.",
        loading_title: "Opening open-pact",
        open_step: |step: OpenStep| match step {
            OpenStep::Tool => "Checking the command line tool",
            OpenStep::Gateway => "Checking the gateway and the state of this device",
            OpenStep::Job => "Moving the scheduled job",
            OpenStep::Copies => "Looking for other copies of the command line tool",
        },
        package_tool_missing: |path: &str| {
            format!(
                "The command line tool inside the app is missing: {path}. Install the open-pact package again."
            )
        },
    },
    engine: EngineWords {
        tool_replaced: |path: &str, version: &str| format!("{path} is now {version}"),
        system_job_finished: "The administrator process finished. The status shows whether the SYSTEM job is confirmed.",
        verdicts: &[],
        not_installed: "the command line tool is not installed yet",
        accepted: "accepted",
        opened: |verdict: &str, others: usize| {
            format!("{verdict}, other copies of the command line tool: {others}")
        },
        preview: |company: &str, matches: bool| {
            format!(
                "{company}, company key {}",
                if matches { "matches" } else { "does not match" }
            )
        },
        needs_admin: "needs an administrator; nothing was sent",
        restarted: "the administrator copy of the app started",
        denied: |reasons: &str| format!("denied: {reasons}"),
        changes: |count: usize| format!("{count} changes"),
        steps_notes: |steps: usize, notes: usize| format!("{steps} steps, {notes} notes"),
        steps_done_left: |done: usize, left: usize| format!("{done} steps done, {left} left"),
        failed: |why: &str| format!("failed: {why}"),
        manifest_changed: "the company changed the manifest; nothing was signed",
        waits_for_approval: |steps: usize| format!("{steps} steps wait for approval"),
        unknown: |why: &str| format!("unknown: {why}"),
    },
    schedule: ScheduleWords {
        prefix: "Automatic claims: ",
        render: None,
    },
};
