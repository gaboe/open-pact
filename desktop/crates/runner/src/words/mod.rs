//! The wording of the desktop apps, one table per language. A text is a field of `Words`, so a
//! Czech text that is missing does not compile. To add a text: add its field here, fill it in
//! `en.rs` and `cs.rs`, and run the tests.

mod cs;
mod en;

use time::{OffsetDateTime, UtcOffset};

pub use cs::WORDS as CS;
pub use en::WORDS as EN;

pub struct Words {
    pub menu: MenuWords,
    pub chrome: ChromeWords,
    pub update: UpdateWords,
    pub time: TimeWords,
    pub link: LinkWords,
    pub failing: FailingWords,
    pub remove: RemoveWords,
    pub notes: NoteWords,
    pub setup: SetupWords,
    pub status: StatusWords,
    pub issue: IssueWords,
    pub check: CheckWords,
    pub screen: ScreenWords,
}

/// The app menu and the Window menu. The app name is passed in.
pub struct MenuWords {
    pub quit: fn(&str) -> String,
    pub window: &'static str,
    pub minimize: &'static str,
    pub close_window: &'static str,
}

/// The strip and status words that frame every screen.
pub struct ChromeWords {
    pub terminal: &'static str,
    pub show: &'static str,
    pub hide: &'static str,
    pub no_operations: &'static str,
    pub running: &'static str,
    /// The label before the text of a failed operation.
    pub failed: &'static str,
    pub working: &'static str,
    pub waiting_for_job: &'static str,
    /// The banner of a package app that an older zip copy of the same app still sits beside. The
    /// path of that copy is passed in.
    pub old_zip_copy: fn(&str) -> String,
    pub save_failed: fn(&str) -> String,
    /// The text that shows the error of a saved language choice that could not be read at start.
    pub load_failed: fn(&str) -> String,
    /// The reason that `save_failed` or `load_failed` shows when the OS gave no settings folder.
    pub settings_folder_unknown: &'static str,
    /// The reason that `load_failed` shows when the saved language file is not complete, valid
    /// UTF-8 JSON with a known language.
    pub settings_damaged: &'static str,
}

pub struct UpdateWords {
    pub available: fn(&str) -> String,
    pub running: fn(&str) -> String,
    pub failed: fn(&str, &str) -> String,
    pub done: fn(&str) -> String,
    pub update_button: &'static str,
    pub retry_button: &'static str,
    pub cli_available: fn(&str) -> String,
    /// Added to the command line tool row when the app update brings the tool.
    pub app_update_brings_cli: &'static str,
}

/// The texts of the join link and of the screens that go with it: what a link that the app refuses
/// says, the check of the saved enrolment, and the gateway line of the review.
pub struct LinkWords {
    pub not_join: &'static str,
    pub no_invitation: &'static str,
    pub too_long: &'static str,
    /// The reason is the text of the invitation decoder.
    pub invalid: fn(&str) -> String,
    /// The line of the review. The argument is the host of the gateway.
    pub gateway: fn(&str) -> String,
    /// The host when the gateway address cannot be read.
    pub unreadable_address: &'static str,
    pub already_joined: &'static str,
    pub unreadable_title: &'static str,
    pub unreadable_body: &'static str,
    pub check_again: &'static str,
    /// The error line of a saved enrolment that cannot be read. The argument is the reason.
    pub unreadable: fn(&str) -> String,
    /// The reason when the saved state changed between the two reads.
    pub changed_while_read: &'static str,
    /// The error line of a link that came while the saved enrolment cannot be read.
    pub link_unused_unreadable: fn(&str) -> String,
    /// The end of the administrator screen when the app reopens with the link.
    pub reopens_with_invitation: &'static str,
    /// The line under the title of the invitation screen: where the owner pastes the invitation.
    pub invitation_instruction: &'static str,
}

/// The screens that remove open-pact from the computer. The steps of the list and their notes
/// come from the client library in English; these are the words around them.
pub struct RemoveWords {
    /// The button that opens the screen.
    pub button: &'static str,
    pub title: &'static str,
    pub intro: &'static str,
    pub nothing_left: &'static str,
    pub list_heading: &'static str,
    pub cancel: &'static str,
    pub run: &'static str,
    pub lost_title: &'static str,
    /// The reason is the error of the library. The line also says that the app cannot tell what is
    /// left.
    pub lost_body: fn(&str) -> String,
    pub new_list: &'static str,
    pub done_heading: &'static str,
    pub left_heading: &'static str,
    pub close: &'static str,
    /// The title of a removal that ran but whose result could not be read again.
    pub unconfirmed: &'static str,
    pub removed: &'static str,
    pub partly_removed: &'static str,
    /// A folder that the run kept because it is not the folder of the approved list. The argument
    /// is its path.
    pub kept: fn(&str) -> String,
    /// The computer could not be read again after the run. The argument is the error.
    pub read_again_failed: fn(&str) -> String,
}

/// What the owner removes by hand after the removal: the app, the command line tool copy and its
/// PATH entry.
pub struct NoteWords {
    pub scoop: &'static str,
    /// The Windows installer package: it holds the machine client and this app.
    pub windows_installer: &'static str,
    /// The folder of the unpacked Windows zip is passed in.
    pub windows_folder: fn(&str) -> String,
    /// The path of the app is passed in.
    pub mac_bundle: fn(&str) -> String,
    /// The app that the macOS package installed. The arguments are the app, the PATH file and the
    /// receipt.
    pub mac_package: fn(&str, &str, &str) -> String,
    pub other: fn(&str) -> String,
    /// The path of the command line tool copy is passed in.
    pub cli_copy: fn(&str) -> String,
    /// The folder that the app added to PATH on Windows is passed in.
    pub path_windows: fn(&str) -> String,
    /// The comment that ends the line and the profile that holds it are passed in.
    pub path_line: fn(&str, &str) -> String,
}

/// The review of a join and the screen that finishes one: the plan the owner approves.
pub struct SetupWords {
    pub plan_heading: &'static str,
    /// The policy line of the manifest is passed in.
    pub schedule_note: fn(&str) -> String,
    pub no_schedule: &'static str,
    pub approve_title: &'static str,
    pub approve_body: &'static str,
    pub approve_heading: &'static str,
    pub approve_later: &'static str,
    pub approve_run: &'static str,
}

pub struct TimeWords {
    /// The date and time of an instant in the shown zone, or `None` when it cannot be formatted.
    pub date_time: fn(OffsetDateTime) -> Option<String>,
    /// A number with a unit letter (s, m, h or d), or `None` for another unit.
    pub duration: fn(&str, &str) -> Option<String>,
    /// The offset of a zone from UTC, such as `UTC+1`. See `utc_offset`.
    pub offset: fn(UtcOffset) -> String,
    /// The date and time without the year, such as `19 Nov, 13:00`, for the status and the check rows.
    pub short_date_time: fn(OffsetDateTime) -> Option<String>,
}

/// The offset of a zone from UTC: `UTC` for zero, `UTC+1` for one hour east, `UTC-3:30` for three
/// and a half hours west. The same text in every language.
pub fn utc_offset(offset: UtcOffset) -> String {
    let (hours, minutes, _) = offset.as_hms();
    let sign = if hours < 0 || minutes < 0 { '-' } else { '+' };
    match (hours.unsigned_abs(), minutes.unsigned_abs()) {
        (0, 0) => "UTC".into(),
        (h, 0) => format!("UTC{sign}{h}"),
        (h, m) => format!("UTC{sign}{h}:{m:02}"),
    }
}

/// The device detail row of the failing controls and the line of each control in it.
pub struct FailingWords {
    /// The label of the row.
    pub label: &'static str,
    /// One line per failing control. The arguments are the control, when it began to fail, its
    /// elapsed time (`None` when the start is unknown) and its deadline.
    pub line: fn(&str, &str, Option<&str>, &str) -> String,
    /// How long a control has failed, from whole days and whole hours (0 to 23).
    pub elapsed: fn(i64, i64) -> String,
    /// The deadline when the gateway does not know one.
    pub no_deadline: &'static str,
}

/// The status screen: its rows, buttons, banners and the sentences of its checks.
pub struct StatusWords {
    pub check_now: &'static str,
    pub refresh_status: &'static str,
    pub show_every_check: &'static str,
    pub hide_every_check: &'static str,
    pub send_results_automatically: &'static str,
    pub last_result: &'static str,
    pub last_scheduled_result: &'static str,
    pub none_saved_yet: &'static str,
    pub approval: &'static str,
    pub scheduled_job: &'static str,
    pub install_job_administrator: &'static str,
    pub what_is_checked: &'static str,
    pub signed_by_you: &'static str,
    pub every_check: &'static str,
    pub remove_copy: &'static str,
    pub runs: &'static str,
    pub job_runs_stays: fn(&str, &str) -> String,
    pub stays_until_switch: &'static str,
    pub stays_while_job_runs: &'static str,
    pub all_users_machine_client: &'static str,
    pub other_copy: fn(&str, &str) -> String,
    pub machine_copy: fn(&str) -> String,
    pub output_of_removal: &'static str,
    pub revoked_title: &'static str,
    pub revoked_body: &'static str,
    pub rejected_title: &'static str,
    pub rejected_no_reason: fn(&str) -> String,
    pub rejected_fix: fn(&str) -> String,
    pub changed_title: &'static str,
    pub changed_body: &'static str,
    pub new_item: &'static str,
    pub was_item: fn(&str) -> String,
    pub removed_item: &'static str,
    pub widened_note: &'static str,
    pub later: &'static str,
    pub review_and_sign: &'static str,
    /// The gateway's answer to a check, as the last result row shows it.
    pub accepted_result: &'static str,
    pub denied_result: &'static str,
    pub warnings_result: &'static str,
}

/// The status screen's issue rows, the headline, the job, approval and agreement words.
pub struct IssueWords {
    pub last_denied: fn(&str) -> String,
    pub last_accepted: fn(&str) -> String,
    pub last_other: fn(&str, &str) -> String,
    pub no_result_yet: &'static str,
    pub all_good: &'static str,
    pub action_needed: &'static str,
    pub not_on_vpn: &'static str,
    pub fix_one: &'static str,
    pub fix_many: fn(i64) -> String,
    pub fix_below: &'static str,
    pub connect_vpn: &'static str,
    pub tell_it_now: &'static str,
    pub keep_checkpoint: &'static str,
    pub not_checked_yet: &'static str,
    pub press_check_now: &'static str,
    pub access_ends: fn(&str, &str) -> String,
    pub access_ended: fn(&str) -> String,
    pub refused_by_gateway: fn(&str) -> String,
    pub could_not_be_read: fn(&str) -> String,
    pub finding: fn(&str, &str, &str) -> String,
    pub at_least: fn(&str, &str) -> String,
    pub at_most: fn(&str, &str) -> String,
    pub five_minutes_or_less: &'static str,
    pub install_job: &'static str,
    pub turn_off_job: &'static str,
    pub retry: &'static str,
    pub review_changes: &'static str,
    pub job_check: &'static str,
    pub machine_client: &'static str,
    pub control_names: &'static [(&'static str, &'static str)],
    pub measures: &'static [(&'static str, &'static str)],
    pub approved: &'static str,
    pub approved_last_known: &'static str,
    pub waiting_for_it: &'static str,
    pub removed_by_it: &'static str,
    pub not_enrolled: &'static str,
    pub job_not_installed: &'static str,
    pub job_installed_not_checked: &'static str,
    pub job_unknown: &'static str,
    pub job_needs_update: &'static str,
    pub job_needs_installation: &'static str,
    pub job_installed: &'static str,
    pub job_leftover: &'static str,
    pub same_list: &'static str,
    pub list_differs: &'static str,
}

/// The reasons of a refused check, the grace times and the names and values of the checks. The names and values tables map the English text to its Czech text.
pub struct CheckWords {
    pub grace_ended: &'static str,
    pub grace_ends: fn(&str, &str) -> String,
    pub in_days: fn(i64) -> String,
    pub in_one_day: &'static str,
    pub in_day_and_hours: fn(i64) -> String,
    pub in_hours: fn(i64) -> String,
    pub in_minutes: fn(i64) -> String,
    pub app_version: &'static str,
    pub app_version_detail: &'static str,
    pub not_reported_on: fn(&str) -> String,
    pub new_rule_waits: &'static str,
    pub unreadable_value: &'static str,
    pub age_days: fn(i64) -> String,
    pub days: fn(i64) -> String,
    pub characters: fn(i64) -> String,
    pub minutes: fn(i64) -> String,
    pub at_most: fn(&str) -> String,
    pub at_least: fn(&str) -> String,
    pub must_be: fn(&str, &str) -> String,
    pub one_of: fn(&str) -> String,
    pub names: &'static [(&'static str, &'static str)],
    pub values: &'static [(&'static str, &'static str)],
}

/// The screens of the client app that are not the status screen: install, join, the administrator note, joining, the removal list and the steps.
pub struct ScreenWords {
    pub install_title: &'static str,
    pub install_intro: &'static str,
    pub bundled_tool: &'static str,
    pub command_line_tool: &'static str,
    pub version: &'static str,
    pub system_job_here: &'static str,
    pub system_job_elsewhere: &'static str,
    pub also_terminal: &'static str,
    pub path_note: &'static str,
    pub install_continue: &'static str,
    pub install_runs: &'static str,
    pub join_title: &'static str,
    pub invitation_label: &'static str,
    pub continue_button: &'static str,
    pub and_more: fn(usize) -> String,
    pub show_all: &'static str,
    pub asks_to_check: fn(&str) -> String,
    pub company_key: &'static str,
    pub key_matches: &'static str,
    pub key_differs: &'static str,
    pub sent_to_company: fn(&str) -> String,
    pub cancel: &'static str,
    pub sign_and_join: &'static str,
    pub needs_admin_title: &'static str,
    pub needs_admin_body: fn(&str) -> String,
    pub paste_again: &'static str,
    pub restart_as_admin: &'static str,
    pub joining_title: &'static str,
    pub closing_safe: &'static str,
    pub device_code: fn(&str) -> String,
    pub system_wait: &'static str,
}

/// The Czech text of `english` in a table of pairs (English, Czech). A text that the table does
/// not list stays as it is.
pub fn translate(table: &[(&str, &str)], english: &str) -> String {
    table
        .iter()
        .find(|(key, _)| *key == english)
        .map_or_else(|| english.to_owned(), |(_, text)| (*text).to_owned())
}

#[cfg(test)]
pub(crate) mod wording_checks {
    use super::*;

    /// Words that read the same in Czech: product, brand and identifier names.
    pub(crate) const SAME_IN_BOTH: &[&str] = &[
        "open-pact",
        "VPN",
        "ID",
        "IDs",
        "Gatekeeper",
        "–",
        "UTC",
        "…",
        "✓",
        "!",
    ];

    /// The English static texts of the status screen, the issue and check words and the screen
    /// words. A rendered Czech screen must not contain any of them.
    pub(crate) fn english_static_texts() -> Vec<&'static str> {
        let mut texts = vec![
            EN.status.check_now,
            EN.status.refresh_status,
            EN.status.show_every_check,
            EN.status.hide_every_check,
            EN.status.send_results_automatically,
            EN.status.last_result,
            EN.status.last_scheduled_result,
            EN.status.none_saved_yet,
            EN.status.approval,
            EN.status.scheduled_job,
            EN.status.install_job_administrator,
            EN.status.what_is_checked,
            EN.status.signed_by_you,
            EN.status.every_check,
            EN.status.remove_copy,
            EN.status.runs,
            EN.status.stays_until_switch,
            EN.status.stays_while_job_runs,
            EN.status.all_users_machine_client,
            EN.status.output_of_removal,
            EN.status.revoked_title,
            EN.status.revoked_body,
            EN.status.rejected_title,
            EN.status.changed_title,
            EN.status.changed_body,
            EN.status.new_item,
            EN.status.removed_item,
            EN.status.widened_note,
            EN.status.later,
            EN.status.review_and_sign,
            EN.issue.no_result_yet,
            EN.issue.all_good,
            EN.issue.action_needed,
            EN.issue.not_on_vpn,
            EN.issue.fix_one,
            EN.issue.fix_below,
            EN.issue.connect_vpn,
            EN.issue.tell_it_now,
            EN.issue.keep_checkpoint,
            EN.issue.not_checked_yet,
            EN.issue.press_check_now,
            EN.issue.five_minutes_or_less,
            EN.issue.install_job,
            EN.issue.turn_off_job,
            EN.issue.retry,
            EN.issue.review_changes,
            EN.issue.job_check,
            EN.issue.machine_client,
            EN.issue.approved,
            EN.issue.approved_last_known,
            EN.issue.waiting_for_it,
            EN.issue.removed_by_it,
            EN.issue.not_enrolled,
            EN.issue.job_not_installed,
            EN.issue.job_installed_not_checked,
            EN.issue.job_unknown,
            EN.issue.job_needs_update,
            EN.issue.job_needs_installation,
            EN.issue.job_installed,
            EN.issue.job_leftover,
            EN.issue.same_list,
            EN.issue.list_differs,
            EN.check.grace_ended,
            EN.check.in_one_day,
            EN.check.app_version,
            EN.check.app_version_detail,
            EN.check.new_rule_waits,
            EN.check.unreadable_value,
            EN.screen.install_title,
            EN.screen.install_intro,
            EN.screen.bundled_tool,
            EN.screen.command_line_tool,
            EN.screen.version,
            EN.screen.system_job_here,
            EN.screen.system_job_elsewhere,
            EN.screen.also_terminal,
            EN.screen.path_note,
            EN.screen.install_continue,
            EN.screen.install_runs,
            EN.screen.join_title,
            EN.screen.invitation_label,
            EN.screen.continue_button,
            EN.screen.show_all,
            EN.screen.company_key,
            EN.screen.key_matches,
            EN.screen.key_differs,
            EN.screen.cancel,
            EN.screen.sign_and_join,
            EN.screen.needs_admin_title,
            EN.screen.paste_again,
            EN.screen.restart_as_admin,
            EN.screen.joining_title,
            EN.screen.closing_safe,
            EN.screen.system_wait,
        ];
        texts.extend(EN.issue.control_names.iter().map(|(_, name)| *name));
        texts.extend(CS.check.names.iter().map(|(english, _)| *english));
        texts.extend(CS.check.values.iter().map(|(english, _)| *english));
        texts
    }

    #[test]
    fn every_czech_static_text_differs_from_its_english_text() {
        let pairs = [
            (EN.status.check_now, CS.status.check_now),
            (EN.status.refresh_status, CS.status.refresh_status),
            (EN.status.show_every_check, CS.status.show_every_check),
            (EN.status.hide_every_check, CS.status.hide_every_check),
            (
                EN.status.send_results_automatically,
                CS.status.send_results_automatically,
            ),
            (EN.status.last_result, CS.status.last_result),
            (
                EN.status.last_scheduled_result,
                CS.status.last_scheduled_result,
            ),
            (EN.status.none_saved_yet, CS.status.none_saved_yet),
            (EN.status.approval, CS.status.approval),
            (EN.status.scheduled_job, CS.status.scheduled_job),
            (
                EN.status.install_job_administrator,
                CS.status.install_job_administrator,
            ),
            (EN.status.what_is_checked, CS.status.what_is_checked),
            (EN.status.signed_by_you, CS.status.signed_by_you),
            (EN.status.every_check, CS.status.every_check),
            (EN.status.remove_copy, CS.status.remove_copy),
            (EN.status.runs, CS.status.runs),
            (EN.status.stays_until_switch, CS.status.stays_until_switch),
            (
                EN.status.stays_while_job_runs,
                CS.status.stays_while_job_runs,
            ),
            (
                EN.status.all_users_machine_client,
                CS.status.all_users_machine_client,
            ),
            (EN.status.output_of_removal, CS.status.output_of_removal),
            (EN.status.revoked_title, CS.status.revoked_title),
            (EN.status.revoked_body, CS.status.revoked_body),
            (EN.status.rejected_title, CS.status.rejected_title),
            (EN.status.changed_title, CS.status.changed_title),
            (EN.status.changed_body, CS.status.changed_body),
            (EN.status.new_item, CS.status.new_item),
            (EN.status.removed_item, CS.status.removed_item),
            (EN.status.widened_note, CS.status.widened_note),
            (EN.status.later, CS.status.later),
            (EN.status.review_and_sign, CS.status.review_and_sign),
            (EN.status.accepted_result, CS.status.accepted_result),
            (EN.status.denied_result, CS.status.denied_result),
            (EN.status.warnings_result, CS.status.warnings_result),
            (EN.issue.no_result_yet, CS.issue.no_result_yet),
            (EN.issue.all_good, CS.issue.all_good),
            (EN.issue.action_needed, CS.issue.action_needed),
            (EN.issue.not_on_vpn, CS.issue.not_on_vpn),
            (EN.issue.fix_one, CS.issue.fix_one),
            (EN.issue.fix_below, CS.issue.fix_below),
            (EN.issue.connect_vpn, CS.issue.connect_vpn),
            (EN.issue.tell_it_now, CS.issue.tell_it_now),
            (EN.issue.keep_checkpoint, CS.issue.keep_checkpoint),
            (EN.issue.not_checked_yet, CS.issue.not_checked_yet),
            (EN.issue.press_check_now, CS.issue.press_check_now),
            (EN.issue.five_minutes_or_less, CS.issue.five_minutes_or_less),
            (EN.issue.install_job, CS.issue.install_job),
            (EN.issue.turn_off_job, CS.issue.turn_off_job),
            (EN.issue.retry, CS.issue.retry),
            (EN.issue.review_changes, CS.issue.review_changes),
            (EN.issue.job_check, CS.issue.job_check),
            (EN.issue.machine_client, CS.issue.machine_client),
            (EN.issue.approved, CS.issue.approved),
            (EN.issue.approved_last_known, CS.issue.approved_last_known),
            (EN.issue.waiting_for_it, CS.issue.waiting_for_it),
            (EN.issue.removed_by_it, CS.issue.removed_by_it),
            (EN.issue.not_enrolled, CS.issue.not_enrolled),
            (EN.issue.job_not_installed, CS.issue.job_not_installed),
            (
                EN.issue.job_installed_not_checked,
                CS.issue.job_installed_not_checked,
            ),
            (EN.issue.job_unknown, CS.issue.job_unknown),
            (EN.issue.job_needs_update, CS.issue.job_needs_update),
            (
                EN.issue.job_needs_installation,
                CS.issue.job_needs_installation,
            ),
            (EN.issue.job_installed, CS.issue.job_installed),
            (EN.issue.job_leftover, CS.issue.job_leftover),
            (EN.issue.same_list, CS.issue.same_list),
            (EN.issue.list_differs, CS.issue.list_differs),
            (EN.check.grace_ended, CS.check.grace_ended),
            (EN.check.in_one_day, CS.check.in_one_day),
            (EN.check.app_version, CS.check.app_version),
            (EN.check.app_version_detail, CS.check.app_version_detail),
            (EN.check.new_rule_waits, CS.check.new_rule_waits),
            (EN.check.unreadable_value, CS.check.unreadable_value),
            (EN.screen.install_title, CS.screen.install_title),
            (EN.screen.install_intro, CS.screen.install_intro),
            (EN.screen.bundled_tool, CS.screen.bundled_tool),
            (EN.screen.command_line_tool, CS.screen.command_line_tool),
            (EN.screen.version, CS.screen.version),
            (EN.screen.system_job_here, CS.screen.system_job_here),
            (
                EN.screen.system_job_elsewhere,
                CS.screen.system_job_elsewhere,
            ),
            (EN.screen.also_terminal, CS.screen.also_terminal),
            (EN.screen.path_note, CS.screen.path_note),
            (EN.screen.install_continue, CS.screen.install_continue),
            (EN.screen.install_runs, CS.screen.install_runs),
            (EN.screen.join_title, CS.screen.join_title),
            (EN.screen.invitation_label, CS.screen.invitation_label),
            (EN.screen.continue_button, CS.screen.continue_button),
            (EN.screen.show_all, CS.screen.show_all),
            (EN.screen.company_key, CS.screen.company_key),
            (EN.screen.key_matches, CS.screen.key_matches),
            (EN.screen.key_differs, CS.screen.key_differs),
            (EN.screen.cancel, CS.screen.cancel),
            (EN.screen.sign_and_join, CS.screen.sign_and_join),
            (EN.screen.needs_admin_title, CS.screen.needs_admin_title),
            (EN.screen.paste_again, CS.screen.paste_again),
            (EN.screen.restart_as_admin, CS.screen.restart_as_admin),
            (EN.screen.joining_title, CS.screen.joining_title),
            (EN.screen.closing_safe, CS.screen.closing_safe),
            (EN.screen.system_wait, CS.screen.system_wait),
        ];
        for (english, czech) in pairs {
            assert!(
                SAME_IN_BOTH.contains(&english) || english != czech,
                "the Czech text equals the English one: {english}"
            );
        }
    }

    #[test]
    fn every_czech_table_entry_differs_from_its_english_key() {
        let tables = [
            CS.check.names,
            CS.check.values,
            CS.issue.control_names,
            CS.issue.measures,
        ];
        for (english, czech) in tables.into_iter().flatten() {
            assert!(
                SAME_IN_BOTH.contains(english) || english != czech,
                "the Czech table entry equals the English one: {english}"
            );
        }
    }

    #[test]
    fn every_czech_function_words_differently_and_leaves_no_placeholder() {
        assert_ne!(
            (EN.status.job_runs_stays)("/x", "y"),
            (CS.status.job_runs_stays)("/x", "y"),
            "StatusWords::job_runs_stays"
        );
        assert_ne!(
            (EN.status.other_copy)("/x", "y"),
            (CS.status.other_copy)("/x", "y"),
            "StatusWords::other_copy"
        );
        assert_ne!(
            (EN.status.machine_copy)("/x"),
            (CS.status.machine_copy)("/x"),
            "StatusWords::machine_copy"
        );
        assert_ne!(
            (EN.status.rejected_no_reason)("x"),
            (CS.status.rejected_no_reason)("x"),
            "StatusWords::rejected_no_reason"
        );
        assert_ne!(
            (EN.status.rejected_fix)("x"),
            (CS.status.rejected_fix)("x"),
            "StatusWords::rejected_fix"
        );
        assert_ne!(
            (EN.status.was_item)("x"),
            (CS.status.was_item)("x"),
            "StatusWords::was_item"
        );
        assert_ne!(
            (EN.issue.last_denied)("x"),
            (CS.issue.last_denied)("x"),
            "IssueWords::last_denied"
        );
        assert_ne!(
            (EN.issue.last_accepted)("x"),
            (CS.issue.last_accepted)("x"),
            "IssueWords::last_accepted"
        );
        assert_ne!(
            (EN.issue.last_other)("x", "y"),
            (CS.issue.last_other)("x", "y"),
            "IssueWords::last_other"
        );
        assert_ne!(
            (EN.issue.fix_many)(3),
            (CS.issue.fix_many)(3),
            "IssueWords::fix_many"
        );
        assert_ne!(
            (EN.issue.access_ends)("x", "y"),
            (CS.issue.access_ends)("x", "y"),
            "IssueWords::access_ends"
        );
        assert_ne!(
            (EN.issue.access_ended)("x"),
            (CS.issue.access_ended)("x"),
            "IssueWords::access_ended"
        );
        assert_ne!(
            (EN.issue.refused_by_gateway)("x"),
            (CS.issue.refused_by_gateway)("x"),
            "IssueWords::refused_by_gateway"
        );
        assert_ne!(
            (EN.issue.could_not_be_read)("x"),
            (CS.issue.could_not_be_read)("x"),
            "IssueWords::could_not_be_read"
        );
        assert_ne!(
            (EN.issue.finding)("x", "y", "z"),
            (CS.issue.finding)("x", "y", "z"),
            "IssueWords::finding"
        );
        assert_ne!(
            (EN.issue.at_least)("x", "y"),
            (CS.issue.at_least)("x", "y"),
            "IssueWords::at_least"
        );
        assert_ne!(
            (EN.issue.at_most)("x", "y"),
            (CS.issue.at_most)("x", "y"),
            "IssueWords::at_most"
        );
        assert_ne!(
            (EN.check.grace_ends)("x", "y"),
            (CS.check.grace_ends)("x", "y"),
            "CheckWords::grace_ends"
        );
        assert_ne!(
            (EN.check.in_days)(3),
            (CS.check.in_days)(3),
            "CheckWords::in_days"
        );
        assert_ne!(
            (EN.check.in_day_and_hours)(3),
            (CS.check.in_day_and_hours)(3),
            "CheckWords::in_day_and_hours"
        );
        assert_ne!(
            (EN.check.in_hours)(3),
            (CS.check.in_hours)(3),
            "CheckWords::in_hours"
        );
        assert_ne!(
            (EN.check.in_minutes)(3),
            (CS.check.in_minutes)(3),
            "CheckWords::in_minutes"
        );
        assert_ne!(
            (EN.check.not_reported_on)("x"),
            (CS.check.not_reported_on)("x"),
            "CheckWords::not_reported_on"
        );
        assert_ne!(
            (EN.check.age_days)(3),
            (CS.check.age_days)(3),
            "CheckWords::age_days"
        );
        assert_ne!((EN.check.days)(3), (CS.check.days)(3), "CheckWords::days");
        assert_ne!(
            (EN.check.characters)(3),
            (CS.check.characters)(3),
            "CheckWords::characters"
        );
        assert_ne!(
            (EN.check.minutes)(3),
            (CS.check.minutes)(3),
            "CheckWords::minutes"
        );
        assert_ne!(
            (EN.check.at_most)("3"),
            (CS.check.at_most)("3"),
            "CheckWords::at_most"
        );
        assert_ne!(
            (EN.check.at_least)("3"),
            (CS.check.at_least)("3"),
            "CheckWords::at_least"
        );
        assert_ne!(
            (EN.check.must_be)("x", "y"),
            (CS.check.must_be)("x", "y"),
            "CheckWords::must_be"
        );
        assert_ne!(
            (EN.check.one_of)("x"),
            (CS.check.one_of)("x"),
            "CheckWords::one_of"
        );
        assert_ne!(
            (EN.screen.and_more)(3),
            (CS.screen.and_more)(3),
            "ScreenWords::and_more"
        );
        assert_ne!(
            (EN.screen.asks_to_check)("x"),
            (CS.screen.asks_to_check)("x"),
            "ScreenWords::asks_to_check"
        );
        assert_ne!(
            (EN.screen.sent_to_company)("x"),
            (CS.screen.sent_to_company)("x"),
            "ScreenWords::sent_to_company"
        );
        assert_ne!(
            (EN.screen.needs_admin_body)("x"),
            (CS.screen.needs_admin_body)("x"),
            "ScreenWords::needs_admin_body"
        );
        assert_ne!(
            (EN.screen.device_code)("x"),
            (CS.screen.device_code)("x"),
            "ScreenWords::device_code"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn czech_wording_differs_from_english_where_the_words_differ() {
        let pairs = [
            (EN.menu.window, CS.menu.window),
            (EN.menu.minimize, CS.menu.minimize),
            (EN.menu.close_window, CS.menu.close_window),
            (EN.chrome.show, CS.chrome.show),
            (EN.chrome.hide, CS.chrome.hide),
            (EN.chrome.no_operations, CS.chrome.no_operations),
            (EN.chrome.running, CS.chrome.running),
            (EN.chrome.failed, CS.chrome.failed),
            (EN.chrome.working, CS.chrome.working),
            (EN.chrome.waiting_for_job, CS.chrome.waiting_for_job),
            (EN.failing.label, CS.failing.label),
            (EN.remove.button, CS.remove.button),
            (EN.remove.title, CS.remove.title),
            (EN.remove.intro, CS.remove.intro),
            (EN.remove.nothing_left, CS.remove.nothing_left),
            (EN.remove.list_heading, CS.remove.list_heading),
            (EN.remove.cancel, CS.remove.cancel),
            (EN.remove.run, CS.remove.run),
            (EN.remove.lost_title, CS.remove.lost_title),
            (EN.remove.new_list, CS.remove.new_list),
            (EN.remove.done_heading, CS.remove.done_heading),
            (EN.remove.left_heading, CS.remove.left_heading),
            (EN.remove.close, CS.remove.close),
            (EN.remove.unconfirmed, CS.remove.unconfirmed),
            (EN.remove.removed, CS.remove.removed),
            (EN.remove.partly_removed, CS.remove.partly_removed),
            (EN.notes.scoop, CS.notes.scoop),
            (EN.notes.windows_installer, CS.notes.windows_installer),
            (EN.setup.plan_heading, CS.setup.plan_heading),
            (EN.setup.no_schedule, CS.setup.no_schedule),
            (EN.setup.approve_title, CS.setup.approve_title),
            (EN.setup.approve_body, CS.setup.approve_body),
            (EN.setup.approve_heading, CS.setup.approve_heading),
            (EN.setup.approve_later, CS.setup.approve_later),
            (EN.setup.approve_run, CS.setup.approve_run),
            (EN.link.not_join, CS.link.not_join),
            (EN.link.no_invitation, CS.link.no_invitation),
            (EN.link.too_long, CS.link.too_long),
            (EN.link.unreadable_address, CS.link.unreadable_address),
            (EN.link.already_joined, CS.link.already_joined),
            (EN.link.unreadable_title, CS.link.unreadable_title),
            (EN.link.unreadable_body, CS.link.unreadable_body),
            (EN.link.check_again, CS.link.check_again),
            (EN.link.changed_while_read, CS.link.changed_while_read),
            (
                EN.link.reopens_with_invitation,
                CS.link.reopens_with_invitation,
            ),
            (
                EN.link.invitation_instruction,
                CS.link.invitation_instruction,
            ),
            (
                EN.chrome.settings_folder_unknown,
                CS.chrome.settings_folder_unknown,
            ),
            (EN.chrome.settings_damaged, CS.chrome.settings_damaged),
            (EN.update.update_button, CS.update.update_button),
            (EN.update.retry_button, CS.update.retry_button),
            (
                EN.update.app_update_brings_cli,
                CS.update.app_update_brings_cli,
            ),
        ];
        for (english, czech) in pairs {
            assert_ne!(english, czech);
        }
    }

    #[test]
    fn czech_texts_fill_every_placeholder() {
        let texts = [
            (CS.menu.quit)("open-pact"),
            (CS.chrome.save_failed)("fictional error"),
            (CS.chrome.load_failed)("fictional error"),
            (CS.chrome.old_zip_copy)("/fictional/open-pact.app"),
            (CS.update.available)("0.1.1"),
            (CS.update.running)("0.1.1"),
            (CS.update.failed)("0.1.1", "fictional error"),
            (CS.update.done)("0.1.1"),
            (CS.update.cli_available)("0.6.1"),
            (CS.link.invalid)("fictional reason"),
            (CS.link.gateway)("pact.example.com"),
            (CS.link.unreadable)("fictional reason"),
            (CS.remove.lost_body)("fictional error"),
            (CS.remove.kept)("/fictional/folder"),
            (CS.remove.read_again_failed)("fictional error"),
            (CS.notes.windows_folder)("D:/fictional"),
            (CS.notes.mac_bundle)("/fictional/open-pact.app"),
            (CS.notes.mac_package)(
                "/fictional/open-pact.app",
                "/fictional/paths",
                "fictional.receipt",
            ),
            (CS.notes.other)("/fictional/open-pact"),
            (CS.notes.cli_copy)("/fictional/open-pact-client"),
            (CS.notes.path_windows)("C:/fictional"),
            (CS.notes.path_line)("# fictional", "/fictional/.profile"),
            (CS.setup.schedule_note)("fictional policy."),
            (CS.link.link_unused_unreadable)("fictional reason"),
        ];
        for text in texts {
            assert!(!text.contains(['{', '}']), "{text}");
        }
    }

    #[test]
    fn the_czech_gateway_line_names_the_gateway_in_czech() {
        assert_eq!(
            (CS.link.gateway)("pact.example.com"),
            "Brána pact.example.com"
        );
    }
}
