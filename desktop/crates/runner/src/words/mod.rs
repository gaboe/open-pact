//! The wording of the desktop apps, one table per language. A text is a field of `Words`, so a
//! Czech text that is missing does not compile. To add a text: add its field here, fill it in
//! `en.rs` and `cs.rs`, and run the tests.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

mod cs;
mod en;
mod schedule;

use crate::lang::Lang;
use time::{OffsetDateTime, UtcOffset};

/// How many minutes a claim that the company answered holds back the claim of a VPN connect. The
/// client library owns the rule (`CONNECT_REUSE_SECS`); a test keeps the two equal, because the
/// admin app does not link the library.
pub const CONNECT_WAIT_MINUTES: u32 = 5;

pub use cs::WORDS as CS;
pub use en::WORDS as EN;
pub use schedule::{Clause, Policy, Probe};

/// Which setting starts the clock of the screen lock first on a Mac.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockFirst {
    Display,
    ScreenSaver,
}

/// The power source whose display sleep time sets the screen lock time on a Mac.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockSource {
    Battery,
    Adapter,
    Ups,
}

/// One setting to change so that the screen lock on a Mac comes within its limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockFix {
    /// The screen saver time, to this many seconds or less.
    Saver(u64),
    /// The display sleep time of one power source (`None` when the Mac has one display row for
    /// every source), to this many seconds or less.
    Display(Option<LockSource>, u64),
    /// The password delay, set to Immediately.
    Password,
}

/// The menu bar item: the state lines, the last check and the three menu items.
pub struct TrayWords {
    pub state_ok: &'static str,
    pub state_not_responding: &'static str,
    pub state_turned_off: &'static str,
    pub state_not_set_up: &'static str,
    pub state_blocked: &'static str,
    /// The line of the last check, with its time.
    pub last_check: fn(&str) -> String,
    /// The line of the last check when its time cannot be shown.
    pub last_check_unknown: &'static str,
    pub no_check_yet: &'static str,
    pub check_now: &'static str,
    /// The check now item while a check runs.
    pub checking: &'static str,
    pub open_app: &'static str,
    pub hide: &'static str,
}

pub struct Words {
    /// The language that these words speak.
    pub lang: Lang,
    pub menu: MenuWords,
    pub theme: ThemeWords,
    pub chrome: ChromeWords,
    pub update: UpdateWords,
    pub time: TimeWords,
    pub link: LinkWords,
    pub failing: FailingWords,
    pub fleet: FleetWords,
    pub remove: RemoveWords,
    pub notes: NoteWords,
    pub setup: SetupWords,
    pub status: StatusWords,
    pub issue: IssueWords,
    pub check: CheckWords,
    pub screen: ScreenWords,
    pub engine: EngineWords,
    pub schedule: ScheduleWords,
    pub entra: EntraWords,
    pub sent: SentWords,
    pub tray: TrayWords,
}

/// The Sent data page: what this device sent to the company, and the answers.
pub struct SentWords {
    /// The link on the status screen that opens the page.
    pub link: &'static str,
    pub title: &'static str,
    /// The line that names the gateway; the argument is its address.
    pub sent_to: fn(&str) -> String,
    pub empty: &'static str,
    /// Some lines of the log could not be read; the sends that could be read are shown.
    pub damaged: &'static str,
    /// "21 checks": how many checks one send holds.
    pub checks: fn(usize) -> String,
    /// What the gateway decided about a send.
    pub accepted: &'static str,
    pub denied: &'static str,
    /// A send whose answer is lost or unusable: the log holds no verdict.
    pub no_verdict: &'static str,
    pub what_sent: &'static str,
    pub gateway_answer: &'static str,
    pub raw_form: &'static str,
    pub fingerprint: &'static str,
    /// A send that holds no claim that verifies: only its raw form can be shown.
    pub unreadable: &'static str,
    pub show_older: &'static str,
    /// The destination of a send whose record names none, as with a send from before the log kept
    /// one. It stands in the place of the address.
    pub unknown_destination: &'static str,
    /// A send whose claim verifies but is not from the identity of this device: the claim is not
    /// shown. Its raw form is.
    pub foreign_claim: &'static str,
    /// A send whose claim names another pseudonym than this home has now, and whose record names
    /// none: an own send from before a new registration. The claim is shown, with this note.
    pub earlier_identity: &'static str,
    /// This computer has no registration, so no claim is matched to it: the claim is not shown.
    pub no_enrolment: &'static str,
}

/// The company sign-in line of the administrator app's Devices screen.
pub struct EntraWords {
    /// The first argument is the first 8 characters of the tenant ID; the second is whether the
    /// gateway approves devices that join through Entra.
    pub on: fn(&str, bool) -> String,
    pub off: &'static str,
    /// The gateway is older than the field that reports the sign-in.
    pub unknown: &'static str,
    pub copy_join_link: &'static str,
}

/// How the words say the schedule sentence of a signed manifest.
pub struct ScheduleWords {
    /// The words that come before the sentence where the library writes "Automatic claims: ".
    pub prefix: &'static str,
    /// The sentence for a schedule that was read back into its parts. A sentence that the words
    /// cannot read stays as the library wrote it.
    pub render: Option<fn(&Policy) -> String>,
}

/// The step of the start that the loading screen names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenStep {
    /// The installed command line tool is compared with the bundled one.
    Tool,
    /// The status is read, and the gateway is asked.
    Gateway,
    /// The scheduled job moves to the installed command line tool.
    Job,
    /// Other copies of the command line tool are looked for.
    Copies,
}

/// The app menu and the Window menu. The app name is passed in.
pub struct MenuWords {
    pub check_updates: &'static str,
    pub quit: fn(&str) -> String,
    pub window: &'static str,
    pub minimize: &'static str,
    pub close_window: &'static str,
}

/// The words of the appearance choice: Light, Dark or System.
pub struct ThemeWords {
    pub label: &'static str,
    pub light: &'static str,
    pub dark: &'static str,
    pub system: &'static str,
    /// The banner when the choice could not be saved.
    pub save_failed: fn(&str) -> String,
}

/// The strip and status words that frame every screen.
pub struct ChromeWords {
    pub terminal: &'static str,
    pub show: &'static str,
    pub hide: &'static str,
    /// The button that copies the text of the Terminal strip, and its note after a copy.
    pub copy: &'static str,
    pub copied: &'static str,
    /// ...when the clipboard does not hold the text after the copy.
    pub copy_failed: &'static str,
    pub no_operations: &'static str,
    pub running: &'static str,
    /// The last line of a command in the Terminal: its exit code.
    pub exit_code: fn(i32) -> String,
    /// ...when the runner stopped it, when a signal ended it, and when it never started.
    pub exit_killed: &'static str,
    pub exit_signal: &'static str,
    pub not_started: &'static str,
    /// The label of the language choice, beside the appearance choice.
    pub language_label: &'static str,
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
    /// The note when a button is pressed while a step still runs.
    pub busy: &'static str,
    /// The error of a call that the runtime dropped.
    pub background_stopped: &'static str,
    /// The argument is the error of the runtime.
    pub runtime_failed: fn(&str) -> String,
    /// The names of the operations in the Terminal strip, as (English, text). A name that the
    /// table does not list stays as it is.
    pub operations: &'static [(&'static str, &'static str)],
}

pub struct UpdateWords {
    pub available: fn(&str) -> String,
    pub running: fn(&str) -> String,
    /// The installer runs longer than the app waited for it. It is no failure: the app shows the
    /// result when the script writes it. The argument is the version.
    pub still_running: fn(&str) -> String,
    pub failed: fn(&str, &str) -> String,
    pub done: fn(&str) -> String,
    /// Installed, and Windows has to restart before the new version is in place. The argument is the version.
    pub restart_windows: fn(&str) -> String,
    /// A newer version exists, and this app runs as administrator, which does not update itself.
    /// The argument is the version.
    pub elevated: fn(&str) -> String,
    /// A newer version exists, and the app is a global Scoop install: Scoop needs administrator
    /// rights for it, so the app does not update it. The text says the command. The argument is the version.
    pub scoop_global: fn(&str) -> String,
    pub update_button: &'static str,
    /// The button that opens the release notes of an offered update.
    pub whats_new_button: &'static str,
    /// The title of the release notes dialog, for a version.
    pub whats_new_title: fn(&str) -> String,
    /// The notice after an update, for the version that runs.
    pub updated: fn(&str) -> String,
    pub close_button: &'static str,
    pub notes_loading: &'static str,
    pub notes_unavailable: &'static str,
    pub release_page_button: &'static str,
    pub retry_button: &'static str,
    /// The button of the banner that restarts the app into the version that is installed.
    pub restart_button: &'static str,
    /// The dialog of "Check for Updates…": a newer release exists. The argument is the version.
    pub check_newer: fn(&str) -> String,
    /// The detail of that dialog. The argument is the running version.
    pub check_newer_detail: fn(&str) -> String,
    pub check_later_button: &'static str,
    /// The dialog when the newer release is installed and waits for a reopen. The argument is the version.
    pub check_installed: fn(&str) -> String,
    pub check_current: &'static str,
    /// The argument is the running version.
    pub check_current_detail: fn(&str) -> String,
    /// The title of the dialog when the check failed. The detail is the error.
    pub check_failed: &'static str,
    pub check_ok_button: &'static str,
    pub cli_available: fn(&str) -> String,
    /// Added to the command line tool row when the app update brings the tool.
    pub app_update_brings_cli: &'static str,
    /// The release list of GitHub names no version.
    pub no_usable_version: &'static str,
    /// The system has no installer command for the update.
    pub no_installer: &'static str,
    /// The cause of a failed update when the owner cancelled the administrator prompt.
    pub uac_cancelled: &'static str,
    /// The cause of an update that ran, but whose result the script could not record.
    pub not_recorded: &'static str,
    /// The prompt of the second step (the SYSTEM task) was cancelled: the MSI may be installed.
    pub uac_cancelled_task: &'static str,
    /// The cause of a Scoop update that ended with the old version: the bucket lists the release
    /// before its package is published.
    pub not_published: &'static str,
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
    /// The date with the year, such as `15 Dec 2026`, for a deadline in a heading.
    pub date: fn(OffsetDateTime) -> Option<String>,
    /// The date without the year, such as `15 Dec`, for a deadline in a pill or a notice.
    pub short_date: fn(OffsetDateTime) -> Option<String>,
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
    /// The line of one failing control in its card, without the control's name. The arguments are
    /// when it began to fail, its elapsed time and its deadline.
    pub detail: fn(&str, Option<&str>, &str) -> String,
}

/// The standings and the cards of the administrator's overview, device list and device panel.
pub struct FleetWords {
    /// The heading of the hero card of the overview.
    pub devices_heading: &'static str,
    pub compliant: &'static str,
    pub in_grace: &'static str,
    pub non_compliant: &'static str,
    pub inactive: &'static str,
    /// The heading of the card of devices that wait for approval.
    pub waiting: &'static str,
    pub no_waiting: &'static str,
    pub latest_results: &'static str,
    pub no_results: &'static str,
    pub no_failing: &'static str,
    /// What a device that failed its control shows in place of a deadline once the time is gone.
    pub time_over: &'static str,
    /// "Deadline 16 Nov 2026, 14:00": the argument is the time.
    pub deadline: fn(&str) -> String,
    /// The pill of a failing control.
    pub fail: &'static str,
    /// The label of the grace a control had, over its length.
    pub grace: &'static str,
    /// "2 more": the devices a card leaves out.
    pub more: fn(usize) -> String,
    /// "Show all 8": the link under a card that lists only the newest of them. The argument is how
    /// many there are.
    pub show_all: fn(usize) -> String,
    pub close: &'static str,
}

/// The status screen: its rows, buttons, banners and the sentences of its checks.
pub struct StatusWords {
    pub check_now: &'static str,
    /// The label of the Check now button while the check runs.
    pub checking: &'static str,
    /// The line under the button when the check ended. The argument is the time of day (such as
    /// `14:32`) in the first two. The line is always in one language: the reason of a failure
    /// is a fixed text, and any other reason stays in the Details for IT.
    pub check_accepted: fn(&str) -> String,
    pub check_rejected: fn(&str) -> String,
    pub check_failed: &'static str,
    /// The failure when another task of the app holds the home of the client.
    pub check_failed_busy: &'static str,
    /// The line of a device whose SYSTEM job measures and sends: when the job last checked. The
    /// argument is a date and time.
    pub system_job_works: fn(&str) -> String,
    /// Check now asked the SYSTEM job to run and the job has not recorded a check yet.
    pub system_job_late: &'static str,
    pub refresh_status: &'static str,
    pub show_every_check: &'static str,
    pub hide_every_check: &'static str,
    /// The row that folds the rules that only other systems ask for; the argument is their count.
    pub other_systems_rules: fn(i64) -> String,
    /// The row that folds those rules again, while they are open.
    pub hide_other_systems: &'static str,
    /// The line of the Details for IT about automatic checks: the schedule of the company rules in
    /// words, and whether the checks are on (none: not known, the saved state is unreadable).
    pub schedule_details: fn(&str, Option<bool>) -> String,
    pub last_result: &'static str,
    pub last_scheduled_result: &'static str,
    pub none_saved_yet: &'static str,
    pub approval: &'static str,
    pub scheduled_job: &'static str,
    /// The switch of the menu bar item on the status card.
    pub menu_bar: &'static str,
    /// The line under the switch when the item could not be turned on or off.
    pub menu_bar_failed: fn(&str) -> String,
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
    /// The administrator button that installs the release MSI for the whole computer.
    pub install_for_computer_administrator: &'static str,
    /// The line that points at that button.
    pub press_install_for_computer: &'static str,
    /// The helper program of the computer belongs to the MSI, and the MSI updates it.
    pub update_through_msi: &'static str,
    /// The computer-wide helper program needs IT, and the steps are in the details for IT.
    pub client_by_it: &'static str,
    /// A change of the computer-wide task was refused for want of administrator rights, and the
    /// script for IT is in the details.
    pub administrator_by_it: &'static str,
    pub machine_copy: fn(&str) -> String,
    pub output_of_removal: &'static str,
    pub revoked_title: &'static str,
    pub revoked_body: &'static str,
    pub rejected_title: &'static str,
    pub rejected_no_reason: fn(&str) -> String,
    pub rejected_fix: fn(&str) -> String,
    pub changed_title: &'static str,
    pub changed_body: &'static str,
    /// The names of the terms of a changed manifest that are no check, as (id, text): what each
    /// check sends, how long results are kept, and so on. A term that the table does not list is
    /// shown by its id.
    pub change_names: &'static [(&'static str, &'static str)],
    pub new_item: &'static str,
    pub was_item: fn(&str) -> String,
    pub removed_item: &'static str,
    pub widened_note: &'static str,
    /// Added to `widened_note` when the manifest adds a schedule to a device that had none:
    /// agreeing turns automatic checks on.
    pub widened_on_note: &'static str,
    /// Starts the warning that the status screen shows when the accept signed but automatic checks
    /// did not turn on. The library's note follows it.
    pub sending_not_on: &'static str,
    pub later: &'static str,
    pub review_and_sign: &'static str,
    /// The button that opens the Company rules screen.
    pub company_rules: &'static str,
    pub rules_title: &'static str,
    pub rules_current: &'static str,
    pub rules_history: &'static str,
    pub rules_signed_here: &'static str,
    pub rules_accepted_in_log: &'static str,
    pub rules_published: &'static str,
    pub rules_not_in_log: &'static str,
    pub rules_not_stored: &'static str,
    pub rules_failed_unreadable: &'static str,
    pub rules_failed_hash: &'static str,
    /// The tag of a row of the history that the company's server says is in force now.
    pub rules_in_force: &'static str,
    pub rules_first_version: &'static str,
    pub rules_no_change: &'static str,
    pub rules_more: &'static str,
    pub rules_unavailable: &'static str,
    pub rules_alarm_title: &'static str,
    /// The line that says why the history could not be checked. The argument is the reason.
    pub rules_not_checked: fn(&str) -> String,
    pub rules_dates: &'static str,
    /// The state badge of the header of the Company rules screen.
    pub rules_state_in_force: &'static str,
    pub rules_state_waiting: &'static str,
    /// The state when the last status check did not confirm agreement: the badge, and the line
    /// that says why, for a status that could not be confirmed and for a server that now reports
    /// another version in force.
    pub rules_state_unknown: &'static str,
    pub rules_unknown_status: &'static str,
    pub rules_unknown_differs: &'static str,
    pub rules_unknown_other_version: &'static str,
    /// The fixed note under the history when the log policy allows split views.
    pub rules_split_views: &'static str,
    /// Under a version that no older verified version could be compared with.
    pub rules_no_earlier: &'static str,
    pub rules_fingerprint: &'static str,
    /// The banner that says a new version of the rules waits: its heading and its line. The button
    /// is `review_and_sign`.
    pub rules_waiting_title: &'static str,
    pub rules_waiting_body: &'static str,
    /// "You agreed to version 4", the agreement line of the header: the number the company gave to
    /// the version that this device signed.
    pub rules_agreed: fn(i64) -> String,
    /// The agreement line when the state is unknown or the number is not known.
    pub rules_agreed_unknown: &'static str,
    /// The badge of the company rules card: this computer holds the version it signed.
    pub rules_verified: &'static str,
    /// The version of the company rules on the company rules card, as in "verze 4".
    pub rules_card_version: fn(i64) -> String,
    /// The line under the company rules card title while a new version waits: the version in force.
    pub rules_valid_from: fn(&str) -> String,
    /// The blue line of the company rules card that names the version that waits.
    pub rules_new_version: &'static str,
    /// The blue pill beside it.
    pub rules_waiting_pill: &'static str,
    /// The same pill with the date the company requires the consent by.
    pub rules_waiting_pill_dated: fn(&str) -> String,
    /// The blue notice under the hero when other fixes exist too: its title and its line.
    pub pending_notice_title: &'static str,
    /// The same title with the date.
    pub pending_notice_title_dated: fn(&str) -> String,
    pub pending_notice_body: &'static str,
    pub rules_checks_heading: &'static str,
    pub rules_col_rule: &'static str,
    pub rules_col_requires: &'static str,
    pub rules_col_fix: &'static str,
    pub rules_this_computer: &'static str,
    /// "5 rules", the count of a collapsed system.
    pub rules_count: fn(usize) -> String,
    /// In front of the reference of an open rule, such as a contract clause, that the manifest
    /// gives.
    pub rules_reference: &'static str,
    /// The line of an open rule that has no description in the manifest and none built in.
    pub rules_no_description: &'static str,
    /// The one line of an open system whose every control is n/a for this computer.
    pub rules_none_here: &'static str,
    /// What a built-in check protects, for each control id, as an open rule says it when the
    /// manifest gives no description. A manifest description is shown as written, never from here.
    pub rule_about: &'static [(&'static str, &'static str)],
    pub rules_sent_heading: &'static str,
    pub rules_sent_what: &'static str,
    pub rules_sent_to: &'static str,
    pub rules_sent_keep: &'static str,
    /// "The company keeps results for 180 days": the argument is the time in words.
    pub rules_kept_for: fn(&str) -> String,
    /// The automatic checks of the rules. The argument is the schedule in words.
    pub rules_schedule: fn(&str) -> String,
    pub rules_history_heading: &'static str,
    /// "Version 4", the name of a row of the history.
    pub rules_version_name: fn(i64) -> String,
    pub rules_version_unknown: &'static str,
    /// "Compared with version 3": the version whose text the changes of a row were computed from.
    pub rules_against: fn(i64) -> String,
    pub rules_added: &'static str,
    pub rules_changed: &'static str,
    pub rules_removed: &'static str,
    /// Under the remove button of the Company rules screen.
    pub rules_remove_hint: &'static str,
    pub back_to_status: &'static str,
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
    /// The caption under the number of the ring: what the number counts.
    pub ring_rules: fn(i64) -> &'static str,
    /// The caption of the ring when the count is that of the heading, which counts the consent too.
    pub ring_things: fn(i64) -> &'static str,
    pub fix_below: &'static str,
    pub fix_below_one: &'static str,
    pub fix_below_unfixed: &'static str,
    /// The three lines above for a device whose job runs as SYSTEM: the job checks and sends by
    /// itself, so they do not send the person to Check now.
    pub fix_below_system: &'static str,
    pub fix_below_one_system: &'static str,
    pub fix_below_unfixed_system: &'static str,
    pub connect_vpn: &'static str,
    pub tell_it_now: &'static str,
    pub keep_checkpoint: &'static str,
    pub not_checked_yet: &'static str,
    pub press_check_now: &'static str,
    pub access_ends: fn(&str, &str) -> String,
    /// The same item under a denial: access has stopped already, so this one is a second reason
    /// that would block on its own when its grace ends.
    pub would_also_block: fn(&str, &str) -> String,
    /// The same item under a denial after its grace ended: still a second reason, never the end of access.
    pub also_blocks_since: fn(&str) -> String,
    pub access_ended: fn(&str) -> String,
    pub refused_by_gateway: fn(&str) -> String,
    /// The rows of an item that shows the device apart from the company verdict.
    pub now_on_device: fn(&str, &str) -> String,
    /// The same row for the app's own reading of the policy, which has no check time.
    pub now_read_here: fn(&str) -> String,
    pub required_row: fn(&str) -> String,
    /// How the screen lock time adds up on a Mac: the setting that starts first, its time, the
    /// password delay (`None` when the password is required at once), and the total.
    pub lock_sum: fn(Option<LockSource>, LockFirst, &str, Option<&str>, &str) -> String,
    /// "Your settings now: <the sentences of `lock_sum`> Press Check now to send it."
    pub lock_now: fn(&str) -> String,
    /// "Your settings now: <the sentences of `lock_never` and `lock_sum`> Turn on the password …"
    /// when a power source never locks the screen.
    pub lock_never_now: fn(&str) -> String,
    /// A power source (`None` for every source) that never locks the screen.
    pub lock_never: fn(Option<LockSource>) -> String,
    /// "(counted as 6 min)": the whole minutes the claim value rounds up to.
    pub lock_counted: fn(&str) -> String,
    /// The line of the screen saver time that was read: its value, and whether it is the macOS
    /// default because no setting was made.
    pub lock_read_saver: fn(&str, bool) -> String,
    /// The line of a screen saver that is off.
    pub lock_read_saver_off: &'static str,
    /// The line of the display sleep time of one power source (`None` for every source).
    pub lock_read_display: fn(Option<LockSource>, &str) -> String,
    /// The line of the password delay that was read.
    pub lock_read_password: fn(&str) -> String,
    /// The value of a password delay of zero, and of a display or screen saver that never runs.
    pub lock_read_immediate: &'static str,
    pub lock_read_never: &'static str,
    /// The instructions that bring the screen lock within the limit, one per setting, and the
    /// sentence that asks IT for the longest time.
    pub lock_fix: fn(&Words, &[LockFix]) -> String,
    pub company_rejected: fn(&str) -> String,
    /// The company row of an answer that lets access run on for a while.
    pub company_answered: fn(&str) -> String,
    pub fixed_waiting: &'static str,
    /// The pill of an item that still needs a fix.
    pub to_fix: &'static str,
    /// The pill of an item whose value only a check run as an administrator can read.
    pub needs_admin: &'static str,
    /// The label over the causes of an item: why the control fails.
    pub why_label: &'static str,
    /// The label over the steps of an item: what to set.
    pub fix_label: &'static str,
    /// The button that copies a command. After the copy it shows the chrome words for two seconds.
    pub copy_command: &'static str,
    /// The button that runs the command of the card as an administrator, then checks again.
    pub run_command: &'static str,
    /// The note under a card when the command ended with an exit code other than 0. The check runs
    /// anyway, because a step before the failing one may have changed the system. The note does
    /// not say that the check ran: the check can fail too, and it says so itself.
    pub run_failed: fn(i32) -> String,
    /// The note under a card when the app could not tell how the command ended. The check runs
    /// anyway, and it says its own result.
    pub run_unknown: &'static str,
    /// The note under a card after a command that sets a limit Windows reads at its start.
    pub run_restart: &'static str,
    /// The note under a card when nothing was written: the limit of the command was already met at
    /// the new reading (nothing ran), or the script kept a setting that was already there (exit 200).
    /// The check runs and shows the value as it is now.
    pub run_not_needed: &'static str,
    /// The note under a card when the script could not read the current value of the command. It
    /// wrote nothing, and the check runs and shows the value as it is now.
    pub run_could_not_read: &'static str,
    /// The question that stands in place of the run button of a command that needs the recovery
    /// key, and its two answers. Only the first answer runs the command.
    pub recovery_question: &'static str,
    pub recovery_saved: &'static str,
    pub recovery_not_yet: &'static str,
    /// The note under a card after a run that wrote and made Windows offer a startup PIN. It tells the
    /// owner to open BitLocker Drive Encryption and set the PIN there, which holds also when that page
    /// did not open. The check runs after it.
    pub continue_in_bitlocker: &'static str,
    /// The button that opens the page of the system settings that the steps name.
    pub open_settings: &'static str,
    /// The two column labels of an item card, and the time of the check under its value.
    pub now_label: &'static str,
    pub required_label: &'static str,
    pub checked_at: fn(&str) -> String,
    /// The note under a value that the app read itself just now, instead of the time of a check.
    pub read_now_note: &'static str,
    /// The heading when every item waits only for the company check.
    pub fixes_wait: &'static str,
    /// The hero when the new company rules are the only open item, and its line.
    pub pending_title: &'static str,
    pub pending_body: &'static str,
    /// The same line with the date the company requires the consent by.
    pub pending_body_dated: fn(&str) -> String,
    /// The hero when the new rules wait beside other fixes: the count of every open item.
    pub resolve_many: fn(i64) -> String,
    /// The line under that hero when the consent has a date: the nearest of all deadlines.
    pub nearest_deadline: fn(&str) -> String,
    pub could_not_be_read: fn(&str) -> String,
    pub finding: fn(&str, &str, &str) -> String,
    pub at_least: fn(&str, &str) -> String,
    pub at_most: fn(&str, &str) -> String,
    pub five_minutes_or_less: &'static str,
    pub install_job: &'static str,
    pub turn_off_job: &'static str,
    pub retry: &'static str,
    pub review_changes: &'static str,
    /// The button that sets the minimum password length of a personal Mac, with the length.
    pub set_min_length: fn(&str) -> String,
    /// The note after the owner closed the administrator prompt.
    pub not_changed: &'static str,
    /// The note after the policy changed while the owner confirmed: nothing was written.
    pub policy_changed: &'static str,
    /// The note after a change that the app could not read back.
    pub unconfirmed: &'static str,
    /// The note when the administrator step gave no answer that the app can read.
    pub result_unknown: &'static str,
    /// The note when another change of the password length holds the lock.
    pub another_change: &'static str,
    /// The fix text of a personal Mac when the screen has no button for it.
    pub password_hint_no_button: &'static str,
    pub job_check: &'static str,
    pub machine_client: &'static str,
    pub control_names: &'static [(&'static str, &'static str)],
    pub measures: &'static [(&'static str, &'static str)],
    pub approved: &'static str,
    pub approved_last_known: &'static str,
    pub waiting_for_it: &'static str,
    pub removed_by_it: &'static str,
    pub not_enrolled: &'static str,
    /// The owner chose no automatic checks.
    pub job_turned_off: &'static str,
    /// Automatic checks are wanted or due, and the job is not set up yet.
    pub job_not_set_up: &'static str,
    pub job_installed_not_checked: &'static str,
    pub job_unknown: &'static str,
    pub job_needs_update: &'static str,
    pub job_needs_installation: &'static str,
    pub job_installed: &'static str,
    pub job_leftover: &'static str,
    pub same_list: &'static str,
    pub list_differs: &'static str,
    /// The texts that the client library sends in English, as (English, text): the issue
    /// messages, their fixes and their deadlines, and the fix of each failing check. The status
    /// JSON has no code per issue, so the English text is the key. A `{}` in the English text
    /// stands for one part that stays as it is. A text that the table does not list stays as it is.
    pub library: &'static [(&'static str, &'static str)],
}

/// The reasons of a refused check, the grace times and the names and values of the checks. The names, values and lines tables map the English text to its Czech text.
pub struct CheckWords {
    /// The words translate what the client library writes in English: the names and values of
    /// the checks, and the requirements of a manifest. The English words say them in plain words.
    pub translated: bool,
    pub grace_ended: &'static str,
    pub grace_ends: fn(&str, &str) -> String,
    pub in_days: fn(i64) -> String,
    pub in_one_day: &'static str,
    pub in_day_and_hours: fn(i64) -> String,
    pub in_hours: fn(i64) -> String,
    pub in_minutes: fn(i64) -> String,
    pub app_version: &'static str,
    pub app_version_detail: &'static str,
    /// The app is older than the company's minimum: its version, then the version required.
    pub version_too_old: fn(&str, &str) -> String,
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
    /// A limit and another way to meet it: "at least 90 days needed, or complete since install".
    pub or_else: fn(&str, &str) -> String,
    /// What a changed rule says for a system that does not need it.
    pub not_required: &'static str,
    /// "on macOS, Windows": the systems of a requirement. The argument is their list.
    pub on_systems: fn(&str) -> String,
    /// The time to fix of a changed rule. The argument is the time.
    pub time_to_fix: fn(&str) -> String,
    /// What a changed rule reports: the values it may send. The argument is their list.
    pub reports: fn(&str) -> String,
    /// "whole number 0 to 3650": the range of a number that a rule reports.
    pub whole_number: fn(&str, &str) -> String,
    /// "UTC time": a time that a rule reports.
    pub utc_time: &'static str,
    /// The version of the check of a changed rule. The argument is the version.
    pub check_version: fn(&str) -> String,
    /// The name of another check of a changed rule. The argument is its name.
    pub check_name: fn(&str) -> String,
    pub names: &'static [(&'static str, &'static str)],
    pub values: &'static [(&'static str, &'static str)],
    /// The sentence of each built-in check, as (English, text): what the check asks for.
    pub lines: &'static [(&'static str, &'static str)],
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
    pub invitation_disclosure: &'static str,
    pub invitation_source: &'static str,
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
    pub loading_title: &'static str,
    /// What the loading screen says while the start runs a step.
    pub open_step: fn(OpenStep) -> &'static str,
    /// The command line tool inside a package app is missing. The argument is its path.
    pub package_tool_missing: fn(&str) -> String,
}

/// The texts of the Terminal strip: what it says about a call that went well. The errors and the
/// warnings of a call are English texts that the library table of the language words when they are
/// shown, so that a language switch changes them. The paths and the names of the library stay as
/// they are.
pub struct EngineWords {
    /// The arguments are the path and the version.
    pub tool_replaced: fn(&str, &str) -> String,
    /// The status screen line for a device key that is a file on Windows. The arguments are the
    /// path of the key file and why it is a file, when the join said: `no_usable_tpm`,
    /// `software_key_asked` or `existing_file`.
    pub device_key_file: fn(&str, Option<&str>) -> String,
    /// The result of the move of the per-user task (`open_pact_client::Retarget`).
    #[cfg(feature = "client")]
    pub retarget_done: fn(open_pact_client::Retarget) -> String,
    pub system_job_finished: &'static str,
    /// The release MSI is installed for the whole computer.
    pub computer_installed: &'static str,
    /// The same, and Windows has to restart before the install is in place.
    pub computer_install_restart: &'static str,
    /// The verdicts of a status as (English, text). See `status_text::verdict_word`.
    pub verdicts: &'static [(&'static str, &'static str)],
    pub not_installed: &'static str,
    pub accepted: &'static str,
    /// The arguments are the verdict and the number of other copies.
    pub opened: fn(&str, usize) -> String,
    /// The arguments are the company and whether its key matches the invitation.
    pub preview: fn(&str, bool) -> String,
    pub needs_admin: &'static str,
    /// The MSI program is removed by the elevated script; the app quits after it starts.
    pub removing_program: &'static str,
    /// A line of the result: the MSI program stays, and the next step removes it.
    pub program_left: &'static str,
    pub restarted: &'static str,
    pub denied: fn(&str) -> String,
    /// The argument is the error of a check that ran after a write.
    pub check_failed: fn(&str) -> String,
    pub changes: fn(usize) -> String,
    pub steps_notes: fn(usize, usize) -> String,
    pub steps_done_left: fn(usize, usize) -> String,
    pub failed: fn(&str) -> String,
    pub manifest_changed: &'static str,
    pub waits_for_approval: fn(usize) -> String,
    /// The result of the registration, not the verdict of the rules: the approval of the device.
    pub joined: fn(Option<open_pact_core::DeviceStatus>) -> String,
    pub unknown: fn(&str) -> String,
}

/// What stands for a mark of a library key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    /// `{}`: a part that stays as it is.
    Kept,
    /// `{schedule}`: a schedule sentence of the library, which the words of the language render.
    Schedule,
    /// `{words}`: a part that is a text of the library itself, so the table translates it too.
    Words,
}

const MARKS: [(&str, Mark); 3] = [
    ("{}", Mark::Kept),
    ("{schedule}", Mark::Schedule),
    ("{words}", Mark::Words),
];

/// The fixed pieces of a library key and the marks between them: one more piece than marks.
fn pieces(key: &str) -> (Vec<&str>, Vec<Mark>) {
    let mut pieces = Vec::new();
    let mut marks = Vec::new();
    let mut rest = key;
    while let Some((at, text, mark)) = MARKS
        .iter()
        .filter_map(|(text, mark)| rest.find(text).map(|at| (at, *text, *mark)))
        .min_by_key(|(at, ..)| *at)
    {
        pieces.push(&rest[..at]);
        marks.push(mark);
        rest = &rest[at + text.len()..];
    }
    pieces.push(rest);
    (pieces, marks)
}

/// The parts of `english` that the marks of `key` stand for. A key without a mark fits only the
/// same text. Else the first piece must start the text, the last piece must end it, and the pieces
/// between must come in order: each mark takes what lies before the next piece. With `one_sentence`,
/// a key that ends a sentence stands for one sentence, so a part never holds a full stop and a space.
fn captured<'a>(
    key: &str,
    english: &'a str,
    one_sentence: bool,
) -> Option<(Vec<Mark>, Vec<&'a str>)> {
    let (pieces, marks) = pieces(key);
    if marks.is_empty() {
        return (key == english).then(|| (marks, Vec::new()));
    }
    let (head, tail) = (pieces[0], pieces[pieces.len() - 1]);
    if english.len() < head.len() + tail.len()
        || !english.starts_with(head)
        || !english.ends_with(tail)
    {
        return None;
    }
    let end = english.len() - tail.len();
    let mut at = head.len();
    let mut parts = Vec::new();
    for piece in &pieces[1..pieces.len() - 1] {
        let found = english[at..end].find(piece)?;
        parts.push(&english[at..at + found]);
        at += found + piece.len();
    }
    parts.push(&english[at..end]);
    // A key that ends a sentence stands for one sentence: a part never reaches into the next one.
    if one_sentence && tail.ends_with('.') && parts.iter().any(|part| part.contains(". ")) {
        return None;
    }
    Some((marks, parts))
}

/// The text of an entry with its `{}` filled, one part for each mark, in order.
fn fill(
    text: &str,
    marks: &[Mark],
    parts: &[&str],
    with: &impl Fn(Mark, &str) -> String,
) -> String {
    let mut pieces = text.split("{}");
    let mut out = pieces.next().unwrap_or_default().to_owned();
    for ((mark, part), piece) in marks.iter().zip(parts).zip(pieces) {
        out.push_str(&with(*mark, part));
        out.push_str(piece);
    }
    out
}

/// How far a part of a key that ends a sentence may reach.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Never into another sentence.
    OneSentence,
    /// Over a full stop and a space: a value such as the path `/Users/A. B` holds one.
    Anywhere,
}

fn lookup(
    table: &[(&str, &str)],
    english: &str,
    with: &impl Fn(Mark, &str) -> String,
    reach: Reach,
) -> Option<String> {
    table.iter().find_map(|(key, text)| {
        let (marks, parts) = captured(key, english, reach == Reach::OneSentence)?;
        Some(fill(text, &marks, &parts, with))
    })
}

/// Whether a value is a path: it starts at a root (`/`, `~/`, a drive such as `C:\`, or a network
/// share such as `\\server\share`).
fn is_path(part: &str) -> bool {
    let bytes = part.as_bytes();
    !part.contains('\n')
        && (part.starts_with('/')
            || part.starts_with("~/")
            || part.starts_with("\\\\")
            || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')))
}

/// A row of the table that fits the whole of `english` with a path in every value, even when a
/// path holds a full stop and a space.
fn lookup_paths(
    table: &[(&str, &str)],
    english: &str,
    with: &impl Fn(Mark, &str) -> String,
) -> Option<String> {
    table.iter().find_map(|(key, text)| {
        let (marks, parts) = captured(key, english, false)?;
        (!parts.is_empty() && parts.iter().all(|part| is_path(part)))
            .then(|| fill(text, &marks, &parts, with))
    })
}

/// What the built-in check of the control `id` protects, in the words of the language. `None` for a
/// control that the client does not know.
pub fn rule_about(w: &Words, id: &str) -> Option<&'static str> {
    w.status
        .rule_about
        .iter()
        .find(|(known, _)| *known == id)
        .map(|(_, text)| *text)
}

/// The text of `english` in a table of library texts: an exact match, or an entry with `{}` marks.
/// The part that a `{}` stands for stays as it is. `None` when no entry fits.
pub fn translate_text(table: &[(&str, &str)], english: &str) -> Option<String> {
    lookup(
        table,
        english,
        &|_, part| part.to_owned(),
        Reach::OneSentence,
    )
}

/// The text that the library writes before a schedule sentence.
const SCHEDULE_PREFIX: &str = "Automatic claims: ";

/// A schedule sentence of the library in the words of the language. A sentence that the words do
/// not read stays as it is.
fn schedule_sentence(w: &Words, english: &str) -> String {
    match english.strip_prefix(SCHEDULE_PREFIX) {
        Some(body) if w.schedule.render.is_some() => {
            format!("{}{}", w.schedule.prefix, policy_text(w, body))
        }
        _ => english.to_owned(),
    }
}

/// The schedule of a signed manifest as the library words it, without its first words
/// ("only while … answers at …, every 55 minutes, and at once when …"), in the words of the
/// language. A text that the words do not read goes through the library table.
pub fn policy_text(w: &Words, english: &str) -> String {
    if let Some(render) = w.schedule.render
        && let Some((policy, dot)) = schedule::parse(english)
    {
        let text = render(&policy);
        return if dot { format!("{text}.") } else { text };
    }
    library_text(w, english)
}

/// A text that the client library wrote, in the words of the language. The whole text is tried
/// against the library table first, then each line of it, then each sentence of a line. When a
/// sentence does not fit, the whole text is tried once more, with parts that may hold a full stop
/// and a space: a value such as the path `/Users/A. B` is no sentence end, and a row that fits the
/// whole text keeps the text inside its values as it is. Only when no row fits the whole text, the
/// sentences that fit are worded on their own. What no entry fits stays as the library wrote it: a
/// path, a command or a name stays too.
pub fn library_text(w: &Words, english: &str) -> String {
    // The code that the install script gives for a cancelled administrator prompt is no English
    // sentence: the words of the language name the cause.
    if english == crate::update::CAUSE_UAC_CANCELLED {
        return w.update.uac_cancelled.to_owned();
    }
    if english == crate::update::CAUSE_UAC_CANCELLED_TASK {
        return w.update.uac_cancelled_task.to_owned();
    }
    if english == crate::update::CAUSE_NOT_RECORDED {
        return w.update.not_recorded.to_owned();
    }
    if english == crate::update::CAUSE_NOT_PUBLISHED {
        return w.update.not_published.to_owned();
    }
    let with = |mark, part: &str| match mark {
        Mark::Kept => part.to_owned(),
        Mark::Schedule => schedule_sentence(w, part),
        Mark::Words => library_text(w, part),
    };
    let table = w.issue.library;
    if let Some(text) = lookup(table, english, &with, Reach::OneSentence) {
        return text;
    }
    if english.contains('\n') {
        return english
            .split('\n')
            .map(|line| library_text(w, line))
            .collect::<Vec<_>>()
            .join("\n");
    }
    // A row that fits the whole text with a path in every value keeps the path whole: a full stop
    // and a space inside the path is no sentence end, even when each side of it is a known sentence.
    if let Some(text) = lookup_paths(table, english, &with) {
        return text;
    }
    let sentences: Vec<&str> = english
        .split_inclusive(". ")
        .map(|sentence| sentence.trim_end_matches(' '))
        .collect();
    if sentences.len() < 2 {
        return english.to_owned();
    }
    let (mut found, mut complete) = (false, true);
    let words: Vec<String> = sentences
        .into_iter()
        .map(
            |sentence| match lookup(table, sentence, &with, Reach::OneSentence) {
                Some(text) => {
                    found = true;
                    text
                }
                None => {
                    complete = false;
                    sentence.to_owned()
                }
            },
        )
        .collect();
    if found && complete {
        return words.join(" ");
    }
    if let Some(text) = lookup(table, english, &with, Reach::Anywhere) {
        return text;
    }
    if found {
        words.join(" ")
    } else {
        english.to_owned()
    }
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

    pub(crate) const ALL_STEPS: [OpenStep; 4] = [
        OpenStep::Tool,
        OpenStep::Gateway,
        OpenStep::Job,
        OpenStep::Copies,
    ];

    /// The English static texts of the status screen, the issue and check words and the screen
    /// words. A rendered Czech screen must not contain any of them.
    #[cfg(feature = "client")]
    pub(crate) fn english_static_texts() -> Vec<&'static str> {
        let mut texts = vec![
            EN.status.check_now,
            EN.status.checking,
            EN.status.refresh_status,
            EN.status.show_every_check,
            EN.status.hide_every_check,
            EN.status.hide_other_systems,
            EN.status.last_result,
            EN.status.last_scheduled_result,
            EN.status.none_saved_yet,
            EN.status.approval,
            EN.status.scheduled_job,
            EN.status.menu_bar,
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
            EN.status.widened_on_note,
            EN.status.sending_not_on,
            EN.status.later,
            EN.status.review_and_sign,
            EN.status.company_rules,
            EN.status.rules_title,
            EN.status.rules_current,
            EN.status.rules_history,
            EN.status.rules_signed_here,
            EN.status.rules_accepted_in_log,
            EN.status.rules_published,
            EN.status.rules_not_in_log,
            EN.status.rules_not_stored,
            EN.status.rules_unknown_other_version,
            EN.status.rules_failed_unreadable,
            EN.status.rules_failed_hash,
            EN.status.rules_in_force,
            EN.status.rules_first_version,
            EN.status.rules_no_change,
            EN.status.rules_more,
            EN.status.rules_unavailable,
            EN.status.rules_alarm_title,
            EN.status.rules_dates,
            EN.status.rules_state_in_force,
            EN.status.rules_state_waiting,
            EN.status.rules_verified,
            EN.status.rules_new_version,
            EN.status.pending_notice_body,
            EN.status.rules_waiting_title,
            EN.status.rules_waiting_body,
            EN.status.rules_checks_heading,
            EN.status.rules_col_rule,
            EN.status.rules_col_requires,
            EN.status.rules_col_fix,
            EN.status.rules_this_computer,
            EN.status.rules_reference,
            EN.status.rules_no_description,
            EN.status.rules_none_here,
            EN.status.rules_sent_heading,
            EN.status.rules_sent_what,
            EN.status.rules_sent_to,
            EN.status.rules_sent_keep,
            EN.status.rules_history_heading,
            EN.status.rules_version_unknown,
            EN.status.rules_agreed_unknown,
            EN.status.rules_added,
            EN.status.rules_changed,
            EN.status.rules_removed,
            EN.status.rules_remove_hint,
            EN.status.back_to_status,
            EN.issue.no_result_yet,
            EN.issue.all_good,
            EN.issue.action_needed,
            EN.issue.not_on_vpn,
            EN.issue.fix_one,
            EN.issue.fix_below,
            EN.issue.fix_below_one,
            EN.issue.fix_below_unfixed,
            EN.issue.fix_below_system,
            EN.issue.fix_below_one_system,
            EN.issue.fix_below_unfixed_system,
            EN.issue.connect_vpn,
            EN.issue.tell_it_now,
            EN.issue.keep_checkpoint,
            EN.issue.not_checked_yet,
            EN.issue.press_check_now,
            EN.issue.fixed_waiting,
            EN.issue.needs_admin,
            EN.issue.why_label,
            EN.issue.fix_label,
            EN.issue.copy_command,
            EN.issue.run_command,
            EN.issue.recovery_question,
            EN.issue.recovery_saved,
            EN.issue.recovery_not_yet,
            EN.issue.continue_in_bitlocker,
            EN.issue.open_settings,
            EN.issue.fixes_wait,
            EN.issue.pending_title,
            EN.issue.pending_body,
            EN.status.rules_waiting_pill,
            EN.status.pending_notice_title,
            EN.issue.five_minutes_or_less,
            EN.issue.install_job,
            EN.issue.turn_off_job,
            EN.issue.retry,
            EN.issue.review_changes,
            EN.issue.not_changed,
            EN.issue.policy_changed,
            EN.issue.unconfirmed,
            EN.issue.result_unknown,
            EN.issue.another_change,
            EN.issue.password_hint_no_button,
            EN.issue.job_check,
            EN.issue.machine_client,
            EN.issue.approved,
            EN.issue.approved_last_known,
            EN.issue.waiting_for_it,
            EN.issue.removed_by_it,
            EN.issue.not_enrolled,
            EN.issue.job_turned_off,
            EN.issue.job_not_set_up,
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
            EN.screen.invitation_disclosure,
            EN.screen.invitation_source,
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
            EN.screen.loading_title,
            EN.chrome.busy,
            EN.chrome.background_stopped,
            EN.update.no_usable_version,
            EN.update.no_installer,
            EN.update.uac_cancelled,
            EN.update.not_recorded,
            EN.update.uac_cancelled_task,
            EN.update.not_published,
            EN.status.install_for_computer_administrator,
            EN.status.press_install_for_computer,
            EN.status.update_through_msi,
            EN.status.client_by_it,
            EN.status.administrator_by_it,
            EN.engine.system_job_finished,
            EN.engine.computer_installed,
            EN.engine.computer_install_restart,
            EN.engine.not_installed,
            EN.engine.accepted,
            EN.engine.needs_admin,
            EN.engine.removing_program,
            EN.engine.program_left,
            EN.engine.restarted,
            EN.engine.manifest_changed,
        ];
        texts.extend([
            EN.sent.link,
            EN.sent.title,
            EN.sent.empty,
            EN.sent.damaged,
            EN.sent.accepted,
            EN.sent.denied,
            EN.sent.no_verdict,
            EN.sent.what_sent,
            EN.sent.gateway_answer,
            EN.sent.raw_form,
            EN.sent.fingerprint,
            EN.sent.unreadable,
            EN.sent.show_older,
            EN.sent.unknown_destination,
            EN.sent.foreign_claim,
            EN.sent.earlier_identity,
            EN.sent.no_enrolment,
        ]);
        texts.extend(ALL_STEPS.map(|step| (EN.screen.open_step)(step)));
        texts.extend(EN.issue.control_names.iter().map(|(_, name)| *name));
        texts.extend(EN.status.rule_about.iter().map(|(_, text)| *text));
        texts.extend(CS.check.names.iter().map(|(english, _)| *english));
        texts.extend(CS.check.values.iter().map(|(english, _)| *english));
        texts.extend(CS.check.lines.iter().map(|(english, _)| *english));
        texts
    }

    #[test]
    fn the_details_line_says_the_schedule_of_the_rules_and_whether_the_checks_are_on() {
        let policy = "every 55 min.";
        assert_eq!(
            (EN.status.schedule_details)(policy, Some(true)),
            "Automatic checks: on. Schedule of the company rules: every 55 min."
        );
        assert_eq!(
            (EN.status.schedule_details)(policy, Some(false)),
            "Automatic checks: off. Schedule of the company rules: every 55 min."
        );
        assert_eq!(
            (EN.status.schedule_details)(policy, None),
            "Automatic checks: unknown. Schedule of the company rules: every 55 min."
        );
        assert_eq!(
            (CS.status.schedule_details)(policy, None),
            "Automatické kontroly: neznámé. Plán podle pravidel firmy: every 55 min."
        );
        assert_eq!(
            (CS.status.schedule_details)(policy, Some(true)),
            "Automatické kontroly: zapnuté. Plán podle pravidel firmy: every 55 min."
        );
        assert_eq!(
            (CS.status.schedule_details)(policy, Some(false)),
            "Automatické kontroly: vypnuté. Plán podle pravidel firmy: every 55 min."
        );
    }

    #[test]
    fn every_czech_static_text_differs_from_its_english_text() {
        // A const table: its pairs are read at compile time, so no pair takes stack in the test
        // thread, whatever the number of texts.
        const PAIRS: &[(&str, &str)] = &[
            (EN.status.check_now, CS.status.check_now),
            (EN.status.checking, CS.status.checking),
            (EN.status.refresh_status, CS.status.refresh_status),
            (EN.status.show_every_check, CS.status.show_every_check),
            (EN.status.hide_every_check, CS.status.hide_every_check),
            (EN.status.hide_other_systems, CS.status.hide_other_systems),
            (EN.status.last_result, CS.status.last_result),
            (
                EN.status.last_scheduled_result,
                CS.status.last_scheduled_result,
            ),
            (EN.status.none_saved_yet, CS.status.none_saved_yet),
            (EN.status.approval, CS.status.approval),
            (EN.status.scheduled_job, CS.status.scheduled_job),
            (EN.status.menu_bar, CS.status.menu_bar),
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
            (EN.status.widened_on_note, CS.status.widened_on_note),
            (EN.status.sending_not_on, CS.status.sending_not_on),
            (EN.status.later, CS.status.later),
            (EN.status.review_and_sign, CS.status.review_and_sign),
            (EN.status.company_rules, CS.status.company_rules),
            (EN.status.rules_title, CS.status.rules_title),
            (EN.status.rules_current, CS.status.rules_current),
            (EN.status.rules_history, CS.status.rules_history),
            (EN.status.rules_signed_here, CS.status.rules_signed_here),
            (
                EN.status.rules_accepted_in_log,
                CS.status.rules_accepted_in_log,
            ),
            (EN.status.rules_published, CS.status.rules_published),
            (EN.status.rules_not_in_log, CS.status.rules_not_in_log),
            (EN.status.rules_not_stored, CS.status.rules_not_stored),
            (
                EN.status.rules_unknown_other_version,
                CS.status.rules_unknown_other_version,
            ),
            (
                EN.status.rules_failed_unreadable,
                CS.status.rules_failed_unreadable,
            ),
            (EN.status.rules_failed_hash, CS.status.rules_failed_hash),
            (EN.status.rules_in_force, CS.status.rules_in_force),
            (EN.status.rules_first_version, CS.status.rules_first_version),
            (EN.status.rules_no_change, CS.status.rules_no_change),
            (EN.status.rules_more, CS.status.rules_more),
            (EN.status.rules_unavailable, CS.status.rules_unavailable),
            (EN.status.rules_alarm_title, CS.status.rules_alarm_title),
            (EN.status.rules_dates, CS.status.rules_dates),
            (
                EN.status.rules_state_in_force,
                CS.status.rules_state_in_force,
            ),
            (EN.status.rules_state_waiting, CS.status.rules_state_waiting),
            (EN.status.rules_verified, CS.status.rules_verified),
            (EN.status.rules_new_version, CS.status.rules_new_version),
            (EN.status.pending_notice_body, CS.status.pending_notice_body),
            (EN.status.rules_waiting_title, CS.status.rules_waiting_title),
            (EN.status.rules_waiting_body, CS.status.rules_waiting_body),
            (
                EN.status.rules_checks_heading,
                CS.status.rules_checks_heading,
            ),
            (EN.status.rules_col_rule, CS.status.rules_col_rule),
            (EN.status.rules_col_requires, CS.status.rules_col_requires),
            (EN.status.rules_col_fix, CS.status.rules_col_fix),
            (EN.status.rules_this_computer, CS.status.rules_this_computer),
            (EN.status.rules_reference, CS.status.rules_reference),
            (
                EN.status.rules_no_description,
                CS.status.rules_no_description,
            ),
            (EN.status.rules_none_here, CS.status.rules_none_here),
            (EN.status.rules_sent_heading, CS.status.rules_sent_heading),
            (EN.status.rules_sent_what, CS.status.rules_sent_what),
            (EN.status.rules_sent_to, CS.status.rules_sent_to),
            (EN.status.rules_sent_keep, CS.status.rules_sent_keep),
            (
                EN.status.rules_history_heading,
                CS.status.rules_history_heading,
            ),
            (
                EN.status.rules_version_unknown,
                CS.status.rules_version_unknown,
            ),
            (
                EN.status.rules_agreed_unknown,
                CS.status.rules_agreed_unknown,
            ),
            (EN.status.rules_added, CS.status.rules_added),
            (EN.status.rules_changed, CS.status.rules_changed),
            (EN.status.rules_removed, CS.status.rules_removed),
            (EN.status.rules_remove_hint, CS.status.rules_remove_hint),
            (EN.status.back_to_status, CS.status.back_to_status),
            (EN.status.accepted_result, CS.status.accepted_result),
            (EN.status.denied_result, CS.status.denied_result),
            (EN.status.warnings_result, CS.status.warnings_result),
            (EN.issue.no_result_yet, CS.issue.no_result_yet),
            (EN.issue.all_good, CS.issue.all_good),
            (EN.issue.action_needed, CS.issue.action_needed),
            (EN.issue.not_on_vpn, CS.issue.not_on_vpn),
            (EN.issue.fix_one, CS.issue.fix_one),
            (EN.issue.fix_below, CS.issue.fix_below),
            (EN.issue.fix_below_one, CS.issue.fix_below_one),
            (EN.issue.fix_below_unfixed, CS.issue.fix_below_unfixed),
            (EN.issue.fix_below_system, CS.issue.fix_below_system),
            (EN.issue.fix_below_one_system, CS.issue.fix_below_one_system),
            (
                EN.issue.fix_below_unfixed_system,
                CS.issue.fix_below_unfixed_system,
            ),
            (EN.issue.connect_vpn, CS.issue.connect_vpn),
            (EN.issue.tell_it_now, CS.issue.tell_it_now),
            (EN.issue.keep_checkpoint, CS.issue.keep_checkpoint),
            (EN.issue.not_checked_yet, CS.issue.not_checked_yet),
            (EN.issue.press_check_now, CS.issue.press_check_now),
            (EN.issue.fixed_waiting, CS.issue.fixed_waiting),
            (EN.issue.to_fix, CS.issue.to_fix),
            (EN.issue.needs_admin, CS.issue.needs_admin),
            (EN.issue.why_label, CS.issue.why_label),
            (EN.issue.fix_label, CS.issue.fix_label),
            (EN.issue.copy_command, CS.issue.copy_command),
            (EN.issue.run_command, CS.issue.run_command),
            (EN.issue.recovery_question, CS.issue.recovery_question),
            (EN.issue.recovery_saved, CS.issue.recovery_saved),
            (EN.issue.recovery_not_yet, CS.issue.recovery_not_yet),
            (
                EN.issue.continue_in_bitlocker,
                CS.issue.continue_in_bitlocker,
            ),
            (EN.issue.open_settings, CS.issue.open_settings),
            (EN.issue.now_label, CS.issue.now_label),
            (EN.issue.required_label, CS.issue.required_label),
            (EN.issue.fixes_wait, CS.issue.fixes_wait),
            (EN.issue.pending_title, CS.issue.pending_title),
            (EN.issue.pending_body, CS.issue.pending_body),
            (EN.status.rules_waiting_pill, CS.status.rules_waiting_pill),
            (
                EN.status.pending_notice_title,
                CS.status.pending_notice_title,
            ),
            (EN.issue.five_minutes_or_less, CS.issue.five_minutes_or_less),
            (EN.issue.install_job, CS.issue.install_job),
            (EN.issue.turn_off_job, CS.issue.turn_off_job),
            (EN.issue.retry, CS.issue.retry),
            (EN.issue.review_changes, CS.issue.review_changes),
            (EN.issue.not_changed, CS.issue.not_changed),
            (EN.issue.policy_changed, CS.issue.policy_changed),
            (EN.issue.unconfirmed, CS.issue.unconfirmed),
            (EN.issue.another_change, CS.issue.another_change),
            (
                EN.issue.password_hint_no_button,
                CS.issue.password_hint_no_button,
            ),
            (EN.issue.job_check, CS.issue.job_check),
            (EN.issue.machine_client, CS.issue.machine_client),
            (EN.issue.approved, CS.issue.approved),
            (EN.issue.approved_last_known, CS.issue.approved_last_known),
            (EN.issue.waiting_for_it, CS.issue.waiting_for_it),
            (EN.issue.removed_by_it, CS.issue.removed_by_it),
            (EN.issue.not_enrolled, CS.issue.not_enrolled),
            (EN.issue.job_turned_off, CS.issue.job_turned_off),
            (EN.issue.job_not_set_up, CS.issue.job_not_set_up),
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
            (
                EN.screen.invitation_disclosure,
                CS.screen.invitation_disclosure,
            ),
            (EN.screen.invitation_source, CS.screen.invitation_source),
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
            (EN.screen.loading_title, CS.screen.loading_title),
            (EN.chrome.busy, CS.chrome.busy),
            (EN.chrome.background_stopped, CS.chrome.background_stopped),
            (EN.tray.state_ok, CS.tray.state_ok),
            (EN.tray.state_not_responding, CS.tray.state_not_responding),
            (EN.tray.state_turned_off, CS.tray.state_turned_off),
            (EN.tray.state_not_set_up, CS.tray.state_not_set_up),
            (EN.tray.state_blocked, CS.tray.state_blocked),
            (EN.tray.last_check_unknown, CS.tray.last_check_unknown),
            (EN.tray.no_check_yet, CS.tray.no_check_yet),
            (EN.tray.check_now, CS.tray.check_now),
            (EN.tray.checking, CS.tray.checking),
            (EN.tray.open_app, CS.tray.open_app),
            (EN.tray.hide, CS.tray.hide),
            (EN.update.no_usable_version, CS.update.no_usable_version),
            (EN.update.no_installer, CS.update.no_installer),
            (EN.update.uac_cancelled, CS.update.uac_cancelled),
            (EN.update.not_recorded, CS.update.not_recorded),
            (EN.update.uac_cancelled_task, CS.update.uac_cancelled_task),
            (EN.update.not_published, CS.update.not_published),
            (
                EN.status.install_for_computer_administrator,
                CS.status.install_for_computer_administrator,
            ),
            (
                EN.status.press_install_for_computer,
                CS.status.press_install_for_computer,
            ),
            (EN.status.update_through_msi, CS.status.update_through_msi),
            (EN.status.client_by_it, CS.status.client_by_it),
            (EN.status.administrator_by_it, CS.status.administrator_by_it),
            (EN.engine.system_job_finished, CS.engine.system_job_finished),
            (EN.engine.computer_installed, CS.engine.computer_installed),
            (
                EN.engine.computer_install_restart,
                CS.engine.computer_install_restart,
            ),
            (EN.engine.not_installed, CS.engine.not_installed),
            (EN.engine.accepted, CS.engine.accepted),
            (EN.engine.needs_admin, CS.engine.needs_admin),
            (EN.engine.removing_program, CS.engine.removing_program),
            (EN.engine.program_left, CS.engine.program_left),
            (EN.engine.restarted, CS.engine.restarted),
            (EN.engine.manifest_changed, CS.engine.manifest_changed),
            (EN.sent.link, CS.sent.link),
            (EN.sent.title, CS.sent.title),
            (EN.sent.empty, CS.sent.empty),
            (EN.sent.damaged, CS.sent.damaged),
            (EN.sent.accepted, CS.sent.accepted),
            (EN.sent.denied, CS.sent.denied),
            (EN.sent.no_verdict, CS.sent.no_verdict),
            (EN.sent.what_sent, CS.sent.what_sent),
            (EN.sent.gateway_answer, CS.sent.gateway_answer),
            (EN.sent.raw_form, CS.sent.raw_form),
            (EN.sent.fingerprint, CS.sent.fingerprint),
            (EN.sent.unreadable, CS.sent.unreadable),
            (EN.sent.show_older, CS.sent.show_older),
            (EN.sent.unknown_destination, CS.sent.unknown_destination),
            (EN.sent.foreign_claim, CS.sent.foreign_claim),
            (EN.sent.earlier_identity, CS.sent.earlier_identity),
            (EN.sent.no_enrolment, CS.sent.no_enrolment),
        ];
        for (english, czech) in PAIRS {
            assert!(!english.is_empty() && !czech.is_empty(), "{english}");
            assert!(
                SAME_IN_BOTH.contains(english) || english != czech,
                "the Czech text equals the English one: {english}"
            );
        }
    }

    #[test]
    fn the_line_for_a_system_with_nothing_to_require_says_so_in_both_languages() {
        assert_eq!(
            EN.status.rules_none_here,
            "The company requires nothing for this system."
        );
        assert_eq!(
            CS.status.rules_none_here,
            "Pro tento systém firma nic nevyžaduje."
        );
    }

    /// Every built-in check says what it protects in both languages, and no text is listed for a
    /// control that is not built in or listed twice.
    #[test]
    fn every_builtin_control_has_a_czech_and_an_english_rule_text() {
        for (words, name) in [(&EN, "English"), (&CS, "Czech")] {
            let listed: Vec<&str> = words.status.rule_about.iter().map(|(id, _)| *id).collect();
            let builtin: Vec<&str> = open_pact_core::BUILTINS.iter().map(|(id, _)| *id).collect();
            assert_eq!(
                listed, builtin,
                "the {name} texts follow the built-in checks"
            );
            for id in builtin {
                let text = rule_about(words, id).unwrap_or_else(|| panic!("{name} text of {id}"));
                assert!(text.ends_with('.'), "{name} text of {id} is a sentence");
                assert!(
                    !text.contains("{}"),
                    "{name} text of {id} has a placeholder"
                );
            }
        }
        for (id, _) in open_pact_core::BUILTINS {
            assert_ne!(
                rule_about(&EN, id),
                rule_about(&CS, id),
                "the Czech text of {id} equals the English one"
            );
        }
        assert_eq!(rule_about(&CS, "installed_apps"), None);
    }

    #[test]
    fn every_builtin_check_sentence_has_a_czech_text() {
        for known in crate::manifest::BUILTINS.iter() {
            assert!(
                CS.check
                    .lines
                    .iter()
                    .any(|(english, _)| *english == known.line),
                "no Czech sentence for {}: {}",
                known.id,
                known.line
            );
        }
    }

    #[test]
    fn every_czech_table_entry_differs_from_its_english_key() {
        let cs = &CS;
        let tables = [
            cs.check.names,
            cs.check.values,
            cs.check.lines,
            cs.issue.control_names,
            cs.issue.measures,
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
        let (en, cs) = (&EN, &CS);
        assert_ne!(
            (en.status.job_runs_stays)("/x", "y"),
            (cs.status.job_runs_stays)("/x", "y"),
            "StatusWords::job_runs_stays"
        );
        assert_ne!(
            (en.status.other_copy)("/x", "y"),
            (cs.status.other_copy)("/x", "y"),
            "StatusWords::other_copy"
        );
        assert_ne!(
            (en.status.machine_copy)("/x"),
            (cs.status.machine_copy)("/x"),
            "StatusWords::machine_copy"
        );
        assert_ne!(
            (en.sent.sent_to)("pact.example.com"),
            (cs.sent.sent_to)("pact.example.com"),
            "SentWords::sent_to"
        );
        for count in [1, 2, 5] {
            assert_ne!(
                (en.sent.checks)(count),
                (cs.sent.checks)(count),
                "SentWords::checks"
            );
        }
        for (english, czech, name) in [
            (
                (en.status.check_accepted)("14:32"),
                (cs.status.check_accepted)("14:32"),
                "StatusWords::check_accepted",
            ),
            (
                (en.status.check_rejected)("14:32"),
                (cs.status.check_rejected)("14:32"),
                "StatusWords::check_rejected",
            ),
            (
                en.status.check_failed.to_owned(),
                cs.status.check_failed.to_owned(),
                "StatusWords::check_failed",
            ),
            (
                en.status.check_failed_busy.to_owned(),
                cs.status.check_failed_busy.to_owned(),
                "StatusWords::check_failed_busy",
            ),
            (
                (en.status.system_job_works)("14:32"),
                (cs.status.system_job_works)("14:32"),
                "StatusWords::system_job_works",
            ),
            (
                en.status.system_job_late.to_owned(),
                cs.status.system_job_late.to_owned(),
                "StatusWords::system_job_late",
            ),
        ] {
            assert_ne!(english, czech, "{name}");
            assert!(!english.contains('{') && !czech.contains('{'), "{name}");
        }
        assert_ne!(
            (en.status.rejected_no_reason)("x"),
            (cs.status.rejected_no_reason)("x"),
            "StatusWords::rejected_no_reason"
        );
        assert_ne!(
            (en.status.rejected_fix)("x"),
            (cs.status.rejected_fix)("x"),
            "StatusWords::rejected_fix"
        );
        assert_ne!(
            (en.status.was_item)("x"),
            (cs.status.was_item)("x"),
            "StatusWords::was_item"
        );
        assert_ne!(
            (en.issue.last_denied)("x"),
            (cs.issue.last_denied)("x"),
            "IssueWords::last_denied"
        );
        assert_ne!(
            (en.issue.last_accepted)("x"),
            (cs.issue.last_accepted)("x"),
            "IssueWords::last_accepted"
        );
        assert_ne!(
            (en.issue.last_other)("x", "y"),
            (cs.issue.last_other)("x", "y"),
            "IssueWords::last_other"
        );
        for (name, en_text, cs_text) in [
            (
                "IssueWords::resolve_many",
                (en.issue.resolve_many)(3),
                (cs.issue.resolve_many)(3),
            ),
            (
                "StatusWords::rules_valid_from",
                (en.status.rules_valid_from)("x"),
                (cs.status.rules_valid_from)("x"),
            ),
            (
                "IssueWords::pending_body_dated",
                (en.issue.pending_body_dated)("x"),
                (cs.issue.pending_body_dated)("x"),
            ),
            (
                "IssueWords::nearest_deadline",
                (en.issue.nearest_deadline)("x"),
                (cs.issue.nearest_deadline)("x"),
            ),
            (
                "StatusWords::rules_waiting_pill_dated",
                (en.status.rules_waiting_pill_dated)("x"),
                (cs.status.rules_waiting_pill_dated)("x"),
            ),
            (
                "StatusWords::pending_notice_title_dated",
                (en.status.pending_notice_title_dated)("x"),
                (cs.status.pending_notice_title_dated)("x"),
            ),
        ] {
            assert_ne!(en_text, cs_text, "{name}");
        }
        assert_ne!(
            (en.issue.fix_many)(3),
            (cs.issue.fix_many)(3),
            "IssueWords::fix_many"
        );
        assert_ne!(
            (en.issue.access_ends)("x", "y"),
            (cs.issue.access_ends)("x", "y"),
            "IssueWords::access_ends"
        );
        assert_ne!(
            (en.issue.would_also_block)("x", "y"),
            (cs.issue.would_also_block)("x", "y"),
            "IssueWords::would_also_block"
        );
        assert_ne!(
            (en.issue.also_blocks_since)("x"),
            (cs.issue.also_blocks_since)("x"),
            "IssueWords::also_blocks_since"
        );
        assert_ne!(
            (en.issue.access_ended)("x"),
            (cs.issue.access_ended)("x"),
            "IssueWords::access_ended"
        );
        assert_ne!(
            (en.issue.refused_by_gateway)("x"),
            (cs.issue.refused_by_gateway)("x"),
            "IssueWords::refused_by_gateway"
        );
        assert_ne!(
            (en.issue.now_on_device)("x", "y"),
            (cs.issue.now_on_device)("x", "y"),
            "IssueWords::now_on_device"
        );
        assert_ne!(
            (en.issue.lock_sum)(None, LockFirst::Display, "x", None, "y"),
            (cs.issue.lock_sum)(None, LockFirst::Display, "x", None, "y"),
            "IssueWords::lock_sum"
        );
        assert_ne!(
            (en.issue.lock_now)("x"),
            (cs.issue.lock_now)("x"),
            "IssueWords::lock_now"
        );
        assert_ne!(
            (en.issue.lock_never_now)("x"),
            (cs.issue.lock_never_now)("x"),
            "IssueWords::lock_never_now"
        );
        assert_ne!(
            (en.issue.lock_never)(None),
            (cs.issue.lock_never)(None),
            "IssueWords::lock_never"
        );
        assert_ne!(
            (en.issue.lock_counted)("6 min"),
            (cs.issue.lock_counted)("6 min"),
            "IssueWords::lock_counted"
        );
        assert_ne!(
            (en.issue.now_read_here)("x"),
            (cs.issue.now_read_here)("x"),
            "IssueWords::now_read_here"
        );
        assert_ne!(
            en.issue.read_now_note, cs.issue.read_now_note,
            "IssueWords::read_now_note"
        );
        assert_ne!(
            (en.issue.checked_at)("x"),
            (cs.issue.checked_at)("x"),
            "IssueWords::checked_at"
        );
        assert_ne!(
            (en.issue.required_row)("x"),
            (cs.issue.required_row)("x"),
            "IssueWords::required_row"
        );
        assert_ne!(
            (en.issue.company_rejected)("x"),
            (cs.issue.company_rejected)("x"),
            "IssueWords::company_rejected"
        );
        assert_ne!(
            (en.issue.company_answered)("x"),
            (cs.issue.company_answered)("x"),
            "IssueWords::company_answered"
        );
        assert_ne!(
            (en.issue.could_not_be_read)("x"),
            (cs.issue.could_not_be_read)("x"),
            "IssueWords::could_not_be_read"
        );
        assert_ne!(
            (en.issue.finding)("x", "y", "z"),
            (cs.issue.finding)("x", "y", "z"),
            "IssueWords::finding"
        );
        assert_ne!(
            (en.issue.at_least)("x", "y"),
            (cs.issue.at_least)("x", "y"),
            "IssueWords::at_least"
        );
        assert_ne!(
            (en.issue.at_most)("x", "y"),
            (cs.issue.at_most)("x", "y"),
            "IssueWords::at_most"
        );
        assert_ne!(
            (en.check.grace_ends)("x", "y"),
            (cs.check.grace_ends)("x", "y"),
            "CheckWords::grace_ends"
        );
        assert_ne!(
            (en.check.in_days)(3),
            (cs.check.in_days)(3),
            "CheckWords::in_days"
        );
        assert_ne!(
            (en.check.in_day_and_hours)(3),
            (cs.check.in_day_and_hours)(3),
            "CheckWords::in_day_and_hours"
        );
        assert_ne!(
            (en.check.in_hours)(3),
            (cs.check.in_hours)(3),
            "CheckWords::in_hours"
        );
        assert_ne!(
            (en.check.in_minutes)(3),
            (cs.check.in_minutes)(3),
            "CheckWords::in_minutes"
        );
        assert_ne!(
            (en.check.not_reported_on)("x"),
            (cs.check.not_reported_on)("x"),
            "CheckWords::not_reported_on"
        );
        assert_ne!(
            (en.check.age_days)(3),
            (cs.check.age_days)(3),
            "CheckWords::age_days"
        );
        assert_ne!((en.check.days)(3), (cs.check.days)(3), "CheckWords::days");
        assert_ne!(
            (en.check.characters)(3),
            (cs.check.characters)(3),
            "CheckWords::characters"
        );
        assert_ne!(
            (en.check.minutes)(3),
            (cs.check.minutes)(3),
            "CheckWords::minutes"
        );
        assert_ne!(
            (en.check.at_most)("3"),
            (cs.check.at_most)("3"),
            "CheckWords::at_most"
        );
        assert_ne!(
            (en.check.at_least)("3"),
            (cs.check.at_least)("3"),
            "CheckWords::at_least"
        );
        assert_ne!(
            (en.check.must_be)("x", "y"),
            (cs.check.must_be)("x", "y"),
            "CheckWords::must_be"
        );
        assert_ne!(
            (en.check.one_of)("x"),
            (cs.check.one_of)("x"),
            "CheckWords::one_of"
        );
        assert_ne!(
            (en.screen.and_more)(3),
            (cs.screen.and_more)(3),
            "ScreenWords::and_more"
        );
        assert_ne!(
            (en.screen.asks_to_check)("x"),
            (cs.screen.asks_to_check)("x"),
            "ScreenWords::asks_to_check"
        );
        assert_ne!(
            (en.screen.sent_to_company)("x"),
            (cs.screen.sent_to_company)("x"),
            "ScreenWords::sent_to_company"
        );
        assert_ne!(
            (en.screen.needs_admin_body)("x"),
            (cs.screen.needs_admin_body)("x"),
            "ScreenWords::needs_admin_body"
        );
        assert_ne!(
            (en.screen.device_code)("x"),
            (cs.screen.device_code)("x"),
            "ScreenWords::device_code"
        );
        assert_ne!(
            (en.screen.package_tool_missing)("x"),
            (cs.screen.package_tool_missing)("x"),
            "ScreenWords::package_tool_missing"
        );
        for step in ALL_STEPS {
            assert_ne!(
                (en.screen.open_step)(step),
                (cs.screen.open_step)(step),
                "ScreenWords::open_step {step:?}"
            );
        }
        assert_ne!(
            (en.chrome.runtime_failed)("x"),
            (cs.chrome.runtime_failed)("x"),
            "ChromeWords::runtime_failed"
        );
        assert_ne!(
            (en.engine.tool_replaced)("/x", "y"),
            (cs.engine.tool_replaced)("/x", "y"),
            "EngineWords::tool_replaced"
        );
        for reason in [
            None,
            Some("no_usable_tpm"),
            Some("software_key_asked"),
            Some("existing_file"),
        ] {
            assert_ne!(
                (en.engine.device_key_file)("/x", reason),
                (cs.engine.device_key_file)("/x", reason),
                "EngineWords::device_key_file {reason:?}"
            );
        }
        assert!(
            (en.engine.device_key_file)("/x", Some("no_usable_tpm"))
                .contains((en.engine.device_key_file)("/x", None).as_str()),
            "the reason follows the line that names the file"
        );
        assert_ne!(
            (en.engine.device_key_file)("/x", None),
            (en.engine.device_key_file)("/x", Some("no_usable_tpm")),
        );
        for state in [
            None,
            Some(open_pact_core::DeviceStatus::Pending),
            Some(open_pact_core::DeviceStatus::Approved),
            Some(open_pact_core::DeviceStatus::Revoked),
        ] {
            assert_ne!(
                (en.engine.joined)(state),
                (cs.engine.joined)(state),
                "EngineWords::joined {state:?}"
            );
        }
        assert_ne!(
            (en.engine.opened)("x", 2),
            (cs.engine.opened)("x", 2),
            "EngineWords::opened"
        );
        assert_ne!(
            (en.engine.preview)("x", true),
            (cs.engine.preview)("x", true),
            "EngineWords::preview"
        );
        assert_ne!(
            (en.engine.preview)("x", false),
            (cs.engine.preview)("x", false),
            "EngineWords::preview, key differs"
        );
        assert_ne!(
            (en.engine.denied)("x"),
            (cs.engine.denied)("x"),
            "EngineWords::denied"
        );
        assert_ne!(
            (en.engine.check_failed)("x"),
            (cs.engine.check_failed)("x"),
            "EngineWords::check_failed"
        );
        assert_ne!(
            (en.engine.changes)(3),
            (cs.engine.changes)(3),
            "EngineWords::changes"
        );
        assert_ne!(
            (en.engine.steps_notes)(1, 2),
            (cs.engine.steps_notes)(1, 2),
            "EngineWords::steps_notes"
        );
        assert_ne!(
            (en.engine.steps_done_left)(1, 2),
            (cs.engine.steps_done_left)(1, 2),
            "EngineWords::steps_done_left"
        );
        assert_ne!(
            (en.engine.failed)("x"),
            (cs.engine.failed)("x"),
            "EngineWords::failed"
        );
        assert_ne!(
            (en.engine.waits_for_approval)(3),
            (cs.engine.waits_for_approval)(3),
            "EngineWords::waits_for_approval"
        );
        assert_ne!(
            (en.engine.unknown)("x"),
            (cs.engine.unknown)("x"),
            "EngineWords::unknown"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn czech_wording_differs_from_english_where_the_words_differ() {
        // A const table, as in every_czech_static_text_differs_from_its_english_text: its pairs
        // are read at compile time, so no pair takes stack in the test thread.
        const PAIRS: &[(&str, &str)] = &[
            (EN.menu.check_updates, CS.menu.check_updates),
            (EN.menu.window, CS.menu.window),
            (EN.menu.minimize, CS.menu.minimize),
            (EN.menu.close_window, CS.menu.close_window),
            (EN.chrome.show, CS.chrome.show),
            (EN.chrome.hide, CS.chrome.hide),
            (EN.chrome.copy, CS.chrome.copy),
            (EN.chrome.copied, CS.chrome.copied),
            (EN.chrome.copy_failed, CS.chrome.copy_failed),
            (EN.chrome.no_operations, CS.chrome.no_operations),
            (EN.chrome.running, CS.chrome.running),
            (EN.chrome.exit_killed, CS.chrome.exit_killed),
            (EN.chrome.exit_signal, CS.chrome.exit_signal),
            (EN.chrome.not_started, CS.chrome.not_started),
            (EN.chrome.failed, CS.chrome.failed),
            (EN.chrome.working, CS.chrome.working),
            (EN.chrome.waiting_for_job, CS.chrome.waiting_for_job),
            (EN.failing.label, CS.failing.label),
            (EN.fleet.devices_heading, CS.fleet.devices_heading),
            (EN.fleet.compliant, CS.fleet.compliant),
            (EN.fleet.in_grace, CS.fleet.in_grace),
            (EN.fleet.non_compliant, CS.fleet.non_compliant),
            (EN.fleet.inactive, CS.fleet.inactive),
            (EN.fleet.waiting, CS.fleet.waiting),
            (EN.fleet.no_waiting, CS.fleet.no_waiting),
            (EN.fleet.latest_results, CS.fleet.latest_results),
            (EN.fleet.no_results, CS.fleet.no_results),
            (EN.fleet.no_failing, CS.fleet.no_failing),
            (EN.fleet.time_over, CS.fleet.time_over),
            (EN.fleet.fail, CS.fleet.fail),
            (EN.fleet.grace, CS.fleet.grace),
            (EN.fleet.close, CS.fleet.close),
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
            (EN.update.restart_button, CS.update.restart_button),
            (EN.update.whats_new_button, CS.update.whats_new_button),
            (EN.update.close_button, CS.update.close_button),
            (EN.update.notes_loading, CS.update.notes_loading),
            (EN.update.notes_unavailable, CS.update.notes_unavailable),
            (EN.update.release_page_button, CS.update.release_page_button),
            (
                EN.update.app_update_brings_cli,
                CS.update.app_update_brings_cli,
            ),
        ];
        for (english, czech) in PAIRS {
            assert_ne!(english, czech);
        }
    }

    #[test]
    fn czech_texts_fill_every_placeholder() {
        let texts = [
            (CS.screen.package_tool_missing)("/fictional/open-pact-client"),
            (CS.chrome.runtime_failed)("fictional error"),
            (CS.engine.tool_replaced)("/fictional/open-pact-client", "0.1.0"),
            (CS.engine.opened)("fictional", 1),
            (CS.engine.preview)("Fictional Co", true),
            (CS.engine.denied)("fictional reason"),
            (CS.engine.check_failed)("fictional error"),
            (CS.engine.changes)(2),
            (CS.sent.sent_to)("pact.example.com"),
            (CS.sent.checks)(1),
            (CS.sent.checks)(3),
            (CS.sent.checks)(21),
            (CS.engine.steps_notes)(1, 2),
            (CS.engine.steps_done_left)(1, 2),
            (CS.engine.failed)("fictional error"),
            (CS.engine.waits_for_approval)(2),
            (CS.engine.joined)(Some(open_pact_core::DeviceStatus::Approved)),
            (CS.engine.unknown)("fictional reason"),
            (CS.menu.quit)("open-pact"),
            (CS.update.check_newer)("0.1.1"),
            (CS.update.check_newer_detail)("0.1.0"),
            (CS.update.check_installed)("0.1.1"),
            (CS.update.check_current_detail)("0.1.0"),
            (CS.chrome.save_failed)("fictional error"),
            (CS.chrome.load_failed)("fictional error"),
            (CS.chrome.old_zip_copy)("/fictional/open-pact.app"),
            (CS.update.available)("0.1.1"),
            (CS.update.running)("0.1.1"),
            (CS.update.still_running)("0.1.1"),
            (CS.update.failed)("0.1.1", "fictional error"),
            (CS.update.done)("0.1.1"),
            (CS.update.restart_windows)("0.1.1"),
            (CS.update.elevated)("0.1.1"),
            (CS.update.scoop_global)("0.1.1"),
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

    const TABLE: &[(&str, &str)] = &[
        ("Keep the log.", "Ponechte protokol."),
        ("The log has {} records.", "Protokol má záznamů: {}."),
        ("damaged: {}", "poškozeno: {}"),
    ];

    #[test]
    fn a_library_text_is_found_exactly_or_by_the_ends_around_its_open_part() {
        assert_eq!(
            translate_text(TABLE, "Keep the log.").as_deref(),
            Some("Ponechte protokol.")
        );
        assert_eq!(
            translate_text(TABLE, "The log has 7 records.").as_deref(),
            Some("Protokol má záznamů: 7.")
        );
        assert_eq!(
            translate_text(TABLE, "damaged: claims.jsonl").as_deref(),
            Some("poškozeno: claims.jsonl")
        );
    }

    #[test]
    fn a_library_text_that_no_entry_fits_stays_as_the_library_wrote_it() {
        assert_eq!(translate_text(TABLE, "Keep the log"), None);
        // The ends must not overlap: this text is shorter than the two ends together.
        assert_eq!(translate_text(&[("ab{}ba", "x")], "aba"), None);
        assert_eq!(
            library_text(&EN, "Anything the library says."),
            "Anything the library says."
        );
    }

    /// The sources that write the texts of the table. The status JSON has no code per issue, so the
    /// Czech table is keyed by the English text, and these tests keep the table and the sources
    /// from drifting apart.
    const STATUS_SOURCE: &str =
        include_str!("../../../../../crates/open-pact-client/src/status.rs");
    const HINTS_SOURCE: &str =
        include_str!("../../../../../crates/open-pact-client/src/checks/hints.rs");
    const SOURCES: [&str; 37] = [
        STATUS_SOURCE,
        HINTS_SOURCE,
        include_str!("../../../../../crates/open-pact-client/src/uninstall.rs"),
        include_str!("../../../../../crates/open-pact-client/src/lib.rs"),
        include_str!("../../../../../crates/open-pact-client/src/accept.rs"),
        include_str!("../../../../../crates/open-pact-client/src/approval.rs"),
        include_str!("../../../../../crates/open-pact-client/src/check.rs"),
        include_str!("../../../../../crates/open-pact-client/src/claim.rs"),
        include_str!("../../../../../crates/open-pact-client/src/command.rs"),
        include_str!("../../../../../crates/open-pact-client/src/errors.rs"),
        include_str!("../../../../../crates/open-pact-client/src/gateway.rs"),
        include_str!("../../../../../crates/open-pact-client/src/home.rs"),
        include_str!("../../../../../crates/open-pact-client/src/join.rs"),
        include_str!("../../../../../crates/open-pact-client/src/join/plan.rs"),
        include_str!("../../../../../crates/open-pact-client/src/join/preview.rs"),
        include_str!("../../../../../crates/open-pact-client/src/join/run.rs"),
        include_str!("../../../../../crates/open-pact-client/src/join/setup.rs"),
        include_str!("../../../../../crates/open-pact-client/src/join/wizard.rs"),
        include_str!("../../../../../crates/open-pact-client/src/log_command.rs"),
        include_str!("../../../../../crates/open-pact-client/src/log_sync.rs"),
        include_str!("../../../../../crates/open-pact-client/src/manifest.rs"),
        include_str!("../../../../../crates/open-pact-client/src/rules.rs"),
        include_str!("../../../../../crates/open-pact-client/src/ui.rs"),
        include_str!("../../../../../crates/open-pact-client/src/vpn.rs"),
        include_str!("../../../../../crates/open-pact-client/src/schedule.rs"),
        include_str!("../../../../../crates/open-pact-client/src/machine.rs"),
        include_str!("../../../../../crates/open-pact-client/src/windows_key.rs"),
        include_str!("../../../../../crates/open-pact-client/src/json_out.rs"),
        include_str!("../../../../../crates/open-pact-client/src/checks/cause.rs"),
        include_str!("../../../../../crates/open-pact-core/src/manifest.rs"),
        include_str!("../lib.rs"),
        include_str!("../client.rs"),
        include_str!("../engine.rs"),
        include_str!("../samples.rs"),
        include_str!("../restart.rs"),
        // The app words the hint of a check for the button that its own row shows.
        include_str!("../status_text.rs"),
        include_str!("../../../client/src/main.rs"),
    ];
    /// Pieces that the sources write by their format and not as one text: the debug form of an
    /// exit code, and a sentence that the library starts with a small letter by a replacement.
    const BY_FORMAT: &[&str] = &[
        "Command exited Some(",
        "Command exited None: ",
        "it stays.",
        // The source writes this sentence in two literals, one after the other.
        ". Then delete the folders ",
        // The library appends this to the place of the job, as one text.
        " (this account cannot read SYSTEM jobs, so it cannot check that job: IT verifies it from an elevated prompt before it is removed).",
    ];

    /// Whether a source writes `part`, with a backslash that a source writes twice.
    fn written(part: &str) -> bool {
        part.is_empty()
            || BY_FORMAT.contains(&part)
            || SOURCES
                .iter()
                .any(|source| source.contains(part) || source.replace("\\\\", "\\").contains(part))
    }

    /// Keys whose words leave out their last marks on purpose: the screen does not show the job
    /// path of an installation record, and the fix of a job that is out of date names a button, not
    /// a command.
    const DROPS_MARKS: &[&str] = &[
        "After IT approves it, turn on automatic sending. {schedule}. The job is the {}.",
        "The scheduled job is out of date. Run `{} schedule on`.",
    ];

    #[test]
    fn every_library_text_is_still_written_by_the_client_library() {
        for (language, table) in [("Czech", CS.issue.library), ("English", EN.issue.library)] {
            let mut gone = Vec::new();
            for (english, text) in table {
                let (pieces, marks) = pieces(english);
                if !pieces.iter().all(|part| written(part)) {
                    gone.push(*english);
                }
                let kept = text.matches("{}").count();
                assert!(
                    kept == marks.len() || (DROPS_MARKS.contains(english) && kept < marks.len()),
                    "the {language} text keeps the open part of: {english}"
                );
                assert_ne!(english, text, "{english}");
            }
            assert!(
                gone.is_empty(),
                "the library no longer writes ({language}): {gone:#?}"
            );
        }
    }

    /// The names that the client app gives its operations, as the Terminal strip shows them.
    fn operation_names_of(source: &str) -> Vec<String> {
        let mut names = Vec::new();
        for opener in ["engine.call(", "engine.log.record("] {
            for part in source.split(opener).skip(1) {
                let part = part.trim_start();
                if let Some((name, _)) =
                    part.strip_prefix('"').and_then(|rest| rest.split_once('"'))
                {
                    names.push(name.to_owned());
                }
            }
        }
        names
    }

    #[test]
    fn every_operation_name_of_the_client_app_has_a_czech_name() {
        let names = operation_names_of(include_str!("../../../client/src/main.rs"));
        assert!(names.len() > 10, "{names:?}");
        for name in names {
            assert_ne!(
                translate(CS.chrome.operations, &name),
                name,
                "no Czech name for the operation: {name}"
            );
        }
    }

    #[test]
    fn no_english_library_key_is_listed_twice() {
        let mut seen = std::collections::HashSet::new();
        for (key, _) in EN.issue.library {
            assert!(seen.insert(*key), "{key}");
        }
    }

    #[test]
    fn no_english_key_of_the_czech_library_is_listed_twice() {
        let mut seen = std::collections::HashSet::new();
        for (key, _) in CS.issue.library {
            assert!(seen.insert(*key), "{key}");
        }
    }

    #[test]
    fn a_part_of_a_key_that_ends_a_sentence_never_reaches_into_the_next_sentence() {
        let table: &[(&str, &str)] = &[("Send it under {}.", "Odeslat pod {}.")];
        assert_eq!(
            translate_text(table, "Send it under a.").as_deref(),
            Some("Odeslat pod a.")
        );
        assert_eq!(translate_text(table, "Send it under a. Then stop."), None);
    }

    #[test]
    fn a_value_with_a_full_stop_and_a_space_does_not_stop_a_known_text_from_being_read() {
        let english = "Delete the client files in /Users/A. B: device.json.";
        let czech = "Smazat soubory open-pact v /Users/A. B: device.json.";
        assert_eq!(library_text(&CS, english), czech);
        assert_eq!(
            library_text(
                &CS,
                "Delete the client files in /Users/A. B: device.json. Then delete the folders x when they are empty."
            ),
            "Smazat soubory open-pact v /Users/A. B: device.json. Potom smazat prázdné složky x."
        );
        assert_eq!(
            library_text(&EN, english),
            "Delete the open-pact files in /Users/A. B: device.json."
        );
        // A value that holds a sentence of the table keeps it: the row fits the whole text, so the
        // words stay in the path and only the row itself is Czech.
        assert_eq!(
            library_text(
                &CS,
                "Delete the client files in /Users/A. Done. B: device.json."
            ),
            "Smazat soubory open-pact v /Users/A. Done. B: device.json."
        );
        // A path that holds a sentence of the table keeps it whole in every row that has a path.
        assert_eq!(
            library_text(
                &CS,
                "Delete the empty folder /Users/A. Delete the empty folder B."
            ),
            "Smazat prázdnou složku /Users/A. Delete the empty folder B."
        );
        assert_eq!(
            library_text(&CS, "Delete the empty folder /Users/A. Done. B."),
            "Smazat prázdnou složku /Users/A. Done. B."
        );
        assert_eq!(
            library_text(&CS, "Delete the empty folder C:\\Users\\A. Done. B."),
            "Smazat prázdnou složku C:\\Users\\A. Done. B."
        );
        assert_eq!(
            library_text(&EN, "Delete the empty folder /Users/A. Done. B."),
            "Delete the empty folder /Users/A. Done. B."
        );
        // Two sentences that the table knows stay two sentences.
        assert_eq!(
            library_text(&CS, "Delete the empty folder a. Delete the empty folder b."),
            "Smazat prázdnou složku a. Smazat prázdnou složku b."
        );
        // A network share starts with two backslashes: it is a path too.
        assert_eq!(
            library_text(
                &CS,
                "Delete the empty folder \\\\server\\share\\A. Delete the empty folder B."
            ),
            "Smazat prázdnou složku \\\\server\\share\\A. Delete the empty folder B."
        );
    }

    #[test]
    fn a_key_with_several_open_parts_takes_each_part_between_its_pieces() {
        let table: &[(&str, &str)] = &[
            ("Delete {} in {}: {}.", "Smazat {} v {}: {}."),
            ("Only {words} may do it.", "Může to jen {}."),
            ("the owner", "vlastník"),
        ];
        assert_eq!(
            translate_text(table, "Delete a, b in /x/y: c.").as_deref(),
            Some("Smazat a, b v /x/y: c.")
        );
        assert_eq!(translate_text(table, "Delete a in /x."), None);
        assert_eq!(translate_text(table, "Delete a in b: c").as_deref(), None);
    }

    #[test]
    fn a_text_with_several_lines_or_sentences_is_read_piece_by_piece() {
        let block = "The machine client is not installed at C:\\Fictional\\open-pact-client.exe. Install it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh):\n& { Write-Output 'kept' }\nIf you just installed an update, restart Windows.";
        let czech = library_text(&CS, block);
        assert_eq!(
            czech,
            "Kopie pro celý počítač není nainstalovaná v C:\\Fictional\\open-pact-client.exe. Nainstalujte ji z příkazového řádku Windows PowerShell 5.1 spuštěného jako správce (powershell.exe, ne pwsh):\n& { Write-Output 'kept' }\nPokud jste právě nainstalovali aktualizaci, restartujte Windows."
        );
        assert_eq!(library_text(&EN, block), block);
        // A text that no entry fits stays as the library wrote it, spaces and all.
        assert_eq!(
            library_text(&CS, "No entry  fits this.  Nor this."),
            "No entry  fits this.  Nor this."
        );
    }

    /// The schedules as the core words them, from the JSON forms that a manifest takes.
    fn schedules() -> Vec<open_pact_core::Schedule> {
        [
            serde_json::json!({"mode": "vpn", "vpn_probe": "10.0.0.1:443", "vpn_probe_name": "vpn.example.org", "interval": "55m"}),
            serde_json::json!({"mode": "vpn", "vpn_probe": "[::1]:443", "interval": "5m"}),
            serde_json::json!({"mode": "always", "interval": "1h"}),
            serde_json::json!({"mode": "always", "interval": "90m"}),
            serde_json::json!({"vpn": {"probe": "10.0.0.1:443", "probe_name": "vpn.example.org", "interval": "1h"}, "always": {"interval": "24h"}}),
            serde_json::json!({"vpn": {"probe": "10.0.0.1:443", "check": "1m", "interval": "90m"}}),
            serde_json::json!({"always": {"interval": "2h"}}),
        ]
        .into_iter()
        .map(|json| serde_json::from_value(json).expect("a fictional schedule"))
        .collect()
    }

    #[test]
    fn every_schedule_sentence_of_the_core_is_read_back_and_said_in_czech() {
        for schedule in schedules() {
            let line = schedule.to_string();
            let body = line.strip_prefix(SCHEDULE_PREFIX).expect("the first words");
            assert!(schedule::parse(body).is_some(), "not read: {body}");
            let plain = policy_text(&EN, body);
            for core in ["answers", "failing control", "minutes", "hour"] {
                assert!(!plain.contains(core), "{core} in: {plain}");
            }
            assert_eq!(plain.ends_with('.'), body.ends_with('.'), "{plain}");
            let czech = policy_text(&CS, body);
            for english in [
                "answers",
                "every",
                "and at once",
                "on any network",
                "company VPN",
                "minutes",
                "hour",
            ] {
                assert!(!czech.contains(english), "{english} in: {czech}");
            }
            assert_eq!(czech.ends_with('.'), body.ends_with('.'), "{czech}");
        }
    }

    #[test]
    fn the_czech_schedule_sentences_say_how_often_in_czech() {
        let czech: Vec<String> = schedules()
            .iter()
            .map(|schedule| {
                let line = schedule.to_string();
                policy_text(
                    &CS,
                    line.strip_prefix(SCHEDULE_PREFIX).expect("the first words"),
                )
            })
            .collect();
        assert_eq!(
            czech[0],
            "každých 55 minut, dokud jste ve firemní VPN (vpn.example.org na 10.0.0.1:443), a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje"
        );
        assert_eq!(
            czech[1],
            "každých 5 minut, dokud jste ve firemní VPN ([::1]:443), a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje"
        );
        assert_eq!(
            czech[2],
            "každou hodinu v jakékoli síti, a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje"
        );
        assert!(
            czech[3].starts_with("každých 90 minut v jakékoli síti"),
            "{}",
            czech[3]
        );
        assert_eq!(
            czech[4],
            "ve firemní VPN (vpn.example.org na 10.0.0.1:443) kontroluje každých 5 minut; když zjistí připojení, provede kontrolu a odešle výsledek hned, ledaže firma odpověděla před méně než 5 min; odesílá také, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje, a nejméně každou hodinu; v jakékoli síti každých 24 hodin, a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje."
        );
        assert!(
            czech[5].contains("kontroluje každou minutu"),
            "{}",
            czech[5]
        );
        assert!(
            czech[6].starts_with("v jakékoli síti každé 2 hodiny"),
            "{}",
            czech[6]
        );
    }

    #[test]
    fn a_schedule_inside_a_join_step_is_said_plainly_and_the_step_drops_its_job_path() {
        let line = "After IT approves it, turn on automatic sending. Automatic claims: only while 10.0.0.1:443 answers, every 55 minutes, and at once when a result gets worse or a failing control passes again. The job is the LaunchAgent /Users/example/Library/LaunchAgents/org.open-pact.report.0123456789abcdef.plist.";
        assert_eq!(
            library_text(&EN, line),
            "After IT approves it, the app starts the checks. Automatic checks: every 55 min while you are on the company VPN (10.0.0.1:443), and at once when a result gets worse or a failing rule passes again."
        );
        assert_eq!(
            library_text(&CS, line),
            "Až IT počítač schválí, aplikace spustí kontroly. Automatické kontroly: každých 55 minut, dokud jste ve firemní VPN (10.0.0.1:443), a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje."
        );
    }

    #[test]
    fn the_english_schedule_sentences_say_how_often_in_plain_words() {
        let english: Vec<String> = schedules()
            .iter()
            .map(|schedule| {
                let line = schedule.to_string();
                policy_text(
                    &EN,
                    line.strip_prefix(SCHEDULE_PREFIX).expect("the first words"),
                )
            })
            .collect();
        assert_eq!(
            english[0],
            "every 55 min while you are on the company VPN (vpn.example.org at 10.0.0.1:443), and at once when a result gets worse or a failing rule passes again"
        );
        assert_eq!(
            english[1],
            "every 5 min while you are on the company VPN ([::1]:443), and at once when a result gets worse or a failing rule passes again"
        );
        assert_eq!(
            english[2],
            "every 1 h on any network, and at once when a result gets worse or a failing rule passes again"
        );
        assert_eq!(
            english[3],
            "every 90 min on any network, and at once when a result gets worse or a failing rule passes again"
        );
        assert_eq!(
            english[4],
            "on the company VPN (vpn.example.org at 10.0.0.1:443) it checks every 5 min; when it sees that you connected, it runs a check and sends the result at once unless the company answered less than 5 min ago; it also sends when a result gets worse or when a failing rule passes again, and at least every 1 h; on any network every 24 h, and at once when a result gets worse or a failing rule passes again."
        );
        assert!(
            english[5].contains("it checks every 1 min"),
            "{}",
            english[5]
        );
    }

    /// The connect sentence names the limit of the client library: a connect sends unless a claim
    /// was answered within it, and not before (`schedule.rs`, case "connect, last answer 5m ago").
    #[cfg(feature = "client")]
    #[test]
    fn the_connect_sentence_names_the_limit_of_the_library() {
        assert_eq!(
            i64::from(CONNECT_WAIT_MINUTES) * 60,
            open_pact_client::CONNECT_REUSE_SECS
        );
        let sentence = "on the company VPN (10.0.0.1:443) checks every 5 minutes, sends at once on connect or when a result gets worse or a failing control passes again, and at least every hour.";
        let english = policy_text(&EN, sentence);
        assert!(
            english.contains(
                "when it sees that you connected, it runs a check and sends the result at once unless the company answered less than 5 min ago"
            ),
            "{english}"
        );
        let czech = policy_text(&CS, sentence);
        assert!(
            czech.contains("ledaže firma odpověděla před méně než 5 min"),
            "{czech}"
        );
    }

    #[cfg(feature = "client")]
    #[test]
    fn a_czech_removal_list_and_its_notes_read_in_czech() {
        let (plan, _) = crate::samples::uninstall_plan();
        let steps: Vec<String> = plan
            .steps
            .iter()
            .map(|step| library_text(&CS, &step.to_string()))
            .collect();
        assert_eq!(
            steps[0],
            "Odebrat ikonu v řádku nabídek (/Users/example/Library/LaunchAgents/org.open-pact.tray.0123456789abcdef.plist)."
        );
        assert_eq!(
            steps[1],
            "Vypnout automatické kontroly: odebrat LaunchAgent /Users/example/Library/LaunchAgents/org.open-pact.report.0123456789abcdef.plist."
        );
        assert_eq!(
            steps[2],
            "Smazat klíč počítače (Secure Enclave, /Users/example/.config/open-pact/device-se.key). Počítač pak nemůže odesílat výsledky."
        );
        assert!(
            steps[3].starts_with(
                "Smazat soubory open-pact v /Users/example/.config/open-pact: claim.lock, "
            ),
            "{}",
            steps[3]
        );
        assert!(
            steps[3].ends_with(". Potom smazat prázdné složky vpn/1700000000-4242, vpn."),
            "{}",
            steps[3]
        );
        assert_eq!(
            steps[4],
            "Smazat prázdnou složku /Users/example/.config/open-pact."
        );
        let notes: Vec<String> = plan
            .notes()
            .iter()
            .map(|note| library_text(&CS, note))
            .collect();
        assert!(
            notes[0].starts_with("Prázdný soubor /Users/example/.config/.open-pact-home-"),
            "{}",
            notes[0]
        );
        assert_eq!(
            notes[1],
            "https://gateway.example.invalid stále uvádí tento počítač (pseudonym:7bfd0e4453f4). Požádejte IT, aby ho odebralo."
        );
        for text in steps.iter().chain(&notes) {
            for english in [
                "Delete",
                "Remove the",
                "Turn off",
                "stays",
                "Keep ",
                "Ask IT",
                "the client files",
            ] {
                assert!(!text.contains(english), "{english} in: {text}");
            }
        }
        // The English words say every step in plain words.
        for step in &plan.steps {
            let plain = library_text(&EN, &step.to_string());
            for old in ["device key", "client files"] {
                assert!(!plain.contains(old), "{old} in: {plain}");
            }
        }
    }

    #[test]
    fn the_notes_about_a_system_job_and_a_kept_tpm_key_read_in_czech() {
        let stays = "It stays. This client never removes it or its state. IT removes it before the MSI is uninstalled, because the MSI uninstall does not remove it: see docs/windows-machine-install.md, section Remove the package.";
        let notes = [
            format!("A SYSTEM job (\\Example\\Task) runs for this device. {stays}"),
            format!(
                "This account cannot read SYSTEM jobs. If the SYSTEM job \\Example\\Task runs for this device, {}",
                stays.replacen("It stays", "it stays", 1)
            ),
            format!("State of the SYSTEM job \\Example\\Task is left under %ProgramData%\\open-pact\\system. {stays}"),
            "The TPM key stays: this account cannot delete it. Only the account that made the key, or SYSTEM may remove it, with `open-pact-client delete-device-key`.".into(),
            "The TPM key stays: this account cannot delete it. Only the account with the SID S-1-5-21-1 (the account that made the key), or SYSTEM may remove it, with `open-pact-client delete-device-key`.".into(),
        ];
        let czech: Vec<String> = notes.iter().map(|note| library_text(&CS, note)).collect();
        assert_eq!(
            czech[0],
            "Pro tento počítač běží úloha pro celý počítač (\\Example\\Task). Zůstane. Tato aplikace ji neodebírá. Odebírá ji IT. IT ji odebere před odinstalací balíčku MSI, protože odinstalace MSI ji neodebere: viz docs/windows-machine-install.md, část Remove the package."
        );
        assert!(
            czech[1].starts_with("Váš účet nevidí úlohy pro celý počítač. Pokud pro toto zařízení běží úloha SYSTEM \\Example\\Task, zůstane. Tato aplikace ji neodebírá."),
            "{}",
            czech[1]
        );
        assert!(
            czech[2].starts_with("Stav úlohy SYSTEM \\Example\\Task zůstává v %ProgramData%\\open-pact\\system. Zůstane."),
            "{}",
            czech[2]
        );
        assert_eq!(
            czech[3],
            "Klíč počítače v bezpečnostním čipu (TPM) zůstává, protože ho váš účet nemůže smazat. Požádejte IT o smazání: účet, který klíč vytvořil, nebo SYSTEM, `open-pact-client delete-device-key`."
        );
        assert!(
            czech[4].contains(
                "účet s identifikátorem SID S-1-5-21-1 (účet, který klíč vytvořil), nebo SYSTEM"
            ),
            "{}",
            czech[4]
        );
        for text in &czech {
            for english in ["stays", "This client", "account", "removes"] {
                assert!(!text.contains(english), "{english} in: {text}");
            }
        }
    }

    #[test]
    fn the_runner_errors_and_the_machine_fix_lines_read_in_czech() {
        // (English text of the library, the same text in plain English or None when it stays, Czech).
        let errors: [(&str, Option<&str>, &str); 11] = [
            (
                "/fictional/bin/tool: No such file. Install the command and retry.",
                None,
                "/fictional/bin/tool: No such file. Nainstalujte příkaz a zkuste to znovu.",
            ),
            (
                "/fictional/bin/tool did not finish within 30 seconds and was stopped.",
                Some(
                    "/fictional/bin/tool took longer than 30 seconds, so the app stopped it. Try again.",
                ),
                "/fictional/bin/tool trval déle než 30 s, proto ho aplikace zastavila. Zkuste to znovu.",
            ),
            (
                "Invalid JSON from /fictional/bin/tool: expected value",
                None,
                "Neplatný JSON od /fictional/bin/tool: expected value",
            ),
            (
                "Cannot find the app folder",
                None,
                "Složka aplikace nebyla nalezena",
            ),
            (
                "Installed CLI version does not match the bundled CLI",
                Some(
                    "The installed helper program is not the version this app needs. Quit the app and open it again.",
                ),
                "Nainstalovaný pomocný program nemá verzi, kterou aplikace potřebuje. Ukončete aplikaci a znovu ji otevřete.",
            ),
            (
                "Task Scheduler could not be read (access denied). The job is unconfirmed. Ask IT to inspect the task from an elevated PowerShell prompt.",
                None,
                "Plánovač úloh se nepodařilo přečíst (access denied). Úloha není potvrzena. Požádejte IT, aby úlohu zkontrolovalo z příkazového řádku PowerShell spuštěného jako správce.",
            ),
            (
                "Gateway refresh failed: connection refused",
                Some("The app could not reach your company: connection refused"),
                "Aplikace se nespojila s firmou: connection refused",
            ),
            (
                "The gateway company key differs from the pinned key.",
                Some(
                    "Your company's key differs from the one saved when you registered. Do not continue. Tell IT.",
                ),
                "Klíč firmy se liší od klíče uloženého při registraci. Nepokračujte a informujte IT.",
            ),
            ("Check the invitation", None, "Ověření pozvánky"),
            (
                "Then remove the program itself: brew uninstall open-pact.",
                Some("Then remove the program: brew uninstall open-pact."),
                "Potom odeberte program: brew uninstall open-pact.",
            ),
            (
                "Then remove the program itself: Settings, Apps, open-pact client, Uninstall.",
                Some("Then remove the program: Settings, Apps, open-pact client, Uninstall."),
                "Potom odeberte program: Nastavení, Aplikace, open-pact client, Odinstalovat.",
            ),
        ];
        for (english, plain, czech) in errors {
            assert_eq!(library_text(&CS, english), czech);
            assert_eq!(library_text(&EN, english), plain.unwrap_or(english));
        }
    }

    /// The text of the string literals of the part of `source` before its tests that hold a
    /// sentence.
    fn sentences(source: &str) -> Vec<String> {
        let code = source.split("#[cfg(test)]").next().unwrap_or(source);
        let mut found = Vec::new();
        let mut rest = code;
        while let Some(start) = rest.find('"') {
            let after = &rest[start + 1..];
            let mut end = 0;
            let mut escaped = false;
            for (at, letter) in after.char_indices() {
                if escaped {
                    escaped = false;
                } else if letter == '\\' {
                    escaped = true;
                } else if letter == '"' {
                    end = at;
                    break;
                }
            }
            let literal = &after[..end];
            if literal.contains(' ') && literal.chars().count() >= 20 {
                found.push(literal.to_owned());
            }
            rest = &after[end + 1..];
        }
        found
    }

    #[test]
    fn every_fix_hint_of_the_client_library_has_a_czech_text() {
        let hints = sentences(HINTS_SOURCE);
        assert!(hints.len() > 40, "the scan found only {}", hints.len());
        let mut with_english = 0;
        for hint in hints {
            assert!(
                translate_text(CS.issue.library, &hint).is_some(),
                "no Czech text for the fix hint: {hint}"
            );
            if translate_text(EN.issue.library, &hint).is_some() {
                with_english += 1;
            }
        }
        // The English words rewrite 15 fix hints in plain words. The Windows startup hint keeps the
        // client's English text, so it has no English entry; taking a rewrite out of the table fails here.
        assert!(
            with_english >= 15,
            "only {with_english} fix hints keep an English text"
        );
    }

    #[test]
    fn the_fix_of_a_missing_task_names_no_button_that_the_screen_hides() {
        let english = library_text(&EN, "Install the job for the signed schedule.");
        let czech = library_text(&CS, "Install the job for the signed schedule.");
        for text in [&english, &czech] {
            assert!(
                !text.contains("Set up") && !text.contains("Nastavit"),
                "{text}"
            );
        }
        assert_eq!(
            english,
            "Install the background task for your company's schedule."
        );
    }

    #[test]
    fn the_unconfirmed_answer_does_not_say_it_came_and_keeps_the_record_for_it() {
        let message = "The last claim response is unconfirmed.";
        assert_eq!(
            library_text(&EN, message),
            "An answer may have come, but the app could not confirm it."
        );
        assert_eq!(
            library_text(&CS, message),
            "Odpověď mohla přijít, ale aplikace to nemohla potvrdit."
        );
        let fix = "Refresh with a new check. Keep the log if the failure repeats.";
        assert!(library_text(&EN, fix).contains("do not delete the record"));
        assert!(library_text(&CS, fix).contains("záznam nemažte"));
    }

    #[test]
    fn the_process_audit_hint_keeps_success_failure_and_the_command_line() {
        let hint = "Enable successful Audit Process Creation and Include command line in process creation events in Group Policy.";
        let english = library_text(&EN, hint);
        assert!(english.contains("successful and failed"), "{english}");
        assert!(english.contains("Group Policy") && english.contains("command line"));
        let czech = library_text(&CS, hint);
        assert!(czech.contains("úspěšného i neúspěšného"), "{czech}");
        assert!(czech.contains("skupinových zásadách") && czech.contains("příkazového řádku"));
    }

    /// The library sentence that turns on automatic checks, read from the library source and not
    /// from a sample that a test or a fixture holds.
    #[test]
    fn the_enable_automatic_checks_sentence_is_written_by_the_library_itself() {
        let library = include_str!("../../../../../crates/open-pact-client/src/join/plan.rs");
        assert!(
            library.contains(
                "After IT approves it, turn on automatic sending. {}. The job is the {location}."
            ),
            "the library no longer writes the sentence of the table"
        );
    }

    #[test]
    fn the_czech_gateway_line_names_the_gateway_in_czech() {
        assert_eq!(
            (CS.link.gateway)("pact.example.com"),
            "Firemní server: pact.example.com"
        );
    }
}

#[cfg(all(test, feature = "client"))]
#[allow(
    clippy::expect_used,
    reason = "test module behind cfg(all(test, ...)): clippy treats only a plain cfg(test) as test code"
)]
mod windows_length_text_tests {
    use super::*;
    use open_pact_core::{Accepted, Minimum, Os};

    /// The English text of the Windows length hint for a minimum, from the client library itself.
    fn english_hint(min: i32) -> String {
        let required = Accepted::Min(Minimum {
            min,
            values: Default::default(),
        });
        open_pact_client::fix_hint_for_rule_requiring(
            "builtin:password_min_length@1",
            "password_min_length",
            "none",
            Os::Windows,
            Some(&required),
        )
        .expect("the library gives a hint for a failing minimum")
        .into_owned()
    }

    #[test]
    fn the_czech_length_hint_shows_the_manifest_number_and_no_placeholder() {
        for min in [1, 10, 14, 15, 128] {
            let czech = library_text(&CS, &english_hint(min));
            assert!(!czech.contains("<N>") && !czech.contains("{}"), "{czech}");
            assert!(
                czech.starts_with("Toto je pravidlo tohoto počítače"),
                "{czech}"
            );
        }
    }

    #[test]
    fn the_czech_length_hint_names_the_setting_and_the_number() {
        for min in [15, 128] {
            let czech = library_text(&CS, &english_hint(min));
            assert!(
                czech.contains(&format!("nastavte alespoň na {min} se zapnutou")),
                "{czech}"
            );
            assert!(
                czech.contains("Relax minimum password length limits"),
                "{czech}"
            );
            assert!(czech.contains("verze 2004 nebo novější"), "{czech}");
            assert!(!czech.contains("net accounts"), "{czech}");
        }
        let czech = library_text(&CS, &english_hint(129));
        assert!(czech.contains("nejvýše 128 znaků"), "{czech}");
    }
}

#[cfg(all(test, feature = "client"))]
mod retarget_words_tests {
    use super::*;

    #[test]
    fn the_czech_retarget_journal_line_has_no_english_text_or_variant_name() {
        let label = translate(
            CS.chrome.operations,
            "Move the scheduled task to the job program",
        );
        assert_eq!(label, "Přesun úlohy na pozadí");
        assert_ne!(label, "Move the scheduled task to the job program");
        for done in [
            open_pact_client::Retarget::Changed,
            open_pact_client::Retarget::NotWindows,
            open_pact_client::Retarget::NoTask,
            open_pact_client::Retarget::Disabled,
            open_pact_client::Retarget::SystemTask,
            open_pact_client::Retarget::NotConsoleClient,
            open_pact_client::Retarget::NoJobProgram,
        ] {
            let text = (CS.engine.retarget_done)(done);
            assert!(!text.contains(&format!("{done:?}")), "{text}");
            assert!(!text.split_whitespace().any(|word| word == "the"), "{text}");
            assert_ne!(text, (EN.engine.retarget_done)(done), "{text}");
        }
    }
}

#[cfg(all(test, feature = "client"))]
mod cause_words_tests {
    use super::*;
    use open_pact_client::Cause;
    use open_pact_core::{Accepted, Maximum, Os};

    /// Every sentence that the library writes for a cause, and the steps it builds from them, in
    /// English as the client writes them: every cause on every Windows control, with and without a
    /// requirement, and the steps of a value that carries no cause.
    fn sentences() -> Vec<String> {
        let mut texts: Vec<String> = Cause::examples()
            .iter()
            .map(ToString::to_string)
            .filter(|text| !text.is_empty())
            .collect();
        let checks = [
            "os_auto_updates",
            "antimalware_realtime",
            "antimalware_active_threats",
            "work_account",
            "uptime_days",
            "disk_encryption",
            "firewall",
            "screen_lock",
            "os_supported",
            "os_patch_age_days",
            "auto_login",
            "secure_boot",
            "antimalware_active",
            "preboot_auth",
            "antimalware_signature_age_days",
            "antimalware_full_scan_age_days",
            "web_protection",
            "log_oldest_record_days",
            "process_audit",
            "powershell_logging",
            "log_cleared",
            "password_min_length",
        ];
        let values = [
            "none",
            "off",
            "on",
            "no",
            "31",
            "unknown",
            "partial",
            "hardware_only",
            "admin",
        ];
        let max = Accepted::Max(Maximum { max: 5 });
        let min = Accepted::Min(open_pact_core::Minimum {
            min: 30,
            values: Default::default(),
        });
        for required in [Some(&max), Some(&min), None] {
            for check in checks {
                for value in values {
                    let mut tries: Vec<Vec<Cause>> = Cause::examples()
                        .into_iter()
                        .map(|cause| vec![cause])
                        .collect();
                    tries.push(Vec::new());
                    for causes in tries {
                        let fix = open_pact_client::fix_for_rule(
                            &format!("builtin:{check}@2"),
                            check,
                            value,
                            Os::Windows,
                            required,
                            &causes,
                        );
                        texts.extend(fix.map(|fix| fix.steps.into_owned()));
                    }
                }
            }
        }
        let limit = Accepted::Max(Maximum { max: 5 });
        let cases = [
            ("screen_lock", "none", Os::Windows),
            ("screen_lock", "none", Os::Linux),
            ("disk_encryption", "none", Os::Linux),
            ("firewall", "unknown", Os::Linux),
            ("antimalware_active", "no", Os::Linux),
            ("os_supported", "no", Os::Linux),
            ("preboot_auth", "unknown", Os::Linux),
            ("os_auto_updates", "off", Os::Linux),
            ("antimalware_signature_age_days", "unknown", Os::Linux),
            ("web_protection", "off", Os::Linux),
            ("web_protection", "unknown", Os::Linux),
            ("log_oldest_record_days", "unknown", Os::Linux),
            ("log_oldest_record_days", "5", Os::Linux),
            ("os_patch_age_days", "unknown", Os::Linux),
            ("os_patch_age_days", "40", Os::Linux),
            ("password_set", "unknown", Os::Linux),
            ("disk_encryption", "partial", Os::Linux),
            ("auto_login", "on", Os::Linux),
            ("uptime_days", "3", Os::Linux),
            ("work_account", "admin", Os::Linux),
        ];
        for (check, value, os) in cases {
            let rule = format!("builtin:{check}@2");
            for required in [Some(&limit), None] {
                // Each cause alone, and no cause: the steps of the value itself.
                let mut sets: Vec<Vec<Cause>> = Cause::examples()
                    .into_iter()
                    .map(|cause| vec![cause])
                    .collect();
                sets.push(Vec::new());
                for causes in sets {
                    let fix =
                        open_pact_client::fix_for_rule(&rule, check, value, os, required, &causes);
                    texts.extend(fix.map(|fix| fix.steps.into_owned()));
                }
            }
        }
        texts.push(open_pact_client::NEEDS_ADMIN_ASK_IT_STEPS.to_owned());
        texts.extend(
            open_pact_client::fix_hint_for_rule_requiring(
                "builtin:password_set@1",
                "password_set",
                "unknown",
                Os::Windows,
                None,
            )
            .map(String::from),
        );
        // The macOS checks of each cause, with the value that fails them.
        let mac_failing = [
            ("antimalware_active", "no"),
            ("antimalware_realtime", "unknown"),
            ("os_patch_age_days", "unknown"),
            ("antimalware_signature_age_days", "7"),
            ("antimalware_full_scan_age_days", "unknown"),
            ("uptime_days", "300"),
            ("log_oldest_record_days", "900"),
            ("web_protection", "off"),
            ("sip_enabled", "off"),
            ("gatekeeper", "off"),
            ("os_auto_updates", "off"),
            ("os_supported", "no"),
            ("work_account", "admin"),
            ("auto_login", "on"),
            ("disk_encryption", "none"),
            ("preboot_auth", "none"),
            ("firewall", "off"),
            ("remote_wipe", "off"),
            ("secure_boot", "unknown"),
            ("antimalware_active_threats", "unknown"),
            ("password_set", "unknown"),
        ];
        for (check, value) in mac_failing {
            let rule = format!("builtin:{check}@2");
            for cause in Cause::examples() {
                let fix =
                    open_pact_client::fix_for_rule(&rule, check, value, Os::Macos, None, &[cause]);
                texts.extend(fix.map(|fix| fix.steps.into_owned()));
            }
        }
        // Each browser that a cause names has its own steps.
        for browser in [
            "Google Chrome",
            "Microsoft Edge",
            "Brave Browser",
            "Firefox",
        ] {
            let cause = Cause::MacBrowserOff {
                browser: browser.to_owned(),
            };
            let fix = open_pact_client::fix_for_rule(
                "builtin:web_protection@2",
                "web_protection",
                "off",
                Os::Macos,
                None,
                &[cause],
            );
            texts.extend(fix.map(|fix| fix.steps.into_owned()));
        }
        // The cards of a log history whose files the check read: a size to raise, logs that are
        // large enough, a policy in force, a policy that Windows has not read yet, a log that is too
        // busy for any size, a log that keeps its old events, and two obstacles on the two logs.
        let file = |used_mib: u64, max_mib: u64, days: u64| open_pact_client::LogFile {
            span_secs: days * 86_400,
            used: used_mib << 20,
            max: max_mib << 20,
            policy: None,
            retain: false,
        };
        let policy = |file: open_pact_client::LogFile, policy_mib: u64| open_pact_client::LogFile {
            policy: Some(policy_mib << 20),
            ..file
        };
        let retain = |file: open_pact_client::LogFile| open_pact_client::LogFile {
            retain: true,
            ..file
        };
        for (security, system) in [
            (file(20, 20, 12), file(20, 2816, 12)),
            (file(20, 20, 1), file(20, 20, 3)),
            (file(20, 2816, 12), file(20, 2816, 12)),
            (policy(file(20, 20, 12), 20), file(20, 2816, 12)),
            (policy(file(20, 20, 12), 3072), file(20, 2816, 12)),
            (policy(file(20, 20, 12), 1024), file(20, 2816, 12)),
            (policy(file(20, 20, 12), 20), file(20, 20, 12)),
            (retain(file(20, 20, 12)), file(20, 20, 3)),
            (file(60, 20, 1), file(20, 20, 12)),
            (policy(file(20, 2816, 1), 1024), file(20, 2816, 12)),
            (
                policy(
                    open_pact_client::LogFile {
                        span_secs: 6 * 3_600,
                        ..file(20, 20, 1)
                    },
                    8192,
                ),
                file(20, 2816, 12),
            ),
            (
                open_pact_client::LogFile {
                    span_secs: 1_800,
                    ..file(20, 20, 1)
                },
                file(20, 20, 12),
            ),
        ] {
            let cause = Cause::LogDays {
                security: 31,
                system: 12,
                oldest: Some(1_796_000_000),
                files: Some(open_pact_client::LogFiles { security, system }),
            };
            texts.push(cause.to_string());
            let fix = open_pact_client::fix_for_rule(
                "builtin:log_oldest_record_days@2",
                "log_oldest_record_days",
                "12",
                Os::Windows,
                Some(&min),
                &[cause],
            );
            texts.extend(fix.map(|fix| fix.steps.into_owned()));
        }
        texts.sort();
        texts.dedup();
        texts
    }

    /// The causes of web protection that can come together: SmartScreen, and each browser in each
    /// state, with and without a profile.
    fn web_causes() -> Vec<Cause> {
        let mut causes = vec![
            Cause::SmartScreenOff { policy: false },
            Cause::SmartScreenOff { policy: true },
        ];
        for browser in ["chrome", "edge", "brave", "firefox"] {
            for (policy, profile) in [
                (false, None),
                (false, Some("Profile 1".to_owned())),
                (true, None),
            ] {
                causes.push(Cause::BrowserOff {
                    browser: browser.into(),
                    policy,
                    profile,
                });
            }
            causes.push(Cause::BrowserUnreadable {
                browser: browser.into(),
            });
        }
        causes
    }

    #[test]
    fn the_steps_of_several_causes_of_one_control_keep_every_step_in_czech() {
        // A step that joined the others on one line was cut at its full stops, and an English step
        // that came with another one stayed English.
        let causes = web_causes();
        for first in &causes {
            for second in &causes {
                let steps = open_pact_client::fix_for_rule(
                    "builtin:web_protection@1",
                    "web_protection",
                    "off",
                    Os::Windows,
                    None,
                    &[first.clone(), second.clone()],
                )
                .expect("steps")
                .steps;
                for line in steps.lines() {
                    assert_ne!(
                        library_text(&CS, line),
                        line,
                        "no Czech text for a step of {first:?} and {second:?}: {line}"
                    );
                }
                let czech = library_text(&CS, &steps);
                assert!(
                    !czech.contains("Open Settings") && !czech.contains("Open Windows Security"),
                    "{first:?} {second:?}: {czech}"
                );
            }
        }
    }

    #[test]
    fn every_cause_and_its_steps_have_a_czech_text_that_leaves_no_placeholder() {
        let texts = sentences();
        assert!(texts.len() >= 10, "{texts:?}");
        for english in texts {
            let czech = library_text(&CS, &english);
            assert_ne!(czech, english, "no Czech text for: {english}");
            assert!(!czech.contains("{}"), "{czech}");
            assert!(!library_text(&EN, &english).contains("{}"));
        }
    }

    #[test]
    fn the_words_of_the_card_differ_between_the_languages() {
        for (english, czech) in [
            (EN.issue.needs_admin, CS.issue.needs_admin),
            (EN.issue.why_label, CS.issue.why_label),
            (EN.issue.fix_label, CS.issue.fix_label),
            (EN.issue.copy_command, CS.issue.copy_command),
            (EN.issue.run_command, CS.issue.run_command),
            (EN.issue.recovery_question, CS.issue.recovery_question),
            (EN.issue.recovery_saved, CS.issue.recovery_saved),
            (EN.issue.recovery_not_yet, CS.issue.recovery_not_yet),
            (
                EN.issue.continue_in_bitlocker,
                CS.issue.continue_in_bitlocker,
            ),
            (EN.issue.open_settings, CS.issue.open_settings),
        ] {
            assert_ne!(english, czech);
        }
    }
}
