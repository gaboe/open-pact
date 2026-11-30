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

pub struct TimeWords {
    /// The date and time of an instant in the shown zone, or `None` when it cannot be formatted.
    pub date_time: fn(OffsetDateTime) -> Option<String>,
    /// A number with a unit letter (s, m, h or d), or `None` for another unit.
    pub duration: fn(&str, &str) -> Option<String>,
    /// The offset of a zone from UTC, such as `UTC+1`. See `utc_offset`.
    pub offset: fn(UtcOffset) -> String,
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
