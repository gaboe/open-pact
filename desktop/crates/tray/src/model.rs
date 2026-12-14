//! What the menu bar item shows, as plain values.

use open_pact_client::background::State;
use runner::words::Words;
use time::{OffsetDateTime, UtcOffset};

/// The colour of the icon. Green when the checks run, grey when they are off or not set up, amber
/// when they do not run, red when the gateway refuses the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Ok,
    Off,
    Stale,
    Blocked,
}

/// The icon of a background state.
pub fn look(state: State) -> Icon {
    match state {
        State::Ok => Icon::Ok,
        State::TurnedOff | State::NotSetUp => Icon::Off,
        State::NotResponding => Icon::Stale,
        State::Blocked => Icon::Blocked,
    }
}

/// Whether a manual check runs at the moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Idle,
    Running,
}

/// The lines and the items of the menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Menu {
    pub state: &'static str,
    pub last_check: String,
    pub check_now: &'static str,
    pub check_enabled: bool,
    /// Hide ends the process, and with it a running check, so it waits for the check.
    pub hide_enabled: bool,
    pub open_app: &'static str,
    pub hide: &'static str,
}

/// The menu for a background state. `last_check` is Unix seconds; `offset` is the zone that the
/// time shows in.
pub fn menu(
    words: &Words,
    state: State,
    last_check: Option<i64>,
    offset: UtcOffset,
    check: Check,
) -> Menu {
    let tray = &words.tray;
    Menu {
        state: state_line(words, state),
        last_check: last_check_line(words, last_check, offset),
        check_now: match check {
            Check::Idle => tray.check_now,
            Check::Running => tray.checking,
        },
        check_enabled: check == Check::Idle,
        hide_enabled: check == Check::Idle,
        open_app: tray.open_app,
        hide: tray.hide,
    }
}

fn state_line(words: &Words, state: State) -> &'static str {
    let tray = &words.tray;
    match state {
        State::Ok => tray.state_ok,
        State::NotResponding => tray.state_not_responding,
        State::TurnedOff => tray.state_turned_off,
        State::NotSetUp => tray.state_not_set_up,
        State::Blocked => tray.state_blocked,
    }
}

fn last_check_line(words: &Words, last_check: Option<i64>, offset: UtcOffset) -> String {
    let tray = &words.tray;
    let Some(seconds) = last_check else {
        return tray.no_check_yet.to_owned();
    };
    let when = OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|instant| instant.checked_to_offset(offset))
        .and_then(words.time.short_date_time);
    match when {
        Some(text) => (tray.last_check)(&text),
        None => tray.last_check_unknown.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner::lang::Lang;

    fn en() -> &'static Words {
        Lang::En.words()
    }

    #[test]
    fn every_state_has_the_colour_the_owner_reads_for_it() {
        assert_eq!(look(State::Ok), Icon::Ok);
        assert_eq!(look(State::TurnedOff), Icon::Off);
        assert_eq!(look(State::NotSetUp), Icon::Off);
        assert_eq!(look(State::NotResponding), Icon::Stale);
        assert_eq!(look(State::Blocked), Icon::Blocked);
    }

    #[test]
    fn turned_off_and_not_set_up_say_different_things() {
        let offset = UtcOffset::UTC;
        let off = menu(en(), State::TurnedOff, None, offset, Check::Idle);
        let unset = menu(en(), State::NotSetUp, None, offset, Check::Idle);
        assert_ne!(off.state, unset.state);
        assert_eq!(off.state, "Automatic checks are off");
    }

    #[test]
    fn check_now_is_disabled_while_a_check_runs() {
        let idle = menu(en(), State::Ok, None, UtcOffset::UTC, Check::Idle);
        let running = menu(en(), State::Ok, None, UtcOffset::UTC, Check::Running);
        assert!(idle.check_enabled);
        assert_eq!(idle.check_now, "Check now");
        assert!(!running.check_enabled);
        assert!(idle.hide_enabled);
        assert!(!running.hide_enabled);
        assert_eq!(running.check_now, "Checking…");
    }

    #[test]
    fn a_device_without_a_check_says_so() {
        let menu = menu(en(), State::Ok, None, UtcOffset::UTC, Check::Idle);
        assert_eq!(menu.last_check, "No check yet");
    }

    #[test]
    fn a_time_the_zone_cannot_show_is_unknown_and_does_not_panic() {
        let one = UtcOffset::from_hms(1, 0, 0).unwrap();
        let menu = menu(en(), State::Ok, Some(253_402_300_799), one, Check::Idle);
        assert_eq!(menu.last_check, "Last check: unknown time");
    }

    #[test]
    fn the_last_check_shows_at_the_zone_it_is_given() {
        let one = UtcOffset::from_hms(1, 0, 0).unwrap();
        let two = UtcOffset::from_hms(2, 0, 0).unwrap();
        let at_one = menu(en(), State::Ok, Some(0), one, Check::Idle);
        let at_two = menu(en(), State::Ok, Some(0), two, Check::Idle);
        assert_eq!(at_one.last_check, "Last check: 1 Jan, 01:00");
        assert_eq!(at_two.last_check, "Last check: 1 Jan, 02:00");
    }
}
