#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
use crate::lang::Lang;
use crate::text::{Tone, short_hash};
use crate::theme::{self, Appearance, Palette, activate, resolve};
pub use crate::theme::{ThemeChoice, pal};
use crate::update::{self, CheckError, Platform, UpdateState};
use crate::words::{MenuWords, Words};
use gpui::{prelude::*, *};
use gpui_component::{
    Disableable, Icon, Root, Sizable, Theme, ThemeMode,
    button::{Button, ButtonVariants},
};
use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

/// Text colour, dot colour and background wash for a tone, as in the approved design.
pub fn tone_colors(tone: Tone) -> (u32, u32, u32) {
    match tone {
        Tone::Good => (pal().good_ink, pal().good, pal().good_wash),
        Tone::Warn => (pal().warn_ink, pal().warn, pal().warn_wash),
        Tone::Bad => (pal().bad_ink, pal().bad, pal().bad_wash),
        Tone::Info => (pal().blue_ink, pal().blue, pal().blue_wash),
        Tone::Idle => (pal().ink_2, pal().idle, pal().idle_wash),
    }
}

pub fn mono() -> &'static str {
    if cfg!(windows) {
        "Consolas"
    } else if cfg!(target_os = "macos") {
        "Menlo"
    } else {
        "DejaVu Sans Mono"
    }
}

/// The width the left menu starts with, and the narrowest it can be dragged to, so its labels
/// stay readable.
pub const SIDEBAR_WIDTH: Pixels = px(200.);
pub const SIDEBAR_MIN: Pixels = px(160.);

/// The widest the left menu can be dragged to: 40% of the window, never below its minimum.
pub fn sidebar_max(window: &Window) -> Pixels {
    sidebar_max_for(window.viewport_size().width)
}

fn sidebar_max_for(window_width: Pixels) -> Pixels {
    (window_width * 0.4).max(SIDEBAR_MIN)
}

pub fn column() -> Div {
    div().flex().flex_col().gap_3()
}

pub fn title(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(22.))
        .font_weight(FontWeight::SEMIBOLD)
        .child(text.into())
}

pub fn note(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(13.))
        .text_color(rgb(pal().muted))
        .child(text.into())
}

pub fn label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(13.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(pal().ink_2))
        .child(text.into())
}

pub fn code(text: impl Into<SharedString>) -> Div {
    div()
        .min_w_0()
        .px(px(7.))
        .py(px(2.))
        .rounded(px(5.))
        .bg(rgb(pal().blue_wash))
        .text_color(rgb(pal().blue_ink))
        .text_size(px(12.))
        .font_family(mono())
        .child(text.into())
}

/// The command a button runs, shown quietly as in the design.
pub fn runs(prefix: impl Into<SharedString>, command: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .text_size(px(12.))
        .text_color(rgb(pal().muted))
        .child(prefix.into())
        .child(code(command))
}

pub fn table() -> Div {
    div()
        .flex()
        .flex_col()
        .border_t_1()
        .border_color(rgb(pal().rule))
}

pub fn row(key: impl IntoElement, value: impl IntoElement) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .py(px(9.))
        .border_b_1()
        .border_color(rgb(pal().rule_2))
        .child(key)
        // The value may be narrower than its text, so that a long path wraps inside the window.
        .child(div().min_w_0().text_color(rgb(pal().ink_2)).child(value))
}

pub fn hash_chip(hash: &str) -> Div {
    code(short_hash(hash))
}

pub fn dot(color: u32) -> Div {
    div()
        .size(px(12.))
        .flex_none()
        .rounded_full()
        .bg(rgb(color))
}

pub fn verdict(
    tone: Tone,
    heading: impl Into<SharedString>,
    detail: impl Into<SharedString>,
) -> Div {
    let (ink, dot_color, wash) = tone_colors(tone);
    let detail = detail.into();
    div()
        .flex()
        .items_center()
        .gap_3()
        .px_4()
        .py_3()
        .rounded(px(10.))
        .bg(rgb(wash))
        .child(dot(dot_color))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap_0p5()
                .child(
                    div()
                        .text_size(px(18.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(ink))
                        .child(heading.into()),
                )
                .when(!detail.is_empty(), |view| view.child(note(detail))),
        )
}

pub fn banner(text: impl Into<SharedString>, color: u32, wash: u32) -> Div {
    div()
        .p_4()
        .rounded_lg()
        .bg(rgb(wash))
        .text_color(rgb(color))
        .text_lg()
        .font_weight(FontWeight::SEMIBOLD)
        .child(text.into())
}

/// The click handler of the restart button of an installed update.
pub type RestartClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// A slim strip at the top of the window while an update is on offer, running, or failed. While
/// the window runs a step (`busy`) the button is disabled. `restart` is the button of an installed
/// update; a window without it (the admin app) shows the text of the installed update and no button.
pub fn update_banner(
    w: &Words,
    state: &UpdateState,
    busy: bool,
    update: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    restart: Option<RestartClick>,
    whats_new: Option<AnyElement>,
) -> Option<Div> {
    let text = state.text(w)?;
    let (ink, _, wash) = tone_colors(if matches!(state, UpdateState::Failed(..)) {
        Tone::Bad
    } else {
        Tone::Info
    });
    Some(
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py(px(6.))
            .bg(rgb(wash))
            .text_color(rgb(ink))
            .text_size(px(13.))
            .font_weight(FontWeight::SEMIBOLD)
            .child(div().flex_1().min_w_0().child(text))
            .children(whats_new)
            .when_some(
                state
                    .button(w)
                    .filter(|_| restart.is_some() || !state.restartable()),
                |strip, label| {
                    let button = Button::new("update")
                        .debug_selector(|| "update-banner-button".to_owned())
                        .label(label)
                        .small()
                        .primary()
                        .bg(rgb(pal().banner_fill))
                        .disabled(state.running() || busy);
                    strip.child(match restart {
                        Some(restart) if state.restartable() => button.on_click(restart),
                        _ => button.on_click(update),
                    })
                },
            ),
    )
}

/// Whether this app checks for updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateChecks {
    On,
    Off,
}

/// Off when `OPEN_PACT_NO_UPDATE_CHECK` turns the checks off, or the system has no installer.
fn update_checks() -> UpdateChecks {
    let disabled = std::env::var("OPEN_PACT_NO_UPDATE_CHECK").ok();
    if update::checks_enabled(disabled.as_deref()) && Platform::current() != Platform::Other {
        UpdateChecks::On
    } else {
        UpdateChecks::Off
    }
}

/// How a check that the user asked for ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Newer(String),
    /// The newer release is already installed and waits for a reopen.
    Installed(String),
    /// The newer release is installed, and Windows has to restart before it is in place.
    RestartWindows(String),
    /// A newer release exists, and this app runs as administrator, which does not update itself.
    Elevated(String),
    /// A newer release exists, and this app is a global Scoop install: the administrator updates it
    /// with Scoop.
    ScoopGlobal(String),
    Current,
    Failed(CheckError),
}

/// The outcome of a check that the user asked for, given the update state before the check.
/// `None` while an update runs: the banner shows it and no dialog is needed.
pub fn check_outcome(
    before: &UpdateState,
    result: Result<Option<String>, CheckError>,
) -> Option<CheckOutcome> {
    match check_outcome_as(before, result, update::running_elevated()) {
        Some(CheckOutcome::Newer(version) | CheckOutcome::Elevated(version))
            if update::scoop_global_here() =>
        {
            Some(CheckOutcome::ScoopGlobal(version))
        }
        outcome => outcome,
    }
}

/// `check_outcome` for an app that runs elevated or not.
pub fn check_outcome_as(
    before: &UpdateState,
    result: Result<Option<String>, CheckError>,
    elevated: bool,
) -> Option<CheckOutcome> {
    if before.running() {
        return None;
    }
    Some(match result {
        // After an install the app asks for a reopen, or for a restart of Windows, whatever the
        // check found.
        Ok(_) if matches!(before, UpdateState::RestartWindows(_)) => {
            CheckOutcome::RestartWindows(before.installed().unwrap_or_default().to_owned())
        }
        Ok(_) if before.installed().is_some() => {
            CheckOutcome::Installed(before.installed().unwrap_or_default().to_owned())
        }
        // An app that runs as administrator does not update itself.
        Ok(Some(version)) if elevated => CheckOutcome::Elevated(version),
        Ok(Some(version)) => CheckOutcome::Newer(version),
        Ok(None) => CheckOutcome::Current,
        Err(error) => CheckOutcome::Failed(error),
    })
}

/// The dialog that answers a check that the user asked for. Button 0 is the default.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckPrompt {
    pub level: PromptLevel,
    pub title: String,
    pub detail: String,
    pub buttons: Vec<PromptButton>,
}

/// The dialog texts for `outcome`. `current` is the version that runs. "Later" is the cancel
/// button, so Escape answers it.
pub fn check_prompt(words: &Words, outcome: &CheckOutcome, current: &str) -> CheckPrompt {
    let w = &words.update;
    match outcome {
        CheckOutcome::Newer(version) => CheckPrompt {
            level: PromptLevel::Info,
            title: (w.check_newer)(version),
            detail: (w.check_newer_detail)(current),
            buttons: vec![
                PromptButton::ok(w.update_button),
                PromptButton::cancel(w.check_later_button),
            ],
        },
        CheckOutcome::Installed(version) => CheckPrompt {
            level: PromptLevel::Info,
            title: (w.check_installed)(version),
            detail: (w.check_current_detail)(current),
            buttons: vec![PromptButton::ok(w.check_ok_button)],
        },
        CheckOutcome::RestartWindows(version) => CheckPrompt {
            level: PromptLevel::Info,
            title: (w.restart_windows)(version),
            detail: (w.check_current_detail)(current),
            buttons: vec![PromptButton::ok(w.check_ok_button)],
        },
        CheckOutcome::Elevated(version) => CheckPrompt {
            level: PromptLevel::Info,
            title: (w.check_newer)(version),
            detail: (w.elevated)(version),
            buttons: vec![PromptButton::ok(w.check_ok_button)],
        },
        CheckOutcome::ScoopGlobal(version) => CheckPrompt {
            level: PromptLevel::Info,
            title: (w.check_newer)(version),
            detail: (w.scoop_global)(version),
            buttons: vec![PromptButton::ok(w.check_ok_button)],
        },
        CheckOutcome::Current => CheckPrompt {
            level: PromptLevel::Info,
            title: w.check_current.to_owned(),
            detail: (w.check_current_detail)(current),
            buttons: vec![PromptButton::ok(w.check_ok_button)],
        },
        CheckOutcome::Failed(error) => CheckPrompt {
            level: PromptLevel::Warning,
            title: w.check_failed.to_owned(),
            detail: error.text(words),
            buttons: vec![PromptButton::ok(w.check_ok_button)],
        },
    }
}

/// Whether a step runs now: a check with its dialog, or an update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Activity {
    Idle,
    Running,
}

impl From<bool> for Activity {
    fn from(running: bool) -> Self {
        if running { Self::Running } else { Self::Idle }
    }
}

/// Whether the menu action may start a check now. It waits while a check or its dialog is open,
/// and while an update runs.
fn may_check_now(check: Activity, update: Activity) -> bool {
    check == Activity::Idle && update == Activity::Idle
}

/// Clears the busy flag when a check ends, on every path, including a view that is gone.
struct Busy(Rc<Cell<bool>>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Makes the menu item "Check for Updates…" work: the view checks once, shows the result in the
/// banner, and answers in a dialog of the active window. `words` gives the language that the
/// window shows now. Does nothing when the checks are off.
pub fn handle_check_for_updates<V: 'static>(
    cx: &mut Context<V>,
    runner: crate::Runner,
    words: fn(&V) -> &'static Words,
    state: fn(&mut V) -> &mut UpdateState,
) {
    if update_checks() == UpdateChecks::Off {
        return;
    }
    let this = cx.entity().downgrade();
    // Set while a check or its dialog is open, so a second menu click waits for the first.
    let busy = Rc::new(Cell::new(false));
    let app: &mut App = cx;
    app.on_action(move |_: &CheckForUpdates, app: &mut App| {
        let Some(this) = this.upgrade() else {
            return;
        };
        let window = app
            .active_window()
            .or_else(|| app.windows().first().copied());
        let runner = runner.clone();
        this.update(app, |view, cx| {
            let (check, update) = (
                Activity::from(busy.get()),
                Activity::from(state(view).running()),
            );
            if !may_check_now(check, update) {
                return;
            }
            busy.set(true);
            check_updates_now(window, runner, words, state, busy.clone(), cx);
        });
    });
}

fn check_updates_now<V: 'static>(
    window: Option<AnyWindowHandle>,
    runner: crate::Runner,
    words: fn(&V) -> &'static Words,
    state: fn(&mut V) -> &mut UpdateState,
    busy: Rc<Cell<bool>>,
    cx: &mut Context<V>,
) {
    cx.spawn(async move |this, cx| {
        let _busy = Busy(busy);
        let timed = runner.with_timeout(Duration::from_secs(10));
        let result = cx
            .background_executor()
            .spawn(async move { update::check(&timed) })
            .await;
        let shown = this.update(cx, |view, cx| {
            let slot = state(view);
            let outcome = check_outcome(slot, result.clone());
            if let Ok(found) = &result {
                *slot = std::mem::take(slot).after_check(found.clone());
                cx.notify();
            }
            // One snapshot of the words builds the title and the detail.
            outcome.map(|outcome| {
                let prompt = check_prompt(words(view), &outcome, update::CURRENT);
                (prompt, outcome)
            })
        });
        let Ok(Some((prompt, outcome))) = shown else {
            return;
        };
        let Some(window) = window else {
            return;
        };
        let answer = window.update(cx, |_, window, app| {
            window.prompt(
                prompt.level,
                &prompt.title,
                Some(&prompt.detail),
                &prompt.buttons,
                app,
            )
        });
        let Ok(answer) = answer else {
            return;
        };
        // The dialog offered this version: Update starts it, whatever a later check found.
        if let CheckOutcome::Newer(version) = outcome
            && answer.await == Ok(0)
        {
            // The view is gone when its window closed.
            this.update(cx, |view, cx| {
                let words = words(view);
                begin_update(state(view), version, cx, runner, words, state);
            })
            .ok();
        }
    })
    .detach();
}

/// Checks for a newer release once now and then every 24 hours, unless
/// `OPEN_PACT_NO_UPDATE_CHECK` turns it off. A failed check stays quiet; the Terminal strip shows it.
pub fn watch_updates<V: 'static>(
    cx: &mut Context<V>,
    runner: crate::Runner,
    state: fn(&mut V) -> &mut UpdateState,
) {
    if update_checks() == UpdateChecks::Off {
        return;
    }
    cx.spawn(async move |this, cx| {
        loop {
            let runner = runner.with_timeout(Duration::from_secs(10));
            // The outcome file is not read here: [`watch_outcome`] polls it, and an operation of the
            // window reads it when it ends. A read in the middle of an operation would take a file
            // that the operation waits for.
            let found = cx
                .background_executor()
                .spawn(async move { update::check(&runner) })
                .await;
            let alive = this.update(cx, |view, cx| {
                let slot = state(view);
                *slot = std::mem::take(slot).after_background_check(found);
                cx.notify();
            });
            if alive.is_err() {
                break;
            }
            cx.background_executor().timer(update::CHECK_EVERY).await;
        }
    })
    .detach();
}

/// How often a running app looks for the outcome file of an update script.
pub const OUTCOME_POLL: Duration = Duration::from_secs(30);

/// Looks for an outcome file every 30 seconds while the window is open (a metadata check; the file
/// is read only when it is there), so an update script that ends later shows its outcome soon, not
/// with the check of the next day. `busy` says that an operation of the window runs: it reads the
/// file itself when it ends, so a tick leaves the file alone.
///
/// A failure that arrives while a newer offer is shown does not replace the offer: `note` gets it, so
/// the app shows its cause as a notice. `ended` runs when an installer that the window had stopped
/// waiting for (`UpdateState::StillRunning`) ends without a failure, which leaves the state `None`.
pub fn watch_outcome<V: 'static>(
    cx: &mut Context<V>,
    state: fn(&mut V) -> &mut UpdateState,
    busy: fn(&V) -> bool,
    note: fn(&mut V, UpdateState),
    ended: fn(&mut V, &mut Context<V>),
) {
    cx.spawn(async move |this, cx| {
        loop {
            cx.background_executor().timer(OUTCOME_POLL).await;
            let alive = this.update(cx, |view, cx| {
                if busy(view) {
                    return;
                }
                let before = state(view).clone();
                let (after, unseen) = before.clone().after_poll();
                let mut changed = after != before;
                let ended_late = matches!(before, UpdateState::StillRunning(..))
                    && matches!(after, UpdateState::None);
                *state(view) = after;
                if let Some(failure) = unseen {
                    note(view, failure);
                    changed = true;
                }
                if changed {
                    cx.notify();
                }
                if ended_late {
                    ended(view, cx);
                }
            });
            if alive.is_err() {
                break;
            }
        }
    })
    .detach();
}

/// The click on the restart button: starts the same install again after this process has ended,
/// then quits. Nothing happens unless an update is installed and waits for a reopen. A launch that
/// fails stays in the log and leaves the app open.
pub fn restart_app<V: 'static>(current: &UpdateState, cx: &mut Context<V>, runner: &crate::Runner) {
    if !current.restartable() {
        return;
    }
    let exe = std::env::current_exe().unwrap_or_default();
    let Some(call) = update::relaunch_invocation(
        Platform::current(),
        &exe.display().to_string(),
        std::process::id(),
    ) else {
        return;
    };
    match runner.start_detached(std::path::Path::new(&call.program), &call.args) {
        Ok(()) => cx.quit(),
        Err(error) => runner.note("Restart open-pact", &error),
    }
}

/// Starts the update command when the banner offers one, and shows its progress in the banner.
/// `current` is the view's own state and `state` reaches it again when the command ends. The
/// command is in the Terminal log.
pub fn start_update<V: 'static>(
    current: &mut UpdateState,
    cx: &mut Context<V>,
    runner: crate::Runner,
    words: &'static Words,
    state: fn(&mut V) -> &mut UpdateState,
) {
    let Some(version) = current.startable().map(str::to_owned) else {
        return;
    };
    begin_update(current, version, cx, runner, words, state);
}

/// Starts the update to `version`, the one that the banner or the dialog showed.
fn begin_update<V: 'static>(
    current: &mut UpdateState,
    version: String,
    cx: &mut Context<V>,
    runner: crate::Runner,
    words: &'static Words,
    state: fn(&mut V) -> &mut UpdateState,
) {
    // An app that runs as administrator does not update itself: the update would run in the account
    // of whoever approved the prompt, and the app files belong to the user.
    if !current.may_start() || update::running_elevated() {
        return;
    }
    let exe = std::env::current_exe().unwrap_or_default();
    // Only Linux has no installer command.
    if Platform::current() == Platform::Other {
        return;
    }
    *current = UpdateState::Running(version.clone());
    cx.notify();
    cx.spawn(async move |this, cx| {
        let wanted = version.clone();
        let result = cx
            .background_executor()
            .spawn(async move {
                // The receipt lookup is a command, so it runs off the window thread.
                let kind = crate::client::install_kind(&runner, &exe);
                let call = update::update_invocation(
                    Platform::current(),
                    &exe.display().to_string(),
                    &wanted,
                    kind,
                )
                .ok_or_else(|| words.update.no_installer.to_owned())?;
                update::run(&runner, &call)
            })
            .await;
        // The view is gone when its window closed.
        this.update(cx, |view, cx| {
            *state(view) = match &result {
                // The update goes on in a process that waits for this app to quit.
                Ok(finished) if finished.quit => UpdateState::Running(version),
                Ok(finished) => finished.state(version),
                Err(error) => UpdateState::Failed(version, error.clone()),
            };
            cx.notify();
            if matches!(result, Ok(finished) if finished.quit) {
                cx.quit();
            }
        })
        .ok();
    })
    .detach();
}

/// A parse or validation problem shown as plain red text, not as a heading.
pub fn error_block(text: impl Into<SharedString>) -> Div {
    div()
        .px_3()
        .py_2()
        .rounded(px(8.))
        .bg(rgb(pal().bad_wash))
        .text_color(rgb(pal().bad))
        .text_size(px(13.))
        .font_family(mono())
        .child(text.into())
}

pub fn pill(text: impl Into<SharedString>, tone: Tone) -> Div {
    let (ink, _, wash) = tone_colors(tone);
    div()
        .px(px(9.))
        .py(px(3.))
        .rounded_full()
        .bg(rgb(wash))
        .text_color(rgb(ink))
        .text_size(px(12.))
        .font_weight(FontWeight::SEMIBOLD)
        .child(text.into())
}

pub fn actions() -> Div {
    div().flex().justify_end().items_center().gap_2()
}

pub fn ghost(id: impl Into<ElementId>, text: impl Into<SharedString>) -> Button {
    Button::new(id).label(text).ghost().small()
}

/// A segmented control: a quiet track with the chosen segment raised on it, as in the admin app.
pub fn segmented(items: Vec<Stateful<Div>>) -> Div {
    div()
        .flex()
        .flex_none()
        .self_start()
        .p(px(2.))
        .gap(px(2.))
        .rounded(px(8.))
        .bg(rgb(pal().idle_wash))
        .children(items)
}

/// One segment of `segmented`. It is a tab stop, and Enter or Space picks it.
pub fn segment(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .tab_index(0)
        .px(px(12.))
        .py(px(4.))
        .rounded(px(6.))
        .text_size(px(12.5))
        .border_1()
        .when(selected, |item| {
            item.bg(rgb(pal().surface))
                .border_color(rgb(pal().rule))
                .text_color(rgb(pal().ink))
                .font_weight(FontWeight::SEMIBOLD)
        })
        .when(!selected, |item| {
            item.border_color(rgba(pal().transparent))
                .text_color(rgb(pal().ink_2))
                .font_weight(FontWeight::MEDIUM)
                .hover(|hover| hover.text_color(rgb(pal().ink)))
        })
        // Tab shows the focus as a ring in the accent colour, on the chosen segment too.
        .focus_visible(|item| item.border_color(rgb(pal().blue)))
        .child(text.into())
}

/// A thin bar that is `fraction` full in `color`, on the empty track of a ring.
pub fn bar(fraction: f32, color: u32) -> Div {
    div()
        .w_full()
        .h(px(4.))
        .rounded(px(2.))
        .bg(rgb(pal().ring_track))
        .child(
            div()
                .h_full()
                .w(relative(fraction.clamp(0., 1.)))
                .rounded(px(2.))
                .bg(rgb(color)),
        )
}

/// A sidebar entry. The icon, when given, sits 16 px before the label in the entry's text colour.
pub fn nav_item_with_icon(
    id: impl Into<ElementId>,
    icon: Option<gpui_kit_assets::IconName>,
    text: &'static str,
    selected: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(8.))
        .px(px(12.))
        .py(px(8.))
        .rounded(px(7.))
        .font_weight(FontWeight::MEDIUM)
        .when(selected, |item| {
            item.bg(rgb(pal().blue_wash))
                .text_color(rgb(pal().blue_ink))
                .font_weight(FontWeight::SEMIBOLD)
        })
        .when(!selected, |item| {
            item.text_color(rgb(pal().ink_2))
                .hover(|hover| hover.bg(rgb(pal().hover)))
        })
        .when_some(icon, |item, icon| {
            item.child(Icon::new(icon).flex_none().size_4())
        })
        .child(text)
}

/// One block of the Terminal strip: what the drawer draws as one element, and what Copy copies as
/// the same text. The words are already in the shown language.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Block {
    /// A dim line, such as "Nothing has run yet.".
    Note(String),
    /// An operation of the client app: its time, its name and its result.
    #[cfg(feature = "client")]
    Operation {
        at: String,
        name: String,
        outcome: String,
        failed: bool,
    },
    /// The automatic checks of the company rules: the schedule in words, and whether it is on.
    #[cfg(feature = "client")]
    Schedule(String),
    /// A blank line between the operations and the commands.
    #[cfg(feature = "client")]
    Gap,
    Stdin(String),
    Command(String),
    Stdout(String),
    Stderr(String),
    Exit(String),
}

impl Block {
    fn text(&self) -> String {
        match self {
            Block::Note(text)
            | Block::Stdin(text)
            | Block::Stdout(text)
            | Block::Stderr(text)
            | Block::Exit(text) => text.clone(),
            #[cfg(feature = "client")]
            Block::Schedule(text) => text.clone(),
            #[cfg(feature = "client")]
            Block::Operation {
                at, name, outcome, ..
            } => format!("{at} {name}\n{outcome}"),
            #[cfg(feature = "client")]
            Block::Gap => String::new(),
            Block::Command(command) => format!("$ {command}"),
        }
    }

    fn draw(&self) -> Div {
        match self {
            Block::Note(text) => div().text_color(rgb(pal().term_dim)).child(text.clone()),
            #[cfg(feature = "client")]
            Block::Operation {
                at,
                name,
                outcome,
                failed,
            } => div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            div()
                                .flex_none()
                                .text_color(rgb(pal().term_dim))
                                .child(at.clone()),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .text_color(rgb(pal().term_prompt))
                                .child(name.clone()),
                        ),
                )
                .child(
                    div()
                        .pl_6()
                        .text_color(rgb(if *failed {
                            pal().term_amber
                        } else {
                            pal().term_dim
                        }))
                        .child(outcome.clone()),
                ),
            #[cfg(feature = "client")]
            Block::Schedule(text) => div().text_color(rgb(pal().term_ink)).child(text.clone()),
            #[cfg(feature = "client")]
            Block::Gap => div().h(px(8.)),
            Block::Stdin(text) | Block::Stdout(text) | Block::Exit(text) => {
                div().text_color(rgb(pal().term_dim)).child(text.clone())
            }
            Block::Command(command) => div()
                .flex()
                .gap_2()
                .child(div().text_color(rgb(pal().term_prompt)).child("$"))
                .child(command.clone()),
            Block::Stderr(text) => div().text_color(rgb(pal().term_amber)).child(text.clone()),
        }
    }
}

/// What the Terminal strip shows, read once. The drawer draws its blocks and Copy copies their
/// text, so the two cannot differ.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Details(Vec<Block>);

impl Details {
    /// The commands that the runner ran, newest last. The note says so when there are none.
    pub fn terminal(w: &Words, runner: &crate::Runner) -> Self {
        let logs = runner.logs();
        let mut blocks = Vec::new();
        if logs.is_empty() {
            blocks.push(Block::Note(w.chrome.no_operations.to_owned()));
        }
        command_blocks(w, &logs, &mut blocks);
        Self(blocks)
    }

    /// What the client app asked its library to do: one block per operation with its time and
    /// result. The commands that the app still runs as processes (the update check, the removal
    /// of another copy) follow, because they leave evidence too.
    #[cfg(feature = "client")]
    pub fn operations(
        w: &Words,
        log: &crate::engine::OperationLog,
        runner: &crate::Runner,
    ) -> Self {
        let entries = log.entries();
        let logs = runner.logs();
        let mut blocks = Vec::new();
        if entries.is_empty() {
            blocks.push(Block::Note(w.chrome.no_operations.to_owned()));
        }
        for entry in entries {
            // A result is worded when it is shown, so that a language switch changes it.
            let (failed, outcome) = match &entry.result {
                None => (false, w.chrome.running.to_owned()),
                Some(Ok(said)) => (false, said.text(w).to_owned()),
                Some(Err(text)) => (
                    true,
                    format!(
                        "{} {}",
                        w.chrome.failed,
                        crate::words::library_text(w, text)
                    ),
                ),
            };
            blocks.push(Block::Operation {
                at: entry.at,
                name: crate::words::translate(w.chrome.operations, &entry.operation).to_owned(),
                outcome,
                failed,
            });
        }
        if !logs.is_empty() {
            blocks.push(Block::Gap);
        }
        command_blocks(w, &logs, &mut blocks);
        Self(blocks)
    }

    /// Puts the line about the automatic checks of the company rules first, above the operations.
    /// `schedule` is the policy in words and whether the checks are on; none when the signed
    /// rules set no schedule.
    #[cfg(feature = "client")]
    pub fn with_schedule(mut self, w: &Words, schedule: Option<(&str, Option<bool>)>) -> Self {
        if let Some((policy, on)) = schedule {
            self.0.insert(
                0,
                Block::Schedule((w.status.schedule_details)(
                    &crate::words::policy_text(w, policy),
                    on,
                )),
            );
            self.0.insert(1, Block::Gap);
        }
        self
    }

    /// The text of every drawn block, one block after the other. Copy copies this.
    pub fn text(&self) -> String {
        self.0
            .iter()
            .map(Block::text)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whether the strip shows more than its note that nothing has run.
    fn has_content(&self) -> bool {
        self.0.iter().any(|block| !matches!(block, Block::Note(_)))
    }

    fn panel(&self) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .text_size(px(12.5))
            .font_family(mono())
            .text_color(rgb(pal().term_ink))
            .children(self.0.iter().map(Block::draw))
    }
}

/// The version of the running app, shown in the strip header next to the details title. It is the
/// version of this crate, the same one the update check reports.
pub fn version_label() -> String {
    format!("open-pact {}", env!("CARGO_PKG_VERSION"))
}

/// The blocks of each command: its input, the command, its output, its error text and its last
/// line. A block with no text is not drawn and not copied. A command's output stays as the
/// command wrote it, with its trailing newlines.
fn command_blocks(w: &Words, logs: &[crate::CommandLog], blocks: &mut Vec<Block>) {
    for log in logs {
        if let Some(input) = &log.stdin {
            blocks.push(Block::Stdin(format!("stdin\n{input}")));
        }
        blocks.push(Block::Command(log.display()));
        if !log.stdout.is_empty() {
            blocks.push(Block::Stdout(log.stdout.clone()));
        }
        if !log.stderr.is_empty() {
            // The text that the runner itself made (a timeout, a missing command) is English, and
            // the words of the shown language say it.
            blocks.push(Block::Stderr(crate::words::library_text(w, &log.stderr)));
        }
        let exit = exit_line(w, log);
        if !exit.is_empty() {
            blocks.push(Block::Exit(exit));
        }
    }
}

/// The last line of a command in the Terminal: its exit code. A command with none says why: the
/// runner stopped it, a signal ended it, or it never started. A command that still runs has no
/// last line.
fn exit_line(w: &Words, log: &crate::CommandLog) -> String {
    use crate::End;
    match (log.end, log.exit) {
        (End::Running, _) => String::new(),
        (End::NotStarted, _) => w.chrome.not_started.to_owned(),
        // The runner stopped it: an exit code that it read on the way is no result.
        (End::Killed, _) => w.chrome.exit_killed.to_owned(),
        (_, Some(code)) => (w.chrome.exit_code)(code),
        (End::Ended, None) => w.chrome.exit_signal.to_owned(),
    }
}

/// A quiet dark strip at the bottom of the window. Its header opens and closes the command log.
pub fn terminal_drawer(
    w: &Words,
    open: bool,
    runner: &crate::Runner,
    copy: StripCopy,
    toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    terminal_drawer_with(w, open, || Details::terminal(w, runner), copy, toggle)
}

/// The Copy button of a Terminal strip. `note` is what the button says after a click, and
/// `on_copy` gets the text of the drawn blocks, so that the view can call `copy_text` with it.
#[allow(missing_debug_implementations, reason = "holds the copy callback")]
pub struct StripCopy {
    pub note: Option<CopyOutcome>,
    pub on_copy: OnCopy,
}

/// What the Copy button calls with the text that it shows.
pub type OnCopy = Box<dyn Fn(String, &mut Window, &mut App)>;

/// How a copy ended: the clipboard holds the text, or it does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyOutcome {
    Copied,
    Failed,
}

/// The note of a Copy button, which a view keeps. Each copy gets a number, so that only the timer
/// of the last copy clears the note.
#[derive(Debug, Default)]
pub struct CopyNote {
    outcome: Option<CopyOutcome>,
    copies: u64,
}

impl CopyNote {
    pub fn outcome(&self) -> Option<CopyOutcome> {
        self.outcome
    }
}

/// How long the Copy button keeps its note after a copy.
const COPIED_FOR: Duration = Duration::from_secs(2);

/// How long after a copy the clipboard is read back. On Wayland the clipboard shows the new text
/// only after the event loop handles the selection event, so an earlier read returns the old one.
const READ_BACK_AFTER: Duration = Duration::from_millis(100);

/// The most text that one X11 request carries. GPUI sends a copied text in one request, and the
/// server refuses a longer one. A read back returns GPUI's own copy, so it cannot show that refusal.
const X11_MAX_TEXT_BYTES: usize = 256 * 1024 - 1024;

/// Whether the clipboard can take `text` in full. Only X11 has a size limit that GPUI does not
/// report.
fn fits_clipboard(text: &str) -> bool {
    !cfg!(target_os = "linux") || text.len() <= X11_MAX_TEXT_BYTES
}

/// Whether the clipboard holds exactly the text that was shown. A NUL is part of that text, so a
/// clipboard that replaces it with a space does not hold it.
fn holds(shown: &str, held: Option<String>) -> bool {
    held.as_deref() == Some(shown)
}

/// Puts `text` on the clipboard, reads it back after a short wait, and sets the note of the view,
/// which `field` gives. The note says "Copied" only when the clipboard holds exactly `text`, and
/// "Failed" otherwise. It goes after two seconds, unless another copy came first.
pub fn copy_text<V: 'static>(
    view: &mut V,
    cx: &mut Context<V>,
    text: String,
    field: fn(&mut V) -> &mut CopyNote,
) {
    let copy = {
        let note = field(view);
        note.copies += 1;
        note.outcome = None;
        note.copies
    };
    cx.notify();
    let fits = fits_clipboard(&text);
    if fits {
        cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
    }
    cx.spawn(async move |this, cx| {
        if fits {
            cx.background_executor().timer(READ_BACK_AFTER).await;
        }
        // The view is gone when its window closed.
        this.update(cx, |view, cx| {
            let held = cx.read_from_clipboard().and_then(|item| item.text());
            let kept = fits && holds(&text, held);
            let note = field(view);
            if note.copies == copy {
                note.outcome = Some(if kept {
                    CopyOutcome::Copied
                } else {
                    CopyOutcome::Failed
                });
                cx.notify();
            }
        })
        .ok();
        cx.background_executor().timer(COPIED_FOR).await;
        // The view is gone when its window closed.
        this.update(cx, |view, cx| {
            let note = field(view);
            if note.copies == copy {
                note.outcome = None;
                cx.notify();
            }
        })
        .ok();
    })
    .detach();
}

/// The same strip around any details. `details` runs only when the strip is open, once, and the
/// panel and the Copy button both come from what it read. The Copy button shows only when there
/// is more than the note that nothing has run; its click does not toggle the strip. It is a tab
/// stop, and Enter or Space presses it.
pub fn terminal_drawer_with(
    w: &Words,
    open: bool,
    details: impl FnOnce() -> Details,
    copy: StripCopy,
    toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let details = open.then(details);
    let StripCopy { note, on_copy } = copy;
    let copy_button = details
        .as_ref()
        .filter(|details| details.has_content())
        .map(|details| {
            let text = details.text();
            div()
                .id("terminal-copy")
                .tab_index(0)
                .px_2()
                .rounded(px(4.))
                .border_1()
                .border_color(rgba(pal().transparent))
                .hover(|hover| hover.bg(rgb(pal().term_border)))
                // Tab shows the focus as a ring in the accent colour.
                .focus_visible(|button| button.border_color(rgb(pal().blue)))
                .child(match note {
                    None => w.chrome.copy,
                    Some(CopyOutcome::Copied) => w.chrome.copied,
                    Some(CopyOutcome::Failed) => w.chrome.copy_failed,
                })
                .on_click(move |_, window, cx| {
                    cx.stop_propagation();
                    on_copy(text.clone(), window, cx);
                })
        });
    div()
        .flex()
        .flex_col()
        .flex_none()
        .bg(rgb(pal().term))
        .border_t_1()
        .border_color(rgb(pal().term_border))
        .child(
            div()
                .id("terminal")
                .flex()
                .justify_between()
                .px_4()
                .py(px(7.))
                .text_size(px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(pal().term_dim))
                .on_click(toggle)
                .child(
                    div()
                        .flex()
                        .items_baseline()
                        .gap_2()
                        .child(w.chrome.terminal)
                        .child(
                            div()
                                .font_weight(FontWeight::NORMAL)
                                .text_size(px(10.5))
                                .child(gpui::text!(version_label())),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .when_some(copy_button, |row, button| row.child(button))
                        .child(if open { w.chrome.hide } else { w.chrome.show }),
                ),
        )
        .when_some(details, |drawer, details| {
            drawer.child(
                div()
                    .id("terminal-log")
                    .max_h(px(220.))
                    .overflow_y_scroll()
                    .px_4()
                    .pb_3()
                    .child(details.panel()),
            )
        })
}

gpui_kit_assets::icon_assets!(
    CardIcons,
    [
        KeyRound,
        Lock,
        ShieldCheck,
        ShieldAlert,
        Timer,
        Wifi,
        UserPlus,
        X,
        Send,
        Clock,
        Trash,
        // The icons of the built-in checks on the Company rules screen, and the one of a check that
        // the client does not know.
        Activity,
        Archive,
        BadgeCheck,
        Bug,
        CalendarCheck,
        ClipboardList,
        Download,
        Eraser,
        FingerprintPattern,
        Hourglass,
        LockKeyhole,
        LogIn,
        Power,
        Radar,
        ScanSearch,
        ScrollText,
        Shield,
        UserCog
    ]
);

/// The icons of the apps: the default Lucide set of the component library, and the few more that
/// the cards of the status screen use.
#[derive(Clone, Copy, Debug, Default)]
pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> gpui::Result<Option<std::borrow::Cow<'static, [u8]>>> {
        if let Some(bytes) = CardIcons.load(path)? {
            return Ok(Some(bytes));
        }
        gpui_kit_assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        let mut paths = gpui_kit_assets::Assets.list(path)?;
        paths.extend(CardIcons.list(path)?);
        paths.sort();
        paths.dedup();
        Ok(paths)
    }
}

/// The icons of the appearance choices, in the order of `ThemeChoice::ALL`: a sun for light, a moon
/// for dark, and for System the one of the appearance that the OS gives now.
pub fn theme_icons() -> Vec<gpui_kit_assets::IconName> {
    use gpui_kit_assets::IconName::{Moon, Sun};
    vec![
        Sun,
        Moon,
        if pal().appearance() == Appearance::Dark {
            Moon
        } else {
            Sun
        },
    ]
}

/// A card of the status screen: white on the page, a thin rule, rounded.
pub fn card() -> Div {
    div()
        .flex()
        .flex_col()
        .p(px(16.))
        .rounded(px(12.))
        .bg(rgb(pal().surface))
        .border_1()
        .border_color(rgb(pal().rule))
}

const RING_SIZE: f32 = 64.;
const RING_WIDTH: f32 = 7.;
const RING_GAP_DEGREES: f32 = 12.;

/// The start and the end angle, in degrees from three o'clock and clockwise, of each of `count`
/// segments of a ring that starts at twelve o'clock. A gap separates two segments; a ring of one
/// segment is whole, so it comes as two halves without a gap.
pub fn ring_arcs(count: usize) -> Vec<(f32, f32)> {
    let (count, gap) = match count {
        0 => return Vec::new(),
        1 => (2, 0.),
        n => (n, RING_GAP_DEGREES),
    };
    let share = 360. / count as f32;
    (0..count)
        .map(|index| {
            let start = -90. + share * index as f32 + gap / 2.;
            (start, start + share - gap)
        })
        .collect()
}

/// A control that a scrolling box shows when it gets the keyboard focus.
#[derive(Debug)]
pub struct FocusZone {
    pub handle: FocusHandle,
    /// Where the last draw put the control, in window coordinates.
    pub bounds: Rc<std::cell::Cell<Bounds<Pixels>>>,
    /// The control held the focus at the last draw.
    pub focused: Rc<std::cell::Cell<bool>>,
}

/// The controls of a screen that scroll into view on focus, by name.
pub type FocusZones = std::cell::RefCell<std::collections::HashMap<SharedString, FocusZone>>;

/// The scroll offset that brings `target` (window coordinates) into the view of `scroll` with the
/// least movement, and `None` when it is in view. A target taller than the view shows its top.
pub fn offset_to_show(scroll: &ScrollHandle, target: Bounds<Pixels>) -> Option<Point<Pixels>> {
    let view = scroll.bounds();
    let margin = px(16.);
    let mut offset = scroll.offset();
    if target.size.height + margin > view.size.height || target.top() < view.top() {
        offset.y += view.top() - target.top();
    } else if target.bottom() + margin > view.bottom() {
        offset.y -= target.bottom() + margin - view.bottom();
    } else {
        return None;
    }
    // The box never scrolls past its end, so the footer at the end needs no more than the end.
    offset.y = offset.y.clamp(-scroll.max_offset().y, px(0.));
    Some(offset)
}

/// `child` in a box that scrolls `scroll` by the least amount to show it when it gets the keyboard
/// focus, in either direction of Tab. The box takes no tab stop: the control inside it keeps its own.
pub fn in_view(
    zones: &FocusZones,
    scroll: &ScrollHandle,
    name: impl Into<SharedString>,
    child: impl IntoElement,
    cx: &App,
) -> Div {
    let name = name.into();
    let mut zones = zones.borrow_mut();
    let zone = zones.entry(name).or_insert_with(|| FocusZone {
        handle: cx.focus_handle(),
        bounds: Rc::new(std::cell::Cell::new(Bounds::default())),
        focused: Rc::new(std::cell::Cell::new(false)),
    });
    let (handle, bounds, focused) = (
        zone.handle.clone(),
        zone.bounds.clone(),
        zone.focused.clone(),
    );
    let scroll = scroll.clone();
    let watch = handle.clone();
    div()
        .relative()
        .flex_none()
        .track_focus(&handle)
        // Records where the control is, and scrolls to it when the focus has just entered it.
        .child(
            canvas(
                move |at, window, cx| {
                    bounds.set(at);
                    let now = watch.contains_focused(window, cx);
                    if now
                        && !focused.get()
                        && let Some(offset) = offset_to_show(&scroll, at)
                    {
                        scroll.set_offset(offset);
                        // `refresh` does nothing while GPUI draws; a frame that the next frame
                        // callback asks for draws the box at the new offset with no other input.
                        window.request_animation_frame();
                    }
                    focused.set(now);
                },
                |_, _, _, _| {},
            )
            .absolute()
            .size_full(),
        )
        .child(child)
}

/// One arc of a ring: its start and end angle, as `ring_arcs` gives them, and its colour.
pub type RingArc = ((f32, f32), u32);

/// The arcs of a ring whose segments are as long as their weights: a segment of weight 0 is left
/// out, one segment is a whole ring, and a gap separates two segments, never wider than half of the
/// shorter one. Each pair is a weight and a colour.
pub fn weighted_arcs(parts: &[(usize, u32)]) -> Vec<RingArc> {
    let parts: Vec<(usize, u32)> = parts
        .iter()
        .copied()
        .filter(|(weight, _)| *weight > 0)
        .collect();
    let total: usize = parts.iter().map(|(weight, _)| weight).sum();
    match parts.as_slice() {
        [] => Vec::new(),
        [(_, color)] => ring_arcs(2).into_iter().map(|arc| (arc, *color)).collect(),
        _ => {
            let mut at = -90.;
            parts
                .iter()
                .map(|(weight, color)| {
                    let share = 360. * *weight as f32 / total as f32;
                    let gap = RING_GAP_DEGREES.min(share / 2.);
                    let arc = (at + gap / 2., at + share - gap / 2.);
                    at += share;
                    (arc, *color)
                })
                .collect()
        }
    }
}

/// A ring of `size` px and stroke `width` px with `centre` in the middle.
pub fn ring(size: f32, width: f32, arcs: Vec<RingArc>, centre: impl IntoElement) -> Div {
    div()
        .relative()
        .flex_none()
        .w(px(size))
        .h(px(size))
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, (), window, _| {
                    let middle = bounds.center();
                    let radius = size / 2. - width / 2.;
                    let at = |degrees: f32| {
                        let angle = degrees.to_radians();
                        point(
                            middle.x + px(radius * angle.cos()),
                            middle.y + px(radius * angle.sin()),
                        )
                    };
                    for ((start, end), color) in &arcs {
                        let mut path = PathBuilder::stroke(px(width));
                        path.move_to(at(*start));
                        path.arc_to(
                            point(px(radius), px(radius)),
                            px(0.),
                            end - start > 180.,
                            true,
                            at(*end),
                        );
                        if let Ok(path) = path.build() {
                            window.paint_path(path, Hsla::from(rgb(*color)));
                        }
                    }
                },
            )
            .absolute()
            .top_0()
            .left_0()
            .w(px(size))
            .h(px(size)),
        )
        .child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .w(px(size))
                .h(px(size))
                .flex()
                .items_center()
                .justify_center()
                .child(centre),
        )
}

/// A ring of coloured segments with `centre` in the middle: one segment per judged rule.
pub fn status_ring(colors: Vec<u32>, centre: impl IntoElement) -> Div {
    // One colour in a ring of one segment fills both halves.
    let colors: Vec<u32> = if colors.len() == 1 {
        vec![colors[0]; 2]
    } else {
        colors
    };
    let arcs = ring_arcs(colors.len()).into_iter().zip(colors).collect();
    ring(RING_SIZE, RING_WIDTH, arcs, centre)
}

/// A thin bar that is `fraction` full. Amber, and red under a tenth.
pub fn time_bar(fraction: f32) -> Div {
    let fraction = fraction.clamp(0., 1.);
    bar(
        fraction,
        if fraction < 0.1 {
            pal().bad
        } else {
            pal().warn
        },
    )
}

/// A label over a value, the two halves of a column of an item card. `under` is a note under it.
pub fn labelled_value(label: &str, value: String, color: u32, under: Option<String>) -> Div {
    div()
        .flex()
        .flex_col()
        .min_w_0()
        .gap(px(1.))
        .child(
            div()
                .text_size(px(12.))
                .text_color(rgb(pal().muted))
                .child(label.to_owned()),
        )
        .child(
            div()
                .text_size(px(16.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(color))
                .child(value),
        )
        .when_some(under, |column, text| {
            column.child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(pal().muted))
                    .child(text),
            )
        })
}

/// A row of a card of rows; the last one has no rule under it.
pub fn card_row(key: impl IntoElement, value: impl IntoElement, last: bool, narrow: bool) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .py(px(10.))
        // A narrow window puts the value under its label.
        .when(narrow, |row| row.flex_col().items_start().gap_1())
        .when(!last, |row| {
            row.border_b_1().border_color(rgb(pal().rule_2))
        })
        .child(key)
        .child(div().min_w_0().text_color(rgb(pal().ink_2)).child(value))
}

/// The icon of a control that has none of its own: a rule written by the company for a check that
/// this client does not know. A plain list mark, so it does not look like a button.
pub const GENERIC_CONTROL_ICON: gpui_kit_assets::IconName =
    gpui_kit_assets::IconName::ClipboardList;

/// The icon of the control an item is about: one for each built-in check, and none for a control
/// that the client does not know (the caller picks `GENERIC_CONTROL_ICON` or another mark).
pub fn control_icon(control: &str) -> Option<gpui_kit_assets::IconName> {
    use gpui_kit_assets::IconName;
    match control {
        "os_auto_updates" => Some(IconName::Download),
        "antimalware_realtime" => Some(IconName::Radar),
        "antimalware_active_threats" => Some(IconName::Bug),
        "work_account" => Some(IconName::UserCog),
        "uptime_days" => Some(IconName::Hourglass),
        "disk_encryption" => Some(IconName::HardDrive),
        "firewall" => Some(IconName::ShieldCheck),
        "sip_enabled" => Some(IconName::Shield),
        "gatekeeper" => Some(IconName::BadgeCheck),
        "screen_lock" => Some(IconName::Lock),
        "os_supported" => Some(IconName::CalendarCheck),
        "os_patch_age_days" => Some(IconName::RefreshCw),
        "password_set" => Some(IconName::LockKeyhole),
        "auto_login" => Some(IconName::LogIn),
        "secure_boot" => Some(IconName::Power),
        "antimalware_active" => Some(IconName::Activity),
        "preboot_auth" => Some(IconName::FingerprintPattern),
        "antimalware_signature_age_days" => Some(IconName::ShieldAlert),
        "antimalware_full_scan_age_days" => Some(IconName::ScanSearch),
        "web_protection" => Some(IconName::Globe),
        "log_oldest_record_days" => Some(IconName::Archive),
        "process_audit" => Some(IconName::ScrollText),
        "remote_wipe" => Some(IconName::Eraser),
        "powershell_logging" => Some(IconName::SquareTerminal),
        "log_cleared" => Some(IconName::FileText),
        "password_min_length" => Some(IconName::KeyRound),
        _ => None,
    }
}

/// The theme that the windows follow now. An appearance change of the OS resolves it again.
struct ThemeSetting(ThemeChoice);

impl Global for ThemeSetting {}

/// Dark for a dark appearance of the OS, with or without vibrancy.
pub fn os_appearance(appearance: WindowAppearance) -> Appearance {
    match appearance {
        WindowAppearance::Dark | WindowAppearance::VibrantDark => Appearance::Dark,
        WindowAppearance::Light | WindowAppearance::VibrantLight => Appearance::Light,
    }
}

/// Starts the component library with the light theme. Tests and the first draw use it.
pub fn init(cx: &mut App) {
    init_with(cx, ThemeChoice::Light);
}

/// Starts the component library and shows `choice`. `System` follows the appearance that the OS
/// reports now; `watch_appearance` keeps it in step.
pub fn init_with(cx: &mut App, choice: ThemeChoice) {
    gpui_component::init(cx);
    set_theme(choice, cx);
}

/// Shows `choice` in every window and keeps it for the next appearance change of the OS. A fixed
/// choice also sets the appearance of the window frame (title bar, menus), and `System` gives the
/// frame back to the OS.
pub fn set_theme(choice: ThemeChoice, cx: &mut App) {
    cx.set_global(ThemeSetting(choice));
    cx.set_window_appearance(match choice {
        ThemeChoice::Light => Some(WindowAppearance::Light),
        ThemeChoice::Dark => Some(WindowAppearance::Dark),
        ThemeChoice::System => None,
    });
    restyle(choice, os_appearance(cx.window_appearance()), cx);
    // A click handler runs while GPUI holds its window out of the window list, so `restyle` skips
    // that window. The frames are styled again once the handler has returned.
    cx.defer(style_frames);
}

/// Styles the frame of every open window for the palette that is active now.
fn style_frames(cx: &mut App) {
    let appearance = theme::pal().appearance();
    for handle in cx.windows() {
        // A window that is closing has no frame to style.
        handle
            .update(cx, |_, window, _| style_frame(window, appearance))
            .ok();
    }
}

/// Sets the title bar of `window` dark or light. GPUI sets the frame appearance on macOS only, so
/// on Windows the title bar follows the choice through `DWMWA_USE_IMMERSIVE_DARK_MODE`. A window
/// without a Win32 handle keeps its title bar.
#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 DWM FFI")]
fn style_frame(window: &Window, appearance: Appearance) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
    // GPUI's own `Window::window_handle` returns another type, so the trait is named.
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let value = i32::from(appearance == Appearance::Dark);
    // SAFETY: `handle` is the live window handle of `window`, and `value` outlives the call.
    let result = unsafe {
        DwmSetWindowAttribute(
            handle.hwnd.get() as _,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of::<i32>() as u32,
        )
    };
    // A failed call leaves the title bar as it is. The code is kept once, not at every redraw.
    if result < 0 {
        record_frame_failure(result);
    }
}

/// The first failed title-bar call, until the app takes it into its IT details.
static FRAME_FAILURE: std::sync::Mutex<(bool, Option<String>)> =
    std::sync::Mutex::new((false, None));

/// Keeps the failed `HRESULT` of the title-bar call, the first one only. The app started from the
/// file manager has no console, so `stderr` shows nothing; the app reads it with
/// `take_frame_failure`.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows title-bar call fails")
)]
#[allow(
    clippy::print_stderr,
    reason = "the app has no log; stderr is where a failed call shows for a console start"
)]
fn record_frame_failure(hresult: i32) {
    let mut slot = FRAME_FAILURE.lock().unwrap_or_else(|e| e.into_inner());
    if !slot.0 {
        let text = format!("DwmSetWindowAttribute failed: HRESULT {hresult:#010x}");
        eprintln!("{text}");
        *slot = (true, Some(text));
    }
}

/// The failure of the title-bar call that the app has not seen yet, once.
pub fn take_frame_failure() -> Option<String> {
    FRAME_FAILURE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .1
        .take()
}

#[cfg(not(windows))]
fn style_frame(_window: &Window, _appearance: Appearance) {}

/// Resolves `choice` to a palette and applies it to the component library, then redraws.
fn restyle(choice: ThemeChoice, os: Appearance, cx: &mut App) {
    let palette = resolve(choice, os);
    activate(palette);
    Theme::change(
        if palette.appearance() == Appearance::Dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    Theme::update(cx, |theme| style_components(theme, palette));
    // A window that this call runs inside of styles its own frame in `watch_appearance`.
    for handle in cx.windows() {
        // A window that is closing has no frame to style.
        handle
            .update(cx, |_, window, _| style_frame(window, palette.appearance()))
            .ok();
    }
}

/// The colours that the component library takes from the palette. The light theme keeps the
/// library's own colours for everything that it did not set before; the dark theme sets the
/// surfaces too, because the library's dark colours belong to another design.
fn style_components(theme: &mut Theme, p: &Palette) {
    let color = |value: u32| Hsla::from(rgb(value));
    theme.font_size = px(15.);
    theme.primary = color(p.blue);
    theme.primary_hover = color(p.blue_hover);
    theme.primary_active = color(p.blue_hover);
    theme.button_primary = color(p.blue);
    theme.primary_foreground = color(p.on_fill);
    // A link is the accent ink, which reads at AA on the page in both themes.
    theme.link = color(p.blue_ink);
    theme.link_hover = color(p.blue_ink);
    theme.link_active = color(p.blue_ink);
    theme.radius = px(8.);
    theme.border = color(p.field_border);
    // The text and the outline of a danger button: the failure text, which reads at AA on its wash.
    theme.danger = color(p.bad);
    if p.appearance() == Appearance::Dark {
        // The library draws the outline of a danger button at about half of this colour over the
        // card, so the paler failure ink is what lifts that outline to 3:1.
        theme.danger = color(p.bad_ink);
        theme.background = color(p.surface);
        theme.foreground = color(p.ink);
        theme.muted = color(p.chip);
        theme.muted_foreground = color(p.muted);
        theme.input = color(p.field_border);
        theme.switch = color(p.field_border_strong);
        theme.popover = color(p.surface);
        theme.popover_foreground = color(p.ink);
        theme.accent = color(p.hover);
        theme.accent_foreground = color(p.ink);
        theme.secondary = color(p.chip);
        theme.secondary_hover = color(p.chip_hover);
        theme.secondary_active = color(p.chip_hover);
        theme.secondary_foreground = color(p.ink);
        theme.list_hover = color(p.row_hover);
        theme.list_active = color(p.blue_wash);
        theme.list_active_border = color(p.blue);
        theme.button_primary_hover = color(p.blue_hover);
        theme.button_primary_active = color(p.blue_hover);
        theme.button_primary_foreground = color(p.on_fill);
        theme.switch_thumb = color(p.on_fill);
        theme.ring = color(p.blue);
        theme.caret = color(p.ink);
        theme.title_bar = color(p.page);
        theme.title_bar_border = color(p.rule);
        theme.overlay = Hsla::from(rgba(p.scrim));
    }
    theme.highlight_theme = toml_highlight_theme(p);
}

/// Follows the appearance of the OS in `window` while the choice is `System`.
pub fn watch_appearance(window: &mut Window, cx: &mut App) {
    // The first draw of a window knows its own appearance better than the app does.
    if cx.try_global::<ThemeSetting>().map(|setting| setting.0) == Some(ThemeChoice::System) {
        restyle(ThemeChoice::System, os_appearance(window.appearance()), cx);
    }
    style_frame(window, theme::pal().appearance());
    window
        .observe_window_appearance(|window, cx| {
            // GPUI sets the title bar for the appearance of the OS, also under a fixed choice of the
            // app, so the frame follows the palette again after each change.
            let fixed = cx.try_global::<ThemeSetting>().map(|setting| setting.0)
                != Some(ThemeChoice::System);
            if fixed {
                style_frame(window, theme::pal().appearance());
            } else {
                let os = os_appearance(window.appearance());
                let palette = resolve(ThemeChoice::System, os);
                if palette != theme::pal() {
                    restyle(ThemeChoice::System, os, cx);
                    style_frame(window, theme::pal().appearance());
                }
            }
        })
        .detach();
}

/// The code editor colours of the approved design (.k1, .s1, .c1, .n1 in design.html), applied
/// to the tree-sitter TOML highlights.
pub fn toml_highlight_theme(
    p: &Palette,
) -> std::sync::Arc<gpui_component::highlighter::HighlightTheme> {
    use gpui_component::highlighter::HighlightTheme;
    let base = if p.appearance() == Appearance::Dark {
        HighlightTheme::default_dark()
    } else {
        HighlightTheme::default_light()
    };
    // A theme that cannot be rebuilt keeps the library colours.
    let Ok(mut json) = serde_json::to_value(&*base) else {
        return base;
    };
    let Some(style) = json["style"].as_object_mut() else {
        return base;
    };
    style.insert("editor.background".into(), theme::hex(p.panel).into());
    style.insert("editor.foreground".into(), theme::hex(p.ink).into());
    style.insert("editor.line_number".into(), theme::hex(p.faint).into());
    style.insert(
        "editor.active_line.background".into(),
        theme::hex(p.editor_line).into(),
    );
    style.insert(
        "editor.active_line_number".into(),
        theme::hex(p.muted).into(),
    );
    let Some(syntax) = style
        .entry("syntax")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
    else {
        return base;
    };
    for (name, color) in [
        ("type", p.syn_key),
        ("property", p.syn_key),
        ("string", p.good),
        ("string.special", p.good),
        ("comment", p.syn_comment),
        ("number", p.syn_number),
        ("boolean", p.syn_number),
        ("operator", p.ink_2),
        ("punctuation", p.ink_2),
        ("punctuation.bracket", p.ink_2),
        ("punctuation.delimiter", p.ink_2),
    ] {
        syntax.insert(
            name.into(),
            serde_json::json!({ "color": theme::hex(color) }),
        );
    }
    match serde_json::from_value(json) {
        Ok(theme) => std::sync::Arc::new(theme),
        Err(_) => base,
    }
}

/// Both apps hold no background work (the scheduled job is a separate OS task), so closing the
/// last window ends the app. On macOS GPUI would otherwise keep it running with no window, and
/// the Dock icon would not bring one back.
pub const QUIT_MODE: QuitMode = QuitMode::LastWindowClosed;

actions!(open_pact, [Quit, CloseWindow, Minimize, CheckForUpdates]);

/// Cmd+W, Cmd+M and Cmd+Q, with the actions that they run.
#[allow(
    clippy::print_stderr,
    reason = "the app has no log; stderr is where a failed window call shows"
)]
fn window_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-w", CloseWindow, None),
        KeyBinding::new("cmd-m", Minimize, None),
        KeyBinding::new("cmd-q", Quit, None),
    ]);
    cx.on_action(|_: &Quit, cx| cx.quit());
    // GPUI holds the active window while it dispatches the key, so the window work runs after it.
    cx.on_action(|_: &CloseWindow, cx| {
        if let Some(handle) = cx.active_window() {
            cx.defer(move |cx| {
                if let Err(error) = handle.update(cx, |_, window, _| window.remove_window()) {
                    eprintln!("Cannot close the window: {error}");
                }
            });
        }
    });
    cx.on_action(|_: &Minimize, cx| {
        if let Some(handle) = cx.active_window() {
            cx.defer(move |cx| {
                if let Err(error) = handle.update(cx, |_, window, _| window.minimize_window()) {
                    eprintln!("Cannot minimize the window: {error}");
                }
            });
        }
    });
}

/// The app menu: "Check for Updates…" first, when the checks are on, then Quit.
fn app_menu(name: &str, words: &MenuWords, checks: UpdateChecks) -> Menu {
    let mut items = Vec::new();
    if checks == UpdateChecks::On {
        items.push(MenuItem::action(words.check_updates, CheckForUpdates));
        items.push(MenuItem::separator());
    }
    items.push(MenuItem::action((words.quit)(name), Quit));
    Menu::new(name.to_owned()).items(items)
}

/// The app menu and the Window menu, in the language of `words`. The client app calls it again
/// when the language changes.
pub fn set_menus(cx: &mut App, name: &str, words: &MenuWords) {
    cx.set_menus(vec![
        app_menu(name, words, update_checks()),
        Menu::new(words.window).items([
            MenuItem::action(words.minimize, Minimize),
            MenuItem::action(words.close_window, CloseWindow),
        ]),
    ]);
}

/// What a window adds around its content, in logical pixels: the title bar and the borders in
/// height, the borders in width. It only sizes the first window, so it needs to be an upper bound,
/// not exact: the real window is read and corrected once it exists (`clamp_to_work_area`).
const FRAME: (f32, f32) = (16., 48.);

/// The size the window opens with: `wanted`, made smaller until it and its frame fit in `work`, the
/// work area of the screen (no taskbar, no dock). It never goes below `min` while the screen has
/// room for `min`.
pub fn fit_to_work_area(
    wanted: (f32, f32),
    work: (f32, f32),
    min: Option<(f32, f32)>,
) -> (f32, f32) {
    let room = ((work.0 - FRAME.0).max(1.), (work.1 - FRAME.1).max(1.));
    let min = min.unwrap_or((0., 0.));
    (
        wanted.0.min(room.0).max(min.0.min(room.0)),
        wanted.1.min(room.1).max(min.1.min(room.1)),
    )
}

/// The content minimum, kept as long as the work area leaves room for it. Windows adds the frame
/// to the minimum, so a minimum as large as the work area would keep the window off the screen:
/// each side is at most half of the work area.
#[cfg(any(windows, test))]
pub fn min_for_work_area(min: (f32, f32), work: (f32, f32)) -> (f32, f32) {
    (min.0.min(work.0 / 2.), min.1.min(work.1 / 2.))
}

/// A rectangle in screen pixels, the edges as in the Win32 `RECT`.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

/// `outer`, the whole window with its frame, moved and made smaller until it lies inside `work`,
/// the work area of its monitor. A window that already lies inside is returned as it is.
#[cfg(any(windows, test))]
pub fn clamp_to_work_area(outer: Rect, work: Rect) -> Rect {
    let width = (outer.right - outer.left).min(work.right - work.left);
    let height = (outer.bottom - outer.top).min(work.bottom - work.top);
    let left = outer.left.clamp(work.left, work.right - width);
    let top = outer.top.clamp(work.top, work.bottom - height);
    Rect {
        left,
        top,
        right: left + width,
        bottom: top + height,
    }
}

/// Moves and shrinks `window` into the work area of its monitor when its outer rectangle, frame
/// included, is not inside it. The real rectangle is read, so no guess of the frame is needed. A
/// window without a Win32 handle, or a call that fails, leaves the window where it is.
#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 monitor FFI")]
fn fit_window_to_work_area(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowRect, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos,
    };
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let hwnd = handle.hwnd.get() as _;
    let empty = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let mut outer = empty;
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        rcMonitor: empty,
        rcWork: empty,
        dwFlags: 0,
    };
    // SAFETY: `hwnd` is the live window handle of `window`; `outer` and `info` outlive the calls
    // and `info.cbSize` is set.
    let read = unsafe {
        GetWindowRect(hwnd, &mut outer) != 0
            && GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut info) != 0
    };
    if !read {
        return;
    }
    let rect = |r: RECT| Rect {
        left: r.left,
        top: r.top,
        right: r.right,
        bottom: r.bottom,
    };
    let (before, after) = (
        rect(outer),
        clamp_to_work_area(rect(outer), rect(info.rcWork)),
    );
    if before == after {
        return;
    }
    // SAFETY: as above; the call moves the window and does not keep the pointer.
    unsafe {
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            after.left,
            after.top,
            after.right - after.left,
            after.bottom - after.top,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

/// How long the quit waits for a save that is still pending.
const SAVE_WAIT_AT_QUIT: std::time::Duration = std::time::Duration::from_secs(2);

/// What the app starts with: the language and the theme that it saved, or the defaults.
#[derive(Debug)]
pub struct Start {
    pub lang: Lang,
    pub theme: ThemeChoice,
}

/// The height of the strip above the content on macOS, where the traffic lights sit. The app views
/// pad their top by it, so their page colour runs under the traffic lights. Other systems pad nothing.
pub const TOP_INSET: f32 = if cfg!(target_os = "macos") { 28. } else { 0. };

/// The title bar options of an app window. On macOS the title bar is transparent and its title is
/// hidden, so the app name shows once, in the menu bar. The title stays set for Mission Control,
/// the Window menu and accessibility. Windows keeps its title bar.
fn titlebar_options(name: &'static str) -> TitlebarOptions {
    let mac = cfg!(target_os = "macos");
    TitlebarOptions {
        title: Some(name.into()),
        appears_transparent: mac,
        traffic_light_position: mac.then(|| point(px(9.), px(6.))),
    }
}

/// The root view of an app window. On macOS a transparent strip sits over the top of the view, and
/// the view pads its top by `TOP_INSET`, so its page colour shows under the traffic lights. The
/// strip drags the window, and a double click zooms it, as the native title bar does.
#[cfg(target_os = "macos")]
struct TopStrip<V: Render> {
    view: Entity<V>,
}

#[cfg(target_os = "macos")]
impl<V: Render + 'static> Render for TopStrip<V> {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div().size_full().relative().child(self.view.clone()).child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .w_full()
                .h(px(TOP_INSET))
                .on_mouse_down(MouseButton::Left, |event, window, _cx| {
                    if event.click_count == 2 {
                        window.titlebar_double_click();
                    } else {
                        window.start_window_move();
                    }
                }),
        )
    }
}

/// The root of an app window that shows `view`.
fn window_root<V: Render + 'static>(
    view: Entity<V>,
    window: &mut Window,
    cx: &mut App,
) -> Entity<Root> {
    #[cfg(target_os = "macos")]
    {
        let frame = cx.new(|_| TopStrip { view });
        cx.new(|cx| Root::new(frame, window, cx))
    }
    #[cfg(not(target_os = "macos"))]
    cx.new(|cx| Root::new(view, window, cx))
}

/// `open_urls` gets the URLs that the system asks the app to open: on macOS a link of a registered
/// scheme, at the start and while the app runs. Windows passes such a link as an argument of a new
/// process instead, and never calls it.
pub fn launch<V: Render + 'static>(
    name: &'static str,
    width: f32,
    height: f32,
    min_size: Option<(f32, f32)>,
    start: Start,
    open_urls: impl FnMut(Vec<String>) + 'static,
    create: impl FnOnce(&mut Window, &mut App) -> Entity<V> + 'static,
) {
    let app = gpui_platform::application()
        .with_assets(AppAssets)
        .with_quit_mode(QUIT_MODE);
    app.on_open_urls(open_urls);
    app.run(move |cx| {
        init_with(cx, start.theme);
        window_keys(cx);
        set_menus(cx, name, &start.lang.words().menu);
        // A choice that still waits for the settings lock is saved before the app ends. The wait
        // blocks here, because GPUI gives an async quit hook only a moment.
        cx.on_app_quit(|_| {
            crate::file_lock::wait_for_saves(SAVE_WAIT_AT_QUIT);
            std::future::ready(())
        })
        .detach();
        // On Windows the first size fits the work area and the minimum keeps room for the frame;
        // macOS keeps the size it has always had.
        #[cfg(windows)]
        let (width, height, min_size) = match cx.primary_display() {
            Some(display) => {
                let area = display.visible_bounds().size;
                let work = (f32::from(area.width), f32::from(area.height));
                let (width, height) = fit_to_work_area((width, height), work, min_size);
                (
                    width,
                    height,
                    min_size.map(|min| min_for_work_area(min, work)),
                )
            }
            None => (width, height, min_size),
        };
        let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
        // GPUI opens the window in a task; a failure to open it still stops the app.
        let opened = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(titlebar_options(name)),
                // The strip above owns the drag and the double click, so AppKit does not handle them too.
                app_owns_titlebar_drag: cfg!(target_os = "macos"),
                window_min_size: min_size.map(|(width, height)| size(px(width), px(height))),
                ..Default::default()
            },
            |window, cx| {
                // Before the first frame, so the window never paints at its unfitted rectangle.
                #[cfg(windows)]
                fit_window_to_work_area(window);
                watch_appearance(window, cx);
                let view = create(window, cx);
                window_root(view, window, cx)
            },
        );
        cx.spawn(async move |_cx| {
            #[allow(
                clippy::expect_used,
                reason = "an app that cannot open its window has nothing to show, so it stops"
            )]
            opened.await.expect("app window");
        })
        .detach();
        cx.activate(true);
    });
}

/// The pixels of a snapshot: RGBA, row by row.
#[cfg(all(feature = "snapshot", target_os = "macos"))]
#[derive(Debug)]
pub struct Shot {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[cfg(all(feature = "snapshot", target_os = "macos"))]
impl Shot {
    /// The RGBA of the pixel at `x`, `y`.
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let at = ((y * self.width + x) * 4) as usize;
        [
            self.rgba[at],
            self.rgba[at + 1],
            self.rgba[at + 2],
            self.rgba[at + 3],
        ]
    }
}

/// Draws the view of `create` in a headless window and saves the picture as `name`.png.
#[cfg(all(feature = "snapshot", target_os = "macos"))]
pub fn snapshot<V: Render + 'static>(
    output: &std::path::Path,
    name: &str,
    width: f32,
    height: f32,
    theme: ThemeChoice,
    create: impl FnOnce(&mut Window, &mut App) -> Entity<V>,
) {
    shoot(
        Some((output, name)),
        width,
        height,
        theme,
        create,
        |_, _| {},
    );
}

/// `snapshot`, with `act` run once the first frames are drawn, such as a click that opens a list.
/// The view draws again after it, and the picture shows that frame.
#[cfg(all(feature = "snapshot", target_os = "macos"))]
pub fn snapshot_after<V: Render + 'static>(
    output: &std::path::Path,
    name: &str,
    width: f32,
    height: f32,
    theme: ThemeChoice,
    create: impl FnOnce(&mut Window, &mut App) -> Entity<V>,
    act: impl FnOnce(&mut Window, &mut App),
) {
    shoot(Some((output, name)), width, height, theme, create, act);
}

/// Draws the view of `create` in a headless window and returns its pixels.
#[cfg(all(feature = "snapshot", target_os = "macos"))]
pub fn snapshot_pixels<V: Render + 'static>(
    width: f32,
    height: f32,
    theme: ThemeChoice,
    create: impl FnOnce(&mut Window, &mut App) -> Entity<V>,
) -> Shot {
    shoot(None, width, height, theme, create, |_, _| {})
}

#[cfg(all(feature = "snapshot", target_os = "macos"))]
#[allow(
    clippy::expect_used,
    reason = "snapshot support for tests: a step that fails ends the test"
)]
fn shoot<V: Render + 'static>(
    save: Option<(&std::path::Path, &str)>,
    width: f32,
    height: f32,
    theme: ThemeChoice,
    create: impl FnOnce(&mut Window, &mut App) -> Entity<V>,
    act: impl FnOnce(&mut Window, &mut App),
) -> Shot {
    use std::sync::Arc;
    let mut cx = HeadlessAppContext::with_platform(
        Arc::new(gpui_apple::AppleTextSystem::new()),
        Arc::new(AppAssets),
        gpui_platform::current_headless_renderer,
    );
    cx.update(|cx| init_with(cx, theme));
    let handle = cx
        .open_window(size(px(width), px(height)), |window, cx| {
            let view = create(window, cx);
            window_root(view, window, cx)
        })
        .expect("snapshot window");
    for _ in 0..3 {
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.refresh();
            window.draw(cx).clear(cx);
            // What a frame asked for in the next one, such as a focus that moves.
            window.simulate_next_frame(cx);
        })
        .expect("draw");
    }
    cx.update_window(handle.into(), |_, window, cx| act(window, cx))
        .expect("act");
    // A list that opened starts its motion when it is first drawn, so it draws once before the
    // clock moves. Otherwise the clock runs out before the motion starts, and the picture shows
    // the first frame of it: a list that is still see-through.
    // The list shows from the frame after the click, so a few frames pass before the clock moves.
    for _ in 0..3 {
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.refresh();
            window.draw(cx).clear(cx);
            window.simulate_next_frame(cx);
        })
        .expect("draw after the act");
    }
    // A list that opened, or a panel that unfolded, finishes its motion before the picture.
    cx.advance_clock(Duration::from_millis(600));
    // The motion of a list reads the wall clock, not the test clock, so the time has to pass for
    // real. Without it the picture shows a list that is still see-through, with the text of the
    // page behind it.
    std::thread::sleep(Duration::from_millis(600));
    for _ in 0..3 {
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.refresh();
            window.draw(cx).clear(cx);
            // What a frame asked for in the next one, such as a focus that moves.
            window.simulate_next_frame(cx);
        })
        .expect("draw");
    }
    let image = cx.capture_screenshot(handle.into()).expect("screenshot");
    if let Some((output, name)) = save {
        image
            .save(output.join(format!("{name}.png")))
            .expect("save screenshot");
    }
    cx.update_window(handle.into(), |_, window, _| window.remove_window())
        .expect("close snapshot window");
    Shot {
        width: image.width(),
        height: image.height(),
        rgba: image.into_raw(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Activity, CheckOutcome, CheckPrompt, Rect, RingArc, SIDEBAR_MIN, SIDEBAR_WIDTH,
        UpdateChecks, app_menu, check_outcome_as, check_prompt, clamp_to_work_area, exit_line,
        fit_to_work_area, may_check_now, min_for_work_area, os_appearance, record_frame_failure,
        ring_arcs, sidebar_max_for, take_frame_failure, weighted_arcs,
    };
    use crate::theme::Appearance;
    use crate::update::{CheckError, UpdateState};
    use crate::words::{CS, EN};
    use crate::{CommandLog, End};
    use gpui::{MenuItem, PromptLevel, px};

    #[test]
    fn a_window_that_would_stick_out_of_the_screen_is_made_smaller() {
        // A 4K screen at 300 %: the work area is 1280 x 672 logical pixels.
        assert_eq!(
            fit_to_work_area((520., 680.), (1280., 672.), Some((360., 420.))),
            (520., 624.)
        );
        // The admin app on a 1280 x 720 screen with a taskbar.
        assert_eq!(
            fit_to_work_area((1360., 860.), (1280., 672.), None),
            (1264., 624.)
        );
    }

    #[test]
    fn a_window_that_fits_keeps_its_size() {
        assert_eq!(
            fit_to_work_area((520., 680.), (1920., 1040.), Some((360., 420.))),
            (520., 680.)
        );
    }

    #[test]
    fn a_screen_smaller_than_the_minimum_wins_over_the_minimum() {
        assert_eq!(
            fit_to_work_area((520., 680.), (800., 400.), Some((360., 420.))),
            (520., 352.)
        );
        assert_eq!(
            fit_to_work_area((520., 680.), (0., 0.), Some((360., 420.))),
            (1., 1.)
        );
    }

    #[test]
    fn the_minimum_never_exceeds_half_of_the_work_area() {
        // 1080p at 300 %: 640 x 312 logical, the client minimum is 360 x 420.
        assert_eq!(min_for_work_area((360., 420.), (640., 312.)), (320., 156.));
        assert_eq!(
            min_for_work_area((360., 420.), (1920., 1040.)),
            (360., 420.)
        );
    }

    const WORK: Rect = Rect {
        left: 0,
        top: 0,
        right: 3840,
        bottom: 2160,
    };

    #[test]
    fn a_window_inside_the_work_area_is_unchanged() {
        let outer = Rect {
            left: 100,
            top: 100,
            right: 1000,
            bottom: 900,
        };
        assert_eq!(clamp_to_work_area(outer, WORK), outer);
    }

    #[test]
    fn a_top_taskbar_moves_the_window_below_it() {
        // The taskbar is 144 px high, the window starts 44 px too high.
        let work = Rect { top: 144, ..WORK };
        let outer = Rect {
            left: 100,
            top: 100,
            right: 1000,
            bottom: 900,
        };
        let fitted = clamp_to_work_area(outer, work);
        assert_eq!(
            fitted,
            Rect {
                left: 100,
                top: 144,
                right: 1000,
                bottom: 944
            }
        );
    }

    #[test]
    fn a_bottom_taskbar_moves_the_window_above_it() {
        let work = Rect {
            bottom: 2016,
            ..WORK
        };
        let outer = Rect {
            left: 100,
            top: 1500,
            right: 1000,
            bottom: 2100,
        };
        let fitted = clamp_to_work_area(outer, work);
        assert_eq!(
            fitted,
            Rect {
                left: 100,
                top: 1416,
                right: 1000,
                bottom: 2016
            }
        );
    }

    #[test]
    fn a_window_taller_than_the_work_area_is_shrunk_to_it() {
        let work = Rect { top: 144, ..WORK };
        let outer = Rect {
            left: 100,
            top: 50,
            right: 1000,
            bottom: 2400,
        };
        assert_eq!(
            clamp_to_work_area(outer, work),
            Rect {
                left: 100,
                top: 144,
                right: 1000,
                bottom: 2160
            }
        );
    }

    fn action_names(items: &[MenuItem]) -> Vec<String> {
        items
            .iter()
            .map(|item| match item {
                MenuItem::Action { name, action, .. } => format!("{name} / {}", action.name()),
                MenuItem::Separator => "-".to_owned(),
                _ => "other".to_owned(),
            })
            .collect()
    }

    #[test]
    fn the_app_menu_starts_with_the_update_check_when_checks_are_on() {
        let menu = app_menu("open-pact", &EN.menu, UpdateChecks::On);
        assert_eq!(
            action_names(&menu.items),
            [
                "Check for Updates… / open_pact::CheckForUpdates",
                "-",
                "Quit open-pact / open_pact::Quit"
            ]
        );
        let menu = app_menu("open-pact", &CS.menu, UpdateChecks::On);
        assert_eq!(
            action_names(&menu.items)[0],
            "Vyhledat aktualizace… / open_pact::CheckForUpdates"
        );
    }

    #[test]
    fn the_app_menu_has_only_quit_when_checks_are_off() {
        let menu = app_menu("open-pact", &EN.menu, UpdateChecks::Off);
        assert_eq!(
            action_names(&menu.items),
            ["Quit open-pact / open_pact::Quit"]
        );
    }

    #[test]
    fn the_menu_check_waits_while_a_check_or_an_update_runs() {
        use Activity::{Idle, Running};
        assert!(may_check_now(Idle, Idle));
        assert!(!may_check_now(Running, Idle));
        assert!(!may_check_now(Idle, Running));
        assert!(!may_check_now(Running, Running));
    }

    #[test]
    fn the_dialog_for_an_installed_release_asks_for_a_reopen() {
        let installed = CheckOutcome::Installed("0.9.0".into());
        let en = check_prompt(&EN, &installed, "0.8.0");
        assert_eq!(
            en.title,
            "open-pact 0.9.0 is installed. Reopen the app to use it."
        );
        assert_eq!(labels(&en), ["OK"]);
        let cs = check_prompt(&CS, &installed, "0.8.0");
        assert_eq!(
            cs.title,
            "open-pact 0.9.0 je nainstalován. Otevřete aplikaci znovu."
        );
    }

    #[test]
    fn a_check_after_an_install_or_during_one_offers_no_update() {
        let found = || Ok(Some("0.9.0".to_owned()));
        let done = UpdateState::Done("0.9.0".into());
        assert_eq!(
            check_outcome_as(&done, found(), false),
            Some(CheckOutcome::Installed("0.9.0".into()))
        );
        let running = UpdateState::Running("0.9.0".into());
        assert_eq!(check_outcome_as(&running, found(), false), None);
        assert_eq!(
            check_outcome_as(&UpdateState::None, found(), false),
            Some(CheckOutcome::Newer("0.9.0".into()))
        );
        // Done stays the answer for an older, the same, a missing or any other version.
        let other = UpdateState::Done("0.8.5".into());
        assert_eq!(
            check_outcome_as(&other, found(), false),
            Some(CheckOutcome::Installed("0.8.5".into()))
        );
        assert_eq!(
            check_outcome_as(&done, Ok(Some("0.8.0".to_owned())), false),
            Some(CheckOutcome::Installed("0.9.0".into()))
        );
        assert_eq!(
            check_outcome_as(&done, Ok(None), false),
            Some(CheckOutcome::Installed("0.9.0".into()))
        );
    }

    #[test]
    fn a_restart_of_windows_and_an_elevated_app_each_get_their_own_dialog() {
        let restart = UpdateState::RestartWindows("0.9.0".into());
        assert_eq!(
            check_outcome_as(&restart, Ok(Some("0.9.1".to_owned())), false),
            Some(CheckOutcome::RestartWindows("0.9.0".into()))
        );
        let en = check_prompt(&EN, &CheckOutcome::RestartWindows("0.9.0".into()), "0.8.0");
        assert!(en.title.contains("Restart Windows"), "{}", en.title);
        assert_eq!(labels(&en), ["OK"]);
        assert_eq!(
            check_outcome_as(&UpdateState::None, Ok(Some("0.9.0".to_owned())), true),
            Some(CheckOutcome::Elevated("0.9.0".into()))
        );
        assert_eq!(
            check_outcome_as(&UpdateState::None, Ok(Some("0.9.0".to_owned())), false),
            Some(CheckOutcome::Newer("0.9.0".into()))
        );
        let elevated = check_prompt(&EN, &CheckOutcome::Elevated("0.9.0".into()), "0.8.0");
        assert_eq!(elevated.title, "open-pact 0.9.0 is available.");
        assert_eq!(elevated.detail, (EN.update.elevated)("0.9.0"));
        assert_eq!(
            labels(&elevated),
            ["OK"],
            "no Update button for an elevated app"
        );
    }

    #[test]
    fn the_failed_dialog_takes_title_and_detail_from_one_language() {
        let failed = CheckOutcome::Failed(CheckError::NoUsableVersion);
        let en = check_prompt(&EN, &failed, "0.8.0");
        assert_eq!(en.title, "Cannot check for updates.");
        assert_eq!(en.detail, "No update was found. Try again later.");
        let cs = check_prompt(&CS, &failed, "0.8.0");
        assert_eq!(cs.title, "Nelze vyhledat aktualizace.");
        assert_eq!(cs.detail, "Aktualizace nebyla nalezena. Zkuste to později.");
    }

    fn labels(prompt: &CheckPrompt) -> Vec<String> {
        prompt
            .buttons
            .iter()
            .map(|b| b.label().to_string())
            .collect()
    }

    #[test]
    fn the_check_dialog_words_each_outcome_in_the_shown_language() {
        let newer = CheckOutcome::Newer("0.9.0".into());
        let en = check_prompt(&EN, &newer, "0.8.0");
        assert_eq!(en.level, PromptLevel::Info);
        assert_eq!(en.title, "open-pact 0.9.0 is available.");
        assert_eq!(en.detail, "You have 0.8.0.");
        assert_eq!(labels(&en), ["Update", "Later"]);
        assert!(!en.buttons[0].is_cancel());
        assert!(en.buttons[1].is_cancel());
        let cs = check_prompt(&CS, &newer, "0.8.0");
        assert_eq!(cs.title, "open-pact 0.9.0 je k dispozici.");
        assert_eq!(cs.detail, "Máte verzi 0.8.0.");
        assert_eq!(labels(&cs), ["Aktualizovat", "Později"]);
        assert!(cs.buttons[1].is_cancel());

        let en = check_prompt(&EN, &CheckOutcome::Current, "0.8.0");
        assert_eq!(en.level, PromptLevel::Info);
        assert_eq!(en.title, "open-pact is up to date.");
        assert_eq!(en.detail, "You have version 0.8.0.");
        assert_eq!(labels(&en), ["OK"]);
        assert!(!en.buttons[0].is_cancel());
        let cs = check_prompt(&CS, &CheckOutcome::Current, "0.8.0");
        assert_eq!(cs.title, "open-pact je aktuální.");
        assert_eq!(cs.detail, "Máte verzi 0.8.0.");

        let failed = CheckOutcome::Failed(CheckError::Run("fictional error".into()));
        let en = check_prompt(&EN, &failed, "0.8.0");
        assert_eq!(en.level, PromptLevel::Warning);
        assert_eq!(en.title, "Cannot check for updates.");
        assert_eq!(en.detail, "fictional error");
        assert_eq!(labels(&en), ["OK"]);
        let cs = check_prompt(&CS, &failed, "0.8.0");
        assert_eq!(cs.title, "Nelze vyhledat aktualizace.");
        assert_eq!(cs.detail, "fictional error");
    }

    fn log(end: End, exit: Option<i32>) -> CommandLog {
        CommandLog {
            end,
            exit,
            ..CommandLog::default()
        }
    }

    #[test]
    fn the_exit_line_says_how_the_command_ended_in_the_shown_language() {
        assert_eq!(exit_line(&EN, &log(End::Ended, Some(0))), "Exit 0");
        assert_eq!(exit_line(&EN, &log(End::Ended, Some(2))), "Exit 2");
        assert_eq!(exit_line(&CS, &log(End::Ended, Some(0))), "Kód ukončení 0");
        // Only a command that the runner stopped is killed.
        assert_eq!(
            exit_line(&EN, &log(End::Killed, None)),
            "Exit: stopped by the app"
        );
        assert_eq!(
            exit_line(&CS, &log(End::Killed, None)),
            "Ukončení: zastaveno aplikací"
        );
        // A stopped command is killed, whatever exit code the process reported.
        assert_eq!(
            exit_line(&EN, &log(End::Killed, Some(0))),
            "Exit: stopped by the app"
        );
        assert_eq!(
            exit_line(&CS, &log(End::Killed, Some(0))),
            "Ukončení: zastaveno aplikací"
        );
        assert_eq!(
            exit_line(&EN, &log(End::Ended, None)),
            "Exit: ended by a signal"
        );
        assert_eq!(exit_line(&EN, &log(End::NotStarted, None)), "Not started");
        assert_eq!(exit_line(&CS, &log(End::NotStarted, None)), "Nespuštěno");
        // A command that still runs has no last line.
        assert_eq!(exit_line(&EN, &log(End::Running, None)), "");
    }

    #[test]
    fn a_ring_of_one_segment_is_whole_and_more_segments_leave_gaps() {
        let whole = ring_arcs(1);
        assert_eq!(whole.len(), 2);
        assert_eq!(whole[0].1, whole[1].0);
        let six = ring_arcs(6);
        assert_eq!(six.len(), 6);
        assert!(six.windows(2).all(|pair| pair[1].0 - pair[0].1 > 0.));
        assert!(ring_arcs(0).is_empty());
    }

    #[test]
    fn a_weighted_ring_gives_each_part_its_share_and_skips_empty_parts() {
        assert!(weighted_arcs(&[]).is_empty());
        assert!(weighted_arcs(&[(0, 1), (0, 2)]).is_empty());
        // One part is a whole ring, as two halves of one colour.
        let whole = weighted_arcs(&[(0, 1), (5, 2)]);
        assert_eq!(whole.len(), 2);
        assert!(whole.iter().all(|(_, color)| *color == 2));
        // Parts of 3 and 1 take three quarters and one quarter, with a gap between them.
        let parts = weighted_arcs(&[(3, 1), (1, 2)]);
        assert_eq!(parts.len(), 2);
        let length = |((start, end), _): RingArc| end - start;
        assert!(length(parts[0]) > 3. * length(parts[1]));
        assert!(parts[1].0.0 - parts[0].0.1 > 0.);
        // A part that is tiny still draws: its gap never eats it.
        let tiny = weighted_arcs(&[(500, 1), (1, 2)]);
        assert!(length(tiny[1]) > 0.);
    }

    #[test]
    fn only_a_dark_appearance_of_the_os_makes_system_dark() {
        use gpui::WindowAppearance::*;
        assert_eq!(os_appearance(Dark), Appearance::Dark);
        assert_eq!(os_appearance(VibrantDark), Appearance::Dark);
        assert_eq!(os_appearance(Light), Appearance::Light);
        assert_eq!(os_appearance(VibrantLight), Appearance::Light);
    }

    #[test]
    fn the_menu_may_take_at_most_two_fifths_of_the_window() {
        assert_eq!(sidebar_max_for(px(1500.)), px(600.));
        assert_eq!(sidebar_max_for(px(1000.)), px(400.));
    }

    #[test]
    fn the_menu_keeps_its_minimum_in_a_narrow_window() {
        assert_eq!(sidebar_max_for(px(300.)), SIDEBAR_MIN);
        assert!(SIDEBAR_WIDTH >= SIDEBAR_MIN);
    }

    #[test]
    fn a_failed_title_bar_call_reaches_the_it_details_once() {
        assert_eq!(take_frame_failure(), None);
        record_frame_failure(-2147024809);
        record_frame_failure(-1);
        let text = take_frame_failure().expect("the first failure is kept");
        assert!(text.contains("HRESULT 0x80070057"), "{text}");
        assert_eq!(take_frame_failure(), None, "the app takes it once");
        record_frame_failure(-1);
        assert_eq!(take_frame_failure(), None, "later failures add nothing");
    }
}

#[cfg(test)]
mod copy_text_tests {
    use super::{Block, Details};
    use crate::words::{CS, EN};
    use crate::{CommandLog, End, Runner};

    fn runner_with(logs: Vec<CommandLog>) -> Runner {
        let runner = Runner::default();
        *runner.log.lock().unwrap_or_else(|e| e.into_inner()) = logs;
        runner
    }

    fn finished() -> CommandLog {
        CommandLog {
            program: "tool".to_owned(),
            args: vec!["--x".to_owned()],
            stdout: "a\nb\n".to_owned(),
            stderr: "boom".to_owned(),
            exit: Some(2),
            end: End::Ended,
            ..Default::default()
        }
    }

    #[test]
    fn terminal_text_has_the_command_its_output_and_its_exit_code() {
        let runner = runner_with(vec![finished()]);
        assert_eq!(
            Details::terminal(&EN, &runner).text(),
            "$ tool --x\na\nb\n\nboom\nExit 2"
        );
        assert_eq!(
            Details::terminal(&CS, &runner).text(),
            "$ tool --x\na\nb\n\nboom\nKód ukončení 2"
        );
    }

    #[test]
    fn a_nul_counts_as_held_only_when_the_clipboard_keeps_it() {
        assert!(super::holds("a\0b", Some("a\0b".to_owned())));
        assert!(!super::holds("a\0b", Some("a b".to_owned())));
        assert!(!super::holds("a\0b", None));
    }

    #[test]
    fn a_text_over_the_x11_request_limit_is_not_claimed_on_linux() {
        let long = "x".repeat(super::X11_MAX_TEXT_BYTES + 1);
        assert_eq!(super::fits_clipboard(&long), !cfg!(target_os = "linux"));
        assert!(super::fits_clipboard("short"));
    }

    #[test]
    fn terminal_text_of_a_running_command_has_no_exit_line() {
        let running = CommandLog {
            program: "tool".to_owned(),
            end: End::Running,
            ..Default::default()
        };
        let details = Details::terminal(&EN, &runner_with(vec![running]));
        assert_eq!(details.0, vec![Block::Command("tool".to_owned())]);
        assert_eq!(details.text(), "$ tool");
    }

    #[test]
    fn an_empty_terminal_shows_its_note_and_has_nothing_to_copy() {
        let details = Details::terminal(&EN, &runner_with(vec![]));
        assert_eq!(
            details.0,
            vec![Block::Note(EN.chrome.no_operations.to_owned())]
        );
        assert_eq!(details.text(), EN.chrome.no_operations);
        assert!(!details.has_content());
    }

    #[test]
    fn the_output_of_a_command_is_drawn_and_copied_as_the_command_wrote_it() {
        let log = CommandLog {
            program: "tool".to_owned(),
            stdout: "a\n\n".to_owned(),
            exit: Some(0),
            end: End::Ended,
            ..Default::default()
        };
        let details = Details::terminal(&EN, &runner_with(vec![log]));
        assert_eq!(
            details.0,
            vec![
                Block::Command("tool".to_owned()),
                Block::Stdout("a\n\n".to_owned()),
                Block::Exit("Exit 0".to_owned()),
            ]
        );
        assert_eq!(details.text(), "$ tool\na\n\n\nExit 0");
    }

    #[cfg(feature = "client")]
    #[test]
    fn operations_text_has_each_operation_with_its_result_and_the_terminal_below() {
        let log = crate::engine::OperationLog::default();
        let empty = Details::operations(&EN, &log, &runner_with(vec![]));
        assert_eq!(empty.text(), EN.chrome.no_operations);
        assert!(!empty.has_content());
        log.record("Check the copy", Ok::<String, String>("done".to_owned()));
        let at = log.entries()[0].at.clone();
        assert_eq!(
            Details::operations(&EN, &log, &runner_with(vec![])).text(),
            format!("{at} Check the copy\ndone")
        );
        assert_eq!(
            Details::operations(&EN, &log, &runner_with(vec![finished()])).text(),
            format!("{at} Check the copy\ndone\n\n$ tool --x\na\nb\n\nboom\nExit 2")
        );
    }

    #[cfg(feature = "client")]
    #[test]
    fn operations_text_shows_its_note_above_the_commands_when_no_operation_ran() {
        let log = crate::engine::OperationLog::default();
        let details = Details::operations(&EN, &log, &runner_with(vec![finished()]));
        assert_eq!(
            details.0,
            vec![
                Block::Note(EN.chrome.no_operations.to_owned()),
                Block::Gap,
                Block::Command("tool --x".to_owned()),
                Block::Stdout("a\nb\n".to_owned()),
                Block::Stderr("boom".to_owned()),
                Block::Exit("Exit 2".to_owned()),
            ]
        );
        assert_eq!(
            details.text(),
            format!(
                "{}\n\n$ tool --x\na\nb\n\nboom\nExit 2",
                EN.chrome.no_operations
            )
        );
        assert!(details.has_content());
        let czech = Details::operations(&CS, &log, &runner_with(vec![finished()]));
        assert!(
            czech.text().starts_with(CS.chrome.no_operations),
            "{}",
            czech.text()
        );
    }

    #[cfg(feature = "client")]
    #[test]
    fn the_details_start_with_the_schedule_of_the_rules_and_whether_it_is_on() {
        let log = crate::engine::OperationLog::default();
        let runner = runner_with(vec![]);
        let policy = "every 55 min while you are on the company VPN";
        let on =
            Details::operations(&EN, &log, &runner).with_schedule(&EN, Some((policy, Some(true))));
        assert!(on.has_content(), "the schedule line is content, not a note");
        assert_eq!(
            on.text(),
            format!(
                "Automatic checks: on. Schedule of the company rules: {policy}.\n\n{}",
                EN.chrome.no_operations
            )
        );
        let off =
            Details::operations(&CS, &log, &runner).with_schedule(&CS, Some((policy, Some(false))));
        assert!(
            off.text().starts_with("Automatické kontroly: vypnuté."),
            "{}",
            off.text()
        );
        let unknown =
            Details::operations(&EN, &log, &runner).with_schedule(&EN, Some((policy, None)));
        assert!(
            unknown.text().starts_with("Automatic checks: unknown."),
            "{}",
            unknown.text()
        );
        let none = Details::operations(&EN, &log, &runner).with_schedule(&EN, None);
        assert_eq!(none.text(), EN.chrome.no_operations);
    }

    #[cfg(feature = "client")]
    #[test]
    fn operations_text_words_a_running_and_a_failed_operation_in_the_shown_language() {
        let log = crate::engine::OperationLog::default();
        log.begin("Check the copy");
        log.record(
            "Check the copy again",
            Err::<String, String>("timed out".to_owned()),
        );
        let runner = runner_with(vec![]);
        let english = Details::operations(&EN, &log, &runner).text();
        assert!(english.contains("\nrunning…"), "{english}");
        assert!(english.contains("failed: timed out"), "{english}");
        let czech = Details::operations(&CS, &log, &runner).text();
        assert!(czech.contains("\nprobíhá…"), "{czech}");
        assert!(czech.contains("selhalo:"), "{czech}");
    }
}

#[cfg(test)]
mod outline_tests {
    use crate::theme::{DARK, contrast};
    use gpui::{Hsla, rgb, transparent_white};
    use gpui_component::Colorize as _;

    /// The library paints a danger button of the outline style with its danger colour at 10 % on
    /// the card, and draws the border as the danger colour mixed 40 % with transparent white over
    /// that fill (gpui-component button.rs: outline background and Danger outline border). The
    /// border reads against the card, so it must reach 3:1 there in the dark theme.
    #[test]
    fn the_dark_danger_outline_reaches_three_to_one_on_the_card() {
        let card = Hsla::from(rgb(DARK.surface));
        let danger = Hsla::from(rgb(DARK.bad_ink));
        let fill = card.blend(danger.opacity(0.1));
        let border = danger.mix_oklab(transparent_white(), 0.4);
        let shown = fill.blend(border).to_rgb();
        let channel = |part: f32| (part * 255. + 0.5) as u32;
        let value = (channel(shown.r) << 16) | (channel(shown.g) << 8) | channel(shown.b);
        let ratio = contrast(value, DARK.surface);
        assert!(ratio >= 3., "dark danger outline on the card: {ratio:.2}");
    }
}

#[cfg(all(test, feature = "snapshot"))]
mod banner_tests {
    use super::{RestartClick, update_banner};
    use crate::update::UpdateState;
    use crate::words::EN;
    use gpui::{App, ClickEvent, Context, IntoElement, Render, Window, div, prelude::*};
    use std::{cell::Cell, rc::Rc};

    /// Whether the window runs a step, which disables the button.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Step {
        Idle,
        Running,
    }

    /// Whether the window wires the restart of an installed update.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Restart {
        Wired,
        Unwired,
    }

    struct Banner {
        state: UpdateState,
        busy: bool,
        wired: bool,
        updated: Rc<Cell<u32>>,
        restarted: Rc<Cell<u32>>,
    }

    impl Render for Banner {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let (updated, restarted) = (self.updated.clone(), self.restarted.clone());
            let restart = self.wired.then(|| {
                Box::new(move |_: &ClickEvent, _: &mut Window, _: &mut App| {
                    restarted.set(restarted.get() + 1)
                }) as RestartClick
            });
            div().children(update_banner(
                &EN,
                &self.state,
                self.busy,
                move |_, _, _| updated.set(updated.get() + 1),
                restart,
                None,
            ))
        }
    }

    /// Clicks the banner button and returns how often each callback ran. `None` when the banner
    /// draws no button.
    fn click(
        cx: &mut gpui::TestAppContext,
        state: UpdateState,
        step: Step,
        restart: Restart,
    ) -> Option<(u32, u32)> {
        cx.update(crate::desktop::init);
        let (updated, restarted) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let (_, cx) = cx.add_window_view(|_, _| Banner {
            state,
            busy: step == Step::Running,
            wired: restart == Restart::Wired,
            updated: updated.clone(),
            restarted: restarted.clone(),
        });
        cx.update(|window, cx| window.draw(cx).clear(cx));
        let bounds = cx.debug_bounds("update-banner-button")?;
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        Some((updated.get(), restarted.get()))
    }

    /// An installed update restarts the app only where the window wires the restart. A step that
    /// runs disables the button, and a window without the restart draws no button for it.
    #[gpui::test]
    fn the_installed_banner_restarts_only_where_the_window_wires_it(cx: &mut gpui::TestAppContext) {
        let done = || UpdateState::Done("0.1.1".into());
        let offer = || UpdateState::Available("0.1.1".into());
        use {Restart::*, Step::*};
        assert_eq!(click(cx, done(), Idle, Wired), Some((0, 1)));
        assert_eq!(click(cx, done(), Running, Wired), Some((0, 0)));
        assert_eq!(click(cx, done(), Idle, Unwired), None);
        assert_eq!(click(cx, offer(), Idle, Wired), Some((1, 0)));
        assert_eq!(click(cx, offer(), Running, Wired), Some((0, 0)));
    }
}

#[cfg(test)]
mod control_icon_tests {
    use super::{AppAssets, GENERIC_CONTROL_ICON, control_icon};
    use gpui::AssetSource as _;

    /// Every built-in check has an icon of its own, and each icon loads from the assets that the
    /// apps ship, so no row of the Company rules screen draws an empty square.
    #[test]
    fn every_builtin_has_its_own_icon_that_the_apps_ship() {
        let mut seen = std::collections::BTreeSet::new();
        for (id, _) in open_pact_core::BUILTINS {
            let icon = control_icon(id).unwrap_or_else(|| panic!("{id} has no icon"));
            assert_ne!(icon.path(), GENERIC_CONTROL_ICON.path(), "{id}");
            assert!(seen.insert(icon.path()), "{id} shares its icon");
            assert!(
                AppAssets.load(&icon.path()).unwrap().is_some(),
                "{id}: {} is not in the assets",
                icon.path()
            );
        }
        assert!(
            AppAssets
                .load(&GENERIC_CONTROL_ICON.path())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_control_the_client_does_not_know_has_no_icon_of_its_own() {
        assert_eq!(control_icon("installed_apps"), None);
    }
}
