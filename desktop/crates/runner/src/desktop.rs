use crate::lang::Lang;
use crate::text::{Tone, short_hash};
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

pub const PAPER: u32 = 0xf5f3ee;
pub const INK: u32 = 0x16202b;
pub const INK_2: u32 = 0x3b4757;
pub const MUTED: u32 = 0x5b6573;
pub const RULE: u32 = 0xe2ddd2;
pub const RULE_2: u32 = 0xeeeae2;
pub const BLUE: u32 = 0x2f64c8;
pub const BLUE_INK: u32 = 0x1f4fa8;
pub const BLUE_WASH: u32 = 0xe9eef8;
pub const BAD: u32 = 0xb3261e;
pub const BAD_WASH: u32 = 0xfbe6e4;
pub const SIDE: u32 = 0xf7f5f0;
pub const SIDE_ON: u32 = 0xe8e3d8;
pub const FIELD_BORDER: u32 = 0xcfc8ba;
const TERM: u32 = 0x1b232d;
const TERM_INK: u32 = 0xd8dee6;
const TERM_DIM: u32 = 0x8a96a6;

/// Text colour, dot colour and background wash for a tone, as in the approved design.
pub fn tone_colors(tone: Tone) -> (u32, u32, u32) {
    match tone {
        Tone::Good => (0x1f5e3a, 0x2e7d4f, 0xe5f2ea),
        Tone::Warn => (0x7a4708, 0xc77a14, 0xfbeedc),
        Tone::Bad => (0x8c1d17, BAD, BAD_WASH),
        Tone::Info => (BLUE_INK, BLUE, BLUE_WASH),
        Tone::Idle => (INK_2, 0x6b7280, 0xeceae5),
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
        .text_color(rgb(MUTED))
        .child(text.into())
}

pub fn label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(13.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(INK_2))
        .child(text.into())
}

pub fn code(text: impl Into<SharedString>) -> Div {
    div()
        .min_w_0()
        .px(px(7.))
        .py(px(2.))
        .rounded(px(5.))
        .bg(rgb(BLUE_WASH))
        .text_color(rgb(BLUE_INK))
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
        .text_color(rgb(MUTED))
        .child(prefix.into())
        .child(code(command))
}

pub fn table() -> Div {
    div().flex().flex_col().border_t_1().border_color(rgb(RULE))
}

pub fn row(key: impl IntoElement, value: impl IntoElement) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .py(px(9.))
        .border_b_1()
        .border_color(rgb(RULE_2))
        .child(key)
        // The value may be narrower than its text, so that a long path wraps inside the window.
        .child(div().min_w_0().text_color(rgb(INK_2)).child(value))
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

/// A slim strip at the top of the window while an update is on offer, running, or failed.
pub fn update_banner(
    w: &Words,
    state: &UpdateState,
    update: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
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
            .when_some(state.button(w), |strip, label| {
                strip.child(
                    Button::new("update")
                        .label(label)
                        .small()
                        .primary()
                        .disabled(state.running())
                        .on_click(update),
                )
            }),
    )
}

/// False when `OPEN_PACT_NO_UPDATE_CHECK` turns the checks off, or the system has no installer.
fn update_checks_on() -> bool {
    let disabled = std::env::var("OPEN_PACT_NO_UPDATE_CHECK").ok();
    update::checks_enabled(disabled.as_deref()) && Platform::current() != Platform::Other
}

/// How a check that the user asked for ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Newer(String),
    /// The newer release is already installed and waits for a reopen.
    Installed(String),
    Current,
    Failed(CheckError),
}

/// The outcome of a check that the user asked for, given the update state before the check.
/// `None` while an update runs: the banner shows it and no dialog is needed.
pub fn check_outcome(
    before: &UpdateState,
    result: Result<Option<String>, CheckError>,
) -> Option<CheckOutcome> {
    if before.running() {
        return None;
    }
    Some(match result {
        // After an install the app asks for a reopen, whatever the check found.
        Ok(_) if before.installed().is_some() => {
            CheckOutcome::Installed(before.installed().unwrap_or_default().to_owned())
        }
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

/// Whether the menu action may start a check now. It waits while a check or its dialog is open,
/// and while an update runs.
pub fn may_check_now(busy: bool, updating: bool) -> bool {
    !busy && !updating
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
    if !update_checks_on() {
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
            if !may_check_now(busy.get(), state(view).running()) {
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
            let _ = this.update(cx, |view, cx| {
                let words = words(view);
                begin_update(state(view), version, cx, runner, words, state);
            });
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
    if !update_checks_on() {
        return;
    }
    cx.spawn(async move |this, cx| {
        loop {
            let runner = runner.with_timeout(Duration::from_secs(10));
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
    if !current.may_start() {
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
        let _ = this.update(cx, |view, cx| {
            *state(view) = match result {
                Ok(()) => UpdateState::Done(version),
                Err(error) => UpdateState::Failed(version, error),
            };
            cx.notify();
        });
    })
    .detach();
}

/// A parse or validation problem shown as plain red text, not as a heading.
pub fn error_block(text: impl Into<SharedString>) -> Div {
    div()
        .px_3()
        .py_2()
        .rounded(px(8.))
        .bg(rgb(BAD_WASH))
        .text_color(rgb(BAD))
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

pub fn seg_item(id: impl Into<ElementId>, text: &'static str, selected: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(14.))
        .py(px(6.))
        .text_size(px(13.))
        .font_weight(FontWeight::SEMIBOLD)
        .cursor_pointer()
        .when(selected, |item| item.bg(rgb(INK)).text_color(rgb(0xffffff)))
        .when(!selected, |item| {
            item.text_color(rgb(INK_2))
                .hover(|hover| hover.bg(rgb(SIDE)))
        })
        .child(text)
}

pub fn seg(items: Vec<Stateful<Div>>) -> Div {
    div()
        .flex()
        .self_start()
        .overflow_hidden()
        .rounded(px(8.))
        .border_1()
        .border_color(rgb(FIELD_BORDER))
        .children(items)
}

pub fn tab_item(id: impl Into<ElementId>, text: String, selected: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(14.))
        .py(px(8.))
        .mb(px(-1.))
        .font_weight(FontWeight::SEMIBOLD)
        .cursor_pointer()
        .border_b_2()
        .when(selected, |tab| {
            tab.text_color(rgb(INK)).border_color(rgb(INK))
        })
        .when(!selected, |tab| {
            tab.text_color(rgb(MUTED)).border_color(rgba(0))
        })
        .child(text)
}

pub fn tabs(items: Vec<Stateful<Div>>) -> Div {
    div()
        .flex()
        .gap_1()
        .border_b_1()
        .border_color(rgb(RULE))
        .children(items)
}

pub fn nav_item(id: impl Into<ElementId>, text: &'static str, selected: bool) -> Stateful<Div> {
    nav_item_with_icon(id, None, text, selected)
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
        .cursor_pointer()
        .when(selected, |item| item.bg(rgb(SIDE_ON)).text_color(rgb(INK)))
        .when(!selected, |item| {
            item.text_color(rgb(INK_2))
                .hover(|hover| hover.bg(rgb(0xefece4)))
        })
        .when_some(icon, |item, icon| {
            item.child(Icon::new(icon).flex_none().size_4())
        })
        .child(text)
}

pub fn terminal(w: &Words, runner: &crate::Runner) -> Div {
    let logs = runner.logs();
    let mut panel = div()
        .flex()
        .flex_col()
        .gap_1()
        .text_size(px(12.5))
        .font_family(mono())
        .text_color(rgb(TERM_INK));
    if logs.is_empty() {
        panel = panel.child(
            div()
                .text_color(rgb(TERM_DIM))
                .child(w.chrome.no_operations),
        );
    }
    for log in logs {
        if let Some(input) = &log.stdin {
            panel = panel.child(
                div()
                    .text_color(rgb(TERM_DIM))
                    .child(format!("stdin\n{input}")),
            );
        }
        panel = panel
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(div().text_color(rgb(0x8fb4f0)).child("$"))
                    .child(log.display()),
            )
            .child(div().text_color(rgb(TERM_DIM)).child(log.stdout.clone()))
            // The text that the runner itself made (a timeout, a missing command) is English, and
            // the words of the shown language say it.
            .child(
                div()
                    .text_color(rgb(0xe3b776))
                    .child(crate::words::library_text(w, &log.stderr)),
            )
            .child(div().text_color(rgb(TERM_DIM)).child(exit_line(w, &log)));
    }
    panel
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

/// What the client app asked its library to do: one line per operation with its time and result.
/// The commands that the app still runs as processes (the update check, the removal of another
/// copy) follow, because they leave evidence too.
#[cfg(feature = "client")]
pub fn operations(w: &Words, log: &crate::engine::OperationLog, runner: &crate::Runner) -> Div {
    let entries = log.entries();
    let mut panel = div()
        .flex()
        .flex_col()
        .gap_1()
        .text_size(px(12.5))
        .font_family(mono())
        .text_color(rgb(TERM_INK));
    if entries.is_empty() {
        panel = panel.child(
            div()
                .text_color(rgb(TERM_DIM))
                .child(w.chrome.no_operations),
        );
    }
    for entry in entries {
        // A result is worded when it is shown, so that a language switch changes it.
        let (color, text) = match &entry.result {
            None => (TERM_DIM, w.chrome.running.to_owned()),
            Some(Ok(said)) => (TERM_DIM, said.text(w).to_owned()),
            Some(Err(text)) => (
                0xe3b776,
                format!(
                    "{} {}",
                    w.chrome.failed,
                    crate::words::library_text(w, text)
                ),
            ),
        };
        panel = panel.child(
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(div().flex_none().text_color(rgb(TERM_DIM)).child(entry.at))
                        .child(div().min_w_0().text_color(rgb(0x8fb4f0)).child(
                            crate::words::translate(w.chrome.operations, &entry.operation),
                        )),
                )
                .child(div().pl_6().text_color(rgb(color)).child(text)),
        );
    }
    if runner.logs().is_empty() {
        panel
    } else {
        panel.child(div().h(px(8.))).child(terminal(w, runner))
    }
}

/// A quiet dark strip at the bottom of the window. Its header opens and closes the command log.
pub fn terminal_drawer(
    w: &Words,
    open: bool,
    runner: &crate::Runner,
    toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    terminal_drawer_with(w, open, || terminal(w, runner), toggle)
}

/// The same strip around any panel.
pub fn terminal_drawer_with(
    w: &Words,
    open: bool,
    panel: impl FnOnce() -> Div,
    toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    div()
        .flex()
        .flex_col()
        .flex_none()
        .bg(rgb(TERM))
        .border_t_1()
        .border_color(rgb(0x0e141b))
        .child(
            div()
                .id("terminal")
                .flex()
                .justify_between()
                .px_4()
                .py(px(7.))
                .cursor_pointer()
                .text_size(px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(TERM_DIM))
                .on_click(toggle)
                .child(w.chrome.terminal)
                .child(if open { w.chrome.hide } else { w.chrome.show }),
        )
        .when(open, |drawer| {
            drawer.child(
                div()
                    .id("terminal-log")
                    .max_h(px(220.))
                    .overflow_y_scroll()
                    .px_4()
                    .pb_3()
                    .child(panel()),
            )
        })
}

pub fn init(cx: &mut App) {
    gpui_component::init(cx);
    Theme::change(ThemeMode::Light, None, cx);
    Theme::update(cx, |theme| {
        theme.font_size = px(15.);
        theme.primary = rgb(BLUE).into();
        theme.primary_hover = rgb(0x1f4fa8).into();
        theme.primary_active = rgb(0x1f4fa8).into();
        theme.button_primary = rgb(BLUE).into();
        theme.primary_foreground = rgb(0xffffff).into();
        theme.radius = px(8.);
        theme.border = rgb(FIELD_BORDER).into();
        theme.highlight_theme = toml_highlight_theme();
    });
}

pub const KEY_INK: &str = "#7A3E9D";
pub const STRING_INK: &str = "#2E7D4F";
pub const COMMENT_INK: &str = "#8A8478";
pub const NUMBER_INK: &str = "#B4560E";

/// The code editor colours of the approved design (.k1, .s1, .c1, .n1 in design.html), applied
/// to the tree-sitter TOML highlights.
pub fn toml_highlight_theme() -> std::sync::Arc<gpui_component::highlighter::HighlightTheme> {
    use gpui_component::highlighter::HighlightTheme;
    let base = HighlightTheme::default_light();
    let mut json = serde_json::to_value(&*base).expect("highlight theme as JSON");
    let style = json["style"].as_object_mut().expect("theme style");
    style.insert("editor.background".into(), "#FBFAF7".into());
    style.insert("editor.foreground".into(), "#16202B".into());
    style.insert("editor.line_number".into(), "#A39C8E".into());
    style.insert("editor.active_line.background".into(), "#F2EFE8".into());
    style.insert("editor.active_line_number".into(), "#5B6573".into());
    let syntax = style
        .entry("syntax")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .expect("syntax colours");
    for (name, hex) in [
        ("type", KEY_INK),
        ("property", KEY_INK),
        ("string", STRING_INK),
        ("string.special", STRING_INK),
        ("comment", COMMENT_INK),
        ("number", NUMBER_INK),
        ("boolean", NUMBER_INK),
        ("operator", "#3B4757"),
        ("punctuation", "#3B4757"),
        ("punctuation.bracket", "#3B4757"),
        ("punctuation.delimiter", "#3B4757"),
    ] {
        syntax.insert(name.into(), serde_json::json!({ "color": hex }));
    }
    std::sync::Arc::new(serde_json::from_value(json).expect("highlight theme from JSON"))
}

/// Both apps hold no background work (the scheduled job is a separate OS task), so closing the
/// last window ends the app. On macOS GPUI would otherwise keep it running with no window, and
/// the Dock icon would not bring one back.
pub const QUIT_MODE: QuitMode = QuitMode::LastWindowClosed;

actions!(open_pact, [Quit, CloseWindow, Minimize, CheckForUpdates]);

/// The language switch at the top right of a screen: "CS" and "EN", with the current one filled.
/// `pick` runs with the language that the user picks.
pub fn language_switch(current: Lang, pick: impl Fn(Lang, &mut Window, &mut App) + 'static) -> Div {
    let pick = Rc::new(pick);
    let choice = |lang: Lang, label: &'static str| {
        let pick = pick.clone();
        let button = Button::new(label).label(label).small();
        let button = if lang == current {
            button.primary()
        } else {
            button.ghost()
        };
        button.on_click(move |_, window, cx| pick(lang, window, cx))
    };
    div()
        .flex()
        .justify_end()
        .items_center()
        .gap_1()
        .child(choice(Lang::Cs, "CS"))
        .child(choice(Lang::En, "EN"))
}

/// Cmd+W, Cmd+M and Cmd+Q, with the actions that they run.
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

/// The app menu: "Check for Updates…" first, when `with_check`, then Quit.
fn app_menu(name: &str, words: &MenuWords, with_check: bool) -> Menu {
    let mut items = Vec::new();
    if with_check {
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
        app_menu(name, words, update_checks_on()),
        Menu::new(words.window).items([
            MenuItem::action(words.minimize, Minimize),
            MenuItem::action(words.close_window, CloseWindow),
        ]),
    ]);
}

/// `open_urls` gets the URLs that the system asks the app to open: on macOS a link of a registered
/// scheme, at the start and while the app runs. Windows passes such a link as an argument of a new
/// process instead, and never calls it.
pub fn launch<V: Render + 'static>(
    name: &'static str,
    width: f32,
    height: f32,
    min_size: Option<(f32, f32)>,
    lang: Lang,
    open_urls: impl FnMut(Vec<String>) + 'static,
    create: impl FnOnce(&mut Window, &mut App) -> Entity<V> + 'static,
) {
    let app = gpui_platform::application()
        .with_assets(gpui_kit_assets::Assets)
        .with_quit_mode(QUIT_MODE);
    app.on_open_urls(open_urls);
    app.run(move |cx| {
        init(cx);
        window_keys(cx);
        set_menus(cx, name, &lang.words().menu);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(width), px(height)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some(name.into()),
                    ..Default::default()
                }),
                window_min_size: min_size.map(|(width, height)| size(px(width), px(height))),
                ..Default::default()
            },
            |window, cx| {
                let view = create(window, cx);
                cx.new(|cx| Root::new(view, window, cx))
            },
        )
        .expect("app window");
        cx.activate(true);
    });
}

#[cfg(all(feature = "snapshot", target_os = "macos"))]
pub fn snapshot<V: Render + 'static>(
    output: &std::path::Path,
    name: &str,
    width: f32,
    height: f32,
    create: impl FnOnce(&mut Window, &mut App) -> Entity<V>,
) {
    use std::sync::Arc;
    let mut cx = HeadlessAppContext::with_platform(
        Arc::new(gpui_apple::AppleTextSystem::new()),
        Arc::new(gpui_kit_assets::Assets),
        gpui_platform::current_headless_renderer,
    );
    cx.update(init);
    let handle = cx
        .open_window(size(px(width), px(height)), |window, cx| {
            let view = create(window, cx);
            cx.new(|cx| Root::new(view, window, cx))
        })
        .expect("snapshot window");
    for _ in 0..3 {
        cx.run_until_parked();
        cx.update_window(handle.into(), |_, window, cx| {
            window.refresh();
            window.draw(cx).clear(cx);
        })
        .expect("draw");
    }
    cx.capture_screenshot(handle.into())
        .expect("screenshot")
        .save(output.join(format!("{name}.png")))
        .expect("save screenshot");
    cx.update_window(handle.into(), |_, window, _| window.remove_window())
        .expect("close snapshot window");
}

#[cfg(test)]
mod tests {
    use super::{
        CheckOutcome, CheckPrompt, SIDEBAR_MIN, SIDEBAR_WIDTH, app_menu, check_outcome,
        check_prompt, exit_line, may_check_now, sidebar_max_for,
    };
    use crate::update::{CheckError, UpdateState};
    use crate::words::{CS, EN};
    use crate::{CommandLog, End};
    use gpui::{MenuItem, PromptLevel, px};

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
        let menu = app_menu("open-pact", &EN.menu, true);
        assert_eq!(
            action_names(&menu.items),
            [
                "Check for Updates… / open_pact::CheckForUpdates",
                "-",
                "Quit open-pact / open_pact::Quit"
            ]
        );
        let menu = app_menu("open-pact", &CS.menu, true);
        assert_eq!(
            action_names(&menu.items)[0],
            "Vyhledat aktualizace… / open_pact::CheckForUpdates"
        );
    }

    #[test]
    fn the_app_menu_has_only_quit_when_checks_are_off() {
        let menu = app_menu("open-pact", &EN.menu, false);
        assert_eq!(
            action_names(&menu.items),
            ["Quit open-pact / open_pact::Quit"]
        );
    }

    #[test]
    fn the_menu_check_waits_while_a_check_or_an_update_runs() {
        assert!(may_check_now(false, false));
        assert!(!may_check_now(true, false));
        assert!(!may_check_now(false, true));
        assert!(!may_check_now(true, true));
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
            check_outcome(&done, found()),
            Some(CheckOutcome::Installed("0.9.0".into()))
        );
        let running = UpdateState::Running("0.9.0".into());
        assert_eq!(check_outcome(&running, found()), None);
        assert_eq!(
            check_outcome(&UpdateState::None, found()),
            Some(CheckOutcome::Newer("0.9.0".into()))
        );
        // Done stays the answer for an older, the same, a missing or any other version.
        let other = UpdateState::Done("0.8.5".into());
        assert_eq!(
            check_outcome(&other, found()),
            Some(CheckOutcome::Installed("0.8.5".into()))
        );
        assert_eq!(
            check_outcome(&done, Ok(Some("0.8.0".to_owned()))),
            Some(CheckOutcome::Installed("0.9.0".into()))
        );
        assert_eq!(
            check_outcome(&done, Ok(None)),
            Some(CheckOutcome::Installed("0.9.0".into()))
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
    fn the_menu_may_take_at_most_two_fifths_of_the_window() {
        assert_eq!(sidebar_max_for(px(1500.)), px(600.));
        assert_eq!(sidebar_max_for(px(1000.)), px(400.));
    }

    #[test]
    fn the_menu_keeps_its_minimum_in_a_narrow_window() {
        assert_eq!(sidebar_max_for(px(300.)), SIDEBAR_MIN);
        assert!(SIDEBAR_WIDTH >= SIDEBAR_MIN);
    }
}
