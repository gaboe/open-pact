//! The Sent data screen: what this device sent to the company, and where, as one page. It reads
//! only. Each send is a row that opens to the result that was sent, the gateway's answer, the
//! fingerprint, and the raw bytes. Only layout lives here; the data comes from the client library
//! and the words from the word tables.

use super::rules_view::tag;
use super::*;
use gpui_base::SelectableText;
use gpui_component::Icon;
use open_pact_client::{ClaimOrigin, SendResult, Sent, SentData};
use runner::desktop::CopyOutcome;
use runner::text::Tone;
use serde_json::Value;

/// How many sends the page shows before "Show older" adds the next ones.
pub(super) const PAGE: usize = 50;

/// What the Sent data screen keeps while it is open: the rows that are unfolded, how many sends
/// show, and which Copy button was pressed last. A new screen starts from [`SentView::new`].
///
/// A row is known by the id of its send (its line in `claims.jsonl`), never by its place: a send that
/// arrives before the page reads again moves every row down, and each keeps its own state.
pub(super) struct SentView {
    pub(super) open: std::collections::BTreeSet<usize>,
    pub(super) raw_open: std::collections::BTreeSet<usize>,
    pub(super) shown: usize,
    pub(super) copy: CopyNote,
    /// The Copy button pressed last: the id of its send and the block it copies.
    pub(super) copied: Option<SharedString>,
    /// The text of each row that was opened, built when the row first opens and kept until the
    /// sends are read again. A folded row has none.
    pub(super) texts: std::cell::RefCell<std::collections::BTreeMap<usize, std::rc::Rc<RowTexts>>>,
}

/// Opens a closed row and closes an open one.
fn toggle_row(set: &mut std::collections::BTreeSet<usize>, id: usize) {
    if !set.remove(&id) {
        set.insert(id);
    }
}

/// The identity of a Copy button: the send it belongs to and the block it copies.
fn copy_identity(id: usize, block: &str) -> SharedString {
    format!("{id}-{block}").into()
}

/// The text that an open row shows: the formatted claim, the formatted answer, the fingerprint
/// and the raw form.
pub(super) struct RowTexts {
    claim: Option<SharedString>,
    answer: SharedString,
    sha: SharedString,
    raw: SharedString,
}

impl RowTexts {
    fn of(send: &Sent) -> Self {
        RowTexts {
            claim: send.claim.as_ref().map(|claim| pretty(claim).into()),
            answer: pretty(&send.response).into(),
            sha: send.sent_sha256.clone().into(),
            raw: send.raw.clone().into(),
        }
    }
}

impl SentView {
    pub(super) fn new() -> Self {
        SentView {
            open: Default::default(),
            raw_open: Default::default(),
            shown: PAGE,
            copy: CopyNote::default(),
            copied: None,
            texts: Default::default(),
        }
    }
}

/// Where a send went, as the page words it: the host and port of the recorded origin, or the word
/// for an unknown destination. An address that does not read is never shown as it is.
fn destination_text(w: &Words, destination: Option<&str>) -> String {
    destination
        .and_then(runner::link::gateway_host)
        .unwrap_or_else(|| w.sent.unknown_destination.to_owned())
}

/// A JSON value as the page shows it: formatted, or the text itself when the value is text.
fn pretty(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        value => serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
    }
}

/// Monospace text in a quiet box. It wraps inside the page and the mouse selects it.
fn block(id: impl Into<SharedString>, text: SharedString) -> Div {
    let id: SharedString = id.into();
    let selector = id.to_string();
    div()
        .debug_selector(move || selector)
        .w_full()
        .min_w_0()
        .px(px(10.))
        .py(px(8.))
        .rounded(px(8.))
        .bg(rgb(pal().chip))
        .font_family(mono())
        .text_size(px(12.))
        .text_color(rgb(pal().ink))
        .child(SelectableText::new(id, text))
}

impl AppView {
    /// A new Sent data screen: every row folded, the first page of sends.
    pub(super) fn reset_sent_view(&mut self) {
        self.sent = SentView::new();
    }

    /// The Sent data screen.
    pub(super) fn sent_screen(&self, data: &SentData, cx: &mut Context<Self>) -> Div {
        let w = self.lang.words();
        let mut page = column()
            .gap(px(12.))
            .child(
                div().flex().items_center().child(
                    self.button(
                        "back",
                        w.status.back_to_status,
                        |_, _| Operation::Status,
                        false,
                        cx,
                    )
                    .ghost()
                    .small()
                    .icon(IconName::ChevronLeft),
                ),
            )
            .child(title(w.sent.title));
        // The newest send names the page. A row that went elsewhere says so itself.
        let newest = data.sends.first().map(|send| send.destination.as_deref());
        if let Some(destination) = newest {
            let host = destination_text(w, destination);
            let said = (w.sent.sent_to)(&host);
            page = page.child(
                div()
                    .id("sent-to")
                    .debug_selector(|| "sent-to".to_owned())
                    .flex()
                    .items_start()
                    .gap_2()
                    .text_color(rgb(pal().ink_2))
                    .child(
                        Icon::new(IconName::Send)
                            .size(px(16.))
                            .flex_none()
                            .mt(px(2.))
                            .text_color(rgb(pal().ink_2)),
                    )
                    .child(div().flex_1().min_w_0().child(said.clone()))
                    .probe("sent-to")
                    .text(said),
            );
        }
        if data.damaged {
            let (ink, _, wash) = tone_colors(Tone::Warn);
            page = page.child(
                div()
                    .id("sent-damaged")
                    .debug_selector(|| "sent-damaged".to_owned())
                    .flex()
                    .items_start()
                    .gap_2()
                    .px_4()
                    .py_3()
                    .rounded(px(10.))
                    .bg(rgb(wash))
                    .text_color(rgb(ink))
                    .text_size(px(14.))
                    .child(
                        Icon::new(IconName::TriangleAlert)
                            .size(px(16.))
                            .flex_none()
                            .mt(px(2.))
                            .text_color(rgb(ink)),
                    )
                    .child(div().flex_1().min_w_0().child(w.sent.damaged)),
            );
        }
        if data.sends.is_empty() {
            return page.child(
                card()
                    .id("sent-empty")
                    .debug_selector(|| "sent-empty".to_owned())
                    .text_color(rgb(pal().ink_2))
                    .child(w.sent.empty),
            );
        }
        let mut list = column().gap_0();
        for (index, send) in data.sends.iter().take(self.sent.shown).enumerate() {
            let id = send.id;
            let open = self.sent.open.contains(&id);
            let elsewhere = newest.is_some_and(|newest| newest != send.destination.as_deref());
            let header = self.sent_header(w, index, send, elsewhere);
            // The text of a row is built when the row is open, and only then.
            let body = if open {
                self.sent_body(w, index, send, cx)
            } else {
                div()
            };
            list = list.child(self.disclosure(
                format!("sent-row-{index}"),
                open,
                header,
                body,
                move |view| toggle_row(&mut view.sent.open, id),
                cx,
            ));
        }
        page = page.child(card().child(list));
        // The read asked for one send more than the page shows: it is the sign of an older send.
        if data.sends.len() > self.sent.shown {
            page = page.child(
                div().flex().items_center().child(
                    self.in_view(
                        "sent-older",
                        Button::new("sent-older")
                            .label(w.sent.show_older)
                            .ghost()
                            .small()
                            .debug_selector(|| "sent-older".to_owned())
                            .on_click(cx.listener(|this, _, _, cx| {
                                let shown = this.sent.shown + PAGE;
                                this.run(Operation::SentData(shown), cx);
                            }))
                            .probe("sent-older")
                            .role("button"),
                        cx,
                    ),
                ),
            );
        }
        page
    }

    /// One send, folded: time, checks, where it went when that differs from the page, and result.
    fn sent_header(&self, w: &Words, index: usize, send: &Sent, elsewhere: bool) -> Div {
        let (label, tone, icon) = match send.result {
            Some(SendResult::Accepted) => {
                (w.sent.accepted, Tone::Good, Some(IconName::ShieldCheck))
            }
            Some(SendResult::Denied) => (w.sent.denied, Tone::Bad, Some(IconName::CircleX)),
            None => (w.sent.no_verdict, Tone::Warn, Some(IconName::TriangleAlert)),
        };
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x_2()
            .gap_y_1()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_x_2()
                    .gap_y_1()
                    .min_w_0()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(readable_local(w, &send.time)),
                    )
                    .when_some(send.checks, |line, checks| {
                        line.child(
                            div()
                                .text_size(px(13.))
                                .text_color(rgb(pal().muted))
                                .child((w.sent.checks)(checks)),
                        )
                    })
                    .when(elsewhere, |line| {
                        line.child(
                            div()
                                .debug_selector(move || format!("sent-row-{index}-to"))
                                .text_size(px(13.))
                                .text_color(rgb(pal().muted))
                                .child((w.sent.sent_to)(&destination_text(
                                    w,
                                    send.destination.as_deref(),
                                ))),
                        )
                    }),
            )
            .child(div().flex_1().min_w(px(8.)))
            .child(tag(icon, label, tone, true))
    }

    /// What an open send shows: what was sent, the answer, the fingerprint, and the raw form.
    fn sent_body(&self, w: &Words, index: usize, send: &Sent, cx: &mut Context<Self>) -> Div {
        let texts = self
            .sent
            .texts
            .borrow_mut()
            .entry(send.id)
            .or_insert_with(|| std::rc::Rc::new(RowTexts::of(send)))
            .clone();
        let mut body = column().gap(px(12.)).pt(px(2.)).pb(px(4.));
        match &texts.claim {
            Some(claim) => {
                body = body.child(self.sent_section(
                    w,
                    format!("sent-{index}-claim"),
                    copy_identity(send.id, "claim"),
                    w.sent.what_sent,
                    claim.clone(),
                    cx,
                ));
                if send.claim_origin == Some(ClaimOrigin::EarlierIdentity) {
                    body = body.child(
                        div()
                            .debug_selector(move || format!("sent-{index}-earlier"))
                            .child(note(w.sent.earlier_identity)),
                    );
                }
            }
            None => {
                let (key, text) = match send.claim_origin {
                    Some(ClaimOrigin::Mismatch) => ("foreign", w.sent.foreign_claim),
                    Some(ClaimOrigin::NoEnrolment) => ("no-enrolment", w.sent.no_enrolment),
                    _ => ("unreadable", w.sent.unreadable),
                };
                body = body.child(
                    div()
                        .debug_selector(move || format!("sent-{index}-{key}"))
                        .child(note(text)),
                );
            }
        }
        body.child(self.sent_section(
            w,
            format!("sent-{index}-answer"),
            copy_identity(send.id, "answer"),
            w.sent.gateway_answer,
            texts.answer.clone(),
            cx,
        ))
        .child(
            column()
                .gap(px(6.))
                .child(label_row(w.sent.fingerprint))
                .child(block(format!("sent-{index}-sha"), texts.sha.clone())),
        )
        .child(
            self.disclosure(
                format!("sent-raw-{index}"),
                self.sent.raw_open.contains(&send.id),
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(w.sent.raw_form),
                block(format!("sent-{index}-raw"), texts.raw.clone()),
                {
                    let id = send.id;
                    move |view| toggle_row(&mut view.sent.raw_open, id)
                },
                cx,
            ),
        )
    }

    /// A heading with its Copy button, and the block of text it copies.
    fn sent_section(
        &self,
        w: &Words,
        key: String,
        identity: SharedString,
        heading: &str,
        text: SharedString,
        cx: &mut Context<Self>,
    ) -> Div {
        let key = SharedString::from(key);
        let copy_key = SharedString::from(format!("{key}-copy"));
        let outcome = (self.sent.copied.as_ref() == Some(&identity))
            .then(|| self.sent.copy.outcome())
            .flatten();
        let caption = match outcome {
            None => w.chrome.copy,
            Some(CopyOutcome::Copied) => w.chrome.copied,
            Some(CopyOutcome::Failed) => w.chrome.copy_failed,
        };
        let shown = text.clone();
        let selector = copy_key.to_string();
        let button = Button::new(copy_key.clone())
            .debug_selector(move || selector)
            .label(caption)
            .ghost()
            .small()
            .on_click({
                cx.listener(move |this, _, _, cx| {
                    this.sent.copied = Some(identity.clone());
                    copy_text(this, cx, text.to_string(), |view| &mut view.sent.copy);
                })
            });
        column()
            .gap(px(6.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(label_row(heading)))
                    .child(self.in_view(copy_key.to_string(), button, cx)),
            )
            .child(block(key, shown))
    }
}

/// A heading of a block, in the small bold type of the other labels.
fn label_row(text: &str) -> Div {
    label(text.to_owned())
}

#[cfg(test)]
mod tests {
    // Named imports: a glob would bring in the `#[gpui::test]` macro in place of `#[test]`.
    use super::{PAGE, pretty};
    use crate::{AppView, Operation, Outcome, Screen};
    use open_pact_client::{ClaimOrigin, SentData};
    use runner::lang::Lang;
    use runner::samples;
    use runner::{Runner, engine::Engine};
    use std::sync::Arc;

    fn window(
        cx: &mut gpui::TestAppContext,
        data: SentData,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        window_with(cx, data, Vec::new())
    }

    /// The id of the send at `row` of the page that `view` shows.
    fn id_of(view: &gpui::Entity<AppView>, cx: &mut gpui::VisualTestContext, row: usize) -> usize {
        view.read_with(cx, |view, _| match &view.screen {
            Screen::Sent(data) => data.sends[row].id,
            _ => panic!("the Sent data page is not open"),
        })
    }

    fn is_open(view: &gpui::Entity<AppView>, cx: &mut gpui::VisualTestContext, row: usize) -> bool {
        let id = id_of(view, cx, row);
        view.read_with(cx, |view, _| view.sent.open.contains(&id))
    }

    fn window_with(
        cx: &mut gpui::TestAppContext,
        data: SentData,
        open: Vec<usize>,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        let open: Vec<usize> = open.into_iter().map(|row| data.sends[row].id).collect();
        cx.update(runner::desktop::init);
        // The check runs on the tokio runtime, which wakes a GPUI task from its own thread.
        cx.executor().allow_parking();
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Sent(Arc::new(data)),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.sent.open.extend(open);
            app
        });
        cx.simulate_resize(gpui::size(gpui::px(700.), gpui::px(9000.)));
        draw(cx);
        (view, cx)
    }

    fn status_window(
        cx: &mut gpui::TestAppContext,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        cx.update(runner::desktop::init);
        // The check runs on the tokio runtime, which wakes a GPUI task from its own thread.
        cx.executor().allow_parking();
        let (view, cx) = cx.add_window_view(|window, cx| {
            AppView::new(
                Screen::Status(Arc::new(samples::report_good())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            )
        });
        cx.simulate_resize(gpui::size(gpui::px(700.), gpui::px(9000.)));
        draw(cx);
        (view, cx)
    }

    fn draw(cx: &mut gpui::VisualTestContext) {
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
    }

    fn leak(id: &str) -> &'static str {
        Box::leak(id.to_owned().into_boxed_str())
    }

    fn drawn(cx: &mut gpui::VisualTestContext, id: &str) -> bool {
        cx.debug_bounds(leak(id)).is_some()
    }

    fn click(cx: &mut gpui::VisualTestContext, id: &str) {
        let bounds = cx
            .debug_bounds(leak(id))
            .unwrap_or_else(|| panic!("{id} is not drawn"));
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        draw(cx);
    }

    fn has_header(
        view: &gpui::Entity<AppView>,
        cx: &mut gpui::VisualTestContext,
        key: &str,
    ) -> bool {
        view.read_with(cx, |view, _| view.rules_handles.borrow().contains_key(key))
    }

    fn open_row(view: &gpui::Entity<AppView>, cx: &mut gpui::VisualTestContext, row: usize) {
        let id = id_of(view, cx, row);
        view.update_in(cx, |view, _, cx| {
            view.sent.open.insert(id);
            cx.notify();
        });
        cx.run_until_parked();
        draw(cx);
        draw(cx);
    }

    #[test]
    fn a_claim_shows_as_formatted_json_and_a_text_answer_as_itself() {
        let sent = samples::sent_data();
        let claim = pretty(sent.sends[0].claim.as_ref().unwrap());
        assert!(claim.lines().count() > 5, "{claim}");
        assert!(claim.contains("  \"firewall\": \"on\""), "{claim}");
        assert_eq!(pretty(&sent.sends[2].response), "upstream unavailable");
    }

    #[test]
    fn a_destination_shows_as_host_and_port_and_never_as_the_address_it_came_from() {
        let w = &runner::words::EN;
        assert_eq!(
            super::destination_text(w, Some("https://gw.example:8443")),
            "gw.example:8443"
        );
        for unreadable in [None, Some("::not a url::"), Some("")] {
            assert_eq!(super::destination_text(w, unreadable), "unknown");
        }
        let with_credentials = super::destination_text(w, Some("https://user:password@gw.example"));
        assert_eq!(with_credentials, "gw.example");
        assert_eq!(super::destination_text(&runner::words::CS, None), "neznámý");
    }

    #[gpui::test]
    fn an_empty_log_says_that_nothing_was_sent_and_shows_no_row(cx: &mut gpui::TestAppContext) {
        let (view, cx) = window(cx, samples::sent_data_empty());
        assert!(drawn(cx, "sent-empty"));
        assert!(!drawn(cx, "sent-damaged"));
        assert!(!has_header(&view, cx, "sent-row-0"));
        assert!(!drawn(cx, "sent-older"));
    }

    #[gpui::test]
    fn a_send_opens_to_what_was_sent_the_answer_and_the_fingerprint(cx: &mut gpui::TestAppContext) {
        let (view, cx) = window(cx, samples::sent_data());
        assert!(!drawn(cx, "sent-empty"));
        assert!(drawn(cx, "sent-to"), "the gateway is named");
        for key in ["sent-row-0", "sent-row-1", "sent-row-2"] {
            assert!(has_header(&view, cx, key), "{key}");
        }
        for folded in ["sent-0-claim", "sent-0-answer", "sent-0-sha", "sent-0-raw"] {
            assert!(!drawn(cx, folded), "{folded} shows while the row is folded");
        }
        open_row(&view, cx, 0);
        for open in ["sent-0-claim", "sent-0-answer", "sent-0-sha"] {
            assert!(drawn(cx, open), "{open}");
        }
        assert!(!drawn(cx, "sent-0-raw"), "the raw form stays folded");
        let first = id_of(&view, cx, 0);
        view.update_in(cx, |view, _, cx| {
            view.sent.raw_open.insert(first);
            cx.notify();
        });
        draw(cx);
        assert!(drawn(cx, "sent-0-raw"));
    }

    #[gpui::test]
    fn a_send_without_a_verified_claim_shows_the_note_and_the_rest(cx: &mut gpui::TestAppContext) {
        let mut data = samples::sent_data();
        data.sends[0].claim = None;
        data.sends[0].checks = None;
        let (_view, cx) = window_with(cx, data, vec![0]);
        assert!(!drawn(cx, "sent-0-claim"));
        assert!(drawn(cx, "sent-0-answer"));
        assert!(drawn(cx, "sent-0-sha"));
    }

    #[gpui::test]
    fn a_damaged_log_shows_the_notice_and_the_sends_that_read(cx: &mut gpui::TestAppContext) {
        let (view, cx) = window(cx, samples::sent_data_damaged());
        assert!(drawn(cx, "sent-damaged"));
        assert!(!drawn(cx, "sent-empty"));
        assert!(has_header(&view, cx, "sent-row-1"));
        assert!(!has_header(&view, cx, "sent-row-2"));
    }

    #[gpui::test]
    fn a_copy_button_puts_exactly_the_shown_json_on_the_clipboard(cx: &mut gpui::TestAppContext) {
        let data = samples::sent_data();
        let (claim, answer) = (
            pretty(data.sends[0].claim.as_ref().unwrap()),
            pretty(&data.sends[0].response),
        );
        let (view, cx) = window(cx, data);
        open_row(&view, cx, 0);
        let copied = |cx: &mut gpui::VisualTestContext| {
            cx.run_until_parked();
            cx.read_from_clipboard().and_then(|item| item.text())
        };
        click(cx, "sent-0-claim-copy");
        assert_eq!(copied(cx), Some(claim));
        click(cx, "sent-0-answer-copy");
        assert_eq!(copied(cx), Some(answer));
    }

    #[gpui::test]
    fn enter_on_a_row_opens_it_and_the_focus_stays_on_the_row(cx: &mut gpui::TestAppContext) {
        use gpui::{KeyUpEvent, Keystroke, PlatformInput};
        let (view, cx) = window(cx, samples::sent_data());
        let handle = view
            .read_with(cx, |view, _| {
                view.rules_handles.borrow().get("sent-row-1").cloned()
            })
            .expect("a row is a tab stop");
        cx.update(|window, cx| window.focus(&handle, cx));
        draw(cx);
        cx.update(|window, cx| {
            window.dispatch_keystroke(Keystroke::parse("enter").unwrap(), cx);
            window.dispatch_event(
                PlatformInput::KeyUp(KeyUpEvent {
                    keystroke: Keystroke::parse("enter").unwrap(),
                }),
                cx,
            );
        });
        draw(cx);
        assert!(is_open(&view, cx, 1));
        assert!(drawn(cx, "sent-1-claim"));
        cx.update(|window, _| assert!(handle.is_focused(window), "the row keeps the focus"));
    }

    #[gpui::test]
    fn the_page_shows_fifty_sends_and_show_older_reads_the_next_page(
        cx: &mut gpui::TestAppContext,
    ) {
        // The read asked for 51: fifty show, and the one more is the sign of an older send.
        let (view, cx) = window(cx, samples::sent_data_long(PAGE + 1));
        assert!(has_header(&view, cx, "sent-row-49"));
        assert!(!has_header(&view, cx, "sent-row-50"));
        assert!(drawn(cx, "sent-older"));
        open_row(&view, cx, 3);
        let third = id_of(&view, cx, 3);
        click(cx, "sent-older");
        view.update_in(cx, |view, _, cx| {
            assert_eq!(
                view.last_started,
                Some(std::mem::discriminant(&Operation::SentData(2 * PAGE))),
                "the page asks the log again"
            );
            // The reply holds 101 sends: a hundred show, one is left.
            view.on_reply(
                Ok(Outcome::SentData(
                    samples::sent_data_long(2 * PAGE + 1),
                    2 * PAGE,
                )),
                cx,
            );
            assert_eq!(view.sent.shown, 2 * PAGE);
            assert!(view.sent.open.contains(&third), "an open row stays open");
        });
        draw(cx);
        assert!(has_header(&view, cx, "sent-row-99"));
        assert!(!has_header(&view, cx, "sent-row-100"));
        assert!(drawn(cx, "sent-older"));
        view.update_in(cx, |view, _, cx| {
            view.on_reply(
                Ok(Outcome::SentData(samples::sent_data_long(120), 3 * PAGE)),
                cx,
            );
        });
        draw(cx);
        assert!(has_header(&view, cx, "sent-row-119"));
        assert!(!drawn(cx, "sent-older"), "no older send is left");
    }

    #[gpui::test]
    fn a_row_that_went_elsewhere_names_its_destination_and_the_others_do_not(
        cx: &mut gpui::TestAppContext,
    ) {
        // The newest two went to the gateway of the page, the oldest to another.
        let (_view, cx) = window(cx, samples::sent_data());
        assert!(drawn(cx, "sent-to"));
        assert!(!drawn(cx, "sent-row-0-to"));
        assert!(!drawn(cx, "sent-row-1-to"));
        assert!(drawn(cx, "sent-row-2-to"));
    }

    #[gpui::test]
    fn an_unknown_destination_is_named_on_the_page_and_on_a_row_that_differs(
        cx: &mut gpui::TestAppContext,
    ) {
        // The newest has none, so the page says unknown, the second names its gateway, and the
        // oldest names its own.
        let mut data = samples::sent_data();
        data.sends[0].destination = None;
        let (_view, cx) = window(cx, data);
        assert!(
            drawn(cx, "sent-to"),
            "the page says where the newest went, even unknown"
        );
        assert!(!drawn(cx, "sent-row-0-to"));
        assert!(drawn(cx, "sent-row-1-to"));
        assert!(drawn(cx, "sent-row-2-to"));
    }

    #[gpui::test]
    fn the_text_of_a_row_is_built_when_the_row_opens_and_kept(cx: &mut gpui::TestAppContext) {
        let (view, cx) = window(cx, samples::sent_data_long(PAGE));
        let built = |view: &gpui::Entity<AppView>, cx: &mut gpui::VisualTestContext| {
            view.read_with(cx, |view, _| {
                view.sent.texts.borrow().keys().cloned().collect::<Vec<_>>()
            })
        };
        let (four, seven) = (id_of(&view, cx, 4), id_of(&view, cx, 7));
        assert!(
            built(&view, cx).is_empty(),
            "fifty folded rows built no text"
        );
        open_row(&view, cx, 4);
        assert_eq!(built(&view, cx), std::slice::from_ref(&four));
        let first = view.read_with(cx, |view, _| view.sent.texts.borrow()[&four].clone());
        open_row(&view, cx, 7);
        let mut both = vec![four, seven];
        both.sort();
        assert_eq!(built(&view, cx), both);
        let again = view.read_with(cx, |view, _| view.sent.texts.borrow()[&four].clone());
        assert!(
            std::rc::Rc::ptr_eq(&first, &again),
            "an open row keeps its text"
        );
    }

    #[gpui::test]
    fn a_claim_from_another_device_is_not_shown_and_says_so(cx: &mut gpui::TestAppContext) {
        let (_view, cx) = window_with(cx, samples::sent_data_foreign(), vec![0, 1]);
        assert!(!drawn(cx, "sent-0-claim"));
        assert!(drawn(cx, "sent-0-foreign"));
        assert!(!drawn(cx, "sent-0-unreadable"));
        assert!(drawn(cx, "sent-0-answer"));
        assert!(drawn(cx, "sent-1-claim"), "a claim of this device shows");
    }

    #[gpui::test]
    fn a_claim_from_before_a_new_registration_shows_with_its_note(cx: &mut gpui::TestAppContext) {
        let mut data = samples::sent_data();
        data.sends[0].claim_origin = Some(ClaimOrigin::EarlierIdentity);
        let (_view, cx) = window_with(cx, data, vec![0, 1]);
        assert!(drawn(cx, "sent-0-claim"), "the decoded claim shows");
        assert!(drawn(cx, "sent-0-earlier"));
        assert!(!drawn(cx, "sent-0-foreign"));
        assert!(
            !drawn(cx, "sent-1-earlier"),
            "a claim of this device has no note"
        );
    }

    #[gpui::test]
    fn without_a_registration_the_claim_is_not_shown_and_the_page_says_why(
        cx: &mut gpui::TestAppContext,
    ) {
        let mut data = samples::sent_data();
        data.sends[0].claim = None;
        data.sends[0].checks = None;
        data.sends[0].claim_origin = Some(ClaimOrigin::NoEnrolment);
        let (_view, cx) = window_with(cx, data, vec![0]);
        assert!(!drawn(cx, "sent-0-claim"));
        assert!(drawn(cx, "sent-0-no-enrolment"));
        assert!(!drawn(cx, "sent-0-foreign"));
        assert!(!drawn(cx, "sent-0-unreadable"));
        assert!(drawn(cx, "sent-0-answer"));
    }

    #[gpui::test]
    fn a_new_send_before_show_older_does_not_open_another_row(cx: &mut gpui::TestAppContext) {
        let first = samples::sent_data();
        let (view, cx) = window(cx, first.clone());
        open_row(&view, cx, 0);
        let old = id_of(&view, cx, 0);
        view.update_in(cx, |view, _, cx| {
            view.sent.raw_open.insert(old);
            cx.notify();
        });
        draw(cx);
        click(cx, "sent-0-claim-copy");
        // The scheduled job sends once more, and the page reads again: the new send is first.
        let mut newer = first;
        let mut arrived = newer.sends[0].clone();
        arrived.sent_sha256 = format!("{:0>64}", "beef");
        arrived.id = newer.sends.iter().map(|send| send.id).max().unwrap_or(0) + 1;
        newer.sends.insert(0, arrived);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::SentData(newer, PAGE)), cx);
        });
        draw(cx);
        draw(cx);
        assert!(!is_open(&view, cx, 0), "the new send stays folded");
        assert!(is_open(&view, cx, 1), "the row that was open stays open");
        assert!(!drawn(cx, "sent-0-claim"));
        assert!(drawn(cx, "sent-1-claim"));
        assert!(drawn(cx, "sent-1-raw"), "its raw form stays open");
        assert!(!drawn(cx, "sent-0-raw"));
        view.read_with(cx, |view, _| {
            let copied = view.sent.copied.as_ref().expect("the copy marker stays");
            assert_eq!(
                copied.to_string(),
                super::copy_identity(old, "claim").to_string(),
                "the marker follows its send, not its place"
            );
        });
    }

    #[gpui::test]
    fn two_sends_with_the_same_bytes_keep_their_own_answer_and_their_own_row(
        cx: &mut gpui::TestAppContext,
    ) {
        // The log keeps two records of the same bytes: each is a send of its own.
        let mut data = samples::sent_data();
        let mut twin = data.sends[0].clone();
        twin.id = data.sends.iter().map(|send| send.id).max().unwrap_or(0) + 1;
        twin.response = serde_json::json!("the second answer");
        data.sends.insert(0, twin);
        assert_eq!(data.sends[0].sent_sha256, data.sends[1].sent_sha256);
        let answers = (
            pretty(&data.sends[0].response),
            pretty(&data.sends[1].response),
        );
        assert_ne!(answers.0, answers.1);
        let (view, cx) = window_with(cx, data, vec![0]);
        assert!(drawn(cx, "sent-0-answer"));
        assert!(!drawn(cx, "sent-1-answer"), "the other row stays folded");
        open_row(&view, cx, 1);
        let copied = |cx: &mut gpui::VisualTestContext| {
            cx.run_until_parked();
            cx.read_from_clipboard().and_then(|item| item.text())
        };
        click(cx, "sent-0-answer-copy");
        assert_eq!(copied(cx), Some(answers.0.clone()));
        click(cx, "sent-1-answer-copy");
        assert_eq!(copied(cx), Some(answers.1.clone()));
        let first = id_of(&view, cx, 0);
        view.update_in(cx, |view, _, cx| {
            view.sent.raw_open.insert(first);
            cx.notify();
        });
        draw(cx);
        assert!(drawn(cx, "sent-0-raw"));
        assert!(
            !drawn(cx, "sent-1-raw"),
            "the raw form of the other row stays folded"
        );
        view.update_in(cx, |view, _, cx| {
            view.sent.open.remove(&first);
            cx.notify();
        });
        draw(cx);
        assert!(!is_open(&view, cx, 0));
        assert!(
            is_open(&view, cx, 1),
            "closing one row leaves the other open"
        );
    }

    #[gpui::test]
    fn the_status_links_to_the_page_and_the_reply_opens_it(cx: &mut gpui::TestAppContext) {
        let (view, cx) = status_window(cx);
        draw(cx);
        click(cx, "sent-data");
        view.update_in(cx, |view, _, cx| {
            assert_eq!(
                view.last_started,
                Some(std::mem::discriminant(&Operation::SentData(PAGE)))
            );
            view.sent.shown = 7;
            view.on_reply(Ok(Outcome::SentData(samples::sent_data(), PAGE)), cx);
            assert!(matches!(view.screen, Screen::Sent(_)));
            assert_eq!(
                view.sent.shown, PAGE,
                "a new page starts from the first sends"
            );
        });
    }

    #[gpui::test]
    fn a_failed_read_leaves_the_status_with_the_error_text(cx: &mut gpui::TestAppContext) {
        let (view, cx) = status_window(cx);
        view.update_in(cx, |view, _, cx| {
            view.run(Operation::SentData(PAGE), cx);
            view.on_reply(Err("fictional read error".into()), cx);
            assert!(matches!(view.screen, Screen::Status(_)));
            assert_eq!(
                view.error,
                Some(crate::Notice::Text("fictional read error".into()))
            );
        });
    }
}
