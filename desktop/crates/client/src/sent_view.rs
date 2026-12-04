//! The Sent data screen: what this device sent to the company, and where, as one page. It reads
//! only. Each send is a row that opens to the result that was sent, the gateway's answer, the
//! fingerprint, and the raw bytes. Only layout lives here; the data comes from the client library
//! and the words from the word tables.

use super::rules_view::{tag, toggle};
use super::*;
use gpui_base::SelectableText;
use gpui_component::Icon;
use open_pact_client::{SendResult, Sent, SentData};
use runner::desktop::CopyOutcome;
use runner::text::Tone;
use serde_json::Value;

/// How many sends the page shows before "Show older" adds the next ones.
pub(super) const PAGE: usize = 50;

/// What the Sent data screen keeps while it is open: the rows that are unfolded, how many sends
/// show, and which Copy button was pressed last. A new screen starts from [`SentView::new`].
pub(super) struct SentView {
    pub(super) open: std::collections::BTreeSet<usize>,
    pub(super) raw_open: std::collections::BTreeSet<usize>,
    pub(super) shown: usize,
    pub(super) copy: CopyNote,
    pub(super) copied: Option<SharedString>,
}

impl SentView {
    pub(super) fn new() -> Self {
        SentView {
            open: Default::default(),
            raw_open: Default::default(),
            shown: PAGE,
            copy: CopyNote::default(),
            copied: None,
        }
    }
}

/// A JSON value as the page shows it: formatted, or the text itself when the value is text.
fn pretty(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        value => serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
    }
}

/// Monospace text in a quiet box. It wraps inside the page and the mouse selects it.
fn block(id: impl Into<SharedString>, text: &str) -> Div {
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
        .child(SelectableText::new(id, SharedString::from(text.to_owned())))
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
        if let Some(gateway) = data
            .sends
            .iter()
            .find_map(|send| send.destination.as_deref())
        {
            let host = runner::link::gateway_host(gateway).unwrap_or_else(|| gateway.to_owned());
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
                    .child(div().flex_1().min_w_0().child((w.sent.sent_to)(&host))),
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
            let (header, body) = self.sent_row(w, index, send, cx);
            list = list.child(self.disclosure(
                format!("sent-row-{index}"),
                self.sent.open.contains(&index),
                header,
                body,
                move |view| toggle(&mut view.sent.open, index),
                cx,
            ));
        }
        page = page.child(card().child(list));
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
                                this.sent.shown += PAGE;
                                cx.notify();
                            })),
                        cx,
                    ),
                ),
            );
        }
        page
    }

    /// One send: the header that stays visible (time, checks, result) and the content that opens.
    fn sent_row(&self, w: &Words, index: usize, send: &Sent, cx: &mut Context<Self>) -> (Div, Div) {
        let (label, tone, icon) = match send.result {
            Some(SendResult::Accepted) => {
                (w.sent.accepted, Tone::Good, Some(IconName::ShieldCheck))
            }
            Some(SendResult::Denied) => (w.sent.denied, Tone::Bad, Some(IconName::CircleX)),
            None => (w.sent.no_verdict, Tone::Warn, Some(IconName::TriangleAlert)),
        };
        let header = div()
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
                    }),
            )
            .child(div().flex_1().min_w(px(8.)))
            .child(tag(icon, label, tone, true));
        let mut body = column().gap(px(12.)).pt(px(2.)).pb(px(4.));
        match &send.claim {
            Some(claim) => {
                body = body.child(self.sent_section(
                    w,
                    format!("sent-{index}-claim"),
                    w.sent.what_sent,
                    pretty(claim),
                    cx,
                ));
            }
            None => body = body.child(note(w.sent.unreadable)),
        }
        body = body
            .child(self.sent_section(
                w,
                format!("sent-{index}-answer"),
                w.sent.gateway_answer,
                pretty(&send.response),
                cx,
            ))
            .child(
                column()
                    .gap(px(6.))
                    .child(label_row(w.sent.fingerprint))
                    .child(block(format!("sent-{index}-sha"), &send.sent_sha256)),
            )
            .child(
                self.disclosure(
                    format!("sent-raw-{index}"),
                    self.sent.raw_open.contains(&index),
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(w.sent.raw_form),
                    block(format!("sent-{index}-raw"), &send.raw),
                    move |view| toggle(&mut view.sent.raw_open, index),
                    cx,
                ),
            );
        (header, body)
    }

    /// A heading with its Copy button, and the block of text it copies.
    fn sent_section(
        &self,
        w: &Words,
        key: String,
        heading: &str,
        text: String,
        cx: &mut Context<Self>,
    ) -> Div {
        let key = SharedString::from(key);
        let copy_key = SharedString::from(format!("{key}-copy"));
        let outcome = (self.sent.copied.as_ref() == Some(&copy_key))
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
                let copy_key = copy_key.clone();
                cx.listener(move |this, _, _, cx| {
                    this.sent.copied = Some(copy_key.clone());
                    copy_text(this, cx, text.clone(), |view| &mut view.sent.copy);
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
            .child(block(key, &shown))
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
    use open_pact_client::SentData;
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

    fn window_with(
        cx: &mut gpui::TestAppContext,
        data: SentData,
        open: Vec<usize>,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        cx.update(runner::desktop::init);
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
        view.update_in(cx, |view, _, cx| {
            view.sent.open.insert(row);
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
        view.update_in(cx, |view, _, cx| {
            view.sent.raw_open.insert(0);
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
        assert!(view.read_with(cx, |view, _| view.sent.open.contains(&1)));
        assert!(drawn(cx, "sent-1-claim"));
        cx.update(|window, _| assert!(handle.is_focused(window), "the row keeps the focus"));
    }

    #[gpui::test]
    fn the_page_shows_fifty_sends_and_show_older_adds_the_next_page(cx: &mut gpui::TestAppContext) {
        let (view, cx) = window(cx, samples::sent_data_long(120));
        assert!(has_header(&view, cx, "sent-row-49"));
        assert!(!has_header(&view, cx, "sent-row-50"));
        click(cx, "sent-older");
        assert!(has_header(&view, cx, "sent-row-99"));
        assert!(!has_header(&view, cx, "sent-row-100"));
        click(cx, "sent-older");
        assert!(has_header(&view, cx, "sent-row-119"));
        assert!(!drawn(cx, "sent-older"), "no older send is left");
    }

    #[gpui::test]
    fn the_status_links_to_the_page_and_the_reply_opens_it(cx: &mut gpui::TestAppContext) {
        let (view, cx) = status_window(cx);
        draw(cx);
        click(cx, "sent-data");
        view.update_in(cx, |view, _, cx| {
            assert_eq!(
                view.last_started,
                Some(std::mem::discriminant(&Operation::SentData))
            );
            view.sent.shown = 7;
            view.on_reply(Ok(Outcome::SentData(samples::sent_data())), cx);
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
            view.run(Operation::SentData, cx);
            view.on_reply(Err("fictional read error".into()), cx);
            assert!(matches!(view.screen, Screen::Status(_)));
            assert_eq!(
                view.error,
                Some(crate::Notice::Text("fictional read error".into()))
            );
        });
    }
}
