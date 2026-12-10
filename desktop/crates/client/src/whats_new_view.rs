//! The dialog of the release notes. It opens from the offer of an update ("What's new") and from the
//! notice after an update. It shows the notes, or why they cannot be shown, with a link to the
//! release page.

use gpui::{prelude::*, *};
use gpui_component::{
    Sizable, WindowExt,
    button::{Button, ButtonVariants},
    dialog::DialogEntrance,
    spinner::Spinner,
    text::TextView,
};
use runner::whats_new;
use runner::words::Words;
use rust_gui_testing_gpui::ProbeExt;
use std::rc::Rc;

/// What runs when the notes dialog closes.
pub type Closed = Rc<dyn Fn(&mut Window, &mut App)>;

/// Fetches the notes of a version. The app passes the network call; a GUI check passes a stub.
pub type Fetch = fn(&str) -> Result<String, String>;

/// Where the notes of the dialog come from.
pub enum Source {
    /// The notes of the release, fetched when the dialog opens. A failed fetch shows the release page.
    Fetch(Fetch),
    /// Notes that the app carries.
    Given(&'static str),
}

enum Notes {
    Loading,
    Ready(SharedString),
    Unavailable,
}

/// The content of the notes dialog. The text fills in when the fetch ends.
struct NotesView {
    words: &'static Words,
    version: String,
    notes: Notes,
    scroll: ScrollHandle,
}

impl Render for NotesView {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let w = self.words;
        match &self.notes {
            Notes::Loading => div()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(13.))
                .child(Spinner::new().small())
                .child(w.update.notes_loading)
                .probe("release-notes-loading")
                .text(w.update.notes_loading)
                .into_any_element(),
            Notes::Ready(text) => {
                let scrolled = self.scroll.clone();
                div()
                    .id("release-notes")
                    .max_h(px(380.))
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll)
                    .child(TextView::markdown("release-notes-text", text.clone()))
                    .probe("release-notes")
                    .text(text.clone())
                    .scroll_y()
                    .scroll_offset(move || scrolled.offset())
                    .into_any_element()
            }
            Notes::Unavailable => {
                let page = whats_new::release_page(&self.version);
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .text_size(px(13.))
                    .child(
                        div()
                            .child(w.update.notes_unavailable)
                            .probe("release-notes-unavailable")
                            .text(w.update.notes_unavailable),
                    )
                    .child(
                        Button::new("release-page")
                            .label(w.update.release_page_button)
                            .small()
                            .ghost()
                            .on_click(move |_, _, cx| cx.open_url(&page))
                            .probe("release-page-button"),
                    )
                    .into_any_element()
            }
        }
    }
}

/// Opens the notes dialog of `version`. `closed` runs when the dialog closes.
pub fn open(
    version: &str,
    words: &'static Words,
    source: Source,
    closed: Option<Closed>,
    window: &mut Window,
    cx: &mut App,
) {
    let notes = match source {
        Source::Fetch(_) => Notes::Loading,
        Source::Given(text) => Notes::Ready(text.into()),
    };
    let view = cx.new(|_| NotesView {
        words,
        version: version.to_owned(),
        notes,
        scroll: ScrollHandle::new(),
    });
    if let Source::Fetch(fetch) = source {
        let weak = view.downgrade();
        let version = version.to_owned();
        cx.spawn(async move |cx| {
            let result = cx
                .background_executor()
                .spawn(async move { fetch(&version) })
                .await;
            let _ = weak.update(cx, |view, cx| {
                view.notes = match result {
                    Ok(text) => Notes::Ready(text.into()),
                    Err(_) => Notes::Unavailable,
                };
                cx.notify();
            });
        })
        .detach();
    }
    let title: SharedString = (words.update.whats_new_title)(version).into();
    window.open_dialog(cx, move |dialog, _, _| {
        let closed_by_button = closed.clone();
        let mut dialog = dialog
            .title(title.clone())
            // The dialog shrinks to the window with a margin on each side when the window is narrower.
            .width(px(480.))
            // The default entrance slides on a fixed 0.25 s clock. This one follows the motion
            // setting of the theme and the system, so reduced motion and a headless check show the
            // dialog at once.
            .entrance(DialogEntrance::Fade)
            .close_button(false)
            .child(view.clone())
            .footer(
                div().flex().justify_end().child(
                    Button::new("whats-new-dialog-close")
                        .label(words.update.close_button)
                        .small()
                        .primary()
                        // The dialog runs `on_close` for Esc and a backdrop click, not for this
                        // button, so the button runs it itself.
                        .on_click(move |_, window, cx| {
                            if let Some(closed) = &closed_by_button {
                                closed(window, cx);
                            }
                            window.close_dialog(cx);
                        })
                        .probe("whats-new-dialog-close"),
                ),
            );
        if let Some(closed) = closed.clone() {
            dialog = dialog.on_close(move |_, window, cx| closed(window, cx));
        }
        dialog
    });
}
