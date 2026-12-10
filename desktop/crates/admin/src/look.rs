//! The pieces that the overview, the device list and the panels share: the head of a card, the
//! pills of a device and its time to fix. Every colour comes from the palette.

use gpui::{prelude::*, *};
use gpui_component::Icon;
use gpui_kit_assets::IconName;
use runner::{
    admin::Device,
    desktop::*,
    fleet::{self, Fix},
    text::*,
    words::Words,
};

/// The head of a card: an icon, the name, and a count pill when there is one.
pub fn card_head(icon: IconName, name: &str, count: Option<(usize, Tone)>) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(8.))
        .mb(px(6.))
        .child(
            Icon::new(icon)
                .flex_none()
                .size(px(15.))
                .text_color(rgb(pal().ink_2)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(13.5))
                .font_weight(FontWeight::SEMIBOLD)
                .child(name.to_owned()),
        )
        .children(count.map(|(count, tone)| pill(count.to_string(), tone)))
}

/// The pill of a device's standing; a dash when the gateway reported none or the device is not
/// approved.
pub fn standing_pill(w: &Words, device: &Device) -> Div {
    match fleet::standing_of(device).filter(|_| device.state == "approved") {
        Some(standing) => pill(fleet::label(w, standing), standing.tone()),
        None => div().text_color(rgb(pal().muted)).child("–"),
    }
}

/// Whether a cell's text may wrap onto a second line.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TextFlow {
    Wrap,
    NoWrap,
}

/// The time to fix of a device as text over a bar: the deadline over the share of the grace that
/// has gone, or that the time is over. A dash when there is none.
pub fn fix_cell(w: &Words, fix: Option<Fix>) -> Div {
    fix_cell_in(w, fix, TextFlow::NoWrap)
}

/// `fix_cell`, whose text may wrap onto a second line when `flow` is `TextFlow::Wrap`, for a cell
/// that is narrower than the deadline.
pub fn fix_cell_in(w: &Words, fix: Option<Fix>, flow: TextFlow) -> Div {
    let text = |text: String, color: u32| {
        div()
            .text_size(px(11.5))
            .text_color(rgb(color))
            .when(flow == TextFlow::NoWrap, |text| text.whitespace_nowrap())
            .child(text)
    };
    match fix {
        None => div().text_color(rgb(pal().muted)).child("–"),
        Some(Fix::Over) => div()
            .flex()
            .flex_col()
            .gap(px(5.))
            .child(
                text(w.fleet.time_over.to_owned(), pal().bad_ink)
                    .debug_selector(|| "time-over".into()),
            )
            .child(bar(1., pal().bad)),
        Some(Fix::Until { deadline, used }) => div()
            .flex()
            .flex_col()
            .gap(px(5.))
            .child(text(
                (w.fleet.deadline)(&readable_local(w, &deadline)),
                pal().ink_2,
            ))
            .child(bar(used, pal().warn)),
    }
}

/// A row that is a tab stop: Enter or Space acts as a click. Tab shows the focus as a ring in the
/// accent colour; the border is there all the time, clear, so the row does not move.
pub fn row_button(id: impl Into<ElementId>, handle: &FocusHandle) -> Stateful<Div> {
    div()
        .id(id)
        .track_focus(handle)
        .rounded(px(6.))
        .border_1()
        .border_color(rgba(pal().transparent))
        .focus_visible(|row| row.border_color(rgb(pal().blue)))
}

/// A column header of a card table.
pub fn th(text: &'static str) -> Div {
    div()
        .text_size(px(11.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(pal().muted))
        .child(text)
}
