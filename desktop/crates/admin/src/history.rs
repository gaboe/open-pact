//! The manifest head with its three views, and the history of the manifest as two cards.

use super::*;
use crate::form::EditView;
use crate::look::*;

/// The three views of the manifest screen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ManifestView {
    Form,
    Toml,
    History,
}

/// Whether the Form segment is drawn dimmed. It is dimmed while the TOML cannot be parsed or a
/// command runs. Dimming only changes the look: a click on it is refused only while a command runs.
#[derive(PartialEq, Eq)]
pub(super) enum Dimming {
    Dimmed,
    Normal,
}

impl AppView {
    /// The title, the manifest in force and the segmented choice of the view. The Form segment is
    /// dimmed while the text cannot be parsed, and every view change waits while a command runs.
    pub(super) fn manifest_head(
        &self,
        selected: ManifestView,
        form_dimming: Dimming,
        cx: &Context<Self>,
    ) -> Div {
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap_3()
            .child(title("Manifest").flex_1())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .text_size(px(13.))
                    .text_color(rgb(pal().muted))
                    .child("in force")
                    .child(hash_chip(&admin::hash(&self.active))),
            )
            .child(segmented(vec![
                segment("form", "Form", selected == ManifestView::Form)
                    .when(form_dimming == Dimming::Dimmed, |item| item.opacity(0.45))
                    .on_click(cx.listener(|this, _, window, cx| {
                        if !this.busy {
                            this.show_history = false;
                            this.switch_view(EditView::Form, window, cx);
                        }
                    })),
                segment("toml", "TOML", selected == ManifestView::Toml)
                    .when(self.busy, |item| item.opacity(0.45))
                    .on_click(cx.listener(|this, _, window, cx| {
                        if !this.busy {
                            this.show_history = false;
                            this.switch_view(EditView::Toml, window, cx);
                        }
                    })),
                segment("history-view", "History", selected == ManifestView::History).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.show_history = true;
                        cx.notify();
                    }),
                ),
            ]))
    }

    pub(super) fn manifest_history(&self, cx: &Context<Self>) -> Div {
        let mut view = column().gap(px(14.)).child(self.manifest_head(
            ManifestView::History,
            Dimming::Normal,
            cx,
        ));
        let Some(history) = &self.history else {
            return view
                .child(note("No history synced yet."))
                .child(self.history_footer(None, cx));
        };
        for warning in &history.warnings {
            view = view.child(
                card()
                    .flex_row()
                    .items_start()
                    .gap_3()
                    .bg(rgb(pal().bad_wash))
                    .text_color(rgb(pal().bad_ink))
                    .child(warning.clone()),
            );
        }
        let mut versions = card().child(card_head(IconName::FileText, "History", None));
        for (i, version) in history.versions.iter().enumerate() {
            let selected = Restore::Server(version.clone());
            versions = versions.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .py(px(10.))
                    .border_t_1()
                    .border_color(rgb(pal().rule_2))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(format!("Version {}", version.version)),
                                    )
                                    .when(version.active, |line| {
                                        line.child(pill("Active", Tone::Good))
                                    }),
                            )
                            .child(note(format!(
                                "{} · {}",
                                readable_local(&runner::words::EN, &version.created_at),
                                version.note
                            ))),
                    )
                    .child(
                        Button::new(("server-restore", i))
                            .label("Restore")
                            .small()
                            .disabled(self.busy || version.active)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.run(Operation::PreviewRestore(selected.clone()), window, cx)
                            })),
                    ),
            );
        }
        let mut backups = card().child(card_head(IconName::HardDrive, "Local backups", None));
        for (i, backup) in history.backups.iter().enumerate() {
            let selected = Restore::Local(backup.clone());
            backups = backups.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .py(px(10.))
                    .border_t_1()
                    .border_color(rgb(pal().rule_2))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .font_family(mono())
                            .text_size(px(12.5))
                            .child(
                                backup
                                    .path
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .into_owned(),
                            ),
                    )
                    .child(
                        Button::new(("local-restore", i))
                            .label("Restore")
                            .small()
                            .disabled(self.busy)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.run(Operation::PreviewRestore(selected.clone()), window, cx)
                            })),
                    ),
            );
        }
        view.child(
            div()
                .flex()
                .flex_wrap()
                .items_start()
                .gap(px(14.))
                .child(versions.flex_1().min_w(px(320.)))
                .child(backups.flex_1().min_w(px(320.))),
        )
        .child(self.history_footer(Some(history), cx))
    }

    /// When the history was synced, and the two buttons that act on it.
    fn history_footer(&self, history: Option<&History>, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_3()
            .child(div().flex_1().min_w_0().child(note(match history {
                Some(history) => format!(
                    "Last sync {}",
                    readable_local(&runner::words::EN, &history.synced_at)
                ),
                None => String::new(),
            })))
            .child(
                Button::new("open-backups")
                    .label("Open folder")
                    .small()
                    .on_click(
                        cx.listener(|this, _, _, cx| cx.reveal_path(&this.admin.backup_dir())),
                    ),
            )
            .child(
                Button::new("sync")
                    .label("Sync now")
                    .small()
                    .disabled(self.busy)
                    .on_click(
                        cx.listener(|this, _, window, cx| this.run(Operation::Sync, window, cx)),
                    ),
            )
    }
}
