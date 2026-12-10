//! The side panel of the Devices screen: one device, or a new invitation. It opens beside the list,
//! so the list stays in view while the operator reads why a device fails.

use super::*;
use crate::devices::TabStop;
use gpui_component::Icon;
use runner::fleet::{self, Fix, Standing};
use runner::text::failing_detail_at;

/// The width of the side panel.
pub(super) const PANEL_WIDTH: f32 = 452.;

impl AppView {
    /// The shell of the panel: a column that scrolls and takes the focus as a container. Escape
    /// closes it from the root of the window, after an open dialog has taken its own.
    fn panel_shell(&self, name: &'static str, cx: &Context<Self>) -> Stateful<Div> {
        let handle = self.handle("panel", TabStop::Skip, cx);
        div()
            .id(name)
            .track_focus(&handle)
            .flex()
            .flex_col()
            .gap(px(10.))
            .w(px(PANEL_WIDTH))
            .flex_none()
            .h_full()
            .overflow_y_scroll()
            .px(px(18.))
            .py(px(24.))
    }

    /// The head of a panel: its heading and the close button.
    fn panel_head(&self, heading: Div, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(heading.flex_1().min_w_0())
            .child(
                Button::new("panel-close")
                    .icon(IconName::X)
                    .ghost()
                    .small()
                    .tooltip(words::ADMIN.fleet.close)
                    // The icon has no text, so a screen reader needs the name.
                    .accessibility_label("Close panel")
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, _, cx| this.close_panel(cx))),
            )
    }

    pub(super) fn panel_view(&self, panel: &Panel, cx: &Context<Self>) -> Stateful<Div> {
        match panel {
            Panel::Device(key) => self.device_panel(key, cx),
            Panel::Invitation(invitation) => self.invitation_panel(invitation.as_ref(), cx),
        }
    }

    fn device_panel(&self, key: &DeviceKey, cx: &Context<Self>) -> Stateful<Div> {
        let w = &words::ADMIN;
        let shell = self.panel_shell("device-panel", cx);
        let Some(device) = self
            .overview
            .as_ref()
            .and_then(|overview| listed_device(&overview.devices, key))
            .cloned()
        else {
            return shell
                .child(self.panel_head(div(), cx))
                .child(note("This device is no longer listed."));
        };
        let now = self.now();
        let fix = fleet::time_to_fix(&device, now);
        let over = matches!(fix, Some(Fix::Over));
        let standing = fleet::standing_of(&device).filter(|_| device.state == "approved");
        let failing = device.failing.len();
        let fix_color = if over { pal().bad } else { pal().warn };
        let colors = if failing > 0 {
            vec![fix_color; failing]
        } else if standing == Some(Standing::Compliant) {
            vec![pal().good]
        } else {
            vec![pal().ring_track]
        };
        let centre =
            if failing > 0 {
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .text_color(rgb(if over { pal().bad_ink } else { pal().warn_ink }))
                    .child(
                        div()
                            .text_size(px(22.))
                            .line_height(px(22.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(failing.to_string()),
                    )
                    .child(div().text_size(px(10.)).line_height(px(10.)).child(
                        (w.issue.ring_rules)(i64::try_from(failing).unwrap_or(i64::MAX)),
                    ))
                    .into_any_element()
            } else if standing == Some(Standing::Compliant) {
                Icon::new(IconName::Check)
                    .w(px(28.))
                    .h(px(28.))
                    .text_color(rgb(pal().good))
                    .into_any_element()
            } else {
                div().into_any_element()
            };
        let heading = standing.map_or_else(
            || device_state_label(&device),
            |s| fleet::label(w, s).to_owned(),
        );
        let last = device
            .last_claim_at
            .as_deref()
            .map(|text| readable_local(w, text))
            .unwrap_or_else(|| "Never".into());
        let result = result_text(device.last_result.as_ref());
        let hero = card()
            .flex_row()
            .items_center()
            .gap(px(16.))
            .p(px(18.))
            .child(status_ring(colors, centre))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(3.))
                    .child(
                        div()
                            .text_size(px(18.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(heading),
                    )
                    .child(note(format!("Last report {last} · {result}")))
                    .children(
                        device
                            .access_until
                            .as_deref()
                            .map(|text| note(format!("Access until {}", readable_local(w, text)))),
                    )
                    .children(match &fix {
                        Some(Fix::Until { deadline, .. }) => {
                            Some(note((w.fleet.deadline)(&readable_local(w, deadline))))
                        }
                        Some(Fix::Over) => Some(note(w.fleet.time_over.to_owned())),
                        None => None,
                    }),
            );
        let head = self.panel_head(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(code(device.code.clone()))
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(15.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(device.note.clone()),
                ),
            cx,
        );
        let mut shell = shell.child(head).child(hero);
        for control in &device.failing {
            let used = fleet::time_to_fix(&fleet_one(&device, control), now);
            let (used_fraction, color) = match used {
                Some(Fix::Until { used, .. }) => (used, pal().warn),
                Some(Fix::Over) => (1., pal().bad),
                None => (0., pal().warn),
            };
            let grace = grace_text(control)
                .map(|text| labelled_value(w.fleet.grace, text, pal().ink, None));
            let id = control.control.clone();
            shell = shell.child(
                card()
                    .debug_selector(move || format!("failing-card {id}"))
                    .gap(px(10.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Icon::new(
                                    control_icon(&control.control).unwrap_or(GENERIC_CONTROL_ICON),
                                )
                                .flex_none()
                                .size_4()
                                .text_color(rgb(pal().ink_2)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(control_label(w, &control.control, None)),
                            )
                            .child(pill(
                                w.fleet.fail,
                                if used_fraction >= 1. {
                                    Tone::Bad
                                } else {
                                    Tone::Warn
                                },
                            )),
                    )
                    .children(grace)
                    .child(note(failing_detail_at(w, control, now)))
                    .when(control.deadline.is_some(), |card| {
                        card.child(bar(used_fraction, color))
                    }),
            );
        }
        let rows: Vec<(&'static str, Vec<String>)> = device_detail_rows(&device)
            .into_iter()
            .filter(|(label, _)| *label != "Standing")
            .collect();
        let count = rows.len();
        shell = shell.child(card().py(px(4.)).children(rows.into_iter().enumerate().map(
            |(index, (label, lines))| {
                let value = column()
                    .gap_1()
                    .items_end()
                    .children(lines.into_iter().map(|line| div().child(line)));
                card_row(label, value, index + 1 == count, false)
                    .debug_selector(move || format!("detail-row {label}"))
            },
        )));
        let show_code = device.code.clone();
        let revoke_target = device.clone();
        let mut buttons = actions().mt_auto().child(
            Button::new("device-results")
                .label("Show results")
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.drop_panel();
                    this.show_device_results(show_code.clone(), window, cx);
                })),
        );
        if device.state == "approved" {
            buttons = buttons.child(
                Button::new("device-revoke")
                    .label("Revoke")
                    .danger()
                    .disabled(self.busy)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.dialog = Some(Dialog::Revoke(revoke_target.clone()));
                        cx.notify();
                    })),
            );
        }
        shell.child(buttons).child(self.notices())
    }

    fn invitation_panel(
        &self,
        invitation: Option<&Invitation>,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let shell = self.panel_shell("invitation-panel", cx);
        let heading = div()
            .text_size(px(18.))
            .font_weight(FontWeight::SEMIBOLD)
            .child("New invitation");
        let close = Button::new("cancel")
            .label("Close")
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, _, cx| this.close_panel(cx)));
        let form = card()
            .gap(px(14.))
            .child(
                column()
                    .gap_1p5()
                    .child(label("Note for you"))
                    .child(Input::new(&self.invitation_note)),
            )
            .child(
                column()
                    .gap_1p5()
                    .child(label("Valid for"))
                    .child(segmented(
                        [("24h", "24 h"), ("72h", "72 h"), ("7d", "7 days")]
                            .into_iter()
                            .enumerate()
                            .map(|(i, (ttl, name))| {
                                segment(("ttl", i), name, self.ttl == ttl).on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.ttl = ttl.into();
                                        cx.notify();
                                    },
                                ))
                            })
                            .collect(),
                    )),
            );
        let mut shell = shell.child(self.panel_head(heading, cx)).child(form);
        if let Some(invitation) = invitation {
            let copy = self.handle("copy-invitation", TabStop::Skip, cx);
            let text = invitation.invitation.clone();
            shell = shell
                .child(
                    card()
                        .gap(px(10.))
                        .child(label("Send this line to the person"))
                        .child(
                            div()
                                .px(px(12.))
                                .py(px(10.))
                                .rounded(px(8.))
                                .bg(rgb(pal().blue_wash))
                                .text_color(rgb(pal().blue_ink))
                                .font_family(mono())
                                .text_size(px(12.5))
                                .child(invitation.invitation.clone()),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_1p5()
                                .text_size(px(12.))
                                .text_color(rgb(pal().muted))
                                .child(div().min_w_0().child(format!(
                                    "Expires {}. Tell them the company key fingerprint by another channel if they ask:",
                                    readable_local(&runner::words::EN, &invitation.expires_at)
                                )))
                                .child(code(invitation.company_key_fingerprint.clone())),
                        ),
                )
                .child(
                    actions().mt_auto().child(close).child(
                        // The wrapper takes the focus when the invitation appears; the next
                        // frame moves it to the button inside.
                        div().track_focus(&copy).child(
                            Button::new("copy")
                                .label("Copy invitation")
                                .primary()
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(text.clone()))
                                })),
                        ),
                    ),
                );
        } else {
            shell = shell
                .child(runs(
                    "runs",
                    format!(
                        "kubectl exec deploy/open-pact-gateway -- open-pact-gateway invite --ttl {} {} --json",
                        shell_quote(&self.ttl),
                        shell_quote(&format!("--note={}", self.invitation_note.read(cx).value()))
                    ),
                ))
                .child(
                    actions().mt_auto().child(close).child(
                        Button::new("create")
                            .label("Create invitation")
                            .primary()
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.run(
                                    Operation::Invite(
                                        this.ttl.clone(),
                                        this.invitation_note.read(cx).value().to_string(),
                                    ),
                                    window,
                                    cx,
                                );
                            })),
                    ),
                );
        }
        shell.child(self.notices())
    }
}

/// A device with one failing control only, to read its time to fix on its own.
fn fleet_one(device: &Device, control: &runner::admin::FailingControl) -> Device {
    let mut one = device.clone();
    one.failing = vec![control.clone()];
    one
}

/// The grace a control had: the span from its start to its deadline, as "7 days", "1 day 12 h" or
/// "2 h".
fn grace_text(control: &runner::admin::FailingControl) -> Option<String> {
    grace_in(&runner::words::EN, control)
}

fn grace_in(w: &runner::words::Words, control: &runner::admin::FailingControl) -> Option<String> {
    let first = open_pact_core::timestamp::parse_rfc3339(&control.first_failed_at)?;
    let deadline = open_pact_core::timestamp::parse_rfc3339(control.deadline.as_deref()?)?;
    let span = deadline - first;
    let (days, hours) = (span.whole_days(), span.whole_hours() % 24);
    let parts: Vec<String> = [(days, "d"), (hours, "h")]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, unit)| duration_text(w, &format!("{count}{unit}")))
        .collect();
    Some(if parts.is_empty() {
        duration_text(w, "1h")
    } else {
        parts.join(" ")
    })
}

#[cfg(test)]
mod tests {
    use super::grace_in;
    use runner::admin::FailingControl;
    use runner::words::{CS, EN};

    /// A control that began to fail at 2026-11-10 08:00 UTC and has `deadline`.
    fn grace(deadline: &str) -> FailingControl {
        FailingControl {
            control: "firewall".into(),
            first_failed_at: "2026-11-10T08:00:00Z".into(),
            deadline: Some(deadline.into()),
        }
    }

    #[test]
    fn the_grace_reads_in_days_and_hours_with_the_right_plural() {
        for (deadline, text) in [
            ("2026-11-11T08:00:00Z", "1 day"),
            ("2026-11-11T20:00:00Z", "1 day 12 h"),
            ("2026-11-12T08:00:00Z", "2 days"),
            ("2026-11-17T08:00:00Z", "7 days"),
            ("2026-11-12T10:00:00Z", "2 days 2 h"),
            ("2026-11-10T10:00:00Z", "2 h"),
            ("2026-11-10T08:00:00Z", "1 h"),
        ] {
            assert_eq!(
                grace_in(&EN, &grace(deadline)).as_deref(),
                Some(text),
                "{deadline}"
            );
        }
    }

    #[test]
    fn the_czech_grace_has_the_czech_plural() {
        for (deadline, text) in [
            ("2026-11-11T08:00:00Z", "1 den"),
            ("2026-11-11T20:00:00Z", "1 den 12 h"),
            ("2026-11-13T08:00:00Z", "3 dny"),
            ("2026-11-15T08:00:00Z", "5 dní"),
        ] {
            assert_eq!(
                grace_in(&CS, &grace(deadline)).as_deref(),
                Some(text),
                "{deadline}"
            );
        }
    }
}
