//! The overview: one hero card for the fleet, then only what needs the operator.

use super::*;
use crate::devices::TabStop;
use crate::look::*;
use runner::fleet::{self, Standing};

/// How many devices a card of the overview lists before it says how many more there are.
const SHOWN: usize = 5;

impl AppView {
    pub(super) fn overview_screen(&self, cx: &Context<Self>) -> Div {
        let mut view = column().gap(px(14.));
        let Some(overview) = &self.overview else {
            return view.child(title("Gateway"));
        };
        let w = &words::ADMIN;
        let ready = admin::ready(&overview.deployment);
        let hash = overview.gateway.manifest_hash.clone();
        let copy = hash.clone();
        let version = overview.gateway.version.clone();
        let counts = fleet::counts(&overview.devices);
        let total: usize = counts.iter().sum();
        let tone_color = |standing: Standing| match standing {
            Standing::Compliant => pal().good,
            Standing::InGrace => pal().warn,
            Standing::NonCompliant => pal().bad,
            Standing::Inactive => pal().idle,
        };
        let arcs = if total == 0 {
            weighted_arcs(&[(1, pal().ring_track)])
        } else {
            weighted_arcs(
                &Standing::ALL
                    .iter()
                    .zip(counts)
                    .map(|(standing, count)| (count, tone_color(*standing)))
                    .collect::<Vec<_>>(),
            )
        };
        let legend = div()
            .flex()
            .flex_wrap()
            .gap_x(px(26.))
            .gap_y(px(8.))
            .mt(px(12.))
            .children(Standing::ALL.iter().zip(counts).map(|(standing, count)| {
                div()
                    .debug_selector(move || format!("standing-count {standing:?}"))
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .text_size(px(11.5))
                            .text_color(rgb(pal().muted))
                            .child(
                                div()
                                    .size(px(8.))
                                    .rounded_full()
                                    .bg(rgb(tone_color(*standing))),
                            )
                            .child(fleet::label(w, *standing)),
                    )
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::MEDIUM)
                            .child(count.to_string()),
                    )
            }));
        let fact = |name: &'static str, value: Div| {
            div()
                .flex()
                .flex_col()
                .gap(px(1.))
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(rgb(pal().muted))
                        .child(name),
                )
                .child(value)
        };
        let value = |text: String| {
            div()
                .text_size(px(15.))
                .font_weight(FontWeight::MEDIUM)
                .child(text)
        };
        let hero = card()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap(px(22.))
            .px(px(20.))
            .py(px(18.))
            .child(ring(
                96.,
                9.,
                arcs,
                div()
                    .text_size(px(26.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(total.to_string()),
            ))
            .child(
                div()
                    .flex_1()
                    .min_w(px(260.))
                    .child(
                        div()
                            .text_size(px(20.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(w.fleet.devices_heading),
                    )
                    .child(
                        div()
                            .mt(px(3.))
                            .text_size(px(12.))
                            .text_color(rgb(pal().muted))
                            .child(devices_summary(&overview.gateway.devices)),
                    )
                    .child(legend),
            )
            .child(
                div()
                    .self_stretch()
                    .w(px(1.))
                    .mx(px(4.))
                    .bg(rgb(pal().rule)),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_x(px(28.))
                    .gap_y(px(12.))
                    .max_w(px(300.))
                    .child(fact(
                        "Version",
                        value(if version.starts_with('v') {
                            version
                        } else {
                            format!("v{version}")
                        }),
                    ))
                    .child(fact(
                        "Automatic approval",
                        value(if overview.gateway.auto_approve {
                            "On".into()
                        } else {
                            "Off".into()
                        }),
                    ))
                    .child(fact(
                        "Manifest in force",
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(hash_chip(&hash))
                            .child(
                                ghost("copy-hash", "Copy")
                                    .xsmall()
                                    .tooltip(hash.clone())
                                    .on_click(cx.listener(move |_, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy.clone(),
                                        ))
                                    })),
                            ),
                    )),
            );
        view = view
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(title("Gateway").flex_1())
                    .child(pill(
                        if ready {
                            "Running"
                        } else {
                            "Gateway is not ready"
                        },
                        if ready { Tone::Good } else { Tone::Warn },
                    )),
            )
            .child(hero)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_start()
                    .gap(px(14.))
                    .child(self.failing_card(cx).flex_1().min_w(px(340.)))
                    .child(
                        column()
                            .gap(px(14.))
                            .flex_1()
                            .min_w(px(340.))
                            .max_w(px(460.))
                            .child(self.waiting_card(cx))
                            .child(self.latest_card(cx)),
                    ),
            );
        view.child(
            column()
                .gap_1()
                .child(runs("runs", "kubectl get deploy/open-pact-gateway -o json"))
                .child(runs(
                    "and",
                    "kubectl exec deploy/open-pact-gateway -- open-pact-gateway devices list --json",
                )),
        )
    }

    /// The approved devices that fail a control, the ones past their time first.
    fn failing_card(&self, cx: &Context<Self>) -> Div {
        let w = &words::ADMIN;
        let devices = self
            .overview
            .as_ref()
            .map(|overview| fleet::failing_devices(&overview.devices))
            .unwrap_or_default();
        let mut card = card().child(card_head(
            IconName::TriangleAlert,
            w.failing.label,
            Some((devices.len(), Tone::Warn)),
        ));
        if devices.is_empty() {
            return card.child(note(w.fleet.no_failing));
        }
        for (index, device) in devices.iter().take(SHOWN).enumerate() {
            let key = DeviceKey::of(device);
            let controls = device
                .failing
                .iter()
                .map(|failing| control_label(w, &failing.control, None))
                .collect::<Vec<_>>()
                .join(", ");
            // The name follows the device, not the row, so a refresh that reorders the list keeps it.
            let name: SharedString = format!("overview-{}", Self::row_name(&key)).into();
            let handle = self.handle(name.clone(), TabStop::Stop, cx);
            if index == 0 {
                self.note_first_row(name.clone());
            }
            card = card.child(
                div().border_t_1().border_color(rgb(pal().rule_2)).child(
                    row_button(("overview-failing", index), &handle)
                        .flex()
                        .items_center()
                        .gap(px(16.))
                        .px(px(4.))
                        .py(px(9.))
                        .hover(|row| row.bg(rgb(pal().row_hover)))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.open_device_panel(
                                key.clone(),
                                Some((Screen::Overview, name.clone())),
                                window,
                                cx,
                            )
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .font_weight(FontWeight::MEDIUM)
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .child(device.note.clone()),
                                )
                                .child(
                                    div()
                                        .mt(px(2.))
                                        .text_size(px(12.))
                                        .text_color(rgb(pal().ink_2))
                                        .child(controls),
                                ),
                        )
                        .child(standing_pill(w, device))
                        .child(
                            fix_cell(w, fleet::time_to_fix(device, self.now()))
                                .w(px(170.))
                                .flex_none(),
                        ),
                ),
            );
        }
        if devices.len() > SHOWN {
            card = card.child(
                div()
                    .pt(px(8.))
                    .child(note((w.fleet.more)(devices.len() - SHOWN))),
            );
        }
        card
    }

    /// The devices that wait for approval, with the button that asks for it.
    fn waiting_card(&self, cx: &Context<Self>) -> Div {
        let w = &words::ADMIN;
        let Some(overview) = &self.overview else {
            return card();
        };
        let waiting: Vec<&Device> = overview
            .devices
            .iter()
            .filter(|device| device.state == "pending")
            .collect();
        let mut card = card().child(card_head(
            IconName::UserPlus,
            w.fleet.waiting,
            Some((waiting.len(), Tone::Info)),
        ));
        if waiting.is_empty() {
            return card.child(note(w.fleet.no_waiting));
        }
        for (index, device) in waiting.iter().take(SHOWN).enumerate() {
            let selected = (*device).clone();
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .py(px(10.))
                    .border_t_1()
                    .border_color(rgb(pal().rule_2))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(device.note.clone()),
                            )
                            .child(
                                div()
                                    .font_family(mono())
                                    .text_size(px(11.5))
                                    .text_color(rgb(pal().muted))
                                    .child(device.code.clone()),
                            ),
                    )
                    .when(!overview.gateway.auto_approve, |row| {
                        row.child(
                            Button::new(("overview-approve", index))
                                .label("Approve")
                                .primary()
                                .small()
                                .disabled(self.busy)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if this.busy || this.dialog.is_some() {
                                        return;
                                    }
                                    this.dialog = Some(Dialog::Approve(selected.clone()));
                                    cx.notify();
                                })),
                        )
                    }),
            );
        }
        if waiting.len() > SHOWN {
            card = card.child(note((w.fleet.more)(waiting.len() - SHOWN)));
        }
        if !overview.gateway.auto_approve {
            card = card.child(
                div()
                    .mt(px(4.))
                    .pt(px(10.))
                    .border_t_1()
                    .border_color(rgb(pal().rule_2))
                    .child(note("The device will be allowed to send results.")),
            );
        }
        card
    }

    /// The newest results; a row opens the results of its device.
    fn latest_card(&self, cx: &Context<Self>) -> Div {
        let w = &words::ADMIN;
        let Some(overview) = &self.overview else {
            return card();
        };
        let latest = admin::latest_results(&overview.devices);
        let mut card = card().child(
            card_head(IconName::CircleCheck, w.fleet.latest_results, None).child(
                div()
                    .debug_selector(|| "latest-results-button".into())
                    .child(ghost("all-results", "Results").xsmall().on_click(
                        cx.listener(|this, _, window, cx| this.show_all_results(window, cx)),
                    )),
            ),
        );
        if latest.is_empty() {
            return card.child(note(w.fleet.no_results));
        }
        // The Results screen lists results, so the count leaves out the devices that sent none.
        let with_results = admin::results_shown(overview.result_rows, &latest);
        let more = with_results.saturating_sub(SHOWN);
        for (index, device) in latest.into_iter().take(SHOWN).enumerate() {
            let result = result_text(device.last_result.as_ref());
            // A refused result says why, as the first overview did.
            let reasons = reasons_text(device.last_reasons.as_ref());
            let reasons =
                (result_tone(&result) == Tone::Bad && !reasons.is_empty()).then_some(reasons);
            let code = device.code.clone();
            let handle = self.handle(format!("latest-{index}"), TabStop::Stop, cx);
            card = card.child(
                div().border_t_1().border_color(rgb(pal().rule_2)).child(
                    row_button(("latest-result", index), &handle)
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .px(px(4.))
                        .py(px(7.))
                        .hover(|row| row.bg(rgb(pal().row_hover)))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.show_device_results(code.clone(), window, cx);
                        }))
                        .child(
                            div()
                                .w(px(96.))
                                .flex_none()
                                .text_size(px(12.))
                                .text_color(rgb(pal().muted))
                                .child(
                                    device
                                        .last_claim_at
                                        .as_deref()
                                        .map(|text| readable_local(w, text))
                                        .unwrap_or_else(|| "–".into()),
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .font_weight(FontWeight::MEDIUM)
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .child(device.note.clone()),
                                )
                                .children(reasons.map(|text| {
                                    div()
                                        .debug_selector(move || format!("latest-reason {index}"))
                                        .mt(px(2.))
                                        .text_size(px(12.))
                                        .text_color(rgb(pal().ink_2))
                                        .child(text)
                                })),
                        )
                        .child(pill(result.clone(), result_tone(&result))),
                ),
            );
        }
        if more > 0 {
            card =
                card.child(
                    div()
                        .debug_selector(|| "latest-show-all".into())
                        .pt(px(6.))
                        .child(
                            ghost("all-results-more", (w.fleet.show_all)(with_results))
                                .xsmall()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.show_all_results(window, cx)
                                })),
                        ),
                );
        }
        card
    }
}
