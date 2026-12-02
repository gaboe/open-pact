//! The device list as a card table, and the side panel that shows one device or a new invitation.

use super::*;
use crate::look::*;
use runner::fleet;

impl AppView {
    /// The focus handle kept under `name`. A row is a tab stop; a container is not.
    pub(super) fn handle(
        &self,
        name: impl Into<SharedString>,
        tab_stop: bool,
        cx: &App,
    ) -> FocusHandle {
        self.handles
            .borrow_mut()
            .entry(name.into())
            .or_insert_with(|| cx.focus_handle().tab_stop(tab_stop))
            .clone()
    }

    /// The name of the focus handle of a device row.
    pub(super) fn row_name(key: &DeviceKey) -> SharedString {
        format!("row-{}-{}", key.pseudonym, key.manifest_hash).into()
    }

    /// Opens the panel of a device. `back` names the control that gets the focus when it closes.
    pub(super) fn open_device_panel(
        &mut self,
        key: DeviceKey,
        back: Option<SharedString>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy || self.dialog.is_some() {
            return;
        }
        // The list shows the tab of the device, so the row of its panel is in view.
        let tab = self
            .overview
            .as_ref()
            .and_then(|overview| listed_device(&overview.devices, &key))
            .filter(|device| !in_tab(device, &self.device_filter))
            .map(|device| {
                if is_inactive(device) {
                    "inactive".to_owned()
                } else {
                    device.state.clone()
                }
            });
        if let Some(tab) = tab {
            self.device_filter = tab;
        }
        self.screen = Screen::Devices;
        self.panel_back = back.or_else(|| Some(Self::row_name(&key)));
        self.panel = Some(Panel::Device(key));
        self.focus_request = Some(FocusRequest::Panel);
        cx.notify();
    }

    /// Opens the panel of a new invitation.
    fn open_invitation_panel(&mut self, cx: &mut Context<Self>) {
        self.panel = Some(Panel::Invitation(None));
        self.panel_back = Some("invite".into());
        self.focus_request = Some(FocusRequest::InvitationNote);
        cx.notify();
    }

    /// Closes the panel. The focus goes back to the control that opened it.
    pub(super) fn close_panel(&mut self, cx: &mut Context<Self>) {
        if self.panel.take().is_some() {
            self.focus_request = self.panel_back.take().map(FocusRequest::Back);
        }
        cx.notify();
    }

    /// Closes the panel of a device that is no longer in the overview.
    pub(super) fn close_gone_panel(&mut self) {
        let gone = match (&self.panel, &self.overview) {
            (Some(Panel::Device(key)), Some(overview)) => {
                listed_device(&overview.devices, key).is_none()
            }
            (Some(Panel::Device(_)), None) => true,
            _ => false,
        };
        if gone {
            self.panel = None;
            self.panel_back = None;
        }
    }

    /// The notes and the error of the last operation.
    pub(super) fn notices(&self) -> Div {
        column()
            .gap(px(10.))
            .children(self.status.clone().map(note))
            .children(
                self.error
                    .clone()
                    .map(|error| banner(error, pal().bad, pal().bad_wash)),
            )
    }

    pub(super) fn devices_screen(&self, cx: &Context<Self>) -> Div {
        let w = &words::ADMIN;
        let devices = self
            .overview
            .as_ref()
            .map(|overview| overview.devices.as_slice())
            .unwrap_or_default();
        let count = |tab: &str| devices.iter().filter(|d| in_tab(d, tab)).count();
        let narrow = self.panel.is_some();
        let now = fleet::clock(self.clock.as_deref());
        let selected_key = match &self.panel {
            Some(Panel::Device(key)) => Some(key.clone()),
            _ => None,
        };
        let invite = self.handle("invite", false, cx);
        let head = div()
            .flex()
            .items_center()
            .gap_3()
            .child(title("Devices").flex_1())
            .child(
                div().track_focus(&invite).child(
                    Button::new("invite")
                        .label("New invitation")
                        .primary()
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| this.open_invitation_panel(cx))),
                ),
            );
        let filter = segmented(
            [
                ("pending", "Waiting"),
                ("approved", "Approved"),
                ("inactive", "Inactive"),
                ("revoked", "Revoked"),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (state, name))| {
                segment(
                    ("filter", i),
                    format!("{name} {}", count(state)),
                    self.device_filter == state,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.device_filter = state.into();
                    cx.notify();
                }))
            })
            .collect(),
        );
        let columns = |device: Div, standing: Div, report: Div, result: Div, fix: Div| {
            div()
                .flex()
                .items_center()
                .gap(px(14.))
                .child(device.flex_1().min_w(px(150.)))
                .child(standing.w(px(112.)).flex_none())
                .when(!narrow, |row| {
                    row.child(report.w(px(140.)).flex_none())
                        .child(result.w(px(100.)).flex_none())
                })
                .child(fix.w(px(180.)).flex_none())
        };
        let mut table = card().p(px(0.)).overflow_hidden().child(
            div()
                .flex()
                .items_center()
                .gap(px(14.))
                .px(px(16.))
                .py(px(9.))
                .child(
                    columns(
                        th("Device"),
                        th("Standing"),
                        th("Last report"),
                        th("Result"),
                        th("Time to fix"),
                    )
                    .flex_1(),
                )
                .child(div().w(px(78.)).flex_none()),
        );
        if let Some(overview) = &self.overview {
            let shown: Vec<&Device> = fleet::failing_first(&overview.devices)
                .into_iter()
                .filter(|d| in_tab(d, &self.device_filter))
                .collect();
            if shown.is_empty() {
                table = table.child(
                    div()
                        .px(px(16.))
                        .py(px(14.))
                        .border_t_1()
                        .border_color(rgb(pal().rule_2))
                        .child(note("No devices in this list.")),
                );
            }
            for (i, device) in shown.into_iter().enumerate() {
                let selected = device.clone();
                let opened = DeviceKey::of(device);
                let is_open = selected_key.as_ref() == Some(&opened);
                let result = result_text(device.last_result.as_ref());
                let reasons = reasons_text(device.last_reasons.as_ref());
                let action = if device.state == "pending" && !overview.gateway.auto_approve {
                    Some(
                        Button::new(("approve", i))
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
                            }))
                            .into_any_element(),
                    )
                } else if device.state == "approved" {
                    Some(
                        Button::new(("revoke", i))
                            .label("Revoke")
                            .danger()
                            .outline()
                            .small()
                            .disabled(self.busy)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.busy || this.dialog.is_some() {
                                    return;
                                }
                                this.dialog = Some(Dialog::Revoke(selected.clone()));
                                cx.notify();
                            }))
                            .into_any_element(),
                    )
                } else {
                    None
                };
                let handle = self.handle(Self::row_name(&opened), true, cx);
                let info = columns(
                    div()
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
                                .font_family(mono())
                                .text_size(px(11.5))
                                .text_color(rgb(pal().muted))
                                .child(device.code.clone()),
                        )
                        .when(!reasons.is_empty() && !narrow, |cell| {
                            cell.child(note(reasons))
                        }),
                    div().flex().child(standing_pill(w, device)),
                    div().text_color(rgb(pal().ink_2)).child(
                        device
                            .last_claim_at
                            .as_deref()
                            .map(|text| readable_local(w, text))
                            .unwrap_or_else(|| "–".into()),
                    ),
                    div()
                        .flex()
                        .child(pill(result.clone(), result_tone(&result))),
                    fix_cell(w, fleet::time_to_fix(device, now)),
                );
                table = table.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(14.))
                        .px(px(16.))
                        .min_h(px(46.))
                        .border_t_1()
                        .border_color(rgb(pal().rule_2))
                        .relative()
                        .when(is_open, |row| {
                            row.bg(rgb(pal().blue_wash)).child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .bottom_0()
                                    .left_0()
                                    .w(px(3.))
                                    .bg(rgb(pal().blue)),
                            )
                        })
                        .child(
                            row_button(("device-open", i), &handle)
                                .flex_1()
                                .min_w_0()
                                .py(px(6.))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_device_panel(opened.clone(), None, window, cx)
                                }))
                                .child(info.w_full()),
                        )
                        .child(
                            div()
                                .w(px(78.))
                                .flex_none()
                                .flex()
                                .justify_end()
                                .children(action),
                        ),
                );
            }
        }
        let list = column()
            .gap(px(14.))
            .child(head)
            .child(filter)
            .child(table)
            .child(
                runs(
                    "Revoke runs",
                    "open-pact-gateway devices revoke <pseudonym>",
                )
                .child(note("after a confirmation that says it is final.")),
            )
            .child(note("Every gateway command runs through kubectl exec."))
            .child(self.notices());
        match &self.panel {
            Some(panel) => div()
                .flex()
                .flex_1()
                .h_full()
                .min_w_0()
                .child(
                    list.id("devices-list")
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .overflow_y_scroll()
                        .px(px(28.))
                        .py(px(24.)),
                )
                .child(self.panel_view(panel, cx)),
            None => list,
        }
    }
}
