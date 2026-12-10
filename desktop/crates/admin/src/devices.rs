//! The device list as a card table, and the side panel that shows one device or a new invitation.

use super::*;
use crate::look::*;
use runner::fleet;

/// The text of the company sign-in line. A sign-in that is on names the first 8 characters of its
/// tenant and whether the gateway approves the devices that join through it.
fn entra_note(sign_in: &runner::admin::EntraSignIn) -> String {
    let w = &words::ADMIN.entra;
    match sign_in {
        runner::admin::EntraSignIn::Unknown => w.unknown.to_owned(),
        runner::admin::EntraSignIn::Off => w.off.to_owned(),
        runner::admin::EntraSignIn::On {
            tenant_id,
            approves_devices,
            ..
        } => {
            let short: String = tenant_id.chars().take(8).collect();
            (w.on)(&short, *approves_devices)
        }
    }
}

/// The margins of the list on each side of its card, and the width of the card's own padding.
const LIST_MARGINS: f32 = 56.;

/// The least width that the list needs for its stacked rows: the button reserve, the gap, the
/// padding of a row and the narrowest name column. A narrower list is hidden while the panel is open.
const LIST_MIN: f32 = 78. + 14. + 32. + 150.;

/// The device table at three widths. The widths are the columns, the gaps, the padding of a row and
/// the Approve button, that each tier needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Columns {
    /// The device, the standing, the last report, the result and the time to fix.
    Full,
    /// The report and the result left out.
    Compact,
    /// One column: the standing and the time to fix sit under the name of the device.
    Stacked,
}

impl Columns {
    const FULL: f32 = 862.;
    const COMPACT: f32 = 594.;

    /// The tier for a table `width` wide.
    pub(super) fn fit(width: Pixels) -> Columns {
        if width >= px(Self::FULL) {
            Columns::Full
        } else if width >= px(Self::COMPACT) {
            Columns::Compact
        } else {
            Columns::Stacked
        }
    }
}

/// Whether a focus handle takes part in Tab navigation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TabStop {
    /// A row or a field: Tab moves to it.
    Stop,
    /// A button or a container: Tab passes over it.
    Skip,
}

impl AppView {
    /// The focus handle kept under `name`. A row is a tab stop; a container is not. The name is
    /// also noted as drawn in this frame, so the focus goes back only to a control that exists.
    pub(super) fn handle(
        &self,
        name: impl Into<SharedString>,
        tab_stop: TabStop,
        cx: &App,
    ) -> FocusHandle {
        let name = name.into();
        self.drawn.borrow_mut().insert(name.clone());
        self.handles
            .borrow_mut()
            .entry(name)
            .or_insert_with(|| cx.focus_handle().tab_stop(tab_stop == TabStop::Stop))
            .clone()
    }

    /// Notes the first row of the list that the frame draws, for the focus to land on when the row
    /// that opened a panel is gone.
    pub(super) fn note_first_row(&self, name: SharedString) {
        self.first_row.borrow_mut().get_or_insert(name);
    }

    /// The name of the focus handle of a device row.
    pub(super) fn row_name(key: &DeviceKey) -> SharedString {
        format!("row-{}-{}", key.pseudonym, key.manifest_hash).into()
    }

    /// Opens the panel of a device. `back` is the screen and the control that opened it, and gets
    /// the focus when it closes; a click on a row of the list is the default.
    pub(super) fn open_device_panel(
        &mut self,
        key: DeviceKey,
        back: Option<(Screen, SharedString)>,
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
        self.panel_back = back.or_else(|| Some((Screen::Devices, Self::row_name(&key))));
        self.panel = Some(Panel::Device(key));
        self.focus_request = Some(FocusRequest::Panel);
        cx.notify();
    }

    /// Opens the panel of a new invitation.
    fn open_invitation_panel(&mut self, cx: &mut Context<Self>) {
        self.panel = Some(Panel::Invitation(None));
        self.panel_back = Some((Screen::Devices, "invite".into()));
        self.focus_request = Some(FocusRequest::InvitationNote);
        cx.notify();
    }

    /// Closes the panel. The app goes back to the screen that opened it, and the focus to the
    /// control that opened it.
    pub(super) fn close_panel(&mut self, cx: &mut Context<Self>) {
        if self.panel.take().is_some()
            && let Some((screen, name)) = self.panel_back.take()
        {
            self.screen = screen;
            self.focus_request = Some(FocusRequest::Back(name));
        }
        cx.notify();
    }

    /// Drops the panel without a focus request, because what it showed has changed under it.
    pub(super) fn drop_panel(&mut self) {
        self.panel = None;
        self.panel_back = None;
    }

    /// Shows the invitation that the gateway made, and puts the focus on its Copy button: the
    /// Create button that had it is gone.
    pub(super) fn show_invitation(&mut self, invitation: Invitation) {
        self.panel = Some(Panel::Invitation(Some(invitation)));
        self.status = None;
        self.focus_request = Some(FocusRequest::Back("copy-invitation".into()));
    }

    /// Closes the panel of a device that is no longer in the overview. When the panel is on
    /// screen, it closes as Escape would: back to the screen that opened it, with the focus on
    /// its first remaining row. On another screen only the panel goes, and that screen and its
    /// focus stay as they are.
    pub(super) fn close_gone_panel(&mut self, cx: &mut Context<Self>) {
        let gone = match (&self.panel, &self.overview) {
            (Some(Panel::Device(key)), Some(overview)) => {
                listed_device(&overview.devices, key).is_none()
            }
            (Some(Panel::Device(_)), None) => true,
            _ => false,
        };
        if !gone {
            return;
        }
        if self.screen == Screen::Devices {
            self.close_panel(cx);
        } else {
            self.drop_panel();
            cx.notify();
        }
    }

    /// How many columns of the device table fit: the main area less the panel and the margins of
    /// the list. The width is the one of the last frame; before the first it is the default window's.
    pub(super) fn columns(&self, cx: &App) -> Columns {
        Columns::fit(self.list_width(cx))
    }

    /// The width of the device table: the main area, which the sidebar has already left, less the
    /// panel and the margins of the list.
    fn list_width(&self, cx: &App) -> Pixels {
        let main = self
            .layout
            .read(cx)
            .sizes()
            .get(1)
            .copied()
            .unwrap_or(px(1160.));
        let panel = if self.panel.is_some() {
            crate::panel::PANEL_WIDTH
        } else {
            0.
        };
        main - px(panel) - px(LIST_MARGINS)
    }

    /// Whether the list is drawn. A panel that leaves the list less than the stacked rows need
    /// takes the whole content area; closing the panel draws the list again.
    pub(super) fn list_shown(&self, cx: &App) -> bool {
        self.panel.is_none() || self.list_width(cx) >= px(LIST_MIN)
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

    /// The company sign-in line under the Devices title: whether the gateway lets people join with
    /// Microsoft Entra ID. When it is on, a button copies the join link.
    fn entra_line(&self, cx: &Context<Self>) -> Div {
        let w = &words::ADMIN.entra;
        let Some(overview) = self.overview.as_ref() else {
            return div();
        };
        let row = div().flex().items_center().gap_3();
        let text = entra_note(&overview.gateway.entra);
        match &overview.gateway.entra {
            runner::admin::EntraSignIn::Unknown | runner::admin::EntraSignIn::Off => {
                row.child(note(text))
            }
            runner::admin::EntraSignIn::On { join_url, .. } => {
                let join_url = join_url.clone();
                let copy = self.handle("copy-join-link", TabStop::Skip, cx);
                row.child(note(text)).child(
                    div().track_focus(&copy).child(
                        Button::new("copy-join-link")
                            .label(w.copy_join_link)
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(join_url.clone()))
                            })),
                    ),
                )
            }
        }
    }

    pub(super) fn devices_screen(&self, cx: &Context<Self>) -> Div {
        let w = &words::ADMIN;
        let devices = self
            .overview
            .as_ref()
            .map(|overview| overview.devices.as_slice())
            .unwrap_or_default();
        let count = |tab: &str| devices.iter().filter(|d| in_tab(d, tab)).count();
        let columns_shown = self.columns(cx);
        let now = self.now();
        let selected_key = match &self.panel {
            Some(Panel::Device(key)) => Some(key.clone()),
            _ => None,
        };
        let invite = self.handle("invite", TabStop::Skip, cx);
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
                .track_focus(&self.handle(format!("filter-{i}"), TabStop::Stop, cx))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.device_filter = state.into();
                    cx.notify();
                }))
            })
            .collect(),
        )
        .max_w_full()
        .flex_wrap();
        let columns = |device: Div, standing: Div, report: Div, result: Div, fix: Div| {
            if columns_shown == Columns::Stacked {
                // Too narrow for the columns: the standing and the time to fix go under the name.
                return div().flex().child(
                    device.flex_1().min_w(px(150.)).child(
                        div()
                            .flex()
                            .flex_col()
                            .items_start()
                            .gap(px(5.))
                            .mt(px(4.))
                            .child(standing)
                            .child(fix.max_w_full()),
                    ),
                );
            }
            div()
                .flex()
                .items_center()
                .gap(px(14.))
                .child(device.flex_1().min_w(px(150.)))
                .child(standing.w(px(112.)).flex_none())
                .when(columns_shown == Columns::Full, |row| {
                    row.child(report.w(px(140.)).flex_none())
                        .child(result.w(px(100.)).flex_none())
                })
                .child(fix.w(px(180.)).flex_none())
        };
        let header = if columns_shown == Columns::Stacked {
            th("Device")
        } else {
            columns(
                th("Device"),
                th("Standing"),
                th("Last report"),
                th("Result"),
                th("Time to fix"),
            )
        };
        let mut table = card()
            .flex_none()
            .debug_selector(|| "device-table".into())
            .p(px(0.))
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.))
                    .px(px(16.))
                    .py(px(9.))
                    .child(header.flex_1())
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
                let handle = self.handle(Self::row_name(&opened), TabStop::Stop, cx);
                if i == 0 {
                    self.note_first_row(Self::row_name(&opened));
                }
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
                        .when(
                            !reasons.is_empty() && columns_shown == Columns::Full,
                            |cell| cell.child(note(reasons)),
                        ),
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
                    fix_cell_in(
                        w,
                        fleet::time_to_fix(device, now),
                        if columns_shown == Columns::Stacked {
                            TextFlow::Wrap
                        } else {
                            TextFlow::NoWrap
                        },
                    )
                    .debug_selector(move || format!("fix-cell {i}")),
                );
                table = table.child(
                    div()
                        .flex()
                        .flex_none()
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
                                .debug_selector(move || format!("device-info {i}"))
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
                                .debug_selector(move || format!("device-action {i}"))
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
            .child(self.entra_line(cx))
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
            Some(panel) if !self.list_shown(cx) => div()
                .flex()
                .flex_1()
                .h_full()
                .min_w_0()
                .child(self.panel_view(panel, cx).w_full()),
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

#[cfg(test)]
mod tests {
    use super::entra_note;
    use runner::admin::EntraSignIn;

    #[test]
    fn the_devices_line_says_the_gateway_approves_the_devices() {
        let on = |approves_devices| EntraSignIn::On {
            join_url: "https://pact.example.com/join".into(),
            tenant_id: "00000000-fictional".into(),
            client_id: "00000000-fictional-client".into(),
            auto_approve: false,
            approves_devices,
        };
        let approved = entra_note(&on(true));
        assert!(approved.ends_with("approved automatically"), "{approved}");
        let waiting = entra_note(&on(false));
        assert!(waiting.ends_with("wait for approval"), "{waiting}");
        assert!(
            !approved.contains("00000000-fictional-client"),
            "{approved}"
        );
    }
}
