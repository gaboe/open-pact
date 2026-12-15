//! The Company rules screen as one page of cards: the company and its version, what it checks,
//! what is sent and to whom, the version history, and the removal. Only layout lives here; the
//! checks and the words come from the client library and the word tables.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use super::status_view::Agreement;
use super::*;
use gpui_component::Icon;
use gpui_kit_assets::IconName;
use open_pact_client::{
    CheckedVersion, CompanyRules, Comparison, FailReason, History, SystemControl, VersionCheck,
};
use open_pact_core::Os;
use runner::text::Tone;

/// A rounded label with an optional icon, in the colours of its tone.
pub(super) fn tag(
    icon: Option<IconName>,
    text: impl Into<SharedString>,
    tone: Tone,
    small: bool,
) -> Div {
    let (ink, _, wash) = tone_colors(tone);
    // The label may be long, so it shrinks to the width of its row and wraps there, never past it.
    div()
        .flex()
        .items_center()
        .gap(px(5.))
        .min_h(px(if small { 20. } else { 24. }))
        .max_w_full()
        .min_w_0()
        .px(px(if small { 8. } else { 10. }))
        .py(px(2.))
        .rounded(px(12.))
        .bg(rgb(wash))
        .text_color(rgb(ink))
        .text_size(px(if small { 12. } else { 13. }))
        .font_weight(FontWeight::SEMIBOLD)
        .when_some(icon, |tag, icon| {
            tag.child(
                Icon::new(icon)
                    .size(px(13.))
                    .flex_none()
                    .text_color(rgb(ink)),
            )
        })
        .child(div().min_w_0().child(text.into()))
}

/// The heading of a card: an icon and a name.
pub(super) fn card_heading(icon: IconName, text: &str) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .pb(px(6.))
        .text_size(px(16.))
        .font_weight(FontWeight::SEMIBOLD)
        .child(Icon::new(icon).size(px(16.)).text_color(rgb(pal().ink_2)))
        .child(text.to_owned())
}

/// A line of small print with an icon in front of it.
fn aside(icon: IconName, text: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .items_start()
        .gap_2()
        .text_size(px(13.))
        .text_color(rgb(pal().muted))
        .child(
            Icon::new(icon)
                .size(px(14.))
                .flex_none()
                .mt(px(1.))
                .text_color(rgb(pal().muted)),
        )
        .child(div().flex_1().min_w_0().child(text.into()))
}

/// The name of a system as people write it.
fn system_name(os: Os) -> &'static str {
    match os {
        Os::Macos => "macOS",
        Os::Windows => "Windows",
        Os::Linux => "Linux",
    }
}

/// What the check of a version found: its label, the colour tone and the icon.
fn check_tag(w: &Words, check: &VersionCheck) -> (&'static str, Tone, Option<IconName>) {
    match check {
        VersionCheck::SignedHere => (
            w.status.rules_signed_here,
            Tone::Good,
            Some(IconName::ShieldCheck),
        ),
        VersionCheck::AcceptedInLog { .. } => (
            w.status.rules_accepted_in_log,
            Tone::Info,
            Some(IconName::FileText),
        ),
        VersionCheck::Published { .. } => (w.status.rules_published, Tone::Idle, None),
        VersionCheck::NotInLog => (
            w.status.rules_not_in_log,
            Tone::Warn,
            Some(IconName::TriangleAlert),
        ),
        VersionCheck::NotStored => (w.status.rules_not_stored, Tone::Idle, None),
        VersionCheck::Failed {
            reason: FailReason::Unreadable { .. },
        } => (
            w.status.rules_failed_unreadable,
            Tone::Bad,
            Some(IconName::CircleX),
        ),
        VersionCheck::Failed {
            reason: FailReason::HashMismatch { .. },
        } => (
            w.status.rules_failed_hash,
            Tone::Bad,
            Some(IconName::CircleX),
        ),
    }
}

/// What the header of the Company rules screen says about the signed rules.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeaderState {
    InForce,
    Waiting,
    Unknown(Why),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Why {
    /// The last status did not confirm with the company's server which manifest it enforces.
    StatusUnconfirmed,
    /// The status confirmed it, but the history names another version in force now.
    ServerNamesAnother,
    /// The status checked another version than the one this device signs now.
    StatusForOtherVersion,
}

/// A new version waits only while the status saw a waiting version that this device has not
/// signed since, and the history, when it was read, does not enforce this device's version. A
/// status that named no hash keeps the wait.
pub(super) fn waiting_for_acceptance(agreement: &Agreement, rules: &CompanyRules) -> bool {
    if matches!(&rules.history, History::Checked { enforced, .. } if *enforced == rules.signed_hash)
    {
        return false;
    }
    matches!(agreement, Agreement::Waiting(hash) if hash.as_ref() != Some(&rules.signed_hash))
}

/// "In force" only when the last status confirmed the version this screen shows, and the history,
/// when it was read, does not name another version. Without that the header says the state is
/// unknown, and why.
pub(super) fn header_state(agreement: &Agreement, rules: &CompanyRules) -> HeaderState {
    match (agreement, &rules.history) {
        (Agreement::Waiting(_), _) if waiting_for_acceptance(agreement, rules) => {
            HeaderState::Waiting
        }
        (Agreement::Waiting(_), _) => HeaderState::Unknown(Why::StatusForOtherVersion),
        (Agreement::Confirmed(checked), _) if *checked != rules.signed_hash => {
            HeaderState::Unknown(Why::StatusForOtherVersion)
        }
        (Agreement::Confirmed(_), History::Checked { enforced, .. })
            if *enforced != rules.signed_hash =>
        {
            HeaderState::Unknown(Why::ServerNamesAnother)
        }
        (Agreement::Confirmed(_), _) => HeaderState::InForce,
        (Agreement::Unknown, _) => HeaderState::Unknown(Why::StatusUnconfirmed),
    }
}

/// The version that this device signed, with its hash, when the company history showed its number
/// and names the same hash as the one in force. The status screen names the version of that hash.
pub(super) fn signed_version(rules: &CompanyRules) -> Option<(open_pact_core::ManifestHash, i64)> {
    let number = match &rules.history {
        History::Checked {
            versions,
            enforced,
            enforced_version,
            more,
        } if *enforced == rules.signed_hash => match enforced_version {
            Some(number) => Some(*number),
            // An older gateway sends no number: a hash held by two rows names no version.
            // A history cut at its limit can hide the second row, so it names none either.
            None if *more => None,
            None => {
                let mut same = versions.iter().filter(|version| {
                    version.manifest_hash == *enforced && version.check == VersionCheck::SignedHere
                });
                match (same.next(), same.next()) {
                    (Some(only), None) => only.version,
                    _ => None,
                }
            }
        },
        _ => None,
    }?;
    Some((rules.signed_hash.clone(), number))
}

impl AppView {
    /// Opens the version that this device signed, and the system of this computer, as the page
    /// first shows them. A new screen of the rules starts from here.
    pub(super) fn reset_rules_view(&mut self, rules: &CompanyRules) {
        match signed_version(rules) {
            Some((hash, number)) if self.number_applies(&hash) => {
                self.signed_version = Some((hash, number));
                self.detail_number = true;
                // A card read that started earlier must not overwrite this number.
                self.version_reading = None;
                self.version_load += 1;
            }
            Some(_) => {}
            // The history names no number for the rules that were signed: the status screen
            // shows none either, and a read in flight does not bring one back.
            None => {
                if self
                    .signed_version
                    .as_ref()
                    .is_some_and(|(hash, _)| *hash == rules.signed_hash)
                {
                    self.signed_version = None;
                }
                // Also when no number is stored yet: a read that was started for the status
                // screen ends after this history, and its reply must not bring a number back.
                self.version_reading = None;
                self.version_load += 1;
            }
        }
        self.open_systems = rules
            .terms
            .systems
            .iter()
            .position(|system| system.here)
            .into_iter()
            .collect();
        self.open_rule = None;
        self.open_versions = match &rules.history {
            History::Checked { versions, .. } => versions
                .iter()
                .position(|version| version.check == VersionCheck::SignedHere)
                .or(if versions.is_empty() { None } else { Some(0) })
                .into_iter()
                .collect(),
            _ => Default::default(),
        };
    }

    /// The strip that says a new version waits, with the button that opens the changes. The status
    /// screen shows it beside other fixes with its own words, and this screen with the rules words.
    pub(super) fn waiting_banner(
        &self,
        w: &Words,
        cx: &Context<Self>,
        title: impl Into<SharedString>,
        body: impl Into<SharedString>,
    ) -> Div {
        let (title, body): (SharedString, SharedString) = (title.into(), body.into());
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_3()
            .py_3()
            .pl_4()
            .pr_3()
            .rounded(px(12.))
            .bg(rgb(pal().blue_wash))
            .text_color(rgb(pal().blue_ink))
            .child(
                Icon::new(IconName::Info)
                    .size(px(18.))
                    .flex_none()
                    .text_color(rgb(pal().blue_ink)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w(px(200.))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(pal().ink_2))
                            .child(body),
                    ),
            )
            .child(
                self.in_view(
                    "changes",
                    self.button(
                        "changes",
                        w.status.review_and_sign,
                        |_, _| super::status_view::review_operation(),
                        true,
                        cx,
                    )
                    .small(),
                    cx,
                ),
            )
    }

    /// The Company rules screen.
    pub(super) fn rules_screen(&self, rules: &CompanyRules, cx: &mut Context<Self>) -> Div {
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
            .child(title(w.status.rules_title));
        if waiting_for_acceptance(&self.agreement, rules) {
            page = page.child(self.waiting_banner(
                w,
                cx,
                w.status.rules_waiting_title,
                w.status.rules_waiting_body,
            ));
        }
        page.child(self.rules_header(w, rules))
            .child(self.rules_checks(w, rules, cx))
            .child(self.rules_sent(w, rules))
            .child(self.rules_history(w, rules, cx))
            .child(self.rules_remove(w, cx))
    }

    /// The company, the version that this device signed, its short fingerprint and its state. The
    /// right side is a column, so a switch can sit under the badge later.
    fn rules_header(&self, w: &Words, rules: &CompanyRules) -> Div {
        let host = runner::link::gateway_host(&rules.terms.gateway)
            .unwrap_or_else(|| w.link.unreadable_address.to_owned());
        let state_of_header = header_state(&self.agreement, rules);
        // The agreement line follows the header: it names the version only when the header does
        // not call the state unknown, and the version is the one that the history enforces.
        let agreed = match (&state_of_header, signed_version(rules)) {
            (HeaderState::Unknown(_), _) | (_, None) => w.status.rules_agreed_unknown.to_owned(),
            (_, Some((_, number))) => (w.status.rules_agreed)(number),
        };
        let (state, tone, why) = match state_of_header {
            HeaderState::Waiting => (w.status.rules_state_waiting, Tone::Warn, None),
            HeaderState::InForce => (w.status.rules_state_in_force, Tone::Good, None),
            HeaderState::Unknown(Why::StatusUnconfirmed) => (
                w.status.rules_state_unknown,
                Tone::Warn,
                Some(w.status.rules_unknown_status),
            ),
            HeaderState::Unknown(Why::ServerNamesAnother) => (
                w.status.rules_state_unknown,
                Tone::Warn,
                Some(w.status.rules_unknown_differs),
            ),
            HeaderState::Unknown(Why::StatusForOtherVersion) => (
                w.status.rules_state_unknown,
                Tone::Warn,
                Some(w.status.rules_unknown_other_version),
            ),
        };
        card()
            .flex_row()
            .items_start()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_center()
                    .size(px(40.))
                    .rounded(px(10.))
                    .bg(rgb(pal().chip))
                    .child(
                        Icon::new(IconName::Building2)
                            .size(px(20.))
                            .text_color(rgb(pal().ink_2)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(3.))
                    .child(
                        div()
                            .text_size(px(20.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(rules.terms.issuer.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_x_2()
                            .text_size(px(13.))
                            .text_color(rgb(pal().muted))
                            .child(agreed)
                            .child(hash_chip(rules.signed_hash.as_str()))
                            .child(host),
                    )
                    .when_some(why, |column, why| {
                        column.child(
                            div()
                                .text_size(px(13.))
                                .text_color(rgb(pal().warn_text))
                                .child(why),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_none()
                    .items_end()
                    .gap_2()
                    .child(tag(None, state, tone, false)),
            )
    }

    /// The rules of each system as an accordion: this computer open, the others folded.
    fn rules_checks(&self, w: &Words, rules: &CompanyRules, cx: &mut Context<Self>) -> Div {
        let mut list = column().gap_0();
        for (index, system) in rules.terms.systems.iter().enumerate() {
            let title = div()
                .flex()
                .items_center()
                .gap_2()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(pal().ink_2))
                .child(system_name(system.os).to_owned())
                .child(
                    div()
                        .font_weight(FontWeight::NORMAL)
                        .text_size(px(13.))
                        .text_color(rgb(pal().muted))
                        .child(if system.here {
                            format!("· {}", w.status.rules_this_computer)
                        } else {
                            format!("· {}", (w.status.rules_count)(system.controls.len()))
                        }),
                );
            let head = div()
                .flex()
                .gap_3()
                .pb(px(4.))
                // The columns start where the rows' columns do: after the chevron of a row.
                .pl(px(27.))
                .pr(px(5.))
                .border_b_1()
                .border_color(rgb(pal().rule))
                .text_size(px(12.))
                .text_color(rgb(pal().muted))
                .when(!self.narrow, |head| {
                    head.child(div().w(px(16.)).flex_none())
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(110.))
                                .child(w.status.rules_col_rule),
                        )
                        .child(
                            div()
                                .w(px(150.))
                                .flex_none()
                                .child(w.status.rules_col_requires),
                        )
                        .child(
                            div()
                                .w(px(92.))
                                .flex_none()
                                .text_right()
                                .child(w.status.rules_col_fix),
                        )
                })
                .when(self.narrow, |head| head.hidden());
            let open_system = self.open_systems.contains(&index);
            // A folded system builds no rows: a row would make a focus handle that nothing draws.
            let rows: Vec<_> = if open_system {
                system.listed().collect()
            } else {
                Vec::new()
            };
            // Open, but every control is n/a for this computer: one quiet line instead of an empty table.
            let mut body = if none_here_line(open_system, rows.len()) {
                column().gap_0().w_full().child(
                    div()
                        .py(px(6.))
                        .text_size(px(13.))
                        .text_color(rgb(pal().muted))
                        .child(w.status.rules_none_here),
                )
            } else {
                column().gap_0().w_full().child(head)
            };
            for (place, control) in rows {
                let (name, requirement) = if w.check.translated {
                    (
                        control_label(w, &control.id, Some(system.os)),
                        requirement_label(w, &control.id, &control.requirement),
                    )
                } else {
                    (control.title.clone(), control.requirement.clone())
                };
                let icon = Icon::new(control_icon(&control.id).unwrap_or(GENERIC_CONTROL_ICON))
                    .size(px(16.))
                    .flex_none()
                    .text_color(rgb(pal().ink_2));
                let requirement = div()
                    .min_w_0()
                    .text_color(rgb(pal().ink_2))
                    .child(requirement);
                let fix = div()
                    .flex_none()
                    .text_size(px(13.))
                    .text_color(rgb(pal().muted))
                    .child(duration_text(w, &control.grace));
                // A narrow window puts the requirement and the time under the name.
                let title = if self.narrow {
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_3()
                                .child(icon)
                                .child(div().flex_1().min_w_0().child(name)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap_x_3()
                                .pl(px(28.))
                                .child(requirement)
                                .child(fix),
                        )
                } else {
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(icon)
                        .child(div().flex_1().min_w(px(110.)).child(name))
                        .child(requirement.w(px(150.)).flex_none())
                        .child(fix.w(px(92.)).text_right())
                };
                let open = self.open_rule == Some((index, place));
                let details = if open {
                    self.rule_details(w, control)
                } else {
                    column()
                };
                body = body.child(self.disclosure(
                    format!("rules-rule-{index}-{}", control.id),
                    open,
                    title,
                    details,
                    move |view| {
                        view.open_rule =
                            (view.open_rule != Some((index, place))).then_some((index, place));
                    },
                    cx,
                ));
            }
            list = list.child(self.disclosure(
                format!("rules-system-{index}"),
                self.open_systems.contains(&index),
                title,
                body,
                move |view| toggle(&mut view.open_systems, index),
                cx,
            ));
        }
        card()
            .child(card_heading(
                IconName::ShieldCheck,
                w.status.rules_checks_heading,
            ))
            .child(list)
    }

    /// What an open rule says: why the company asks for it, and the reference when the manifest
    /// names one. The text is the manifest's own, as written in any language, else the built-in
    /// text of the check in the language of the app.
    fn rule_details(&self, w: &Words, control: &SystemControl) -> Div {
        let (said, tone) = match control
            .description
            .as_deref()
            .or_else(|| runner::words::rule_about(w, &control.id))
        {
            Some(text) => (text, pal().ink_2),
            None => (w.status.rules_no_description, pal().muted),
        };
        let description = div()
            .text_size(px(13.))
            .text_color(rgb(tone))
            .child(said.to_owned())
            .probe("rule-description")
            .text(|| said.to_owned());
        // The disclosure sets the side padding of what it opens, so the indent that puts the text
        // under the name of the rule, past its icon, sits on the column inside.
        column().child(
            column()
                .gap(px(6.))
                .pl(px(50.))
                .child(description)
                .when_some(control.reference.as_deref(), |details, reference| {
                    details.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_x_1()
                            .text_size(px(13.))
                            .text_color(rgb(pal().muted))
                            .child(w.status.rules_reference)
                            .child(
                                div()
                                    .min_w_0()
                                    .child(reference.to_owned())
                                    .probe("rule-reference")
                                    .text(|| reference.to_owned()),
                            ),
                    )
                }),
        )
    }

    /// What every claim carries, who gets it, how long it is kept, and the automatic checks.
    fn rules_sent(&self, w: &Words, rules: &CompanyRules) -> Div {
        let terms = &rules.terms;
        let chips =
            div()
                .flex()
                .flex_wrap()
                .gap(px(6.))
                .children(terms.disclosed_metadata.iter().map(|name| {
                    div()
                        .max_w_full()
                        .min_w_0()
                        .px(px(8.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(pal().chip))
                        .text_size(px(13.))
                        .text_color(rgb(pal().ink_2))
                        .child(library_text(w, name))
                }));
        let to = if terms.recipients.is_empty() {
            terms.issuer.clone()
        } else {
            format!("{} · {}", terms.issuer, terms.recipients.join(", "))
        };
        let schedule = match &terms.schedule {
            Some(schedule) => (w.status.rules_schedule)(&schedule_text(w, schedule)),
            None => w.setup.no_schedule.to_owned(),
        };
        card()
            .child(card_heading(IconName::Send, w.status.rules_sent_heading))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .py(px(10.))
                    .border_b_1()
                    .border_color(rgb(pal().rule_2))
                    .child(w.status.rules_sent_what)
                    .child(chips),
            )
            .child(card_row(w.status.rules_sent_to, to, false, self.narrow))
            .child(card_row(
                w.status.rules_sent_keep,
                (w.status.rules_kept_for)(&duration_text(w, &terms.retention)),
                true,
                self.narrow,
            ))
            .child(
                div()
                    .mt(px(4.))
                    .pt(px(10.))
                    .border_t_1()
                    .border_color(rgb(pal().rule_2))
                    .child(aside(IconName::Timer, schedule)),
            )
    }

    /// The versions that the company stored, each as a row that opens to its changes, and the line
    /// that says where dates and numbers come from.
    fn rules_history(&self, w: &Words, rules: &CompanyRules, cx: &mut Context<Self>) -> Div {
        let mut body = column().gap_0();
        match &rules.history {
            History::Checked { versions, more, .. } => {
                let mut list = column().gap_0();
                for (index, version) in versions.iter().enumerate() {
                    let (title, content) = self.rules_version(w, version);
                    list = list.child(self.disclosure(
                        format!("rules-version-{index}"),
                        self.open_versions.contains(&index),
                        title,
                        content,
                        move |view| toggle(&mut view.open_versions, index),
                        cx,
                    ));
                }
                body = body.child(list);
                if *more {
                    body = body.child(note(w.status.rules_more).py_2());
                }
            }
            History::Unavailable => body = body.child(note(w.status.rules_unavailable).py_2()),
            History::Alarm { reason } => {
                body = body.child(verdict(
                    Tone::Bad,
                    w.status.rules_alarm_title,
                    reason.as_str(),
                ));
            }
            History::NotChecked { reason } => {
                body = body.child(note((w.status.rules_not_checked)(reason)).py_2());
            }
        }
        card()
            .child(card_heading(
                IconName::Clock,
                w.status.rules_history_heading,
            ))
            .child(body)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .mt(px(4.))
                    .pt(px(10.))
                    .border_t_1()
                    .border_color(rgb(pal().rule_2))
                    .when(rules.split_views_allowed, |notes| {
                        notes.child(aside(IconName::TriangleAlert, w.status.rules_split_views))
                    })
                    .child(aside(IconName::Info, w.status.rules_dates)),
            )
    }

    /// The focus handle of a header of the page, kept under `name`. A header is a tab stop.
    pub(super) fn rules_handle(&self, name: &SharedString, cx: &App) -> FocusHandle {
        self.rules_handles
            .borrow_mut()
            .entry(name.clone())
            .or_insert_with(|| cx.focus_handle().tab_stop(true))
            .clone()
    }

    /// A section that opens and folds. Its header is a tab stop with a visible focus: Tab reaches
    /// it, Enter and Space toggle it (GPUI turns them into a click for a focused element), and the
    /// page scrolls to it when the focus lands.
    pub(super) fn disclosure(
        &self,
        key: String,
        open: bool,
        title: Div,
        body: Div,
        toggle: impl Fn(&mut AppView) + 'static,
        cx: &mut Context<Self>,
    ) -> Div {
        let key = SharedString::from(key);
        let header = self.disclosure_header(&key, open, title, toggle, cx);
        column()
            .gap_0()
            .border_b_1()
            .border_color(rgb(pal().rule_2))
            .child(self.in_view(
                key.to_string(),
                header.probe(key.clone()).role("button"),
                cx,
            ))
            .when(open, |item| item.child(body.px(px(4.)).pb(px(8.))))
    }

    /// The header of a section. For a screen reader it is a button that says whether its section is
    /// open, as the accordion trigger of GPUI Kit does: without a role the focused header has no
    /// node in the accessibility tree.
    pub(super) fn disclosure_header(
        &self,
        key: &SharedString,
        open: bool,
        title: Div,
        toggle: impl Fn(&mut AppView) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let handle = self.rules_handle(key, cx);
        div()
            .id(key.clone())
            .track_focus(&handle)
            .role(Role::Button)
            .aria_expanded(open)
            .flex()
            .items_center()
            .gap_2()
            .py(px(9.))
            .px(px(4.))
            .rounded(px(6.))
            .border_1()
            .border_color(rgba(pal().transparent))
            .focus_visible(|header| header.border_color(rgb(pal().blue)))
            .cursor_pointer()
            .on_click(cx.listener(move |view, _, _, cx| {
                toggle(view);
                cx.notify();
            }))
            .child(
                Icon::new(if open {
                    IconName::ChevronDown
                } else {
                    IconName::ChevronRight
                })
                .size(px(14.))
                .flex_none()
                .text_color(rgb(pal().muted)),
            )
            .child(title.flex_1().min_w_0())
    }

    /// One version: the header that stays visible (name, date, state, check) and the content that
    /// opens (its changes, the version they were compared with, and its fingerprint).
    fn rules_version(&self, w: &Words, version: &CheckedVersion) -> (Div, Div) {
        let (label, tone, icon) = check_tag(w, &version.check);
        let name = version.version.map_or_else(
            || w.status.rules_version_unknown.to_owned(),
            |number| (w.status.rules_version_name)(number),
        );
        let created = version
            .created_at
            .as_deref()
            .map(|at| runner::text::readable_local(w, at))
            .unwrap_or_default();
        let title = div()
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
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(name))
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(rgb(pal().muted))
                            .child(created),
                    )
                    .when(version.in_force, |line| {
                        line.child(tag(None, w.status.rules_in_force, Tone::Info, true))
                    }),
            )
            .child(div().flex_1().min_w(px(8.)))
            .child(tag(icon, label, tone, true));
        let mut content = column().gap(px(6.)).pt(px(2.)).pb(px(4.));
        match &version.comparison {
            Comparison::Against { version, changes } => {
                content = content.child(note((w.status.rules_against)(*version)));
                content = if changes.is_empty() {
                    content.child(note(w.status.rules_no_change))
                } else {
                    content.child(self.rules_changes(w, changes))
                };
            }
            Comparison::NoEarlierVerified => {
                content = content.child(note(w.status.rules_no_earlier));
            }
            Comparison::First => content = content.child(note(w.status.rules_first_version)),
            Comparison::NotCompared => {}
        }
        content = content.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(13.))
                .text_color(rgb(pal().muted))
                .child(w.status.rules_fingerprint)
                .child(hash_chip(version.manifest_hash.as_str())),
        );
        (title, content)
    }

    /// The changes of a version, one line each: what happened, to which rule, and from what.
    fn rules_changes(&self, w: &Words, changes: &[open_pact_client::ManifestChange]) -> Div {
        let mut list = column().gap(px(6.));
        for change in changes {
            let (kind, color, icon) = match (change.before.as_deref(), change.after.as_deref()) {
                (None | Some(""), Some(_)) => {
                    (w.status.rules_added, pal().good_ink, IconName::Plus)
                }
                (Some(_), None) => (w.status.rules_removed, pal().bad_ink, IconName::Minus),
                _ => (w.status.rules_changed, pal().warn_text, IconName::Settings2),
            };
            let (now, was) = match (change.after.as_deref(), change.before.as_deref()) {
                (Some(after), Some(before)) if !before.is_empty() => {
                    let (now, old) = change_differences(w, &change.id, before, after);
                    (now, Some(old))
                }
                (Some(after), _) => (change_value(w, &change.id, after), None),
                (None, Some(before)) => (change_value(w, &change.id, before), None),
                (None, None) => (String::new(), None),
            };
            list = list.child(
                div()
                    .flex()
                    .gap_3()
                    .items_start()
                    .text_size(px(14.))
                    .text_color(rgb(pal().ink_2))
                    .child(
                        div()
                            .flex()
                            .flex_none()
                            .items_center()
                            .gap(px(4.))
                            .w(px(92.))
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(color))
                            .child(Icon::new(icon).size(px(12.)).text_color(rgb(color)))
                            .child(kind),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(pal().ink))
                                    .child(change_name(w, &change.id)),
                            )
                            .child(now)
                            .when_some(was, |value, was| {
                                value.child(
                                    div()
                                        .text_size(px(13.))
                                        .text_color(rgb(pal().muted))
                                        .child((w.status.was_item)(&was)),
                                )
                            }),
                    ),
            );
        }
        list
    }

    /// The card that opens the removal list.
    fn rules_remove(&self, w: &Words, cx: &mut Context<Self>) -> Div {
        card().child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_4()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(220.))
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(w.remove.title),
                        )
                        .child(note(w.status.rules_remove_hint)),
                )
                .child(
                    self.button(
                        "uninstall",
                        w.remove.button,
                        |_, _| Operation::UninstallPreview,
                        false,
                        cx,
                    )
                    .outline()
                    .danger()
                    .icon(IconName::Trash),
                ),
        )
    }
}

/// Opens `index` when it is folded, and folds it when it is open.
pub(super) fn toggle(set: &mut std::collections::BTreeSet<usize>, index: usize) {
    if !set.remove(&index) {
        set.insert(index);
    }
}

/// Whether an open system with no row for this computer shows the one quiet line instead of an
/// empty table. A folded system builds no rows and shows no line.
fn none_here_line(open_system: bool, rows: usize) -> bool {
    open_system && rows == 0
}

#[cfg(test)]
mod tests {
    use super::none_here_line;

    #[test]
    fn an_open_system_with_no_row_for_this_computer_shows_the_quiet_line() {
        assert!(none_here_line(true, 0));
        assert!(!none_here_line(true, 2));
    }

    #[test]
    fn a_folded_system_shows_no_line() {
        assert!(!none_here_line(false, 0));
    }
}
