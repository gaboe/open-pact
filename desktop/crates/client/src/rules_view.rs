//! The Company rules screen as one page of cards: the company and its version, what it checks,
//! what is sent and to whom, the version history, and the removal. Only layout lives here; the
//! checks and the words come from the client library and the word tables.

use super::*;
use gpui_component::{Icon, accordion::Accordion};
use gpui_kit_assets::IconName;
use open_pact_client::{CheckedVersion, CompanyRules, FailReason, History, VersionCheck};
use runner::text::Tone;

/// A rounded label with an optional icon, in the colours of its tone.
fn tag(icon: Option<IconName>, text: impl Into<SharedString>, tone: Tone, small: bool) -> Div {
    let (ink, _, wash) = tone_colors(tone);
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(5.))
        .h(px(if small { 20. } else { 24. }))
        .px(px(if small { 8. } else { 10. }))
        .rounded_full()
        .bg(rgb(wash))
        .text_color(rgb(ink))
        .text_size(px(if small { 12. } else { 13. }))
        .font_weight(FontWeight::SEMIBOLD)
        .when_some(icon, |tag, icon| {
            tag.child(Icon::new(icon).size(px(13.)).text_color(rgb(ink)))
        })
        .child(text.into())
}

/// The heading of a card: an icon and a name.
fn card_heading(icon: IconName, text: &str) -> Div {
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
fn system_name(os: &str) -> &str {
    match os {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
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

impl AppView {
    /// Opens the version that this device signed, and the system of this computer, as the page
    /// first shows them. A new screen of the rules starts from here.
    pub(super) fn reset_rules_view(&mut self, rules: &CompanyRules) {
        self.open_systems = rules
            .terms
            .systems
            .iter()
            .position(|system| system.here)
            .into_iter()
            .collect();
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

    /// The strip that says a new version waits, with the button that opens the changes. It shows on
    /// the status screen and on this one.
    pub(super) fn waiting_banner(&self, w: &Words, cx: &Context<Self>) -> Div {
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
                            .child(w.status.rules_waiting_title),
                    )
                    .child(
                        div()
                            .text_size(px(14.))
                            .text_color(rgb(pal().ink_2))
                            .child(w.status.rules_waiting_body),
                    ),
            )
            .child(
                self.in_view(
                    "changes",
                    self.button(
                        "changes",
                        w.status.review_and_sign,
                        |_, _| Operation::Changes,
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
        if self.review_waiting {
            page = page.child(self.waiting_banner(w, cx));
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
        let version = match &rules.history {
            History::Checked { versions, .. } => versions
                .iter()
                .find(|version| version.check == VersionCheck::SignedHere)
                .and_then(|version| version.version),
            _ => None,
        };
        let host = runner::link::gateway_host(&rules.terms.gateway)
            .unwrap_or_else(|| w.link.unreadable_address.to_owned());
        let (state, tone, icon) = if self.review_waiting {
            (w.status.rules_state_waiting, Tone::Warn, None)
        } else {
            (w.status.rules_state_in_force, Tone::Good, None::<IconName>)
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
                            .when_some(version, |line, number| {
                                line.child((w.status.rules_header_version)(number))
                            })
                            .child(hash_chip(rules.signed_hash.as_str()))
                            .child(host),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_none()
                    .items_end()
                    .gap_2()
                    .child(tag(icon, state, tone, false)),
            )
    }

    /// The rules of each system as an accordion: this computer open, the others folded.
    fn rules_checks(&self, w: &Words, rules: &CompanyRules, cx: &mut Context<Self>) -> Div {
        let mut list = Accordion::new("rules-systems")
            .multiple(true)
            .bordered(false);
        for (index, system) in rules.terms.systems.iter().enumerate() {
            let title = div()
                .flex()
                .items_center()
                .gap_2()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(pal().ink_2))
                .child(system_name(&system.os).to_owned())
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
            let mut body = column().gap_0().w_full().child(
                div()
                    .flex()
                    .gap_3()
                    .pb(px(4.))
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
                    .when(self.narrow, |head| head.hidden()),
            );
            for control in &system.controls {
                let (name, requirement) = if w.check.translated {
                    (
                        control_label(w, &control.id),
                        requirement_label(w, &control.id, &control.requirement),
                    )
                } else {
                    (control.title.clone(), control.requirement.clone())
                };
                let icon = Icon::new(control_icon(&control.id).unwrap_or(IconName::Info))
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
                body = body.child(if self.narrow {
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .py(px(9.))
                        .border_b_1()
                        .border_color(rgb(pal().rule_2))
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
                        .py(px(9.))
                        .border_b_1()
                        .border_color(rgb(pal().rule_2))
                        .child(icon)
                        .child(div().flex_1().min_w(px(110.)).child(name))
                        .child(requirement.w(px(150.)).flex_none())
                        .child(fix.w(px(92.)).text_right())
                });
            }
            list = list.item(|item| {
                item.open(self.open_systems.contains(&index))
                    .bg(rgb(pal().surface))
                    .text_color(rgb(pal().ink))
                    .title_style(StyleRefinement::default().px_0())
                    .content_style(StyleRefinement::default().px_0())
                    .title(title)
                    .child(body)
            });
        }
        let entity = cx.entity();
        let list = list.on_toggle_click(move |open, _, cx| {
            let open: std::collections::BTreeSet<usize> = open.iter().copied().collect();
            entity.update(cx, |view, cx| {
                view.open_systems = open;
                cx.notify();
            });
        });
        card()
            .child(card_heading(
                IconName::ShieldCheck,
                w.status.rules_checks_heading,
            ))
            .child(list)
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
            History::Checked { versions, more } => {
                let mut list = Accordion::new("rules-versions")
                    .multiple(true)
                    .bordered(false);
                for (index, version) in versions.iter().enumerate() {
                    let older = versions[index + 1..].iter().find_map(|older| older.version);
                    let (title, content) = self.rules_version(w, version, older);
                    list = list.item(|item| {
                        item.open(self.open_versions.contains(&index))
                            .bg(rgb(pal().surface))
                            .text_color(rgb(pal().ink))
                            .title_style(StyleRefinement::default().px_0())
                            .content_style(StyleRefinement::default().px_0())
                            .title(title)
                            .child(content)
                    });
                }
                let entity = cx.entity();
                body = body.child(list.on_toggle_click(move |open, _, cx| {
                    let open: std::collections::BTreeSet<usize> = open.iter().copied().collect();
                    entity.update(cx, |view, cx| {
                        view.open_versions = open;
                        cx.notify();
                    });
                }));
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
                    .mt(px(4.))
                    .pt(px(10.))
                    .border_t_1()
                    .border_color(rgb(pal().rule_2))
                    .child(aside(IconName::Info, w.status.rules_dates)),
            )
    }

    /// One version: the header that stays visible (name, date, state, check) and the content that
    /// opens (its changes against `older`, the number of the next older version, and its fingerprint).
    fn rules_version(&self, w: &Words, version: &CheckedVersion, older: Option<i64>) -> (Div, Div) {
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
                    .items_center()
                    .gap_2()
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(name))
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(rgb(pal().muted))
                            .child(created),
                    )
                    .when(version.active, |line| {
                        line.child(tag(None, w.status.rules_state_in_force, Tone::Info, true))
                    }),
            )
            .child(div().flex_1().min_w(px(8.)))
            .child(tag(icon, label, tone, true));
        let mut content = column().gap(px(6.)).pt(px(2.)).pb(px(4.));
        match &version.changes {
            Some(changes) if changes.is_empty() => {
                content = content.child(note(w.status.rules_no_change));
            }
            Some(changes) => content = content.child(self.rules_changes(w, changes)),
            None if version.version.is_some()
                && !matches!(version.check, VersionCheck::Failed { .. }) =>
            {
                content = content.child(note(w.status.rules_first_version));
            }
            None => {}
        }
        content = content.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(13.))
                .text_color(rgb(pal().muted))
                .when_some(older, |line, number| {
                    line.child((w.status.rules_against)(number))
                })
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
