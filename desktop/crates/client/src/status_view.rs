//! The status screen as cards: the check result card (the ring, the settings rows and the check
//! buttons), one card per item to fix, the automatic checks, the company rules and the app management.
//! Only layout lives here; every text and every state comes from the same functions as before.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use super::*;
use gpui_component::Icon;
use gpui_kit_assets::IconName;
use open_pact_core::timestamp::parse_rfc3339;
use runner::rejection::this_os;
use runner::status_text::{grouping_manifest, is_unmapped_rejection};
use time::OffsetDateTime;

/// What the open window shows for the last check of this device: the results, the time in the
/// footer and the line under the Check now button.
pub(super) struct ShownCheck<'a> {
    /// The check of this window, when it is the newest source. Its controls fill the list.
    pub local: Option<&'a ClaimReport>,
    /// The list shows what the SYSTEM job measured.
    pub job_results: bool,
    /// The time (RFC 3339) of the newest source.
    pub checked_at: Option<&'a str>,
    /// The line under the button.
    pub line: Option<crate::CheckLine>,
}

/// The one place that decides what the window shows of the checks. Each outcome of the window only
/// stores its data; this reads the sources and takes the newest by the time it measured: the check
/// of this window, what the SYSTEM job measured (only while the job measures and sends on this
/// device), and the last claim the status reports. The job wins a tie, then the window's check.
pub(super) fn shown_check<'a>(
    status: &'a Report,
    local: Option<&'a ClaimReport>,
    line: Option<&'a crate::CheckLine>,
) -> ShownCheck<'a> {
    use crate::CheckLine;
    let claim = status.last_claim.as_ref();
    let on_job = status.schedule.measures_in_system_job();
    let job_text = status
        .schedule
        .system_job_last_check
        .as_deref()
        .filter(|_| on_job);
    let job_listed = on_job && !status.schedule.system_job_results.is_empty();
    let job_at = job_text.and_then(parse_rfc3339);
    // The job sends a claim of its own run, signed a few seconds after it wrote its time: the same
    // measurement, so the claim is not a second source (the job's time is the one shown).
    let claim =
        claim.filter(|claim| !(job_listed && claim.results == status.schedule.system_job_results));
    let local = local.filter(|check| !check_is_superseded(&check.sent_at, claim));
    // Listed from the weakest to the strongest: a later source wins a tie.
    #[derive(Clone, Copy, PartialEq)]
    enum Source {
        Claim,
        Local,
        Job,
    }
    let mut newest: Option<(Source, Option<OffsetDateTime>)> = None;
    let candidates = [
        (
            Source::Claim,
            claim.is_some(),
            claim
                .and_then(|c| c.sent_at.as_deref())
                .and_then(parse_rfc3339),
        ),
        (
            Source::Local,
            local.is_some(),
            local.and_then(|c| parse_rfc3339(&c.sent_at)),
        ),
        (Source::Job, job_text.is_some() || job_listed, job_at),
    ];
    for (source, present, at) in candidates {
        if present && newest.is_none_or(|(_, best)| at >= best) {
            newest = Some((source, at));
        }
    }
    let source = newest.map(|(source, _)| source);
    let job_line = || job_text.map(|at| CheckLine::SystemJobDone(at.to_owned()));
    // The job's time beats a time of the click when it is newer (or equal, for the check of a
    // window). A time that cannot be read is kept as it is.
    let job_newer = |at: Option<OffsetDateTime>, ties: bool| match (job_at, at) {
        (Some(job), Some(at)) => job > at || (ties && job == at),
        (Some(_), None) => true,
        _ => false,
    };
    let line = match line {
        None => job_line(),
        // A failure has no measured time; it stays until the next check or screen.
        Some(failed @ CheckLine::Failed(_)) => Some(failed.clone()),
        Some(CheckLine::Accepted(at) | CheckLine::Rejected(at)) => {
            let time = parse_rfc3339(at);
            let overtaken = time.is_some() && check_is_superseded(at, claim);
            if overtaken || (time.is_some() && job_newer(time, true)) {
                job_line()
            } else {
                line.cloned()
            }
        }
        Some(CheckLine::SystemJobDone(at) | CheckLine::SystemJobLate(at)) => {
            if !on_job {
                None
            } else if job_newer(parse_rfc3339(at), false) {
                job_line()
            } else {
                line.cloned()
            }
        }
    };
    ShownCheck {
        local: local.filter(|_| source == Some(Source::Local)),
        job_results: job_listed && source == Some(Source::Job),
        checked_at: match source {
            Some(Source::Local) => local.map(|check| check.sent_at.as_str()),
            Some(Source::Job) => job_text,
            _ => None,
        },
        line,
    }
}

/// The icon of an item: the control it is about, else the job or the VPN, else a neutral one.
/// A manifest waits for the owner: the status names the review of a manifest the gateway
/// enforces and this device has not signed. An unreadable local manifest is another problem: it
/// keeps its own issue and says nothing about a new version.
pub(super) fn review_pending(status: &Report) -> bool {
    status
        .issues
        .iter()
        .any(runner::status_text::is_waiting_manifest)
}

/// The device holds the manifest it signed: the badge of the rules card. A waiting new version
/// changes nothing here, because the badge speaks of the signed one.
pub(super) fn manifest_verified(held: Option<&open_pact_core::Manifest>, status: &Report) -> bool {
    held.zip(status.manifest.as_ref())
        .is_some_and(|(held, evidence)| held.hash() == &evidence.signed)
}

/// What reviewing a waiting manifest runs: the strip of the rules card and the card of the item
/// both start it, so they cannot drift apart.
pub(super) fn review_operation() -> Operation {
    Operation::Changes
}

/// What an item card shows beyond its text and its fix button.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ItemExtra {
    /// The muted line under the title: the short fingerprint of the manifest the automatic check found.
    pub detail: Option<String>,
    /// The card also has the button that shows the changes of the manifest.
    pub changes_button: bool,
}

/// What one card needs from the draw besides its item.
#[derive(Clone, Copy)]
struct CardDraw {
    /// Another card has the same deadline note, so this one leaves it out.
    hide_note: bool,
    /// The run button takes the focus: the question of the recovery key was declined.
    refocus_run: bool,
    /// The "Not yet" button takes the focus: the question just opened.
    focus_question: bool,
}

/// The extras of one listed item, and its title without the fingerprint that moved to the detail.
/// The changes button opens the comparison of the local manifest with the manifest the gateway
/// enforces now, so it belongs only to a card that names that very manifest: `comparable` is the
/// enforced manifest, and only while the local manifest is readable.
pub(super) fn item_extra(
    issue: &open_pact_client::status::Issue,
    title: &mut String,
    comparable: Option<&open_pact_core::ManifestHash>,
) -> ItemExtra {
    if let Some(hash) = runner::status_text::job_changed_hash(issue) {
        // A fingerprint is no title: it is 71 characters that wrap into the headline.
        *title = title
            .replace(hash, "")
            .trim_end_matches([':', ' '])
            .to_owned();
        return ItemExtra {
            detail: Some(runner::status_text::short_hash(hash)),
            changes_button: comparable.is_some_and(|enforced| enforced.as_str() == hash),
        };
    }
    ItemExtra::default()
}

/// What the last status said about the company's rules, with the fingerprint of the version it
/// checked. A rules screen compares that fingerprint with the version this device signs now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum Agreement {
    /// The status did not confirm with the company's server which manifest it enforces: the
    /// call failed, or no status has been read.
    #[default]
    Unknown,
    /// The company's server enforces the manifest this device signed, confirmed by the status.
    /// It holds the fingerprint of that manifest.
    Confirmed(open_pact_core::ManifestHash),
    /// A new manifest waits for the owner. It holds the fingerprint of the waiting manifest when
    /// the status saw it.
    Waiting(Option<open_pact_core::ManifestHash>),
}

pub(super) fn agreement_of(status: &Report) -> Agreement {
    let manifest = status.manifest.as_ref();
    if review_pending(status) {
        Agreement::Waiting(manifest.and_then(|manifest| manifest.enforced.clone()))
    } else if let Some(manifest) = manifest
        && manifest.enforced.as_ref() == Some(&manifest.signed)
    {
        Agreement::Confirmed(manifest.signed.clone())
    } else {
        Agreement::Unknown
    }
}

fn item_icon(control: Option<&str>, action: Option<IssueAction>) -> IconName {
    match (control, action) {
        (Some(id), _) => control_icon(id).unwrap_or(GENERIC_CONTROL_ICON),
        (None, Some(IssueAction::InstallJob | IssueAction::TurnOffJob)) => IconName::Timer,
        (None, Some(IssueAction::Retry)) => IconName::Wifi,
        (None, _) => IconName::Info,
    }
}

/// The ring: one segment per judged rule, the items to fix last. An accepted check with no rule
/// and nothing to fix is one ok segment, as its check mark says.
fn ring_colors(idle: bool, total: usize, to_fix: usize, bad: bool, all_good: bool) -> Vec<u32> {
    let fix_color = if bad { pal().bad } else { pal().warn };
    // With rules to fix the passing ones stay green; with nothing to fix, green belongs to the all-good headline only.
    let pass_color = if all_good || to_fix > 0 {
        pal().good
    } else {
        pal().warn
    };
    if idle {
        vec![pal().ring_track; total.max(1)]
    } else if total == 0 {
        vec![if to_fix == 0 && all_good {
            pal().good
        } else {
            fix_color
        }]
    } else {
        (0..total)
            .map(|index| {
                if index < total - to_fix {
                    pass_color
                } else {
                    fix_color
                }
            })
            .collect()
    }
}

/// What the middle of the ring shows. The check mark follows the headline: only the all-good state
/// has it. A rule count of zero says nothing about a result that is unconfirmed, a warning or a
/// rejection, so those states show a notice mark instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Centre {
    Empty,
    Check,
    Notice,
    Count,
}

fn centre_of(tone: Tone, to_fix: usize) -> Centre {
    match (tone, to_fix) {
        (Tone::Idle, _) => Centre::Empty,
        (_, 1..) => Centre::Count,
        (Tone::Good, 0) => Centre::Check,
        _ => Centre::Notice,
    }
}

/// The segments of the ring and how many of them are to fix. A segment is the result of a rule: an
/// item that names a control. A stale background job, an unreachable gateway, a failed VPN probe, an
/// update notice and the approval state are the state of the app or the network, so the ring does
/// not count them; the headline still does.
///
/// A rejection reason that names no rule ("is required by a new manifest") is one failing segment of
/// its own, and a refused check never leaves the ring without one: the ring shows no check mark
/// after a rejection.
fn ring_shape(
    rules: usize,
    shown: &[IssueView],
    fixed: usize,
    unmapped: usize,
    refused: bool,
) -> (usize, usize) {
    let judged = shown.iter().filter(|item| item.control.is_some()).count();
    let mut total = rules.max(judged) + unmapped;
    let mut to_fix = judged.saturating_sub(fixed) + unmapped;
    if refused && to_fix == 0 {
        total += 1;
        to_fix = 1;
    }
    (total, to_fix)
}

impl AppView {
    /// How many items wait only for the company check. The ring and the cards count from the same
    /// device, with the app's fresh reading of the policy.
    pub(super) fn fixed_items(&self, status: &Report) -> usize {
        fixed_count(
            self.lang.words(),
            status,
            self.clock.as_deref(),
            &self.device(status),
        )
    }

    /// The content of the status screen of a device that has not been revoked, or the revoked
    /// notice with the removal button.
    /// The schedule of the signed company rules in words, and whether automatic checks are on,
    /// for the Details for IT. None when there is no status or the rules set no schedule.
    pub(super) fn schedule_line(&self) -> Option<(&str, Option<bool>)> {
        let Screen::Status(status) = &self.screen else {
            return None;
        };
        status.schedule.policy_defined.then_some((
            status.schedule.policy.as_str(),
            status.schedule.owner_consented,
        ))
    }

    pub(super) fn status_content(&mut self, status: &Arc<Report>, cx: &mut Context<Self>) -> Div {
        // A check just ended: the focus comes back to the Check now button, once.
        let refocus_check = std::mem::take(&mut self.refocus_check);
        // The two focus requests of the question of the recovery key are met by this draw only.
        let refocus_run = std::mem::take(&mut self.refocus_run);
        let focus_question = std::mem::take(&mut self.focus_question);
        let w = self.lang.words();
        let status: &Report = status;
        if status.approval.state == Some(DeviceStatus::Revoked) {
            // The owner can still remove what this client left on the computer.
            return column()
                .child(card().child(verdict(
                    Tone::Bad,
                    w.status.revoked_title,
                    w.status.revoked_body,
                )))
                // The rules stay readable: the history may refuse a revoked device, and the screen
                // then says it could not be checked. The actions sit in a card, as in every state.
                .child(
                    card()
                        .debug_selector(|| "revoked-actions".to_owned())
                        .child(
                            actions()
                                .child(
                                    self.button(
                                        "rules-from-revoked",
                                        w.status.company_rules,
                                        |_, _| Operation::Rules,
                                        false,
                                        cx,
                                    )
                                    .ghost(),
                                )
                                .when(self.removable, |row| {
                                    row.child(
                                        self.button(
                                            "uninstall-from-revoked",
                                            w.remove.button,
                                            |_, _| Operation::UninstallPreview,
                                            false,
                                            cx,
                                        )
                                        .ghost(),
                                    )
                                }),
                        ),
                );
        }
        let device = self.device(status);
        // The company and the badge come from the manifest this device holds; the version number
        // comes from the company history that the rules screen loaded, for the same signed hash.
        let company = device
            .held
            .or(device.manifest)
            .map(|manifest| manifest.body().issuer.clone());
        let verified = manifest_verified(device.held, status);
        let version = self.card_version(status);
        let fixed = self.fixed_items(status);
        let mut head = headline_fixed(status, w, fixed);
        // New company rules wait for the consent: they are no item to fix, so the hero or a notice
        // asks for the consent. Alone they turn the hero blue.
        let pending = review_pending(status);
        let consent_alone = runner::status_text::consent_alone(status, fixed);
        // The date comes from the gateway's structured answer, never from the text of a claim answer.
        let consent_end = runner::status_text::consent_deadline(status);
        let consent_date =
            consent_end.and_then(|end| (w.time.short_date)(runner::zone::to_local(end)));
        let sent_at = status
            .last_claim
            .as_ref()
            .and_then(|claim| claim.sent_at.as_deref());
        let (shown, extras): (Vec<IssueView>, Vec<ItemExtra>) =
            runner::status_text::listed_issues(status)
                .into_iter()
                .map(|issue| {
                    let mut view =
                        issue_view_local(w, issue, sent_at, self.clock.as_deref(), &device);
                    let comparable = device
                        .held
                        .and(status.manifest.as_ref())
                        .and_then(|manifest| manifest.enforced.as_ref());
                    let extra = item_extra(issue, &mut view.title, comparable);
                    (view, extra)
                })
                .unzip();
        // One decision for the results and the line under the button: see `shown_check`.
        let shown_check = shown_check(status, self.last_check.as_ref(), self.check_line.as_ref());
        let last_check = shown_check.local;
        let refused = last_check.is_some_and(|check| !check.accepted)
            || status
                .last_claim
                .as_ref()
                .is_some_and(|claim| claim.response == "denied");

        // Access already ended: the hero is not the calm blue consent, but the consent stays its button.
        if consent_alone && refused && head.tone == Tone::Info {
            head.tone = Tone::Warn;
        }
        let pending_alone = consent_alone && !refused;

        // The hero: one segment per judged rule, the items to fix last.
        let rules = device.manifest.map_or(0, |manifest| {
            manifest
                .body()
                .controls
                .iter()
                .filter(|control| this_os().is_some_and(|os| control.required.contains_key(&os)))
                .count()
        });
        let unmapped = status
            .issues
            .iter()
            .filter(|issue| is_unmapped_rejection(&issue.message))
            .filter(|issue| !(pending && runner::status_text::is_new_rules_answer(issue)))
            .count();
        let (mut total, mut to_fix) = ring_shape(rules, &shown, fixed, unmapped, refused);
        // The one deadline line of the hero: the nearest date. The item's own countdown stays out then.
        let mut nearest_shown = false;
        // Beside other fixes the waiting rules are one more thing to resolve, as the heading counts.
        if pending && !consent_alone && head.tone == Tone::Warn {
            total += 1;
            to_fix += 1;
            // With a date for the consent, the line under the hero names the nearest of all deadlines.
            if let Some(line) = nearest_line(w, &shown, consent_end) {
                head.detail = line;
                nearest_shown = true;
            }
        }
        // The ring shows the number of the heading, with the heading's noun. A refusal can add a
        // failing segment with no item, so the count is never below the segments.
        let centre_count = runner::status_text::item_count(status, fixed).max(to_fix);
        let centre_word = w.issue.ring_things;
        let bad = refused || head.tone == Tone::Bad;
        let fix_color = if bad { pal().bad } else { pal().warn };
        let centre_kind = if pending_alone {
            Centre::Notice
        } else {
            centre_of(head.tone, to_fix)
        };
        let colors = if pending_alone {
            vec![pal().blue; total.max(1)]
        } else {
            ring_colors(
                head.tone == Tone::Idle,
                total,
                to_fix,
                bad,
                head.tone == Tone::Good,
            )
        };
        let centre = if centre_kind == Centre::Empty {
            div().into_any_element()
        } else if centre_kind == Centre::Check {
            Icon::new(IconName::Check)
                .w(px(28.))
                .h(px(28.))
                .text_color(rgb(pal().good))
                .into_any_element()
        } else if centre_kind == Centre::Notice && pending_alone {
            Icon::new(IconName::Info)
                .w(px(28.))
                .h(px(28.))
                .text_color(rgb(pal().blue))
                .into_any_element()
        } else if centre_kind == Centre::Notice {
            Icon::new(IconName::TriangleAlert)
                .w(px(28.))
                .h(px(28.))
                .text_color(rgb(if bad { pal().bad } else { pal().warn_text }))
                .into_any_element()
        } else {
            let ink = rgb(if fix_color == pal().bad {
                pal().bad_ink
            } else {
                pal().warn_ink
            });
            div()
                .flex()
                .flex_col()
                .items_center()
                .text_color(ink)
                .child(
                    div()
                        .text_size(px(22.))
                        .line_height(px(22.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(centre_count.to_string()),
                )
                .child(
                    div()
                        .text_size(px(10.))
                        .line_height(px(10.))
                        .child(centre_word(i64::try_from(centre_count).unwrap_or(i64::MAX))),
                )
                .into_any_element()
        };
        // Alone, the waiting rules put their button in the hero.
        let review_button = consent_alone.then(|| {
            self.in_view(
                "changes",
                self.button(
                    "changes",
                    w.status.review_and_sign,
                    |_, _| review_operation(),
                    true,
                    cx,
                )
                .probe("consent-review")
                .role("button")
                .text(w.status.review_and_sign),
                cx,
            )
        });
        // The check result card: the headline and the ring, then the settings rows and the footer.
        let mut result = card().p_0().child(
            div()
                .flex()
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
                                .text_size(px(20.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(pal().ink))
                                .child(head.heading),
                        )
                        .when(!head.detail.is_empty(), |text| {
                            text.child(
                                note(head.detail.clone())
                                    .probe("hero-detail")
                                    .text(head.detail),
                            )
                        })
                        .when_some(review_button, |text, button| {
                            text.child(div().flex().pt(px(10.)).child(button))
                        }),
                ),
        );

        // The time to fix: the item whose access ends first, with the share of its grace that is left.
        let now = self
            .clock
            .as_deref()
            .and_then(parse_rfc3339)
            .unwrap_or_else(OffsetDateTime::now_utc);
        let soonest = soonest_item(&shown, nearest_shown);
        if let Some(index) = soonest {
            let item = &shown[index];
            let fraction = item.deadline.zip(item.grace).and_then(|(deadline, grace)| {
                let grace = grace.as_seconds_f64();
                (grace > 0.).then(|| ((deadline - now).as_seconds_f64() / grace) as f32)
            });
            if let Some(text) = item.note.clone() {
                result = result.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .px(px(18.))
                        .pb(px(12.))
                        .child(note(text))
                        .when_some(fraction, |time, fraction| time.child(time_bar(fraction))),
                );
            }
        }

        // The settings.
        let last_result = status
            .last_claim
            .as_ref()
            .map(|claim| {
                format!(
                    "{} · {}",
                    readable_local(w, &claim.response_at),
                    response_word(w, &claim.response)
                )
            })
            .unwrap_or_else(|| w.status.none_saved_yet.into());
        let scheduled = status.schedule.last_scheduled_claim.as_ref().map(|claim| {
            [
                Some(readable_local(w, &claim.answered_at)),
                claim
                    .response
                    .as_deref()
                    .map(|response| response_word(w, response)),
            ]
            .into_iter()
            .flatten()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" · ")
        });
        let mut rows: Vec<(AnyElement, AnyElement)> = vec![(
            w.status.last_result.into_any_element(),
            last_result.clone().into_any_element(),
        )];
        if let Some(text) = scheduled.filter(|text| !text.is_empty() && *text != last_result) {
            rows.push((
                w.status.last_scheduled_result.into_any_element(),
                text.into_any_element(),
            ));
        }
        rows.push((
            w.status.approval.into_any_element(),
            approval_text(
                w,
                status.approval.state.map(approval_word),
                status.approval.live,
            )
            .into_any_element(),
        ));
        rows.push((w.status.scheduled_job.into_any_element(), {
            let raw = status.schedule.job.clone();
            div()
                .flex()
                .items_center()
                .gap_3()
                // A narrow window puts the button under the state.
                .when(self.narrow, |value| value.flex_col().items_end().gap_1())
                .child(job_text(w, &raw))
                .when(
                    install_button_shown_with(&status.schedule, &raw, self.machine()),
                    |value| {
                        value.child(
                            self.in_view(
                                "install-job",
                                Button::new("install-job")
                                    .label(if self.machine_msi {
                                        w.status.install_for_computer_administrator
                                    } else if self.system_route {
                                        w.status.install_job_administrator
                                    } else {
                                        w.issue.install_job
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.run(install_job_operation(this.machine_msi), cx)
                                    }))
                                    .probe("install-job")
                                    .role("button"),
                                cx,
                            ),
                        )
                    },
                )
                .into_any_element()
        }));
        // The menu bar item: only an app that ships one has the switch. It shows the saved choice.
        if self.tray.is_some() {
            let shown = self.menu_bar == runner::lang::MenuBar::Shown;
            rows.push((
                w.status.menu_bar.into_any_element(),
                Switch::new("menu-bar")
                    .checked(shown)
                    .disabled(self.menu_bar_busy)
                    .on_click(cx.listener(|this, checked: &bool, _, cx| {
                        let choice = if *checked {
                            runner::lang::MenuBar::Shown
                        } else {
                            runner::lang::MenuBar::Hidden
                        };
                        this.set_menu_bar(choice, cx);
                    }))
                    .probe("menu-bar")
                    .role("switch")
                    .into_any_element(),
            ));
        }
        for (label, text) in schedule_fix_rows(w, &status.schedule, &status.issues) {
            rows.push((
                label.into_any_element(),
                library_text(w, text).into_any_element(),
            ));
        }
        let menu_bar_error = self
            .menu_bar_error
            .as_ref()
            .map(|error| (w.status.menu_bar_failed)(error));
        let count = rows.len();
        // The device key is a file: the card says where, in plain info style, not as an error.
        let key_line = self.key_file.as_ref().map(|path| {
            (w.engine.device_key_file)(&runner::text::shown_path(path), self.key_reason.as_deref())
        });
        result = result.child(div().flex().flex_col().px(px(18.)).py(px(4.)).children(
            rows.into_iter().enumerate().map(|(index, (key, value))| {
                card_row(
                    key,
                    value,
                    index + 1 == count && key_line.is_none() && menu_bar_error.is_none(),
                    self.narrow,
                )
            }),
        ));
        if let Some(text) = menu_bar_error {
            result = result.child(
                div()
                    .id("menu-bar-error")
                    .debug_selector(|| "menu-bar-error".to_owned())
                    .px(px(18.))
                    .py(px(10.))
                    .text_size(px(12.))
                    .text_color(rgb(pal().bad))
                    .child(text),
            );
        }
        if let Some(text) = key_line {
            result = result.child(
                div()
                    .id("key-file")
                    .debug_selector(|| "key-file".to_owned())
                    .px(px(18.))
                    .py(px(10.))
                    .child(note(text)),
            );
        }

        // The footer: when the device was last checked, and the two buttons.
        let checked = shown_check
            .checked_at
            .or(sent_at)
            .and_then(parse_rfc3339)
            .and_then(|time| (w.time.short_date_time)(runner::zone::to_local(time)))
            .map(|when| (w.issue.checked_at)(&when));
        let check_now = check_button(w, self.running_check);
        let view_for_check = cx.entity();
        let check_line = shown_check
            .line
            .as_ref()
            .map(|line| check_line_text(w, line));
        result = result.child(
            div()
                .id("footer")
                .flex()
                .flex_col()
                .items_start()
                .gap_2()
                .px(px(18.))
                .pb(px(18.))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_x_3()
                        .min_w_0()
                        .when_some(checked, |left, text| left.child(note(text)))
                        // The log of this device, shown as it is: what was sent and where.
                        .child(
                            self.in_view(
                                "sent-data",
                                self.button(
                                    "sent-data",
                                    w.sent.link,
                                    |_, _| Operation::SentData(crate::sent_view::PAGE),
                                    false,
                                    cx,
                                )
                                .link()
                                .small()
                                .px_0()
                                .probe("sent-data")
                                .role("button")
                                .text(w.sent.link),
                                cx,
                            ),
                        ),
                )
                .child(
                    column()
                        .id("check-area")
                        .anchor_scroll(Some(self.check_anchor.clone()))
                        .child(
                            actions()
                                .child(
                                    self.in_view(
                                        "checks",
                                        Button::new("checks")
                                            .debug_selector(|| "checks".to_owned())
                                            .label(if self.all_controls {
                                                w.status.hide_every_check
                                            } else {
                                                w.status.show_every_check
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.all_controls = !this.all_controls;
                                                cx.notify();
                                            }))
                                            .probe("checks")
                                            .role("button")
                                            .text(if self.all_controls {
                                                w.status.hide_every_check
                                            } else {
                                                w.status.show_every_check
                                            }),
                                        cx,
                                    ),
                                )
                                .child(
                                    self.in_view(
                                        "check",
                                        FocusingButton {
                                            id: ElementId::from("check"),
                                            button: Button::new("check")
                                                .label(check_now.label)
                                                // The consent is the main button while it shows, also after a denial.
                                                .when(!consent_alone, |button| button.primary())
                                                .debug_selector(|| "check".to_owned())
                                                .loading(check_now.loading)
                                                // Without an icon the button shows no spinner, only a dimmed label.
                                                .when(check_now.loading, |button| {
                                                    button.icon(gpui_component::IconName::Loader)
                                                }),
                                            focus_now: refocus_check,
                                            focus_on_click: true,
                                            on_click: Box::new(move |_, _, cx| {
                                                view_for_check.update(cx, |this, cx| {
                                                    this.start(Operation::Check, cx)
                                                })
                                            }),
                                        }
                                        .probe("check")
                                        .role("button")
                                        .text(check_now.label),
                                        cx,
                                    ),
                                ),
                        )
                        .when_some(check_line, |right, (text, good)| {
                            right.child(
                                div()
                                    .debug_selector(|| "check-result".to_owned())
                                    // The line wraps inside the column, also at the narrowest window.
                                    .w_full()
                                    .min_w_0()
                                    .text_color(rgb(if good { pal().good } else { pal().bad }))
                                    .child(text.clone())
                                    .probe("check-result")
                                    .text(text),
                            )
                        })
                        .probe("check-area"),
                ),
        );
        let mut view = column().gap(px(10.)).child(result);
        // Beside other fixes the consent is a blue notice right under the hero.
        if pending && !consent_alone {
            view = view.child(
                self.waiting_banner(
                    w,
                    cx,
                    match &consent_date {
                        Some(date) => (w.status.pending_notice_title_dated)(date),
                        None => w.status.pending_notice_title.to_owned(),
                    },
                    w.status.pending_notice_body,
                )
                .debug_selector(|| "pending-notice".to_owned()),
            );
        }
        if let Some(cli) = &status.update {
            let (text, command) = update::cli_notice(w, &cli.latest, cli.command);
            let command = command.map(str::to_owned);
            view = view.child(
                card()
                    .flex_row()
                    .items_start()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(div().font_weight(FontWeight::SEMIBOLD).child(text))
                            .when_some(command.clone(), |item, command| {
                                item.child(runs(w.status.runs, command))
                            }),
                    )
                    .when_some(command, |row, command| {
                        row.child(
                            self.in_view(
                                "cli-update",
                                Button::new("cli-update")
                                    .debug_selector(|| "cli-update".to_owned())
                                    .label(w.update.update_button)
                                    .small()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.run(Operation::UpdateCli(command.clone()), cx)
                                    }))
                                    .probe("cli-update")
                                    .role("button"),
                                cx,
                            ),
                        )
                    }),
            );
        }

        // The question of the recovery key belongs to a card that has its command. A card that is
        // gone takes the question with it; the two focus requests are met by the next draw only.
        let asks_recovery = |item: &IssueView| {
            item.commands
                .iter()
                .any(open_pact_client::FixCommand::needs_recovery_key)
        };
        let recovery_card = shown.iter().any(asks_recovery);
        // One card per item to fix.
        for (i, item) in shown.iter().enumerate() {
            // The note of the item that ends first stands under the hero; a note of the same words in
            // another card would say it twice.
            let hide_note = soonest.is_some_and(|first| {
                first == i || (item.deadline.is_some() && item.note == shown[first].note)
            });
            let draw = CardDraw {
                hide_note,
                refocus_run,
                focus_question,
            };
            view = view.child(self.item_card(status, i, item, &extras[i], draw, cx));
        }

        if let Some(check) = last_check.filter(|check| !check.accepted) {
            view = view.child(rejection_panel(w, check));
        }

        // The company rules come right after what is to fix. They set the automatic checks: the
        // schedule is in the rules, and the Details for IT say whether it is on.
        let valid_from = pending
            .then(|| device.held.map(|held| held.body().valid_from))
            .flatten()
            .and_then(|date| (w.time.short_date)(date.midnight().assume_utc()))
            .map(|date| (w.status.rules_valid_from)(&date));
        let meta = company
            .into_iter()
            .chain(version.map(|number| (w.status.rules_card_version)(number)))
            .chain(valid_from)
            .collect::<Vec<_>>()
            .join(" · ");
        let pill = match &consent_date {
            Some(date) => (w.status.rules_waiting_pill_dated)(date),
            None => w.status.rules_waiting_pill.to_owned(),
        };
        view = view.child(self.rules_card(w, cx, meta, verified, pending.then_some(pill)));
        if self.all_controls {
            let mut every_rows: Vec<(String, (AnyElement, AnyElement))> = Vec::new();
            if let Some(check) = last_check {
                for control in &check.controls {
                    let (name, value, ok) = result_control(w, control, this_os());
                    let value = div()
                        .text_color(rgb(if ok { pal().good } else { pal().bad }))
                        .child(value);
                    every_rows.push((
                        control.id.clone(),
                        (name.into_any_element(), value.into_any_element()),
                    ));
                }
            } else if shown_check.job_results {
                // The job may have measured without sending (off the VPN, with a plan that sends
                // on it only), so its own values are newer than the last claim.
                for (id, value) in &status.schedule.system_job_results {
                    every_rows.push((
                        id.clone(),
                        (
                            control_label(w, id, this_os()).into_any_element(),
                            runner::status_text::result_shown(w, id, value).into_any_element(),
                        ),
                    ));
                }
            } else if let Some(claim) = status.last_claim.as_ref() {
                for (id, value) in &claim.results {
                    every_rows.push((
                        id.clone(),
                        (
                            control_label(w, id, this_os()).into_any_element(),
                            runner::status_text::result_shown(w, id, value).into_any_element(),
                        ),
                    ));
                }
            }
            let (shown_rows, other_rows) =
                split_other_systems(every_rows, grouping_manifest(status, &device), this_os());
            let mut every = table();
            for (_, (name, value)) in shown_rows {
                every = every.child(row(name, value));
            }
            if !other_rows.is_empty() {
                let count = i64::try_from(other_rows.len()).unwrap_or(i64::MAX);
                let label = if self.other_systems_open {
                    w.status.hide_other_systems.to_owned()
                } else {
                    (w.status.other_systems_rules)(count)
                };
                every = every.child(
                    self.in_view(
                        "other-systems",
                        Button::new("other-systems")
                            .label(label)
                            .ghost()
                            .small()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.other_systems_open = !this.other_systems_open;
                                cx.notify();
                            })),
                        cx,
                    ),
                );
                if self.other_systems_open {
                    for (_, (name, value)) in other_rows {
                        every = every.child(row(name, value));
                    }
                }
            }
            let mut every_card = card()
                .gap(px(10.))
                .child(label(w.status.every_check))
                .child(every);
            // The certificate sentence is a note for IT: the CLI text and the JSON keep it.
            for limitation in status
                .limitations
                .iter()
                .filter(|text| *text != open_pact_client::status::CERTIFICATE_LIMITATION)
            {
                every_card = every_card.child(note(library_text(w, limitation)));
            }
            view = view.child(every_card);
        }
        // A card that is gone takes its question with it, so that it does not come back with the card.
        if !recovery_card {
            self.recovery_asked = false;
        }
        view.child(
            card()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    self.in_view(
                        "refresh",
                        self.button(
                            "refresh",
                            w.status.refresh_status,
                            |_, _| Operation::Status,
                            false,
                            cx,
                        )
                        .outline()
                        .small(),
                        cx,
                    ),
                )
                // The status could not confirm which manifest the company enforces, so the strip
                // of a waiting manifest is not there. The preview only reads the manifest and the
                // log, so it stays one click away, as it was before the Company rules screen.
                .when(agreement_of(status) == Agreement::Unknown, |row| {
                    row.child(
                        self.in_view(
                            "changes",
                            self.button(
                                "changes",
                                w.issue.review_changes,
                                |_, _| Operation::Changes,
                                false,
                                cx,
                            )
                            .ghost()
                            .small(),
                            cx,
                        ),
                    )
                })
                .child(
                    self.in_view(
                        "uninstall",
                        self.button(
                            "uninstall",
                            w.remove.button,
                            |_, _| Operation::UninstallPreview,
                            false,
                            cx,
                        )
                        .outline()
                        .danger()
                        .small(),
                        cx,
                    ),
                ),
        )
    }

    /// The number of the version in force that this device signed: known once the company history
    /// was read, and only for the hash that the status reports as signed.
    pub(super) fn card_version(&self, status: &Report) -> Option<i64> {
        self.signed_version
            .as_ref()
            .filter(|(hash, _)| {
                status
                    .manifest
                    .as_ref()
                    .is_some_and(|m| &m.signed == hash && m.enforced.as_ref() == Some(hash))
            })
            .map(|(_, number)| *number)
    }

    /// The top row of the company rules card, a button for a screen reader: it has the title of
    /// the card as its name and a click action. Tab reaches it, Enter and Space open the rules, and
    /// the page scrolls to it when the focus lands.
    pub(super) fn rules_row(
        &self,
        w: &Words,
        cx: &mut Context<Self>,
        meta: String,
        verified: bool,
    ) -> Stateful<Div> {
        // GPUI turns Enter and Space on a focused element into a click.
        let handle = self.rules_handle(&SharedString::from("rules-card"), cx);
        div()
            .id("rules-card")
            .role(Role::Button)
            .aria_label(w.status.company_rules)
            .debug_selector(|| "rules".to_owned())
            .track_focus(&handle)
            .flex()
            .items_center()
            .gap_3()
            .p(px(4.))
            .rounded(px(10.))
            .border_1()
            .border_color(rgba(pal().transparent))
            .focus_visible(|row| row.border_color(rgb(pal().blue)))
            .cursor_pointer()
            .on_click(cx.listener(|this, _, _, cx| this.run(Operation::Rules, cx)))
            .child(
                div()
                    .flex_none()
                    .size(px(40.))
                    .rounded(px(10.))
                    .bg(rgb(pal().card_page))
                    .flex()
                    .items_center()
                    .justify_center()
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
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal().ink))
                            .child(w.status.company_rules),
                    )
                    .when(!meta.is_empty(), |text| {
                        // The selector carries the text, so a test sees what the card shows.
                        text.child(
                            note(meta.clone()).debug_selector(|| format!("rules-meta:{meta}")),
                        )
                    }),
            )
            .when(verified, |row| {
                row.child(pill(w.status.rules_verified, Tone::Good).flex_none())
            })
            .child(
                Icon::new(IconName::ChevronRight)
                    .flex_none()
                    .size(px(18.))
                    .text_color(rgb(pal().ink_2)),
            )
    }

    /// The company rules card: the company and its version, the badge when this computer holds the
    /// version it signed, and, while a new version waits, a blue line under a
    /// divider. The consent itself is asked in the hero or the notice, not here. A click on the top
    /// row opens the Company rules.
    fn rules_card(
        &self,
        w: &Words,
        cx: &mut Context<Self>,
        meta: String,
        verified: bool,
        waiting: Option<String>,
    ) -> Div {
        let top = self.rules_row(w, cx, meta, verified);
        card()
            .gap(px(12.))
            .when(waiting.is_some(), |card| card.border_color(rgb(pal().blue)))
            .child(self.in_view("rules-card", top.probe("rules-card").role("button"), cx))
            .when_some(waiting, |card, pill_text| {
                card.child(
                    div()
                        .debug_selector(|| "rules-pending".to_owned())
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .pt(px(12.))
                        .border_t_1()
                        .border_color(rgb(pal().rule_2))
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(pal().blue_ink))
                                .child(w.status.rules_new_version),
                        )
                        .child(
                            pill(pill_text.clone(), Tone::Info)
                                .flex_none()
                                .probe("rules-pill")
                                .text(pill_text),
                        ),
                )
            })
    }

    /// One item to fix: its icon and name, the pill, the two columns, the fix hint and the button.
    fn item_card(
        &self,
        status: &Report,
        index: usize,
        item: &IssueView,
        extra: &ItemExtra,
        CardDraw {
            hide_note,
            refocus_run,
            focus_question,
        }: CardDraw,
        cx: &mut Context<Self>,
    ) -> Div {
        let w = self.lang.words();
        let machine_msi = self.machine_msi;
        let shown = issue_action_shown(&status.schedule, item.action);
        let button = shown.map(|action| {
            let check_now = check_button(w, self.running_check);
            let is_check = matches!(action, IssueAction::CheckNow);
            let id = ElementId::from(("issue-action", index));
            let view = cx.entity();
            let on_click = move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                let operation = match action {
                    IssueAction::InstallJob => install_job_operation(machine_msi),
                    IssueAction::TurnOffJob => Operation::Schedule(false),
                    IssueAction::Retry => Operation::Status,
                    IssueAction::CheckNow => Operation::Check,
                    IssueAction::Review => review_operation(),
                    IssueAction::SetMinLength(min) => Operation::SetMinLength(min),
                };
                view.update(cx, |this, cx| this.start(operation, cx))
            };
            let label = if is_check {
                check_now.label.to_string()
            } else if machine_msi && matches!(action, IssueAction::InstallJob) {
                w.status.install_for_computer_administrator.to_string()
            } else {
                action.label(w)
            };
            let button = Button::new(("issue-action", index))
                .label(label.clone())
                // The main action of the card: the same filled button as "Check now".
                .primary()
                .debug_selector(move || format!("issue-action-{index}"))
                .loading(is_check && check_now.loading)
                .when(is_check && check_now.loading, |button| {
                    button.icon(gpui_component::IconName::Loader)
                });
            self.in_view(
                format!("issue-action-{index}"),
                FocusingButton {
                    id,
                    button,
                    focus_now: false,
                    focus_on_click: is_check,
                    on_click: Box::new(on_click),
                }
                .probe(format!("issue-action-{index}"))
                .role("button")
                .text(label),
                cx,
            )
        });
        // The page of the system settings that the steps name. A press that fails says why.
        let pane_button = item.pane.map(|pane| {
            let label = w.issue.open_settings;
            self.in_view(
                format!("open-pane-{index}"),
                Button::new(("open-pane", index))
                    .label(label)
                    .debug_selector(move || format!("open-pane-{index}"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Err(error) = runner::open_pane(pane) {
                            this.error = Some(Notice::Text(error));
                        }
                        cx.notify();
                    }))
                    .into_any_element(),
                cx,
            )
            .probe(format!("open-pane-{index}"))
            .role("button")
            .text(label)
        });
        let changes_button = extra.changes_button.then(|| {
            self.in_view(
                format!("issue-changes-{index}"),
                Button::new(("issue-changes", index))
                    .label(w.issue.review_changes)
                    .debug_selector(move || format!("issue-changes-{index}"))
                    .on_click(cx.listener(|this, _, _, cx| this.run(review_operation(), cx))),
                cx,
            )
        });
        let waiting = item.rows.as_ref().is_some_and(|rows| rows.fixed);
        let mut card = card()
            .debug_selector(move || format!("item-card-{index}"))
            .gap(px(10.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Icon::new(item_icon(item.control.as_deref(), item.action))
                            .flex_none()
                            .size_4()
                            .text_color(rgb(pal().ink_2)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal().ink))
                            .child(item.title.clone()),
                    )
                    .when(!waiting, |head| {
                        let (text, tone) = if item.needs_admin {
                            (w.issue.needs_admin, Tone::Info)
                        } else {
                            (w.issue.to_fix, Tone::Warn)
                        };
                        head.child(div().flex_none().child(pill(text, tone)))
                    }),
            )
            .when_some(extra.detail.clone(), |card, text| {
                let selector = format!("item-detail-{index}:{text}");
                card.child(
                    div()
                        .debug_selector(move || selector.clone())
                        .text_size(px(12.))
                        .text_color(rgb(pal().muted))
                        .child(text),
                )
            })
            .when(waiting, |card| {
                card.child(
                    div()
                        .text_size(px(14.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(pal().good))
                        .child(w.issue.fixed_waiting),
                )
            });
        card = match &item.rows {
            Some(rows) => card
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_end()
                        .gap_x(px(28.))
                        .gap_y(px(8.))
                        .child({
                            // The note under the value. The window test finds it by its text.
                            let note = rows.now_note.clone();
                            labelled_value(
                                w.issue.now_label,
                                rows.now_value.clone(),
                                if rows.fixed { pal().good } else { pal().bad },
                                Some(note.clone()),
                            )
                            .debug_selector(move || format!("now-note-{index}:{note}"))
                        })
                        .child(labelled_value(
                            w.issue.required_label,
                            rows.required_value.clone(),
                            pal().ink,
                            None,
                        )),
                )
                .when_some(rows.lock_sum.clone(), |card, text| {
                    card.child(
                        div()
                            .debug_selector(move || format!("lock-sum-{index}"))
                            .text_size(px(12.))
                            .text_color(rgb(pal().muted))
                            .children(text.lines().enumerate().map(|(line, text)| {
                                div()
                                    .child(text.to_owned())
                                    .probe(format!("lock-sum-{index}-{line}"))
                                    .text(text.to_owned())
                            })),
                    )
                })
                .when_some(rows.company.clone(), |card, text| {
                    card.child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(pal().muted))
                            .child(text),
                    )
                }),
            None => card.when_some(item.lock_now.clone(), |card, text| {
                card.child(
                    div()
                        .debug_selector(move || format!("lock-now-{index}"))
                        .text_size(px(12.))
                        .text_color(rgb(pal().muted))
                        .child(text),
                )
            }),
        };
        // Why the control fails, from what the check read.
        card = card.when(!item.why.is_empty(), |card| {
            let joined = item.why.join("\n");
            card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(pal().muted))
                            .child(w.issue.why_label),
                    )
                    .children(item.why.iter().map(|line| {
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(pal().ink_2))
                            .child(line.clone())
                    }))
                    .probe(format!("item-why-{index}"))
                    .text(joined),
            )
        });
        let command_copy = (!item.commands.is_empty()).then(|| {
            let command = open_pact_client::commands_text(&item.commands);
            let copied = self.command_copied == Some(index);
            let caption = match copied.then(|| self.command_note.outcome()).flatten() {
                None => w.issue.copy_command,
                Some(CopyOutcome::Copied) => w.chrome.copied,
                Some(CopyOutcome::Failed) => w.chrome.copy_failed,
            };
            let to_copy = command.clone();
            // The button runs the very values that the copy box shows, and only when the app runs
            // every one of them (a copy-only command stays in the box).
            // A command that needs the recovery key asks first: the click opens the question, and
            // only "Yes, it is saved" starts the run.
            let asks = item
                .commands
                .iter()
                .any(open_pact_client::FixCommand::needs_recovery_key);
            let asking = asks && self.recovery_asked;
            let runnable = item
                .commands
                .iter()
                .all(|command| command.run() == open_pact_client::FixRun::Elevated);
            let run_button = runnable
                .then(|| {
                    let commands = item.commands.clone();
                    let label = w.issue.run_command;
                    let button = Button::new(("run-command", index))
                        .label(label)
                        .small()
                        .debug_selector(move || format!("run-command-{index}"));
                    let view = cx.entity();
                    let run = FocusingButton {
                        id: ElementId::from(("run-command", index)),
                        button,
                        focus_now: refocus_run && asks,
                        focus_on_click: false,
                        on_click: Box::new(move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                            view.update(cx, |this, cx| {
                                if asks {
                                    this.ask_recovery(cx)
                                } else {
                                    this.start(Operation::RunFix(commands.clone()), cx)
                                }
                            })
                        }),
                    };
                    self.in_view(format!("run-command-{index}"), run, cx)
                        .probe(format!("run-command-{index}"))
                        .role("button")
                        .text(label)
                })
                .filter(|_| !asking);
            let question = (asking && runnable).then(|| {
                let (saved, not_yet) = (w.issue.recovery_saved, w.issue.recovery_not_yet);
                let commands = item.commands.clone();
                let (view, decline) = (cx.entity(), cx.entity());
                let yes = FocusingButton {
                    id: ElementId::from(("recovery-saved", index)),
                    button: Button::new(("recovery-saved", index))
                        .label(saved)
                        .small()
                        .debug_selector(move || format!("recovery-saved-{index}")),
                    focus_now: false,
                    focus_on_click: false,
                    on_click: Box::new(move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                        view.update(cx, |this, cx| {
                            this.answer_recovery(Some(commands.clone()), cx)
                        })
                    }),
                };
                // The safe answer takes the focus, so a stray Enter does not start the run.
                let no = FocusingButton {
                    id: ElementId::from(("recovery-not-yet", index)),
                    button: Button::new(("recovery-not-yet", index))
                        .label(not_yet)
                        .small()
                        .debug_selector(move || format!("recovery-not-yet-{index}")),
                    focus_now: focus_question,
                    focus_on_click: false,
                    on_click: Box::new(move |_: &ClickEvent, _: &mut Window, cx: &mut App| {
                        decline.update(cx, |this, cx| this.answer_recovery(None, cx))
                    }),
                };
                let question = w.issue.recovery_question;
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .debug_selector(move || format!("recovery-question-{index}"))
                            .text_size(px(13.))
                            .text_color(rgb(pal().ink))
                            .child(question)
                            .probe(format!("recovery-question-{index}"))
                            .text(question),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.))
                            .child(
                                self.in_view(format!("recovery-saved-{index}"), yes, cx)
                                    .probe(format!("recovery-saved-{index}"))
                                    .role("button")
                                    .text(saved),
                            )
                            .child(
                                self.in_view(format!("recovery-not-yet-{index}"), no, cx)
                                    .probe(format!("recovery-not-yet-{index}"))
                                    .role("button")
                                    .text(not_yet),
                            ),
                    )
            });
            let button = Button::new(("copy-command", index))
                .label(caption)
                .small()
                .debug_selector(move || format!("copy-command-{index}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.command_copied = Some(index);
                    copy_text(this, cx, to_copy.clone(), |view| &mut view.command_note);
                }));
            div()
                .flex()
                .flex_col()
                .items_start()
                .gap(px(6.))
                // The command wraps inside the card and the mouse selects it.
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .px(px(10.))
                        .py(px(8.))
                        .rounded(px(8.))
                        .bg(rgb(pal().chip))
                        .font_family(mono())
                        .text_size(px(12.))
                        .text_color(rgb(pal().ink))
                        .child(command.clone())
                        .probe(format!("item-command-{index}"))
                        .text(command),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(8.))
                        .child(
                            self.in_view(format!("copy-command-{index}"), button, cx)
                                .probe(format!("copy-command-{index}"))
                                .role("button")
                                .text(caption),
                        )
                        .children(run_button),
                )
                .children(question)
        });
        card = card
            .when_some(item.fix.clone(), |card, fix| {
                card.child(
                    div()
                        .pt(px(10.))
                        .border_t_1()
                        .border_color(rgb(pal().rule_2))
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(pal().muted))
                                .child(w.issue.fix_label),
                        )
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(rgb(pal().ink_2))
                                .child(fix.clone())
                                .probe(format!("item-steps-{index}"))
                                .text(fix),
                        ),
                )
            })
            .when_some(command_copy, |card, command| card.child(command))
            .when_some(item.note.clone().filter(|_| !hide_note), |card, text| {
                card.child(note(text))
            });
        // The last row of the card, under the hint: the main action first, then the second one.
        card.when(
            button.is_some() || changes_button.is_some() || pane_button.is_some(),
            |card| {
                card.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .when_some(button, |row, button| row.child(button))
                        .when_some(pane_button, |row, button| row.child(button))
                        .when_some(changes_button, |row, button| row.child(button)),
                )
            },
        )
    }
}

/// What "install or update the job" does for a task of the user: the release MSI of the computer
/// when the status says the helper program of the computer is missing (`machine_msi`), else the
/// plain schedule call. The row of the task and the card that fixes it both call this.
/// The one deadline line of a hero that shows waiting rules beside items to fix: the nearest of the
/// items' ends and the consent end. None without a consent date.
fn nearest_line(
    w: &Words,
    shown: &[IssueView],
    consent_end: Option<OffsetDateTime>,
) -> Option<String> {
    shown
        .iter()
        .filter_map(|item| item.deadline)
        .chain(consent_end)
        .min()
        .filter(|_| consent_end.is_some())
        .and_then(|at| (w.time.date)(runner::zone::to_local(at)))
        .map(|date| (w.issue.nearest_deadline)(&date))
}

/// The item whose own countdown shows under the hero: the one whose access ends first. None when the
/// hero already shows the nearest date, so a deadline is never said twice.
fn soonest_item(shown: &[IssueView], nearest_shown: bool) -> Option<usize> {
    shown
        .iter()
        .enumerate()
        .filter_map(|(index, item)| Some((index, item.deadline?)))
        .min_by_key(|(_, deadline)| *deadline)
        .map(|(index, _)| index)
        .filter(|_| !nearest_shown)
}

fn install_job_operation(machine_msi: bool) -> Operation {
    if machine_msi {
        Operation::InstallForComputer
    } else {
        Operation::Schedule(true)
    }
}

/// A row of the all-results list, with the id of its control first.
type IdRow<T> = (String, T);

/// Splits the rows of the all-results list into the rows to show and the rows of rules that only
/// other systems ask for. A row is one of those when the manifest's requirement for `os` is exactly
/// `n/a`. A row that the manifest does not name, or a list without an OS, stays shown.
pub(super) fn split_other_systems<T>(
    rows: Vec<IdRow<T>>,
    manifest: Option<&open_pact_core::Manifest>,
    os: Option<open_pact_core::Os>,
) -> (Vec<IdRow<T>>, Vec<IdRow<T>>) {
    let (other, shown): (Vec<IdRow<T>>, Vec<IdRow<T>>) = rows.into_iter().partition(|(id, _)| {
        let (Some(manifest), Some(os)) = (manifest, os) else {
            return false;
        };
        manifest.body().controls.iter().any(|control| {
            control.id == *id
                && matches!(
                    control.required.get(&os),
                    Some(open_pact_core::Accepted::Values(values))
                        if values.0.len() == 1 && values.0.contains("n/a")
                )
        })
    });
    (shown, other)
}

#[cfg(test)]
mod tests {
    // Named imports: a glob would bring in the `#[gpui::test]` macro in place of `#[test]`.
    use super::{
        Centre, Operation, centre_of, install_job_operation, is_unmapped_rejection, nearest_line,
        pal, review_pending, ring_colors, ring_shape, soonest_item,
    };
    use open_pact_client::status::{Issue, Urgency};
    use open_pact_core::timestamp::parse_rfc3339;
    use runner::lang::Lang;
    use runner::status_text::headline_fixed;
    use runner::status_text::{Device, IssueView, issue_view_local};
    use runner::text::Tone;

    /// A ZIP or Scoop app with a stale task of the user and no client for the computer: the row and
    /// the fix card both send the MSI call, not the schedule call that ends at the missing client.
    #[test]
    fn the_job_card_installs_for_the_computer_when_the_client_is_missing() {
        assert!(matches!(
            install_job_operation(true),
            Operation::InstallForComputer
        ));
        assert!(matches!(
            install_job_operation(false),
            Operation::Schedule(true)
        ));
    }

    #[test]
    fn the_review_button_shows_only_for_a_manifest_the_device_has_not_signed() {
        assert!(!review_pending(&runner::samples::report_good()));
        let mut report = runner::samples::report_good();
        report.issues.push(Issue {
            urgency: Urgency::Action,
            message: "The gateway enforces a manifest you have not signed.".into(),
            fix: None,
            command: Some("open-pact-client accept".into()),
            stop_job_command: None,
            deadline: String::new(),
        });
        assert!(review_pending(&report));
    }

    #[test]
    fn the_not_signed_item_is_no_card_to_fix_but_its_review_starts_the_review() {
        let report = runner::samples::report_card_waiting();
        let issue = &report.issues[0];
        assert_eq!(
            runner::status_text::issue_action(issue),
            Some(runner::status_text::IssueAction::Review)
        );
        assert!(runner::status_text::is_waiting_manifest(issue));
        // New rules have a consent of their own: no card to fix and no fix in the count.
        assert!(runner::status_text::listed_issues(&report).is_empty());
        // The hero and the notice start the review operation.
        assert!(matches!(super::review_operation(), Operation::Changes));
    }

    #[test]
    fn the_gateway_answers_about_the_waiting_rules_are_no_cards_either() {
        use runner::status_text::listed_issues;
        let alone = runner::samples::report_pending_rules();
        assert_eq!(alone.issues.len(), 2);
        assert!(listed_issues(&alone).is_empty());
        // Without the not-signed item the same answer stays a listed item, as before.
        let mut stale = runner::samples::report_pending_rules();
        stale.issues.remove(0);
        assert_eq!(listed_issues(&stale).len(), 1);
    }

    #[test]
    fn one_job_card_is_hidden_for_the_manifest_that_waits_and_kept_for_another_one() {
        use runner::status_text::listed_issues;
        let same = runner::samples::report_card_waiting_job();
        assert_eq!(same.issues.len(), 2);
        assert!(listed_issues(&same).is_empty());
        let older = runner::samples::report_card_waiting_job_older();
        let listed = listed_issues(&older);
        assert_eq!(listed.len(), 1);
        assert!(runner::status_text::job_changed_hash(listed[0]).is_some());
        // The heading counts the waiting rules and the cards that are listed.
        let w = Lang::En.words();
        assert_eq!(
            runner::status_text::headline_fixed(&older, w, 0).heading,
            (w.issue.resolve_many)(2)
        );
    }

    #[test]
    fn waiting_rules_alone_give_the_blue_hero_with_no_date_and_no_fix_count() {
        let w = Lang::En.words();
        // The gateway answer of the sample names "access ends in 7d" for an unknown manifest: the
        // client takes no date from the text of an answer, so no date is shown unless the gateway's
        // structured answer names one.
        for report in [
            runner::samples::report_pending_rules_undated(),
            runner::samples::report_card_waiting(),
        ] {
            let head = headline_fixed(&report, w, 0);
            assert_eq!(head.tone, Tone::Info);
            assert_eq!(head.heading, w.issue.pending_title);
            assert_eq!(head.detail, w.issue.pending_body);
            assert!(!head.heading.contains("Fix"));
            assert!(!head.detail.chars().any(|c| c.is_ascii_digit()));
            assert!(!head.detail.contains("ends"), "{}", head.detail);
        }
        // No ring segment is to fix, and Czech has its own words.
        let (_, to_fix) = ring_shape(0, &[], 0, 0, false);
        assert_eq!(to_fix, 0);
        let cs = headline_fixed(
            &runner::samples::report_pending_rules_undated(),
            Lang::Cs.words(),
            0,
        );
        assert_eq!(cs.heading, "Odsouhlaste nová pravidla firmy");
        assert!(!cs.detail.contains("skončí"), "{}", cs.detail);
        assert!(
            !cs.detail.chars().any(|c| c.is_ascii_digit()),
            "{}",
            cs.detail
        );
    }

    #[test]
    fn waiting_rules_alone_show_the_date_the_gateway_names() {
        // The consent deadline of the CLI is 2026-11-23T10:53:00Z; the claim answer says 7d too.
        let report = runner::samples::report_pending_rules();
        for lang in [Lang::En, Lang::Cs] {
            let w = lang.words();
            let head = headline_fixed(&report, w, 0);
            assert_eq!(head.tone, Tone::Info);
            assert_eq!(head.heading, w.issue.pending_title);
            let date = (w.time.date)(runner::zone::to_local(
                runner::status_text::consent_deadline(&report).unwrap(),
            ))
            .unwrap();
            assert_eq!(head.detail, (w.issue.pending_body_dated)(&date));
            assert_ne!(head.detail, w.issue.pending_body);
        }
        let cs = headline_fixed(&report, Lang::Cs.words(), 0);
        assert!(
            cs.detail.starts_with("Firma vyžaduje souhlas do "),
            "{}",
            cs.detail
        );
        // A date that the CLI gives for no waiting rules is not shown.
        let mut good = runner::samples::report_card_good();
        good.manifest.as_mut().unwrap().consent_deadline = Some("2026-11-23T10:53:00Z".into());
        assert_eq!(runner::status_text::consent_deadline(&good), None);
        // The undated sample shows no date whatever its claim answer says.
        assert_eq!(
            runner::status_text::consent_deadline(&runner::samples::report_pending_rules_undated()),
            None
        );
    }

    #[test]
    fn the_notice_the_pill_and_the_nearest_line_have_a_dated_and_an_undated_text() {
        for lang in [Lang::En, Lang::Cs] {
            let w = lang.words();
            for (undated, dated) in [
                (
                    w.status.rules_waiting_pill.to_owned(),
                    (w.status.rules_waiting_pill_dated)("15. 12."),
                ),
                (
                    w.status.pending_notice_title.to_owned(),
                    (w.status.pending_notice_title_dated)("15. 12."),
                ),
            ] {
                assert!(!undated.chars().any(|c| c.is_ascii_digit()), "{undated}");
                assert!(dated.contains("15. 12."), "{dated}");
            }
        }
        let cs = Lang::Cs.words();
        assert_eq!(
            (cs.status.pending_notice_title_dated)("15. 12."),
            "Odsouhlaste nová pravidla do 15. 12."
        );
        assert_eq!(
            (cs.status.rules_waiting_pill_dated)("15. 12."),
            "Čeká na souhlas · do 15. 12."
        );
    }

    #[test]
    fn waiting_rules_after_a_denial_are_no_calm_blue_consent() {
        let report = runner::samples::report_pending_denied();
        assert!(runner::status_text::consent_alone(&report, 0));
        for lang in [Lang::En, Lang::Cs] {
            let w = lang.words();
            let head = headline_fixed(&report, w, 0);
            assert_eq!(head.tone, Tone::Warn, "denied keeps the warning tone");
            assert_eq!(head.heading, w.issue.pending_title);
            // The line is the denial; no sentence says that access will end later.
            assert!(
                head.detail.contains("10:53") || head.detail.contains("16"),
                "{}",
                head.detail
            );
            assert_ne!(head.detail, w.issue.pending_body);
        }
        let cs = headline_fixed(&report, Lang::Cs.words(), 0);
        assert!(!cs.detail.contains("Potom skončí"), "{}", cs.detail);
        // The consent stays the one thing the heading counts, so the ring shows one segment and
        // reads "1 thing", the number of the heading.
        assert_eq!(runner::status_text::item_count(&report, 0), 1);
        let (total, to_fix) = ring_shape(0, &[], 0, 0, true);
        assert_eq!((total, to_fix), (1, 1));
    }

    #[test]
    fn the_ring_number_is_the_number_of_the_heading() {
        let w = Lang::En.words();
        let report = runner::samples::report_pending_and_fix();
        let count = runner::status_text::item_count(&report, 0);
        assert_eq!(count, 3);
        assert_eq!(
            headline_fixed(&report, w, 0).heading,
            (w.issue.resolve_many)(3)
        );
        assert_eq!((w.issue.ring_things)(3), "things");
        assert_eq!((Lang::Cs.words().issue.ring_things)(3), "věci");
        // Without waiting rules the count and the word stay those of the rules.
        let fix = runner::samples::report_card_fix();
        assert_eq!(runner::status_text::item_count(&fix, 0), 2);
    }

    #[test]
    fn the_signed_version_is_verified_while_the_consent_is_pending() {
        let card = runner::samples::manifest_card();
        for report in [
            runner::samples::report_card_waiting(),
            runner::samples::report_pending_rules(),
            runner::samples::report_pending_and_fix(),
        ] {
            assert!(review_pending(&report));
            assert!(super::manifest_verified(Some(&card), &report));
            assert!(!super::manifest_verified(None, &report));
        }
        // Another held manifest is not the signed one.
        let other = runner::samples::manifest();
        assert!(!super::manifest_verified(
            Some(&other),
            &runner::samples::report_card_waiting()
        ));
    }

    #[test]
    fn waiting_rules_and_one_fix_count_two_things() {
        let w = Lang::En.words();
        let mut report = runner::samples::report_pending_and_fix();
        // Two fixes in the sample; keep one.
        report.issues.remove(1);
        assert_eq!(runner::status_text::listed_issues(&report).len(), 1);
        let head = headline_fixed(&report, w, 0);
        assert_eq!(head.tone, Tone::Warn);
        assert_eq!(head.heading, "Resolve 2 things");
        assert_eq!(
            headline_fixed(&report, Lang::Cs.words(), 0).heading,
            "Vyřešte 2 věci"
        );
        // The not-signed item and its answer are no fix: the two fixes of the sample make three.
        let both = runner::samples::report_pending_and_fix();
        assert_eq!(headline_fixed(&both, w, 0).heading, "Resolve 3 things");
    }

    #[test]
    fn a_fingerprint_is_no_title_but_a_short_muted_line() {
        let report = runner::samples::report_card_waiting_job_older();
        let issue = &report.issues[1];
        let hash = runner::status_text::job_changed_hash(issue).expect("the job note");
        assert!(hash.len() > 64);
        for lang in [Lang::En, Lang::Cs] {
            let w = lang.words();
            let mut view = issue_view_local(w, issue, None, None, &Device::default());
            assert!(
                view.title.contains(hash),
                "the library puts it in the title"
            );
            let named = runner::samples::hash("b2f4c9e07a31");
            let extra = super::item_extra(issue, &mut view.title, Some(&named));
            assert!(!view.title.contains("sha256"), "{}", view.title);
            assert!(!view.title.ends_with([':', ' ']), "{}", view.title);
            assert_eq!(extra.detail.as_deref(), Some("sha256:b2f4c9e07a31"));
            // The button opens the comparison with the manifest the gateway enforces now: only
            // for the manifest the card names, and only while the local manifest is readable.
            assert!(extra.changes_button);
            let mut other = view.title.clone();
            let another = runner::samples::hash("c7d1e5a98b02");
            assert!(!super::item_extra(issue, &mut other, Some(&another)).changes_button);
            let mut unreadable = view.title.clone();
            assert!(!super::item_extra(issue, &mut unreadable, None).changes_button);
        }
        assert_eq!(
            runner::status_text::short_hash("sha256:0123456789abcdef"),
            "sha256:0123456789ab"
        );
        assert_eq!(
            runner::status_text::short_hash("0123456789abcdef"),
            "0123456789ab"
        );
    }

    #[test]
    fn an_unreadable_local_manifest_is_not_a_waiting_manifest() {
        let mut report = runner::samples::report_good();
        report.issues.push(Issue {
            urgency: Urgency::Action,
            message: "The signed local manifest is unavailable: No such file".into(),
            fix: None,
            command: Some("open-pact-client accept".into()),
            stop_job_command: None,
            deadline: String::new(),
        });
        assert!(!review_pending(&report));
        assert!(!matches!(
            super::agreement_of(&report),
            super::Agreement::Waiting(_)
        ));
    }

    #[test]
    fn the_agreement_carries_the_hash_of_the_version_the_status_checked() {
        let good = runner::samples::report_card_good();
        let manifest = good.manifest.as_ref().expect("a manifest");
        assert_eq!(
            super::agreement_of(&good),
            super::Agreement::Confirmed(manifest.signed.clone())
        );
        let waiting = runner::samples::report_card_waiting();
        let manifest = waiting.manifest.as_ref().expect("a manifest");
        assert_eq!(
            super::agreement_of(&waiting),
            super::Agreement::Waiting(manifest.enforced.clone())
        );
        assert!(manifest.enforced.is_some());
    }

    fn view(message: &str) -> IssueView {
        let issue = Issue {
            urgency: Urgency::Action,
            message: message.into(),
            fix: None,
            command: None,
            stop_job_command: None,
            deadline: String::new(),
        };
        issue_view_local(Lang::En.words(), &issue, None, None, &Device::default())
    }

    fn rule(id: &str) -> IssueView {
        view(&format!(
            "Gateway at 2026-11-16T10:53:00Z: {id} = off, on required, access ends in 19h"
        ))
    }

    #[test]
    fn only_rule_results_are_ring_segments() {
        let items = [
            rule("firewall"),
            rule("disk_encryption"),
            view("The background job is stale."),
            view("The signed VPN probe failed."),
        ];
        assert_eq!(ring_shape(0, &items, 0, 0, false), (2, 2));
        assert_eq!(ring_shape(5, &items, 1, 0, false), (5, 1));
        let (total, to_fix) = ring_shape(0, &items, 0, 0, false);
        assert_eq!(
            ring_colors(false, total, to_fix, false, true),
            vec![pal().warn, pal().warn]
        );
    }

    #[test]
    fn the_mixed_hero_says_one_deadline_the_nearest() {
        let consent = parse_rfc3339("2026-11-23T10:53:00Z").unwrap();
        let fix = parse_rfc3339("2026-11-17T10:53:00Z").unwrap();
        let mut item = rule("firewall");
        item.deadline = Some(fix);
        let shown = [item];
        for lang in [Lang::En, Lang::Cs] {
            let w = lang.words();
            let line = nearest_line(w, &shown, Some(consent)).expect("a nearest line");
            assert_eq!(
                line,
                (w.issue.nearest_deadline)(&(w.time.date)(runner::zone::to_local(fix)).unwrap())
            );
            assert_eq!(
                nearest_line(w, &shown, None),
                None,
                "no consent date, no line"
            );
        }
        assert_eq!(
            soonest_item(&shown, true),
            None,
            "the line replaces the countdown"
        );
        assert_eq!(soonest_item(&shown, false), Some(0));
    }

    #[test]
    fn an_unreachable_gateway_alone_is_no_failing_segment() {
        let items = [view("Gateway at https://gw.example: connection refused")];
        assert_eq!(ring_shape(2, &items, 0, 0, false), (2, 0));
        assert_eq!(ring_shape(0, &items, 0, 0, false), (0, 0));
    }

    #[test]
    fn a_rejection_that_names_no_rule_is_a_failing_segment() {
        let text = "Gateway at 2026-11-16T10:53:00Z: password_min_length is required by a new manifest \
                    that waits for your acceptance; run `open-pact-client accept`, access ends in 24h";
        assert!(is_unmapped_rejection(text));
        assert!(!is_unmapped_rejection(
            "Gateway at 2026-11-16T10:53:00Z: firewall = off, on required"
        ));
        assert!(!is_unmapped_rejection(
            "Gateway at https://gw.example: connection refused"
        ));
        assert!(!is_unmapped_rejection("The background job is stale."));
        let items = [rule("firewall"), view(text)];
        assert_eq!(ring_shape(2, &items, 0, 1, true), (3, 2));
        // A refused check with nothing mapped still shows one failing segment, never the check mark.
        assert_eq!(ring_shape(2, &[], 0, 0, true), (3, 1));
        assert_eq!(ring_shape(0, &[], 0, 0, true), (1, 1));
        assert_eq!(ring_shape(0, &[], 0, 0, false), (0, 0));
    }

    #[test]
    fn an_accepted_check_with_no_rule_and_nothing_to_fix_is_one_ok_segment() {
        assert_eq!(ring_colors(false, 0, 0, false, true), vec![pal().good]);
    }

    #[test]
    fn only_the_all_good_headline_shows_the_check_mark() {
        assert_eq!(centre_of(Tone::Good, 0), Centre::Check);
        assert_eq!(centre_of(Tone::Warn, 0), Centre::Notice);
        assert_eq!(centre_of(Tone::Bad, 0), Centre::Notice);
        assert_eq!(centre_of(Tone::Info, 0), Centre::Notice);
        assert_eq!(centre_of(Tone::Warn, 2), Centre::Count);
        assert_eq!(centre_of(Tone::Idle, 0), Centre::Empty);
        // No rule fails, so the ring is not red or amber by count, and still no check mark.
        assert_eq!(ring_colors(false, 0, 0, false, false), vec![pal().warn]);
    }

    #[test]
    fn a_denied_consent_alone_keeps_the_consent_as_the_main_button() {
        let report = runner::samples::report_pending_denied();
        assert!(runner::status_text::consent_alone(&report, 0));
    }

    #[test]
    fn the_ring_caption_follows_the_count() {
        let en = Lang::En.words().issue.ring_things;
        let cs = Lang::Cs.words().issue.ring_things;
        assert_eq!((en(1), en(2)), ("thing", "things"));
        assert_eq!(
            [1, 2, 4, 5, 12, 22].map(cs),
            ["věc", "věci", "věci", "věcí", "věcí", "věci"]
        );
    }

    /// The lost-response status (crates/open-pact-client/tests/status/lost_response.txt): one
    /// unconfirmed item, no rule counted, and the headline asks for action.
    #[cfg(feature = "snapshot")]
    #[test]
    fn a_lost_response_shows_no_check_mark() {
        let w = Lang::En.words();
        let status = runner::samples::report_lost_response();
        let shown: Vec<IssueView> = status
            .issues
            .iter()
            .map(|issue| issue_view_local(w, issue, None, None, &Device::default()))
            .collect();
        let (total, to_fix) = ring_shape(0, &shown, 0, 0, false);
        assert_eq!((total, to_fix), (0, 0));
        let head = headline_fixed(&status, w, 0);
        assert_ne!(head.tone, Tone::Good);
        assert_ne!(centre_of(head.tone, to_fix), Centre::Check);
    }

    #[test]
    fn a_headline_that_is_not_all_good_never_shows_green() {
        // The lost response of a manifest that requires the firewall: one rule, nothing to fix.
        let colors = ring_colors(false, 1, 0, false, false);
        assert_eq!(colors, vec![pal().warn]);
        assert!(!ring_colors(false, 3, 0, false, false).contains(&pal().good));
        assert_eq!(
            ring_colors(false, 3, 1, false, false),
            vec![pal().good, pal().good, pal().warn]
        );
    }

    #[test]
    fn the_ring_keeps_one_segment_per_rule_with_the_items_to_fix_last() {
        assert_eq!(
            ring_colors(false, 3, 1, false, true),
            vec![pal().good, pal().good, pal().warn]
        );
        assert_eq!(
            ring_colors(false, 2, 2, true, true),
            vec![pal().bad, pal().bad]
        );
        assert_eq!(ring_colors(false, 0, 1, false, true), vec![pal().warn]);
        assert_eq!(ring_colors(true, 0, 0, false, true), vec![pal().ring_track]);
    }
}

#[cfg(test)]
mod other_systems_tests {
    use super::split_other_systems;
    use open_pact_core::{Manifest, Os};
    use runner::lang::Lang;

    /// A fictional manifest: the firewall is required on Windows only, the password length on
    /// macOS only, so each OS has one rule for the other systems.
    fn fixture() -> Manifest {
        let text = runner::samples::manifest_text(
            "[[control]]
id = \"firewall\"
check = \"builtin:firewall@1\"
output = [\"on\", \"off\", \"unknown\", \"n/a\"]
required = { macos = \"n/a\", windows = \"on\", linux = \"n/a\" }
grace = \"1d\"

[[control]]
id = \"password_min_length\"
check = \"builtin:password_min_length@1\"
output = { integer = { min = 0, max = 2147483647 }, values = [\"n/a\"] }
required = { macos = { min = 10 }, windows = \"n/a\", linux = \"n/a\" }
grace = \"1d\"
",
        );
        Manifest::parse(text.as_bytes()).expect("a fictional manifest")
    }

    fn ids(rows: &[(String, ())]) -> Vec<&str> {
        rows.iter().map(|(id, _)| id.as_str()).collect()
    }

    fn rows() -> Vec<(String, ())> {
        ["firewall", "password_min_length", "not_in_manifest"]
            .map(|id| (id.to_owned(), ()))
            .to_vec()
    }

    #[test]
    fn on_macos_the_windows_rule_is_folded_and_the_macos_rule_stays() {
        let manifest = fixture();
        let (shown, other) = split_other_systems(rows(), Some(&manifest), Some(Os::Macos));
        assert_eq!(ids(&shown), ["password_min_length", "not_in_manifest"]);
        assert_eq!(ids(&other), ["firewall"]);
    }

    #[test]
    fn on_windows_the_macos_and_linux_rules_are_folded() {
        let manifest = fixture();
        let (shown, other) = split_other_systems(rows(), Some(&manifest), Some(Os::Windows));
        assert_eq!(ids(&shown), ["firewall", "not_in_manifest"]);
        assert_eq!(ids(&other), ["password_min_length"]);
    }

    #[test]
    fn on_linux_the_windows_and_macos_rules_are_folded() {
        let manifest = fixture();
        let (shown, other) = split_other_systems(rows(), Some(&manifest), Some(Os::Linux));
        assert_eq!(ids(&shown), ["not_in_manifest"]);
        assert_eq!(ids(&other), ["firewall", "password_min_length"]);
    }

    #[test]
    fn without_a_manifest_or_an_os_nothing_is_folded() {
        let manifest = fixture();
        let (shown, other) = split_other_systems(rows(), None, Some(Os::Macos));
        assert_eq!(shown.len(), 3);
        assert!(other.is_empty());
        let (shown, other) = split_other_systems(rows(), Some(&manifest), None);
        assert_eq!(shown.len(), 3);
        assert!(other.is_empty());
    }

    #[test]
    fn the_row_text_is_czech_and_english_with_the_plural_forms() {
        let cs = &Lang::Cs.words().status;
        assert_eq!((cs.other_systems_rules)(1), "+ 1 pravidlo pro jiné systémy");
        assert_eq!((cs.other_systems_rules)(3), "+ 3 pravidla pro jiné systémy");
        assert_eq!((cs.other_systems_rules)(6), "+ 6 pravidel pro jiné systémy");
        assert_eq!(cs.hide_other_systems, "Skrýt pravidla pro jiné systémy");
        let en = &Lang::En.words().status;
        assert_eq!((en.other_systems_rules)(1), "+ 1 rule for other systems");
        assert_eq!((en.other_systems_rules)(6), "+ 6 rules for other systems");
        assert_eq!(en.hide_other_systems, "Hide rules for other systems");
    }
}
