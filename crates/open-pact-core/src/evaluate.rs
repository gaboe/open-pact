use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use time::{Date, Duration, OffsetDateTime};

use crate::timestamp;

use crate::manifest::RESERVED_CONTROL_ID;
use crate::{
    Accepted, Claim, ClientVersion, Control, ControlValue, Manifest, ManifestBody, ManifestHash,
    Metadata, Os, Span, TrustLevel,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow {
        warnings: Vec<Reason>,
    },
    /// `warnings` are the failures that still have a grace: they do not deny now, but they
    /// would, so a denied device sees every open item and not only the one that denied it.
    Deny {
        reasons: Vec<Reason>,
        warnings: Vec<Reason>,
    },
}

/// When each required control of one device under one manifest started to fail or report
/// `unknown`, as the gateway observed it. Keyed by control id.
pub type FirstFailures = BTreeMap<String, OffsetDateTime>;

/// The controls in `FirstFailures` whose start comes from a claim that the signed manifest did not
/// collect: the owner has not accepted the manifest that requires them. Any other failing control
/// started by its value, and so does a stored start with no recorded cause (a row from before the
/// cause was kept). A start counts only for the cause that began it, so a control that moves from one
/// cause to the other starts its grace again.
pub type NotCollected = BTreeSet<String>;

/// The controls in `FirstFailures` for which the gateway has seen a known failing value (not
/// `unknown`) since the start of the failure. An `unknown` of such a control keeps the control's own
/// grace, counted from the same start, so a measurement error after a real failure never lengthens
/// the wait to `unknown_grace` and never reopens access that the grace of the known failure ended.
/// A passing value clears the mark with the start. A stored start with no mark (a row from before the
/// mark was kept) counts as not seen.
pub type ValueSeen = BTreeSet<String>;

/// When the grace of each failing control ends, keyed like `FirstFailures`, as the decision left it:
/// now plus the grace that remained, where the grace is `unknown_grace` for an `unknown` value. None
/// when the grace never ends, and for every control when the decision denies access, because no
/// grace is left to count then.
pub type GraceEnds = BTreeMap<String, Option<OffsetDateTime>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub decision: Decision,
    /// How each control the enforced manifest requires on the claim's OS stands. A control with no
    /// requirement on that OS is absent: it is reported only.
    pub controls: BTreeMap<String, ControlStanding>,
    /// What the gateway stores for the next claim of this device.
    pub first_failures: FirstFailures,
    /// The controls of `first_failures` that wait for the owner's acceptance, not for a better value.
    pub not_collected: NotCollected,
    /// The controls of `first_failures` that showed a known failing value since their start.
    pub value_seen: ValueSeen,
    /// When the grace of each control in `first_failures` ends, as this decision left it. A decision
    /// that denies access leaves every end None.
    pub grace_ends: GraceEnds,
    /// The required controls the claim did not report, when its envelope is clean. None when the
    /// envelope is denied, so the stored omissions stay as they are.
    pub omitted: Option<BTreeSet<String>>,
}

/// How one required control stands in the evaluation that produced the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlStanding {
    Pass,
    /// Failing within its grace: the claim is allowed with a warning. The deadline is when the grace
    /// ends, or None when the grace never ends.
    Warn {
        deadline: Option<OffsetDateTime>,
    },
    /// Failing with no grace, or with the grace over. This denies the claim.
    Fail,
}

/// Where a failing control stands against its grace period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Grace {
    /// The grace is `0d`: the failure denies at once.
    None,
    /// Access continues for this long.
    Left(Duration),
    /// The grace ran out.
    Ended(Span),
}

impl Grace {
    fn of(span: &Span, first_failure: OffsetDateTime, now: OffsetDateTime) -> Grace {
        if span.is_zero() {
            return Grace::None;
        }
        let Some(length) = span.min_duration() else {
            return Grace::Left(timestamp::MAX);
        };
        let elapsed = (now - first_failure).max(Duration::ZERO);
        if elapsed > length {
            Grace::Ended(span.clone())
        } else {
            Grace::Left(length - elapsed)
        }
    }

    fn denies(&self) -> bool {
        !matches!(self, Grace::Left(_))
    }

    /// When the grace that is left ends: now plus what remains. None when it never ends, and when
    /// none is left.
    fn end(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        match self {
            Grace::Left(left) if *left != timestamp::MAX => now.checked_add(*left),
            _ => None,
        }
    }

    fn standing(&self, now: OffsetDateTime) -> ControlStanding {
        match self {
            Grace::Left(_) => ControlStanding::Warn {
                deadline: self.end(now),
            },
            Grace::None | Grace::Ended(_) => ControlStanding::Fail,
        }
    }

    fn describe(&self, name: &str) -> String {
        match self {
            Grace::None => String::new(),
            Grace::Left(left) => format!(", access ends in {}", Remaining(*left)),
            Grace::Ended(span) => format!(", {name} {span} ended"),
        }
    }
}

/// Minutes under an hour, hours under two days, then days and hours. Rounded down.
struct Remaining(Duration);

impl fmt::Display for Remaining {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (hours, days) = (self.0.whole_hours(), self.0.whole_days());
        match (days, hours % 24) {
            _ if hours < 1 => write!(f, "{}m", self.0.whole_minutes()),
            _ if hours < 48 => write!(f, "{hours}h"),
            (d, 0) => write!(f, "{d}d"),
            (d, h) => write!(f, "{d}d {h}h"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error("claim is for manifest {claimed}, gateway enforces {enforced}")]
    WrongManifest {
        claimed: ManifestHash,
        enforced: ManifestHash,
    },
    #[error("claim time {} is older than claim_max_age {}", timestamp::display(.time), .max_age)]
    Stale { time: OffsetDateTime, max_age: Span },
    #[error(
        "client must be \"open-pact-client <major>.<minor>.<patch>\", optionally with -alpha.<n>, -beta.<n> or -rc.<n>"
    )]
    BadClient,
    #[error("claim time {} is more than 5 minutes in the future", timestamp::display(.0))]
    FromFuture(OffsetDateTime),
    #[error("manifest is valid from {}", timestamp::date_text(.0))]
    NotYetValid(Date),
    #[error(
        "min_trust_level {min:?} needs attestation, which is not available: \
         every claim counts as {verified:?} (this one asserts {asserted:?})"
    )]
    TrustLevelTooLow {
        asserted: TrustLevel,
        verified: TrustLevel,
        min: TrustLevel,
    },
    #[error("{0} is not in disclosed_metadata")]
    UndisclosedMetadata(Metadata),
    #[error("{id} is not in the manifest")]
    UnknownControl { id: String },
    #[error("{id} = {value} is not an output the manifest allows")]
    UndisclosedValue { id: String, value: String },
    #[error("{id} missing, required on {os}")]
    Missing { id: String, os: Os },
    #[error(
        "{id} is required by a new manifest that waits for your acceptance; run `open-pact-client accept`{}",
        .grace.describe("grace")
    )]
    NotAccepted { id: String, grace: Grace },
    #[error("{id} = {value}, {required} required{}", .grace.describe("grace"))]
    Failed {
        id: String,
        value: String,
        required: Accepted,
        grace: Grace,
    },
    #[error("{id} = unknown, {required} required{}", .grace.describe("unknown_grace"))]
    Unknown {
        id: String,
        required: Accepted,
        grace: Grace,
    },
    /// The client is older than `min_client`. The text has the shape of `Failed`, so every client
    /// reads the countdown from it. `left` is the time until `by`, or None once `by` has passed.
    #[error(
        "{} = {version}, {min} or newer required{}",
        RESERVED_CONTROL_ID,
        outdated_tail(.left, .by)
    )]
    ClientOutdated {
        version: ClientVersion,
        min: ClientVersion,
        by: OffsetDateTime,
        left: Option<Duration>,
    },
}

fn outdated_tail(left: &Option<Duration>, by: &OffsetDateTime) -> String {
    match left {
        Some(left) => format!(", access ends in {}", Remaining(*left)),
        None => format!(", by {} ended", timestamp::rfc3339_secs(*by)),
    }
}

impl Reason {
    /// The claim carried data the manifest does not allow, so the gateway must not keep it.
    pub fn breaks_disclosure_contract(&self) -> bool {
        matches!(
            self,
            Reason::UnknownControl { .. }
                | Reason::UndisclosedValue { .. }
                | Reason::UndisclosedMetadata(_)
                | Reason::BadClient
        )
    }
}

/// The trust level the gateway can verify. A claim's `trust_level` is the client's own assertion: a
/// Secure Enclave key protects against key theft, but nothing proves to the gateway that the key is
/// in hardware. Until attestation exists, every claim counts as L0.
pub fn verified_trust_level(_claim: &Claim) -> TrustLevel {
    TrustLevel::L0
}

/// Evaluate required controls without grace. Missing and unknown values fail.
/// Controls without a requirement for this OS are absent from the result.
pub fn control_compliance(
    manifest: &Manifest,
    os: Os,
    results: &BTreeMap<String, ControlValue>,
) -> BTreeMap<String, bool> {
    manifest
        .body()
        .controls
        .iter()
        .filter_map(|control| {
            let required = control.required.get(&os)?;
            let compliant = results.get(&control.id).is_some_and(|value| {
                value != "unknown" && control.output.contains(value) && required.contains(value)
            });
            Some((control.id.clone(), compliant))
        })
        .collect()
}

/// Grace is measured from the first failure the gateway saw, in `first_failures`. A failure keeps
/// its start when it changes between a failed value and `unknown`; only a passing value clears it.
/// The map moves only for a claim whose envelope (client, manifest, time, trust level and
/// disclosure) is clean, so a claim the gateway refuses outright cannot reset or plant state.
pub fn evaluate(
    manifest: &Manifest,
    claim: &Claim,
    now: OffsetDateTime,
    first_failures: &FirstFailures,
) -> Evaluation {
    // One manifest on both sides never leaves a control uncollected.
    evaluate_under(
        manifest,
        manifest,
        claim,
        now,
        first_failures,
        &NotCollected::new(),
        &ValueSeen::new(),
        &FirstFailures::new(),
    )
}

/// The signed control that collects `control` of the enforced manifest: the one with its id, when the
/// enforced control runs the same check and reports no output the owner did not sign.
fn collected_control<'a>(signed: &'a ManifestBody, control: &Control) -> Option<&'a Control> {
    signed.control(&control.id).filter(|c| {
        !crate::narrowing::check_changed(c, control)
            && !crate::narrowing::output_widened(c, control)
    })
}

/// The grace of an enforced control the signed manifest does not collect: the start it runs from,
/// whether that start belongs to a known failing value, and the grace. A known failure keeps its
/// start and its own grace, a wait for the owner keeps its start, and any other control starts at
/// `now`.
fn uncollected_grace(
    control: &Control,
    stored: Option<OffsetDateTime>,
    stored_waits: bool,
    stored_value_seen: bool,
    now: OffsetDateTime,
) -> (OffsetDateTime, bool, Grace) {
    let known = stored.filter(|_| !stored_waits && stored_value_seen);
    let since = known.or(stored.filter(|_| stored_waits)).unwrap_or(now);
    (
        since,
        known.is_some(),
        Grace::of(&control.grace, since, now),
    )
}

/// When access ends if the owner does not accept `enforced`: the earliest end of the grace of a
/// required control that `consented` does not collect, counted as the next claim of the device
/// would count it from the stored starts. A control with no stored start ends at `now` plus its
/// grace. `os` is the system of the device; with None, a control required on any system counts. None
/// when no such control has a grace that ends, and when its grace has ended already.
pub fn consent_deadline(
    consented: &Manifest,
    enforced: &Manifest,
    os: Option<Os>,
    now: OffsetDateTime,
    first_failures: &FirstFailures,
    stored_not_collected: &NotCollected,
    stored_value_seen: &ValueSeen,
) -> Option<OffsetDateTime> {
    enforced
        .body()
        .controls
        .iter()
        .filter(|control| match os {
            Some(os) => control.required.contains_key(&os),
            None => !control.required.is_empty(),
        })
        .filter(|control| collected_control(consented.body(), control).is_none())
        .filter_map(|control| {
            let id = &control.id;
            uncollected_grace(
                control,
                first_failures.get(id).copied(),
                stored_not_collected.contains(id),
                stored_value_seen.contains(id),
                now,
            )
            .2
            .end(now)
        })
        .min()
}

/// Evaluates a claim made under `consented`, the manifest the owner signed, while the gateway
/// enforces `enforced`. `consented` decides what the claim may disclose; `enforced` decides the
/// verdict. A required control of `enforced` that `consented` does not collect fails with its own
/// grace until the owner accepts `enforced`. That grace starts at the first claim that needs the
/// acceptance: `stored_not_collected` names the controls whose stored start already began that way,
/// and any other stored start of the control, such as an old `unknown`, is not used for it.
/// `stored_value_seen` names the controls that already showed a known failing value: an `unknown`
/// of such a control runs on the control's own grace from the stored start. `value_starts` holds, per
/// control, the earliest start of a failing value the device holds under any registration: a
/// control that waits for acceptance and is collected again starts there, never at its wait.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_under(
    consented: &Manifest,
    enforced: &Manifest,
    claim: &Claim,
    now: OffsetDateTime,
    first_failures: &FirstFailures,
    stored_not_collected: &NotCollected,
    stored_value_seen: &ValueSeen,
    value_starts: &FirstFailures,
) -> Evaluation {
    let signed = consented.body();
    let body = enforced.body();
    let mut deny = Vec::new();
    let mut warn = Vec::new();

    // `open-pact-client 1.2.3`, or a prerelease such as `open-pact-client 1.2.3-rc.1`, with canonical
    // numbers and nothing else, so the field cannot carry free text off the device.
    let client_version = ClientVersion::parse_claim(&claim.client);
    if client_version.is_none() {
        deny.push(Reason::BadClient);
    }
    for (field, sent) in [
        (Metadata::Virtualized, claim.virtualized.is_some()),
        (Metadata::LogCheckpoint, claim.log_checkpoint.is_some()),
    ] {
        if sent && !signed.discloses(field) {
            deny.push(Reason::UndisclosedMetadata(field));
        }
    }
    if &claim.manifest != consented.hash() {
        deny.push(Reason::WrongManifest {
            claimed: claim.manifest.clone(),
            enforced: consented.hash().clone(),
        });
    }
    if claim.time > now + Duration::minutes(5) {
        deny.push(Reason::FromFuture(claim.time));
    }
    if body
        .claim_max_age
        .min_duration()
        .is_some_and(|max_age| now - claim.time > max_age)
    {
        deny.push(Reason::Stale {
            time: claim.time,
            max_age: body.claim_max_age.clone(),
        });
    }
    if now.date() < body.valid_from {
        deny.push(Reason::NotYetValid(body.valid_from));
    }
    let verified = verified_trust_level(claim);
    if verified < body.min_trust_level {
        deny.push(Reason::TrustLevelTooLow {
            asserted: claim.trust_level,
            verified,
            min: body.min_trust_level,
        });
    }
    for (id, value) in &claim.results {
        match signed.control(id) {
            None => deny.push(Reason::UnknownControl { id: id.clone() }),
            Some(c) if !c.output.contains(value) => deny.push(Reason::UndisclosedValue {
                id: id.clone(),
                value: value.to_string(),
            }),
            Some(_) => {}
        }
    }
    let envelope_clean = deny.is_empty();

    let mut next = FirstFailures::new();
    let mut next_not_collected = NotCollected::new();
    let mut next_value_seen = ValueSeen::new();
    let mut ends = GraceEnds::new();
    let mut standing = BTreeMap::new();
    let mut omitted = BTreeSet::new();
    for control in &body.controls {
        let Some(required) = control.required.get(&claim.os) else {
            continue;
        };
        let id = control.id.clone();
        let required = required.clone();
        let stored = first_failures.get(&id).copied();
        let stored_waits = stored_not_collected.contains(&id);
        // The signed control counts as collected only when the enforced control runs the same check
        // and reports no output the owner did not sign.
        let collected = collected_control(signed, control);
        let Some(value) = claim
            .results
            .get(&control.id)
            .filter(|_| collected.is_some())
        else {
            if collected.is_none() {
                // A known failure keeps its start, its mark and its own grace: a change of the
                // check or its output, or a wait for the owner, never restarts it. The start of
                // another cause is not this one's: the grace starts at this claim.
                let (since, known, grace) = uncollected_grace(
                    control,
                    stored,
                    stored_waits,
                    stored_value_seen.contains(&id),
                    now,
                );
                next.insert(id.clone(), since);
                if known {
                    next_value_seen.insert(id.clone());
                } else {
                    next_not_collected.insert(id.clone());
                }
                ends.insert(id.clone(), grace.end(now));
                standing.insert(id.clone(), grace.standing(now));
                if grace.denies() {
                    deny.push(Reason::NotAccepted { id, grace });
                } else {
                    warn.push(Reason::NotAccepted { id, grace });
                }
                continue;
            }
            // A missing result denies the claim at once. Its clock keeps the start of an earlier
            // failure, but no grace runs on.
            omitted.insert(id.clone());
            if let Some(since) = stored {
                next.insert(id.clone(), since);
                if stored_waits {
                    next_not_collected.insert(id.clone());
                } else if stored_value_seen.contains(&id) {
                    next_value_seen.insert(id.clone());
                }
            }
            standing.insert(id.clone(), ControlStanding::Fail);
            deny.push(Reason::Missing { id, os: claim.os });
            continue;
        };
        // The scheduled job counts `unknown` as failing whatever the manifest lists as passing.
        if value != "unknown" && required.contains(value) {
            standing.insert(id, ControlStanding::Pass);
            continue;
        }
        if !collected.is_some_and(|c| c.output.contains(value)) {
            // The envelope check above already denies this claim.
            standing.insert(id, ControlStanding::Fail);
            continue;
        }
        // A wait's start is not a failure's start: a control that waits and is collected again takes
        // the earliest start of a failing value the device holds, else starts now.
        let since = if stored_waits {
            value_starts.get(&id).copied()
        } else {
            stored.or(value_starts.get(&id).copied())
        }
        .unwrap_or(now);
        next.insert(id.clone(), since);
        let unknown = value == "unknown";
        // A known failing value, now or earlier in this failure, fixes the grace to the control's own.
        let seen =
            !unknown || (stored.is_some() && !stored_waits && stored_value_seen.contains(&id));
        if seen {
            next_value_seen.insert(id.clone());
        }
        let span = if !seen {
            &body.unknown_grace
        } else {
            &control.grace
        };
        let grace = Grace::of(span, since, now);
        ends.insert(id.clone(), grace.end(now));
        standing.insert(id.clone(), grace.standing(now));
        let denies = grace.denies();
        // An unknown that runs on the grace of an earlier known failure reads as that failure.
        let reason = if unknown && !seen {
            Reason::Unknown {
                id,
                required,
                grace,
            }
        } else {
            Reason::Failed {
                id,
                value: value.to_string(),
                required,
                grace,
            }
        };
        if denies {
            deny.push(reason);
        } else {
            warn.push(reason);
        }
    }

    if !envelope_clean {
        // A denied envelope keeps the stored first failures, so a failure first seen now has no
        // saved start and its deadline is not binding.
        for (id, control) in standing.iter_mut() {
            let saved = first_failures.contains_key(id)
                && stored_not_collected.contains(id) == next_not_collected.contains(id);
            if matches!(control, ControlStanding::Warn { .. }) && !saved {
                *control = ControlStanding::Warn { deadline: None };
            }
        }
    }

    // The minimum client version has a fixed end for every device, so it keeps no start of its own
    // and leaves no stored failure: its standing follows from the manifest and the clock.
    if let (Some(min), Some(version)) = (&body.min_client, client_version) {
        match min.standing(version, now) {
            None => {
                standing.insert(RESERVED_CONTROL_ID.into(), ControlStanding::Pass);
            }
            Some(over) => {
                let by = min.by.at();
                let reason = Reason::ClientOutdated {
                    version,
                    min: min.version,
                    by,
                    left: over.ok(),
                };
                match over {
                    Ok(_) => {
                        standing.insert(
                            RESERVED_CONTROL_ID.into(),
                            ControlStanding::Warn { deadline: Some(by) },
                        );
                        warn.push(reason);
                    }
                    Err(_) => {
                        standing.insert(RESERVED_CONTROL_ID.into(), ControlStanding::Fail);
                        deny.push(reason);
                    }
                }
            }
        }
    }

    let decision = if deny.is_empty() {
        Decision::Allow { warnings: warn }
    } else {
        Decision::Deny {
            reasons: deny,
            warnings: warn,
        }
    };
    let (first_failures, not_collected, value_seen) = if envelope_clean {
        (next, next_not_collected, next_value_seen)
    } else {
        (
            first_failures.clone(),
            stored_not_collected.clone(),
            stored_value_seen.clone(),
        )
    };
    // A decision that denies access leaves no grace to count: every stored end is null.
    let grace_ends = match &decision {
        Decision::Deny { .. } => first_failures.keys().map(|id| (id.clone(), None)).collect(),
        Decision::Allow { .. } => ends,
    };
    Evaluation {
        decision,
        controls: standing,
        first_failures,
        not_collected,
        value_seen,
        grace_ends,
        omitted: envelope_clean.then_some(omitted),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{Pseudonym, PublicKey, Virtualized, dev_key};

    const DEMO: &str = include_str!("../../../examples/manifest.toml");

    fn now() -> OffsetDateTime {
        timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap()
    }

    fn manifest() -> Manifest {
        Manifest::parse(DEMO.as_bytes()).unwrap()
    }

    fn claim(results: &[(&str, &str)]) -> Claim {
        let device_key = PublicKey::from(&dev_key::generate());
        Claim {
            manifest: manifest().hash().clone(),
            device: Pseudonym::of(&device_key),
            device_key,
            nonce: "n".into(),
            time: now(),
            client: "open-pact-client 0.0.1".into(),
            os: Os::Macos,
            trust_level: TrustLevel::L0,
            virtualized: Some(Virtualized::No),
            results: [
                ("os_patch_age_days".into(), 14.into()),
                ("antimalware_signature_age_days".into(), 0.into()),
                ("antimalware_active".into(), "yes".into()),
                ("preboot_auth".into(), "user_secret".into()),
                ("os_auto_updates".into(), "on".into()),
                ("antimalware_realtime".into(), "on".into()),
                ("antimalware_active_threats".into(), "n/a".into()),
                ("log_oldest_record_days".into(), "n/a".into()),
                ("process_audit".into(), "n/a".into()),
                ("remote_wipe".into(), "on".into()),
                ("powershell_logging".into(), "n/a".into()),
                ("log_cleared".into(), "n/a".into()),
                ("password_min_length".into(), 12.into()),
            ]
            .into_iter()
            .chain(results.iter().map(|(k, v)| (k.to_string(), (*v).into())))
            .collect::<BTreeMap<_, _>>(),
            csr_sha256: None,
            log_checkpoint: None,
        }
    }

    const PASSING: [(&str, &str); 4] = [
        ("disk_encryption", "full"),
        ("firewall", "on"),
        ("screen_lock", "le_5min"),
        ("os_supported", "yes"),
    ];

    fn with(overrides: &[(&str, &str)]) -> Claim {
        let mut c = claim(&PASSING);
        for (k, v) in overrides {
            c.results.insert(k.to_string(), (*v).into());
        }
        c
    }

    fn decide(m: &Manifest, c: &Claim, now: OffsetDateTime) -> Decision {
        evaluate(m, c, now, &FirstFailures::new()).decision
    }

    fn texts(rs: &[Reason]) -> Vec<String> {
        rs.iter().map(ToString::to_string).collect()
    }

    fn warnings(decision: Decision) -> Vec<String> {
        match decision {
            Decision::Allow { warnings } => texts(&warnings),
            Decision::Deny { reasons, .. } => panic!("expected allow, got deny with {reasons:?}"),
        }
    }

    fn reasons(decision: Decision) -> Vec<String> {
        match decision {
            Decision::Deny { reasons, .. } => reasons.iter().map(ToString::to_string).collect(),
            Decision::Allow { warnings } => panic!("expected deny, got allow with {warnings:?}"),
        }
    }

    #[test]
    fn client_must_be_a_bare_version_and_is_not_stored_otherwise() {
        let m = manifest();
        for ok in [
            "open-pact-client 0.0.1",
            "open-pact-client 10.20.30",
            "open-pact-client 0.8.1-rc.3",
            "open-pact-client 1.0.0-alpha.0",
            "open-pact-client 2.0.0-beta.12",
        ] {
            assert!(ClientVersion::parse_claim(ok).is_some(), "{ok}");
        }
        for bad in [
            "open-pact-client 0.4.1 sha256:77ac",
            "open-pact-client 1.2",
            "open-pact-client 1.2.x",
            "open-pact-client 1..2",
            "my-client 1.2.3",
            "open-pact-client 1.2.3 hello from the owner",
            &format!("open-pact-client {}.2.3", "7".repeat(65_536)),
            "open-pact-client 0001.2.3",
            "open-pact-client 4294967296.0.0",
            "open-pact-client 1.2.3-",
            "open-pact-client 1.2.3-rc..1",
            "open-pact-client 1.2.3-rc 1",
            "open-pact-client 1.2.3-rc_1",
            "open-pact-client 1.2.3-rc.01",
            "open-pact-client 1.2.3-rc",
            "open-pact-client 1.2.3-rc.1.2",
            "open-pact-client 1.2.3-alice-home-wifi.1",
            "open-pact-client 1.2.3-dev.1",
        ] {
            let mut c = claim(&[]);
            c.client = bad.into();
            let Decision::Deny { reasons, .. } = decide(&m, &c, OffsetDateTime::now_utc()) else {
                panic!("{bad} was allowed");
            };
            assert!(reasons.contains(&Reason::BadClient), "{bad}");
            assert!(reasons.iter().any(Reason::breaks_disclosure_contract));
            assert!(Reason::BadClient.to_string().starts_with("client must be"));
        }
    }

    #[test]
    fn denies_metadata_the_manifest_does_not_list_and_does_not_store_it() {
        let toml = DEMO.replace(r#", "log_checkpoint"]"#, "]");
        assert_ne!(toml, DEMO);
        let m = Manifest::parse(toml.as_bytes()).unwrap();
        let mut c = claim(&PASSING);
        c.manifest = m.hash().clone();
        c.log_checkpoint = Some(crate::LogCheckpoint {
            size: 1,
            root: crate::LogHash([0; 32]),
        });
        let Decision::Deny { reasons, .. } = decide(&m, &c, now()) else {
            panic!("an unlisted log_checkpoint was allowed");
        };
        assert_eq!(
            texts(&reasons),
            ["log_checkpoint is not in disclosed_metadata"]
        );
        assert!(reasons[0].breaks_disclosure_contract());
    }

    #[test]
    fn control_compliance_uses_os_requirements_and_numeric_limits_without_grace() {
        let m = manifest();
        let mut results = with(&[]).results;
        assert!(
            control_compliance(&m, Os::Macos, &results)
                .values()
                .all(|v| *v)
        );
        for value in ["off", "unknown", "not_an_output"] {
            results.insert("firewall".into(), value.into());
            assert!(!control_compliance(&m, Os::Macos, &results)["firewall"]);
        }
        results.remove("firewall");
        assert!(!control_compliance(&m, Os::Macos, &results)["firewall"]);
        results.insert("os_patch_age_days".into(), 3650.into());
        assert!(!control_compliance(&m, Os::Macos, &results)["os_patch_age_days"]);
        let toml = DEMO.replace(
            r#"required = { macos = "on", windows = "on", linux = "on" }"#,
            "required = { windows = \"on\" }",
        );
        let other = Manifest::parse(toml.as_bytes()).unwrap();
        assert!(!control_compliance(&other, Os::Macos, &results).contains_key("firewall"));
        assert!(!control_compliance(&other, Os::Windows, &results)["firewall"]);
    }

    #[test]
    fn allows_compliant_claim() {
        assert_eq!(
            decide(&manifest(), &claim(&PASSING), now()),
            Decision::Allow { warnings: vec![] }
        );
    }

    #[test]
    fn denies_failed_check_without_grace() {
        assert_eq!(
            reasons(decide(
                &manifest(),
                &with(&[("disk_encryption", "none")]),
                now()
            )),
            ["disk_encryption = none, full required"]
        );
    }

    #[test]
    fn denies_missing_required_check() {
        let mut c = claim(&PASSING);
        c.results.remove("firewall");
        assert_eq!(
            reasons(decide(&manifest(), &c, now())),
            ["firewall missing, required on macos"]
        );
    }

    #[test]
    fn allows_check_not_required_on_this_os() {
        let toml = DEMO.replace(
            r#"required = { macos = "on", windows = "on", linux = "on" }"#,
            "required = { windows = \"on\" }",
        );
        let m = Manifest::parse(toml.as_bytes()).unwrap();
        let mut c = with(&[("firewall", "off")]);
        c.manifest = m.hash().clone();
        assert_eq!(decide(&m, &c, now()), Decision::Allow { warnings: vec![] });
    }

    #[test]
    fn denies_result_key_not_in_manifest() {
        assert_eq!(
            reasons(decide(
                &manifest(),
                &with(&[("installed_apps", "slack")]),
                now()
            )),
            ["installed_apps is not in the manifest"]
        );
        let Decision::Deny { reasons, .. } =
            decide(&manifest(), &with(&[("installed_apps", "slack")]), now())
        else {
            unreachable!()
        };
        assert!(reasons[0].breaks_disclosure_contract());
    }

    #[test]
    fn denies_value_outside_output_set() {
        assert_eq!(
            reasons(decide(
                &manifest(),
                &with(&[("disk_encryption", "FileVault on, disk0s2")]),
                now()
            )),
            ["disk_encryption = FileVault on, disk0s2 is not an output the manifest allows"]
        );
    }

    fn since(hours: i64) -> FirstFailures {
        FirstFailures::from([("firewall".to_string(), now() - Duration::hours(hours))])
    }

    fn pw_changed(grace: &str) -> Manifest {
        let toml = DEMO.replace(
            "check = \"builtin:password_min_length@1\"\noutput = { integer = { min = 0, max = 2147483647 }, values = [\"none\"] }\nrequired = { macos = { min = 10 }, windows = { min = 10 }, linux = { min = 10 } }\ngrace = \"1d\"",
            &format!("check = \"builtin:password_min_length@2\"\noutput = {{ integer = {{ min = 0, max = 2147483647 }}, values = [\"none\"] }}\nrequired = {{ macos = {{ min = 10 }}, windows = {{ min = 10 }}, linux = {{ min = 10 }} }}\ngrace = \"{grace}\""),
        );
        assert_ne!(toml, DEMO);
        Manifest::parse(toml.as_bytes()).unwrap()
    }

    fn deadline(
        enforced: &Manifest,
        starts: &FirstFailures,
        waiting: &NotCollected,
        seen: &ValueSeen,
    ) -> Option<OffsetDateTime> {
        consent_deadline(
            &manifest(),
            enforced,
            Some(Os::Macos),
            now(),
            starts,
            waiting,
            seen,
        )
    }

    #[test]
    fn the_consent_deadline_is_now_plus_the_grace_when_no_failure_is_stored() {
        let got = deadline(
            &pw_changed("1d"),
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
        );
        assert_eq!(got, Some(now() + Duration::days(1)));
        let same = deadline(
            &manifest(),
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
        );
        assert_eq!(same, None, "a manifest the owner signed owes no consent");
    }

    #[test]
    fn the_consent_deadline_follows_the_grace_of_the_enforced_manifest() {
        // A wait for acceptance began 10 minutes ago under a grace of 24 h; the enforced manifest
        // gives 1 h.
        let starts = FirstFailures::from([(
            "password_min_length".to_string(),
            now() - Duration::minutes(10),
        )]);
        let waiting = NotCollected::from(["password_min_length".to_string()]);
        let got = deadline(&pw_changed("1h"), &starts, &waiting, &ValueSeen::new());
        assert_eq!(got, Some(now() + Duration::minutes(50)));
    }

    #[test]
    fn the_consent_deadline_counts_a_widened_control_with_a_known_failing_value() {
        let toml = DEMO.replace(
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"unknown\"]",
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"partial\", \"unknown\"]",
        );
        let widened = Manifest::parse(
            toml.replace(
                "check = \"builtin:password_min_length@1\"",
                "check = \"builtin:password_min_length@2\"",
            )
            .as_bytes(),
        )
        .unwrap();
        let got = deadline(
            &widened,
            &since(20),
            &NotCollected::new(),
            &ValueSeen::from(["firewall".to_string()]),
        );
        assert_eq!(
            got,
            Some(now() + Duration::hours(4)),
            "the firewall ends before the password"
        );
    }

    #[test]
    fn the_consent_deadline_skips_a_grace_that_has_ended() {
        let got = deadline(
            &pw_changed("1h"),
            &FirstFailures::from([(
                "password_min_length".to_string(),
                now() - Duration::hours(5),
            )]),
            &NotCollected::from(["password_min_length".to_string()]),
            &ValueSeen::new(),
        );
        assert_eq!(got, None);
    }

    #[test]
    fn a_new_failure_starts_its_grace_and_warns_with_the_time_left() {
        let e = evaluate(
            &manifest(),
            &with(&[("firewall", "off")]),
            now(),
            &FirstFailures::new(),
        );
        assert_eq!(
            warnings(e.decision),
            ["firewall = off, on required, access ends in 24h"]
        );
        assert_eq!(e.first_failures, since(0));
    }

    #[test]
    fn grace_counts_from_the_first_failure_and_denies_once_it_has_passed() {
        let m = manifest();
        let off = with(&[("firewall", "off")]);
        let e = evaluate(&m, &off, now(), &since(1));
        assert_eq!(
            warnings(e.decision),
            ["firewall = off, on required, access ends in 23h"]
        );
        assert_eq!(e.first_failures, since(1), "the start does not move");

        let exactly = evaluate(&m, &off, now(), &since(24));
        assert_eq!(
            warnings(exactly.decision),
            ["firewall = off, on required, access ends in 0m"]
        );

        let mut late = since(24);
        *late.get_mut("firewall").unwrap() -= Duration::seconds(1);
        let e = evaluate(&m, &off, now(), &late);
        assert_eq!(
            reasons(e.decision),
            ["firewall = off, on required, grace 1d ended"]
        );
        assert_eq!(e.first_failures, late);
    }

    #[test]
    fn zero_grace_denies_on_the_first_claim() {
        let e = evaluate(
            &manifest(),
            &with(&[("disk_encryption", "none")]),
            now(),
            &FirstFailures::new(),
        );
        assert_eq!(
            reasons(e.decision),
            ["disk_encryption = none, full required"]
        );
    }

    #[test]
    fn a_denial_keeps_the_failures_that_still_have_a_grace() {
        let Decision::Deny { reasons, warnings } = decide(
            &manifest(),
            &with(&[("disk_encryption", "none"), ("firewall", "off")]),
            now(),
        ) else {
            panic!("a zero grace control must deny");
        };
        assert_eq!(texts(&reasons), ["disk_encryption = none, full required"]);
        assert_eq!(
            texts(&warnings),
            ["firewall = off, on required, access ends in 24h"]
        );
    }

    #[test]
    fn unknown_uses_unknown_grace_even_on_a_zero_grace_control_and_then_denies() {
        let m = manifest();
        let at = |t: OffsetDateTime| {
            let mut c = with(&[("disk_encryption", "unknown")]);
            c.time = t;
            c
        };
        let e = evaluate(&m, &at(now()), now(), &FirstFailures::new());
        assert_eq!(
            warnings(e.decision),
            ["disk_encryption = unknown, full required, access ends in 7d"]
        );
        let started = e.first_failures;
        let t = now() + Duration::hours(25);
        assert_eq!(
            warnings(evaluate(&m, &at(t), t, &started).decision),
            ["disk_encryption = unknown, full required, access ends in 5d 23h"]
        );
        let t = now() + Duration::days(7) + Duration::seconds(1);
        assert_eq!(
            reasons(evaluate(&m, &at(t), t, &started).decision),
            ["disk_encryption = unknown, full required, unknown_grace 7d ended"]
        );
    }

    #[test]
    fn switching_between_failed_and_unknown_keeps_the_clock() {
        let m = manifest();
        let e = evaluate(&m, &with(&[("firewall", "unknown")]), now(), &since(30));
        assert_eq!(e.first_failures, since(30));
        let e = evaluate(&m, &with(&[("firewall", "off")]), now(), &e.first_failures);
        assert_eq!(
            reasons(e.decision),
            ["firewall = off, on required, grace 1d ended"]
        );
    }

    /// Evaluates with the stored state of an earlier claim: the start, and the known-failure mark.
    fn then(m: &Manifest, claim: &Claim, at: OffsetDateTime, before: &Evaluation) -> Evaluation {
        evaluate_under(
            m,
            m,
            claim,
            at,
            &before.first_failures,
            &before.not_collected,
            &before.value_seen,
            &FirstFailures::new(),
        )
    }

    #[test]
    fn an_unknown_after_a_known_failure_keeps_the_grace_of_the_known_failure() {
        let m = manifest();
        let known = evaluate(
            &m,
            &with(&[("firewall", "off")]),
            now(),
            &FirstFailures::new(),
        );
        assert!(known.value_seen.contains("firewall"));

        let t = now() + Duration::hours(2);
        let e = then(&m, &with(&[("firewall", "unknown")]), t, &known);
        assert_eq!(
            warnings(e.decision.clone()),
            ["firewall = unknown, on required, access ends in 22h"],
            "1d from the first failure, not unknown_grace"
        );
        assert_eq!(e.first_failures, since(0));
        assert!(e.value_seen.contains("firewall"));
        assert_eq!(
            e.controls["firewall"],
            ControlStanding::Warn {
                deadline: Some(now() + Duration::hours(24))
            }
        );
    }

    #[test]
    fn an_unknown_after_a_denial_stays_denied() {
        let m = manifest();
        let known = evaluate(
            &m,
            &with(&[("firewall", "off")]),
            now(),
            &FirstFailures::new(),
        );
        let late = now() + Duration::hours(30);
        let at_late = |value: &str| {
            let mut c = with(&[("firewall", value)]);
            c.time = late;
            c
        };
        let denied = then(&m, &at_late("off"), late, &known);
        assert_eq!(
            reasons(denied.decision.clone()),
            ["firewall = off, on required, grace 1d ended"]
        );
        assert!(
            denied.value_seen.contains("firewall"),
            "a denial keeps the mark"
        );

        let again = then(&m, &at_late("unknown"), late, &denied);
        assert_eq!(
            reasons(again.decision),
            ["firewall = unknown, on required, grace 1d ended"]
        );
        assert_eq!(again.first_failures, since(0));
    }

    #[test]
    fn a_pass_clears_the_mark_and_a_later_unknown_gets_unknown_grace() {
        let m = manifest();
        let known = evaluate(
            &m,
            &with(&[("firewall", "off")]),
            now(),
            &FirstFailures::new(),
        );
        let t = now() + Duration::hours(2);
        let passed = then(&m, &with(&[]), t, &known);
        assert!(passed.value_seen.is_empty());
        assert!(passed.first_failures.is_empty());

        let t = now() + Duration::hours(3);
        let e = then(&m, &with(&[("firewall", "unknown")]), t, &passed);
        assert_eq!(
            warnings(e.decision),
            ["firewall = unknown, on required, access ends in 7d"]
        );
        assert!(
            e.value_seen.is_empty(),
            "a never-known failure keeps unknown_grace"
        );
    }

    #[test]
    fn a_stored_start_with_no_mark_keeps_the_unknown_grace() {
        let m = manifest();
        let e = evaluate(&m, &with(&[("firewall", "unknown")]), now(), &since(30));
        assert_eq!(
            warnings(e.decision.clone()),
            ["firewall = unknown, on required, access ends in 5d 18h"]
        );
        let known = then(&m, &with(&[("firewall", "off")]), now(), &e);
        assert!(known.value_seen.contains("firewall"));
        assert_eq!(
            reasons(known.decision),
            ["firewall = off, on required, grace 1d ended"],
            "a known value after an unknown counts from the first start"
        );
    }

    #[test]
    fn a_missing_result_and_a_broken_envelope_keep_the_mark() {
        let m = manifest();
        let known = evaluate(
            &m,
            &with(&[("firewall", "off")]),
            now(),
            &FirstFailures::new(),
        );
        let mut c = with(&[]);
        c.results.remove("firewall");
        assert!(then(&m, &c, now(), &known).value_seen.contains("firewall"));
        let broken = with(&[("installed_apps", "x")]);
        assert!(
            then(&m, &broken, now(), &known)
                .value_seen
                .contains("firewall")
        );
    }

    #[test]
    fn a_widened_output_does_not_replace_a_known_failure_with_a_wait_for_acceptance() {
        let old = manifest();
        let toml = DEMO.replace(
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"unknown\"]",
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"partial\", \"unknown\"]",
        );
        assert_ne!(toml, DEMO);
        let new = Manifest::parse(toml.as_bytes()).unwrap();
        let stored = since(30);
        let seen = ValueSeen::from(["firewall".to_string()]);
        let e = evaluate_under(
            &old,
            &new,
            &with(&[("firewall", "unknown")]),
            now(),
            &stored,
            &NotCollected::new(),
            &seen,
            &FirstFailures::new(),
        );
        assert_eq!(
            reasons(e.decision),
            [
                "firewall is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, grace 1d ended"
            ]
        );
        assert_eq!(e.first_failures, stored, "the start does not restart");
        assert!(e.value_seen.contains("firewall"));
        assert!(
            e.not_collected.is_empty(),
            "the failure keeps its own cause"
        );
    }

    #[test]
    fn an_unknown_the_manifest_lists_as_passing_is_still_a_failure() {
        let toml = DEMO.replace(
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"unknown\"]\nrequired = { macos = \"on\", windows = \"on\", linux = \"on\" }",
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"unknown\"]\nrequired = { macos = [\"on\", \"unknown\"], windows = [\"on\", \"unknown\"], linux = [\"on\", \"unknown\"] }",
        );
        assert_ne!(toml, DEMO);
        let m = Manifest::parse(toml.as_bytes()).unwrap();
        let mut c = with(&[("firewall", "unknown")]);
        c.manifest = m.hash().clone();
        let seen = ValueSeen::from(["firewall".to_string()]);
        let e = evaluate_under(
            &m,
            &m,
            &c,
            now(),
            &since(30),
            &NotCollected::new(),
            &seen,
            &FirstFailures::new(),
        );
        assert_eq!(
            reasons(e.decision),
            ["firewall = unknown, one of on, unknown required, grace 1d ended"]
        );
        assert!(e.value_seen.contains("firewall"));
        assert_eq!(e.first_failures, since(30));
    }

    #[test]
    fn controls_stand_as_pass_warn_or_fail_with_the_end_of_their_grace() {
        let m = manifest();
        let mut c = with(&[
            ("firewall", "off"),
            ("disk_encryption", "unknown"),
            ("os_supported", "no"),
            ("screen_lock", "none"),
        ]);
        c.results.remove("os_patch_age_days");
        let late = FirstFailures::from([("screen_lock".to_string(), now() - Duration::hours(30))]);
        let e = evaluate(&m, &c, now(), &late);
        assert_eq!(
            e.controls["firewall"],
            ControlStanding::Warn {
                deadline: Some(now() + Duration::hours(24))
            }
        );
        assert_eq!(
            e.controls["disk_encryption"],
            ControlStanding::Warn {
                deadline: Some(now() + Duration::days(7))
            },
            "unknown_grace, not the 0d grace of the control"
        );
        assert_eq!(
            e.controls["os_supported"],
            ControlStanding::Warn {
                deadline: Some(now() + Duration::days(14))
            }
        );
        assert_eq!(
            e.controls["screen_lock"],
            ControlStanding::Fail,
            "grace 1d ended"
        );
        assert_eq!(
            e.controls["os_patch_age_days"],
            ControlStanding::Fail,
            "missing"
        );
        let passing = evaluate(&m, &claim(&PASSING), now(), &FirstFailures::new());
        assert!(
            passing
                .controls
                .values()
                .all(|s| *s == ControlStanding::Pass)
        );
    }

    #[test]
    fn the_grace_end_is_the_time_the_decision_left() {
        let m = manifest();
        let off = with(&[("firewall", "off")]);
        let e = evaluate(&m, &off, now(), &FirstFailures::new());
        assert_eq!(
            e.grace_ends,
            GraceEnds::from([("firewall".to_string(), Some(now() + Duration::hours(24)))])
        );

        let unknown = with(&[("disk_encryption", "unknown")]);
        let e = evaluate(&m, &unknown, now(), &FirstFailures::new());
        assert_eq!(
            e.grace_ends["disk_encryption"],
            Some(now() + Duration::days(7)),
            "unknown_grace, not the 0d grace of the control"
        );

        let none = with(&[("disk_encryption", "none")]);
        let e = evaluate(&m, &none, now(), &FirstFailures::new());
        assert!(matches!(e.decision, Decision::Deny { .. }));
        assert_eq!(
            e.grace_ends["disk_encryption"], None,
            "a 0d grace denies at once, so no deadline is left"
        );

        let e = evaluate(&m, &off, now(), &since(1));
        assert_eq!(
            e.grace_ends["firewall"],
            Some(now() + Duration::hours(23)),
            "the end follows the stored start"
        );
    }

    #[test]
    fn a_denied_decision_leaves_every_grace_end_null() {
        let m = manifest();
        let mut c = with(&[]);
        c.results.insert("os_patch_age_days".into(), 40.into());
        c.results.remove("firewall");
        let mut stored = since(5);
        stored.insert("os_patch_age_days".into(), now() - Duration::hours(2));
        let e = evaluate(&m, &c, now(), &stored);
        assert!(matches!(e.decision, Decision::Deny { .. }));
        assert_eq!(
            e.grace_ends,
            GraceEnds::from([
                ("firewall".to_string(), None),
                ("os_patch_age_days".to_string(), None),
            ]),
            "a control still inside its grace has no deadline once the decision denies"
        );
        assert_eq!(
            e.controls["os_patch_age_days"],
            ControlStanding::Warn {
                deadline: Some(now() + Duration::days(1) - Duration::hours(2))
            },
            "the standing of the control itself keeps its grace"
        );

        let mut broken = c.clone();
        broken.manifest = ManifestHash::of(b"other");
        let e = evaluate(&m, &broken, now(), &stored);
        assert_eq!(
            e.grace_ends.values().collect::<Vec<_>>(),
            [&None, &None],
            "a denied envelope nulls the ends it keeps"
        );
    }

    #[test]
    fn a_missing_result_is_reported_as_omitted() {
        let m = manifest();
        let mut c = with(&[]);
        c.results.remove("firewall");
        let e = evaluate(&m, &c, now(), &since(5));
        assert_eq!(e.omitted, Some(BTreeSet::from(["firewall".to_string()])));

        let first_miss = evaluate(&m, &c, now(), &FirstFailures::new());
        assert!(first_miss.first_failures.is_empty());
        assert!(first_miss.grace_ends.is_empty());
        assert_eq!(
            first_miss.omitted,
            Some(BTreeSet::from(["firewall".to_string()])),
            "the first miss is reported too, with no stored start"
        );

        let mut broken = with(&[]);
        broken.results.remove("firewall");
        broken.manifest = ManifestHash::of(b"other");
        let e = evaluate(&m, &broken, now(), &since(5));
        assert_eq!(
            e.omitted, None,
            "a denied envelope keeps the stored omissions"
        );
    }

    #[test]
    fn a_start_ahead_of_the_clock_ends_where_the_decision_ends() {
        let m = manifest();
        let start = FirstFailures::from([("firewall".to_string(), now() + Duration::minutes(2))]);
        let e = evaluate(&m, &with(&[("firewall", "off")]), now(), &start);
        assert_eq!(
            e.controls["firewall"],
            ControlStanding::Warn {
                deadline: Some(now() + Duration::hours(24))
            }
        );
        assert_eq!(
            e.grace_ends["firewall"],
            Some(now() + Duration::hours(24)),
            "the stored end is the one the decision enforced, not the start plus the grace"
        );
    }

    #[test]
    fn only_a_passing_value_clears_the_clock() {
        let m = manifest();
        let passed = evaluate(&m, &with(&[]), now(), &since(5));
        assert_eq!(passed.decision, Decision::Allow { warnings: vec![] });
        assert_eq!(passed.first_failures, FirstFailures::new());

        let mut c = with(&[]);
        c.results.remove("firewall");
        let missing = evaluate(&m, &c, now(), &since(5));
        assert_eq!(
            reasons(missing.decision),
            ["firewall missing, required on macos"]
        );
        assert_eq!(
            missing.first_failures,
            since(5),
            "a missing result keeps the clock"
        );
    }

    #[test]
    fn a_claim_with_a_broken_envelope_leaves_the_clock_alone() {
        let m = manifest();
        for broken in [
            {
                let mut c = with(&[]);
                c.manifest = ManifestHash::of(b"other");
                c
            },
            with(&[("installed_apps", "slack")]),
            with(&[("screen_lock", "never, set by admin")]),
            {
                let mut c = with(&[]);
                c.time = now() - Duration::days(2);
                c
            },
        ] {
            let e = evaluate(&m, &broken, now(), &since(5));
            assert!(matches!(e.decision, Decision::Deny { .. }));
            assert_eq!(e.first_failures, since(5));
        }
        let fresh = evaluate(
            &m,
            &with(&[("installed_apps", "x"), ("firewall", "off")]),
            now(),
            &FirstFailures::new(),
        );
        assert_eq!(
            fresh.first_failures,
            FirstFailures::new(),
            "a refused claim plants nothing"
        );
    }

    #[test]
    fn remaining_time_is_rounded_down() {
        let r = |d: Duration| Remaining(d).to_string();
        assert_eq!(r(Duration::minutes(59)), "59m");
        assert_eq!(r(Duration::minutes(61)), "1h");
        assert_eq!(r(Duration::hours(47) + Duration::minutes(59)), "47h");
        assert_eq!(r(Duration::hours(48)), "2d");
        assert_eq!(r(Duration::hours(14 * 24 - 1)), "13d 23h");
    }

    #[test]
    fn denies_claim_for_another_manifest() {
        let mut c = claim(&PASSING);
        c.manifest = ManifestHash::of(b"other");
        assert_eq!(reasons(decide(&manifest(), &c, now())).len(), 1);
    }

    #[test]
    fn denies_before_valid_from() {
        let early = timestamp::parse_rfc3339("2026-09-30T23:59:59Z").unwrap();
        let mut c = claim(&PASSING);
        c.time = early;
        assert_eq!(
            reasons(decide(&manifest(), &c, early)),
            ["manifest is valid from 2026-10-01"]
        );
    }

    #[test]
    fn denies_trust_level_below_minimum() {
        let toml = DEMO.replace(r#"min_trust_level = "L0""#, r#"min_trust_level = "L1""#);
        let m = Manifest::parse(toml.as_bytes()).unwrap();
        let mut c = claim(&PASSING);
        c.manifest = m.hash().clone();
        assert_eq!(
            reasons(decide(&m, &c, now())),
            [
                "min_trust_level L1 needs attestation, which is not available: \
              every claim counts as L0 (this one asserts L0)"
            ]
        );
    }

    #[test]
    fn an_asserted_trust_level_without_attestation_counts_as_l0() {
        for min in ["L1", "L2"] {
            let toml = DEMO.replace(
                r#"min_trust_level = "L0""#,
                &format!("min_trust_level = \"{min}\""),
            );
            let m = Manifest::parse(toml.as_bytes()).unwrap();
            let mut c = claim(&PASSING);
            c.manifest = m.hash().clone();
            c.trust_level = TrustLevel::L2;
            let Decision::Deny { reasons, .. } = decide(&m, &c, now()) else {
                panic!("an asserted L2 met min_trust_level {min}");
            };
            assert_eq!(
                texts(&reasons),
                [format!(
                    "min_trust_level {min} needs attestation, which is not available: \
                     every claim counts as L0 (this one asserts L2)"
                )]
            );
        }
    }

    #[test]
    fn a_denied_envelope_gives_no_deadline_to_a_failure_first_seen_now() {
        let m = manifest();
        let mut c = with(&[("firewall", "off"), ("screen_lock", "none")]);
        c.time = now() - Duration::hours(25);
        let stored = FirstFailures::from([("screen_lock".to_string(), now() - Duration::hours(2))]);
        let e = evaluate(&m, &c, now(), &stored);
        assert_eq!(
            e.first_failures, stored,
            "a stale claim saves no first failure"
        );
        assert_eq!(
            e.controls["firewall"],
            ControlStanding::Warn { deadline: None },
            "first seen in a denied claim"
        );
        assert_eq!(
            e.controls["screen_lock"],
            ControlStanding::Warn {
                deadline: Some(now() + Duration::hours(22))
            },
            "the stored start still binds"
        );
    }

    #[test]
    fn denies_claim_older_than_claim_max_age() {
        let mut c = claim(&PASSING);
        c.time = now() - Duration::hours(24);
        assert_eq!(
            decide(&manifest(), &c, now()),
            Decision::Allow { warnings: vec![] }
        );
        c.time = now() - Duration::hours(24) - Duration::seconds(1);
        assert_eq!(
            reasons(decide(&manifest(), &c, now())),
            ["claim time 2026-10-11 08:59:59 UTC is older than claim_max_age 24h"]
        );
    }

    #[test]
    fn denies_claim_from_the_future() {
        let mut c = claim(&PASSING);
        c.time = now() + Duration::minutes(5);
        assert_eq!(
            decide(&manifest(), &c, now()),
            Decision::Allow { warnings: vec![] }
        );
        c.time = now() + Duration::minutes(6);
        assert_eq!(
            reasons(decide(&manifest(), &c, now())),
            ["claim time 2026-10-12 09:06:00 UTC is more than 5 minutes in the future"]
        );
    }

    const PASSWORD_RULE: &str = r#"[[control]]
id = "password_min_length"
source = "company_policy"
check = "builtin:password_min_length@1"
output = { integer = { min = 0, max = 2147483647 }, values = ["none"] }
required = { macos = { min = 10 }, windows = { min = 10 }, linux = { min = 10 } }
grace = "1d"
"#;

    /// The manifest an owner signed before IT added the password rule.
    fn before_password_rule() -> Manifest {
        let toml = DEMO.replace(PASSWORD_RULE, "");
        assert_ne!(toml, DEMO);
        Manifest::parse(toml.as_bytes()).unwrap()
    }

    fn claim_under(consented: &Manifest) -> Claim {
        let mut c = claim(&PASSING);
        c.manifest = consented.hash().clone();
        c.results.remove("password_min_length");
        c
    }

    #[test]
    fn a_control_the_signed_manifest_does_not_collect_runs_on_its_own_grace() {
        let (old, new) = (before_password_rule(), manifest());
        let c = claim_under(&old);
        let first = evaluate_under(
            &old,
            &new,
            &c,
            now(),
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        let Decision::Allow { warnings } = &first.decision else {
            panic!("{:?}", first.decision);
        };
        assert_eq!(
            texts(warnings),
            [
                "password_min_length is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, access ends in 24h"
            ]
        );
        assert_eq!(
            first.first_failures,
            FirstFailures::from([("password_min_length".into(), now())])
        );

        let later = now() + Duration::hours(25);
        let mut late = c.clone();
        late.time = later;
        let ended = evaluate_under(
            &old,
            &new,
            &late,
            later,
            &first.first_failures,
            &first.not_collected,
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        assert_eq!(
            reasons(ended.decision),
            [
                "password_min_length is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, grace 1d ended"
            ]
        );
    }

    /// The manifest the owner signed under `screen_lock@1`, enforced as `screen_lock@2`: whole minutes, at most 5.
    fn screen_lock_at_version_two() -> Manifest {
        let toml = DEMO.replace(
            "check = \"builtin:screen_lock@1\"\noutput = [\"le_5min\", \"le_15min\", \"gt_15min\", \"none\", \"unknown\"]\nrequired = { macos = \"le_5min\", windows = \"le_5min\", linux = \"le_5min\" }",
            "check = \"builtin:screen_lock@2\"\noutput = { integer = { min = 0, max = 1440 } }\nrequired = { macos = { max = 5 }, windows = { max = 5 }, linux = { max = 5 } }",
        );
        assert_ne!(toml, DEMO);
        Manifest::parse(toml.as_bytes()).unwrap()
    }

    #[test]
    fn a_control_whose_check_version_changed_is_not_collected_by_the_signed_manifest() {
        let (old, new) = (manifest(), screen_lock_at_version_two());
        let c = claim(&PASSING);
        let first = evaluate_under(
            &old,
            &new,
            &c,
            now(),
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        let Decision::Allow { warnings } = &first.decision else {
            panic!("{:?}", first.decision);
        };
        assert_eq!(
            texts(warnings),
            [
                "screen_lock is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, access ends in 24h"
            ]
        );
        assert_eq!(
            first.first_failures,
            FirstFailures::from([("screen_lock".into(), now())])
        );

        let later = now() + Duration::hours(25);
        let mut late = c.clone();
        late.time = later;
        let ended = evaluate_under(
            &old,
            &new,
            &late,
            later,
            &first.first_failures,
            &first.not_collected,
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        assert_eq!(
            reasons(ended.decision),
            [
                "screen_lock is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, grace 1d ended"
            ]
        );
    }

    /// The wait for the owner's acceptance after `first` was stored, a claim `hours` later.
    fn waiting_after(
        old: &Manifest,
        new: &Manifest,
        c: &Claim,
        first: &Evaluation,
        hours: i64,
    ) -> Evaluation {
        let later = now() + Duration::hours(hours);
        let mut late = c.clone();
        late.time = later;
        evaluate_under(
            old,
            new,
            &late,
            later,
            &first.first_failures,
            &first.not_collected,
            &ValueSeen::new(),
            &FirstFailures::new(),
        )
    }

    /// A check or output change alone, with the grace over a day later: the control waits for the owner.
    fn assert_waits_for_acceptance(old: &Manifest, new: &Manifest, control: &str) {
        let c = claim(&PASSING);
        let first = evaluate_under(
            old,
            new,
            &c,
            now(),
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        let Decision::Allow { warnings } = &first.decision else {
            panic!("{:?}", first.decision);
        };
        assert_eq!(
            texts(warnings),
            [format!(
                "{control} is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, access ends in 24h"
            )]
        );
        let ended = waiting_after(old, new, &c, &first, 25);
        assert_eq!(
            reasons(ended.decision),
            [format!(
                "{control} is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, grace 1d ended"
            )]
        );
    }

    #[test]
    fn a_changed_check_alone_is_not_collected_by_the_signed_manifest() {
        let toml = DEMO.replace(
            "builtin:antimalware_active_threats@1",
            "builtin:antimalware_active_threats@2",
        );
        assert_ne!(toml, DEMO);
        let new = Manifest::parse(toml.as_bytes()).unwrap();
        assert_waits_for_acceptance(&manifest(), &new, "antimalware_active_threats");
    }

    #[test]
    fn a_widened_output_alone_is_not_collected_by_the_signed_manifest() {
        let toml = DEMO.replace(
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"unknown\"]",
            "check = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"partial\", \"unknown\"]",
        );
        assert_ne!(toml, DEMO);
        let new = Manifest::parse(toml.as_bytes()).unwrap();
        assert_waits_for_acceptance(&manifest(), &new, "firewall");
    }

    #[test]
    fn the_acceptance_grace_starts_at_the_first_claim_that_needs_the_acceptance() {
        let (old, new) = (manifest(), screen_lock_at_version_two());
        // Two days of `unknown` under the manifest the owner signed: a start of another cause.
        let value_start = now() - Duration::days(2);
        let stored = FirstFailures::from([("screen_lock".to_string(), value_start)]);
        let c = claim(&PASSING);
        let first = evaluate_under(
            &old,
            &new,
            &c,
            now(),
            &stored,
            &NotCollected::new(),
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        let Decision::Allow { warnings } = &first.decision else {
            panic!("{:?}", first.decision);
        };
        assert_eq!(
            texts(warnings),
            [
                "screen_lock is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, access ends in 24h"
            ]
        );
        assert_eq!(
            first.first_failures,
            FirstFailures::from([("screen_lock".into(), now())]),
            "the old start is not the start of the wait"
        );
        assert_eq!(
            first.not_collected,
            NotCollected::from(["screen_lock".to_string()])
        );

        let next = waiting_after(&old, &new, &c, &first, 1);
        assert_eq!(
            next.first_failures, first.first_failures,
            "the wait keeps its own start"
        );
        assert_eq!(
            reasons(waiting_after(&old, &new, &c, &first, 25).decision),
            [
                "screen_lock is required by a new manifest that waits for your acceptance; \
                 run `open-pact-client accept`, grace 1d ended"
            ]
        );
    }

    #[test]
    fn a_control_that_fails_by_its_value_after_the_acceptance_starts_its_grace_again() {
        let m = manifest();
        let waited_since = now() - Duration::days(2);
        let stored = FirstFailures::from([("screen_lock".to_string(), waited_since)]);
        let waiting = NotCollected::from(["screen_lock".to_string()]);
        let c = with(&[("screen_lock", "gt_15min")]);
        let e = evaluate_under(
            &m,
            &m,
            &c,
            now(),
            &stored,
            &waiting,
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        assert_eq!(
            e.first_failures,
            FirstFailures::from([("screen_lock".into(), now())])
        );
        assert!(e.not_collected.is_empty());
        assert!(
            matches!(e.decision, Decision::Allow { .. }),
            "{:?}",
            e.decision
        );
    }

    #[test]
    fn a_control_with_the_same_check_still_fails_its_value_under_the_enforced_manifest() {
        let old = manifest();
        let stricter = DEMO.replace(
            "required = { macos = \"le_5min\", windows = \"le_5min\", linux = \"le_5min\" }",
            "required = { macos = \"none\", windows = \"none\", linux = \"none\" }",
        );
        assert_ne!(stricter, DEMO);
        let new = Manifest::parse(stricter.as_bytes()).unwrap();
        let c = claim(&PASSING);
        let first = evaluate_under(
            &old,
            &new,
            &c,
            now(),
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        let Decision::Allow { warnings } = &first.decision else {
            panic!("{:?}", first.decision);
        };
        let warnings = texts(warnings);
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("screen_lock = le_5min, ")),
            "{warnings:?}"
        );
        assert!(
            !warnings
                .iter()
                .any(|w| w.contains("waits for your acceptance")),
            "{warnings:?}"
        );

        let later = now() + Duration::hours(25);
        let mut late = c.clone();
        late.time = later;
        let ended = evaluate_under(
            &old,
            &new,
            &late,
            later,
            &first.first_failures,
            &first.not_collected,
            &ValueSeen::new(),
            &FirstFailures::new(),
        );
        let reasons = reasons(ended.decision);
        assert!(
            reasons
                .iter()
                .any(|r| r.starts_with("screen_lock = le_5min, ")),
            "{reasons:?}"
        );
    }

    #[test]
    fn a_tightened_control_fails_under_the_enforced_manifest() {
        let old = before_password_rule();
        let tightened = DEMO.replace(
            "required = { macos = { max = 30 }, windows = { max = 30 }, linux = { max = 30 } }\ngrace = \"1d\"",
            "required = { macos = { max = 14 }, windows = { max = 14 }, linux = { max = 14 } }\ngrace = \"1d\"",
        );
        assert_ne!(tightened, DEMO);
        let new = Manifest::parse(tightened.as_bytes()).unwrap();
        let mut c = claim_under(&old);
        c.results.insert("os_patch_age_days".into(), 20.into());
        assert_eq!(
            evaluate(&old, &c, now(), &FirstFailures::new()).decision,
            Decision::Allow { warnings: vec![] },
            "20 days meets the signed max 30"
        );
        let Decision::Allow { warnings } = evaluate_under(
            &old,
            &new,
            &c,
            now(),
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &FirstFailures::new(),
        )
        .decision
        else {
            panic!("inside grace");
        };
        let warnings = texts(&warnings);
        assert!(
            warnings.contains(&"os_patch_age_days = 20, <= 14 required, access ends in 24h".into()),
            "{warnings:?}"
        );
        assert!(
            !warnings
                .iter()
                .any(|w| w.starts_with("os_patch_age_days is required")),
            "a control the signed manifest collects is not missing: {warnings:?}"
        );
    }

    #[test]
    fn the_signed_manifest_decides_what_a_claim_may_disclose() {
        let old = manifest();
        let narrower = DEMO
            .replace(PASSWORD_RULE, "")
            .replace(r#""virtualized", "log_checkpoint"]"#, "]");
        let new = Manifest::parse(narrower.as_bytes()).unwrap();
        let mut c = claim(&PASSING);
        c.manifest = old.hash().clone();
        assert_eq!(
            evaluate_under(
                &old,
                &new,
                &c,
                now(),
                &FirstFailures::new(),
                &NotCollected::new(),
                &ValueSeen::new(),
                &FirstFailures::new(),
            )
            .decision,
            Decision::Allow { warnings: vec![] },
            "a result and metadata the owner agreed to share are not oversharing"
        );
        c.manifest = new.hash().clone();
        assert!(
            reasons(
                evaluate_under(
                    &old,
                    &new,
                    &c,
                    now(),
                    &FirstFailures::new(),
                    &NotCollected::new(),
                    &ValueSeen::new(),
                    &FirstFailures::new(),
                )
                .decision
            )
            .iter()
            .any(|r| r.starts_with("claim is for manifest")),
            "the claim must name the manifest the owner signed"
        );
    }

    mod timestamp_pins {
        use super::*;

        fn at(s: &str) -> OffsetDateTime {
            timestamp::parse_rfc3339(s).unwrap()
        }

        #[test]
        fn claim_time_wire_format_keeps_chrono_auto_precision() {
            let mut c = claim(&[]);
            for (input, wire) in [
                ("2026-10-12T09:00:00Z", "2026-10-12T09:00:00Z"),
                ("2026-10-12T09:00:00.5Z", "2026-10-12T09:00:00.500Z"),
                ("2026-10-12T09:00:00.123456Z", "2026-10-12T09:00:00.123456Z"),
                (
                    "2026-10-12T09:00:00.123456789Z",
                    "2026-10-12T09:00:00.123456789Z",
                ),
                ("2026-10-12T09:00:00.000Z", "2026-10-12T09:00:00Z"),
                ("2026-10-12T11:00:00+02:00", "2026-10-12T09:00:00Z"),
            ] {
                c.time = at(input);
                let json = serde_json::to_value(&c).unwrap();
                assert_eq!(json["time"], wire, "{input}");
                assert_eq!(
                    serde_json::from_value::<Claim>(json).unwrap().time,
                    at(wire),
                    "{input}"
                );
            }
        }

        #[test]
        fn claim_time_reads_which_rfc3339_spellings() {
            let base = serde_json::to_value(claim(&[])).unwrap();
            for (text, accepted) in [
                ("2026-10-12T09:00:00Z", true),
                ("2026-10-12T09:00:00+00:00", true),
                ("2026-10-12T09:00:00.5-01:30", true),
                ("2026-10-12t09:00:00z", true),
                ("2026-10-12 09:00:00Z", true),
                // chrono read a leap second; the time crate has none, so it is refused.
                ("2026-10-12T23:59:60Z", false),
                ("2026-10-12T09:00:00", false),
                ("2026-10-12", false),
                ("2026-10-12T09:00Z", false),
                ("2026-02-30T00:00:00Z", false),
            ] {
                let mut json = base.clone();
                json["time"] = text.into();
                assert_eq!(
                    serde_json::from_value::<Claim>(json).is_ok(),
                    accepted,
                    "{text}"
                );
            }
        }

        #[test]
        fn a_leap_second_claim_time_round_trips_as_chrono_wrote_it() {
            let base = serde_json::to_value(claim(&[])).unwrap();
            let mut json = base.clone();
            json["time"] = "2016-12-31T23:59:60Z".into();
            // chrono kept a leap second and wrote it back as `23:59:60Z`. The time crate has no
            // leap second, so the claim is refused. No client writes one.
            assert!(serde_json::from_value::<Claim>(json).is_err());
        }

        #[test]
        fn reason_texts_print_chrono_display_times() {
            assert_eq!(
                Reason::Stale {
                    time: at("2026-10-10T09:00:00.5Z"),
                    max_age: Span::try_from("24h".to_string()).unwrap(),
                }
                .to_string(),
                "claim time 2026-10-10 09:00:00.500 UTC is older than claim_max_age 24h"
            );
            assert_eq!(
                Reason::FromFuture(at("2026-10-12T09:06:00Z")).to_string(),
                "claim time 2026-10-12 09:06:00 UTC is more than 5 minutes in the future"
            );
            assert_eq!(
                Reason::NotYetValid(timestamp::ymd(2026, 10, 13).unwrap()).to_string(),
                "manifest is valid from 2026-10-13"
            );
        }

        #[test]
        fn remaining_time_rounds_down_and_keeps_chrono_limits() {
            let r = |d: Duration| Remaining(d).to_string();
            assert_eq!(r(Duration::seconds(-90)), "-1m");
            assert_eq!(r(Duration::minutes(59)), "59m");
            assert_eq!(r(Duration::hours(47) + Duration::minutes(59)), "47h");
            assert_eq!(r(Duration::days(100_000_000_000)), "100000000000d");
            assert_eq!(r(timestamp::MAX), "106751991167d 7h");
        }

        #[test]
        fn a_span_past_chrono_range_reads_as_the_longest_grace() {
            let t = at("2026-10-12T09:00:00Z");
            let span = Span::try_from("100000000000d".to_string()).unwrap();
            assert_eq!(
                Grace::of(&span, t, t).describe("firewall"),
                ", access ends in 100000000000d"
            );
            let span = Span::try_from("200000000000d".to_string()).unwrap();
            assert_eq!(
                Grace::of(&span, t, t).describe("firewall"),
                ", access ends in 106751991167d 7h"
            );
        }
    }

    mod min_client {
        use super::*;

        const BY: &str = "2026-10-19T09:00:00Z";

        fn minimum(version: &str, by: &str) -> Manifest {
            let toml = DEMO.replace(
                r#"min_trust_level = "L0""#,
                &format!("min_trust_level = \"L0\"\nmin_client = {{ version = \"{version}\", by = \"{by}\" }}"),
            );
            Manifest::parse(toml.as_bytes()).unwrap()
        }

        fn claim_of(m: &Manifest, client: &str) -> Claim {
            let mut c = claim(&PASSING);
            c.manifest = m.hash().clone();
            c.client = format!("open-pact-client {client}");
            c
        }

        fn evaluation(m: &Manifest, client: &str, at: OffsetDateTime) -> Evaluation {
            let mut c = claim_of(m, client);
            c.time = at;
            evaluate(m, &c, at, &FirstFailures::new())
        }

        #[test]
        fn an_older_client_is_warned_with_the_time_left_until_by() {
            let m = minimum("0.11.0", BY);
            let e = evaluation(&m, "0.10.2", now());
            assert_eq!(
                warnings(e.decision),
                ["client_version = 0.10.2, 0.11.0 or newer required, access ends in 7d"]
            );
            let by = timestamp::parse_rfc3339(BY).unwrap();
            assert_eq!(
                e.controls["client_version"],
                ControlStanding::Warn { deadline: Some(by) }
            );
            assert!(e.first_failures.is_empty() && e.grace_ends.is_empty());
        }

        #[test]
        fn the_countdown_rounds_down_like_the_other_warnings() {
            let m = minimum("0.11.0", BY);
            let at = timestamp::parse_rfc3339("2026-10-17T07:30:00Z").unwrap();
            assert_eq!(
                warnings(evaluation(&m, "0.10.2", at).decision),
                ["client_version = 0.10.2, 0.11.0 or newer required, access ends in 2d 1h"]
            );
        }

        #[test]
        fn the_same_deadline_holds_for_every_device() {
            let m = minimum("0.11.0", BY);
            let at = timestamp::parse_rfc3339("2026-10-18T09:00:00Z").unwrap();
            let stored = FirstFailures::from([("os_supported".to_string(), now())]);
            let mut c = claim_of(&m, "0.10.2");
            c.time = at;
            let e = evaluate(&m, &c, at, &stored);
            assert!(
                warnings(e.decision).contains(
                    &"client_version = 0.10.2, 0.11.0 or newer required, access ends in 24h"
                        .to_string()
                )
            );
        }

        #[test]
        fn an_older_client_is_denied_from_by_on() {
            let m = minimum("0.11.0", BY);
            let by = timestamp::parse_rfc3339(BY).unwrap();
            for at in [by, by + Duration::days(30)] {
                let e = evaluation(&m, "0.10.2", at);
                assert_eq!(
                    reasons(e.decision),
                    [
                        "client_version = 0.10.2, 0.11.0 or newer required, by 2026-10-19T09:00:00Z ended"
                    ]
                );
                assert_eq!(e.controls["client_version"], ControlStanding::Fail);
            }
            let just_before = by - Duration::seconds(1);
            assert!(matches!(
                evaluation(&m, "0.10.2", just_before).decision,
                Decision::Allow { .. }
            ));
        }

        #[test]
        fn the_minimum_and_newer_pass_without_a_warning() {
            let m = minimum("0.11.0", BY);
            let after = timestamp::parse_rfc3339("2027-01-01T00:00:00Z").unwrap();
            for client in ["0.11.0", "0.11.1", "1.0.0", "0.12.0-rc.1"] {
                for at in [now(), after] {
                    let e = evaluation(&m, client, at);
                    assert_eq!(e.decision, Decision::Allow { warnings: vec![] }, "{client}");
                    assert_eq!(e.controls["client_version"], ControlStanding::Pass);
                }
            }
        }

        #[test]
        fn a_prerelease_of_the_minimum_does_not_pass() {
            let m = minimum("0.11.0", BY);
            assert_eq!(
                warnings(evaluation(&m, "0.11.0-rc.1", now()).decision),
                ["client_version = 0.11.0-rc.1, 0.11.0 or newer required, access ends in 7d"]
            );
            let rc = minimum("0.11.0-rc.1", BY);
            assert!(
                evaluation(&rc, "0.11.0-rc.1", now()).controls["client_version"]
                    == ControlStanding::Pass
            );
            assert!(warnings(evaluation(&rc, "0.11.0-beta.2", now()).decision).len() == 1);
        }

        #[test]
        fn a_manifest_without_the_key_checks_nothing() {
            let e = evaluate(&manifest(), &claim(&PASSING), now(), &FirstFailures::new());
            assert!(!e.controls.contains_key("client_version"));
            assert_eq!(e.decision, Decision::Allow { warnings: vec![] });
        }

        #[test]
        fn the_enforced_manifest_decides_for_a_claim_under_an_older_one() {
            let enforced = minimum("0.11.0", BY);
            let consented = manifest();
            let mut c = claim(&PASSING);
            c.client = "open-pact-client 0.10.2".into();
            let e = evaluate_under(
                &consented,
                &enforced,
                &c,
                now(),
                &FirstFailures::new(),
                &NotCollected::new(),
                &ValueSeen::new(),
                &FirstFailures::new(),
            );
            assert_eq!(
                warnings(e.decision),
                ["client_version = 0.10.2, 0.11.0 or newer required, access ends in 7d"]
            );
        }

        #[test]
        fn a_claim_with_a_bad_client_gets_the_envelope_denial_only() {
            let m = minimum("0.11.0", BY);
            let mut c = claim_of(&m, "0.10.2");
            c.client = "hello".into();
            let e = evaluate(&m, &c, now(), &FirstFailures::new());
            assert_eq!(reasons(e.decision).len(), 1);
            assert!(!e.controls.contains_key("client_version"));
        }
    }
}
