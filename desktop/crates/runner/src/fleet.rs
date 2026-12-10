//! What the administrator app shows about the standing of the devices: how many are in each
//! standing, which devices fail a control, and how much of its time to fix a device has used.
//! Only the gateway's own readings count: a device without a standing is in no group.

use crate::admin::{Device, FailingControl};
use crate::text::Tone;
use crate::words::Words;
use open_pact_core::timestamp::parse_rfc3339;
use time::OffsetDateTime;

/// The four standings that `claims list` and `devices list` print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Compliant,
    InGrace,
    NonCompliant,
    Inactive,
}

impl Standing {
    /// The order of the legend and of the ring.
    pub const ALL: [Standing; 4] = [
        Standing::Compliant,
        Standing::InGrace,
        Standing::NonCompliant,
        Standing::Inactive,
    ];

    /// The standing that the gateway's text names, if it is one of the four.
    pub fn parse(text: &str) -> Option<Standing> {
        match text {
            "compliant" => Some(Standing::Compliant),
            "in_grace" => Some(Standing::InGrace),
            "non_compliant" => Some(Standing::NonCompliant),
            "inactive" => Some(Standing::Inactive),
            _ => None,
        }
    }

    pub fn tone(self) -> Tone {
        match self {
            Standing::Compliant => Tone::Good,
            Standing::InGrace => Tone::Warn,
            Standing::NonCompliant => Tone::Bad,
            Standing::Inactive => Tone::Idle,
        }
    }

    /// Where a device with this standing sorts: the ones that need the operator come first.
    fn rank(self) -> u8 {
        match self {
            Standing::NonCompliant => 0,
            Standing::InGrace => 1,
            Standing::Inactive => 2,
            Standing::Compliant => 3,
        }
    }
}

/// The standing in the words of the language.
pub fn label(w: &Words, standing: Standing) -> &'static str {
    match standing {
        Standing::Compliant => w.fleet.compliant,
        Standing::InGrace => w.fleet.in_grace,
        Standing::NonCompliant => w.fleet.non_compliant,
        Standing::Inactive => w.fleet.inactive,
    }
}

/// The standing of a device, when the gateway reported one.
pub fn standing_of(device: &Device) -> Option<Standing> {
    device.standing.as_deref().and_then(Standing::parse)
}

/// How many approved devices are in each standing, in the order of `Standing::ALL`. A device that
/// has several approved registrations counts once, as the gateway counts it, so the ring, the
/// legend and the gateway's own "approved" number agree.
pub fn counts(devices: &[Device]) -> [usize; 4] {
    let mut counts = [0; 4];
    let mut seen = std::collections::HashSet::new();
    for device in devices.iter().filter(|device| device.state == "approved") {
        if let Some(standing) = standing_of(device)
            && seen.insert(device.pseudonym.as_str())
        {
            counts[Standing::ALL
                .iter()
                .position(|s| *s == standing)
                .unwrap_or(0)] += 1;
        }
    }
    counts
}

/// The devices as the list shows them: the ones that need the operator first, in the order the
/// gateway gave inside one standing. A device with no standing comes last.
pub fn failing_first(devices: &[Device]) -> Vec<&Device> {
    let mut shown: Vec<&Device> = devices.iter().collect();
    shown.sort_by_key(|device| standing_of(device).map_or(4, Standing::rank));
    shown
}

/// The approved devices that fail a control, the ones past their time first, then the soonest
/// deadline first. A device with no known deadline comes after the ones that have one.
pub fn failing_devices(devices: &[Device]) -> Vec<&Device> {
    let mut shown: Vec<&Device> = devices
        .iter()
        .filter(|device| device.state == "approved" && !device.failing.is_empty())
        .collect();
    shown.sort_by_key(|device| {
        let deadline = soonest(&device.failing).and_then(|(_, deadline)| deadline);
        (
            standing_of(device).map_or(4, Standing::rank),
            deadline.is_none(),
            deadline,
        )
    });
    shown
}

/// The first deadline after `now` among the failing controls of the approved devices, when the
/// screens must draw again for the time to read as over.
pub fn next_deadline(devices: &[Device], now: OffsetDateTime) -> Option<OffsetDateTime> {
    devices
        .iter()
        .filter(|device| device.state == "approved")
        .flat_map(|device| device.failing.iter())
        .filter_map(|control| control.deadline.as_deref().and_then(parse_rfc3339))
        .filter(|deadline| *deadline > now)
        .min()
}

/// How far a device is in its time to fix.
#[derive(Clone, Debug, PartialEq)]
pub enum Fix {
    /// The time is over: the device is non-compliant, or a deadline has passed.
    Over,
    /// The soonest deadline (RFC 3339), and the share of its grace that has gone, from 0 to 1.
    Until { deadline: String, used: f32 },
}

/// The failing control whose deadline is first, and that deadline.
fn soonest(failing: &[FailingControl]) -> Option<(&FailingControl, Option<OffsetDateTime>)> {
    failing
        .iter()
        .map(|control| (control, control.deadline.as_deref().and_then(parse_rfc3339)))
        .filter(|(_, deadline)| deadline.is_some())
        .min_by_key(|(_, deadline)| *deadline)
}

/// The time to fix of a device at `now`; `None` when no control fails and no time is over, or
/// when the gateway knows no deadline.
pub fn time_to_fix(device: &Device, now: OffsetDateTime) -> Option<Fix> {
    if standing_of(device) == Some(Standing::NonCompliant) {
        return Some(Fix::Over);
    }
    let (control, deadline) = soonest(&device.failing)?;
    let deadline = deadline?;
    if deadline <= now {
        return Some(Fix::Over);
    }
    let grace = parse_rfc3339(&control.first_failed_at)
        .map(|first| (deadline - first).as_seconds_f64())
        .filter(|grace| *grace > 0.);
    #[allow(
        clippy::cast_possible_truncation,
        reason = "the share is clamped to 0 to 1, and f32 holds it as exactly as a bar shows it"
    )]
    let used = grace.map_or(0., |grace| {
        (1. - (deadline - now).as_seconds_f64() / grace).clamp(0., 1.) as f32
    });
    Some(Fix::Until {
        deadline: control.deadline.clone().unwrap_or_default(),
        used,
    })
}

/// The time the screens count from: the fixed RFC 3339 time that a snapshot sets, else now.
pub fn clock(fixed: Option<&str>) -> OffsetDateTime {
    fixed
        .and_then(parse_rfc3339)
        .unwrap_or_else(OffsetDateTime::now_utc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(
        state: &str,
        standing: Option<&str>,
        failing: Vec<(&str, &str, Option<&str>)>,
    ) -> Device {
        serde_json::from_value(serde_json::json!({
            "pseudonym": "p", "code": "c", "state": state, "note": "n",
            "enrolled_at": "2026-11-01T00:00:00Z", "manifest_hash": "h",
            "standing": standing,
            "failing": failing.iter().map(|(control, first, deadline)| serde_json::json!({
                "control": control, "first_failed_at": first, "deadline": deadline,
            })).collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    fn at(text: &str) -> OffsetDateTime {
        parse_rfc3339(text).unwrap()
    }

    #[test]
    fn only_approved_devices_with_a_standing_are_counted() {
        let devices = vec![
            device("approved", Some("compliant"), vec![]),
            device("approved", Some("compliant"), vec![]),
            device("approved", Some("in_grace"), vec![]),
            device("approved", Some("non_compliant"), vec![]),
            device("approved", Some("inactive"), vec![]),
            device("approved", None, vec![]),
            device("approved", Some("sepia"), vec![]),
            device("pending", Some("inactive"), vec![]),
            device("revoked", Some("compliant"), vec![]),
        ];
        let mut devices = devices;
        for (index, device) in devices.iter_mut().enumerate() {
            device.pseudonym = format!("p{index}");
        }
        assert_eq!(counts(&devices), [2, 1, 1, 1]);
    }

    #[test]
    fn two_registrations_of_one_pseudonym_count_as_one_device() {
        let mut devices = vec![
            device("approved", Some("compliant"), vec![]),
            device("approved", Some("compliant"), vec![]),
            device("approved", Some("in_grace"), vec![]),
        ];
        for (index, device) in devices.iter_mut().enumerate() {
            device.pseudonym = if index < 2 { "same" } else { "other" }.into();
            device.manifest_hash = format!("sha256:{index}");
        }
        assert_eq!(counts(&devices), [1, 1, 0, 0]);
        assert_eq!(counts(&devices).iter().sum::<usize>(), 2);
    }

    #[test]
    fn the_list_puts_the_devices_that_need_the_operator_first_and_keeps_the_gateway_order() {
        let mut devices = vec![
            device("approved", Some("compliant"), vec![]),
            device("approved", Some("inactive"), vec![]),
            device("approved", Some("in_grace"), vec![]),
            device("pending", None, vec![]),
            device("approved", Some("non_compliant"), vec![]),
            device("approved", Some("in_grace"), vec![]),
        ];
        for (index, device) in devices.iter_mut().enumerate() {
            device.code = index.to_string();
        }
        let order: Vec<&str> = failing_first(&devices)
            .into_iter()
            .map(|device| device.code.as_str())
            .collect();
        assert_eq!(order, ["4", "2", "5", "1", "0", "3"]);
    }

    #[test]
    fn a_non_compliant_device_or_a_passed_deadline_is_over() {
        let now = at("2026-11-16T12:00:00Z");
        let late = device(
            "approved",
            Some("in_grace"),
            vec![(
                "firewall",
                "2026-11-15T00:00:00Z",
                Some("2026-11-16T11:00:00Z"),
            )],
        );
        assert_eq!(time_to_fix(&late, now), Some(Fix::Over));
        let refused = device("approved", Some("non_compliant"), vec![]);
        assert_eq!(time_to_fix(&refused, now), Some(Fix::Over));
    }

    #[test]
    fn a_running_grace_shows_the_share_that_has_gone_for_the_soonest_control() {
        let now = at("2026-11-16T12:00:00Z");
        let device = device(
            "approved",
            Some("in_grace"),
            vec![
                (
                    "os_patch_age_days",
                    "2026-11-15T12:00:00Z",
                    Some("2026-11-18T12:00:00Z"),
                ),
                (
                    "firewall",
                    "2026-11-15T12:00:00Z",
                    Some("2026-11-17T12:00:00Z"),
                ),
                ("screen_lock", "2026-11-15T12:00:00Z", None),
            ],
        );
        match time_to_fix(&device, now) {
            Some(Fix::Until { deadline, used }) => {
                assert_eq!(deadline, "2026-11-17T12:00:00Z");
                assert!((used - 0.5).abs() < 1e-6, "{used}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn no_deadline_and_no_failure_show_no_time_to_fix() {
        let now = at("2026-11-16T12:00:00Z");
        assert_eq!(
            time_to_fix(&device("approved", Some("compliant"), vec![]), now),
            None
        );
        let unknown = device(
            "approved",
            Some("in_grace"),
            vec![("firewall", "2026-11-15T12:00:00Z", None)],
        );
        assert_eq!(time_to_fix(&unknown, now), None);
    }

    #[test]
    fn failing_devices_list_the_late_ones_first_then_the_soonest_deadline() {
        let mut devices = vec![
            device(
                "approved",
                Some("in_grace"),
                vec![("a", "2026-11-15T00:00:00Z", Some("2026-11-20T00:00:00Z"))],
            ),
            device(
                "approved",
                Some("in_grace"),
                vec![("a", "2026-11-15T00:00:00Z", Some("2026-11-17T00:00:00Z"))],
            ),
            device(
                "approved",
                Some("non_compliant"),
                vec![("a", "2026-11-10T00:00:00Z", Some("2026-11-11T00:00:00Z"))],
            ),
            device("approved", Some("compliant"), vec![]),
            device(
                "pending",
                Some("in_grace"),
                vec![("a", "2026-11-15T00:00:00Z", None)],
            ),
        ];
        for (index, device) in devices.iter_mut().enumerate() {
            device.code = index.to_string();
        }
        let order: Vec<&str> = failing_devices(&devices)
            .into_iter()
            .map(|device| device.code.as_str())
            .collect();
        assert_eq!(order, ["2", "1", "0"]);
    }

    #[test]
    fn a_failing_device_with_no_deadline_comes_after_the_ones_that_have_one() {
        let mut devices = vec![
            device(
                "approved",
                Some("in_grace"),
                vec![("a", "2026-11-15T00:00:00Z", None)],
            ),
            device(
                "approved",
                Some("in_grace"),
                vec![("a", "2026-11-15T00:00:00Z", Some("2026-11-20T00:00:00Z"))],
            ),
        ];
        for (index, device) in devices.iter_mut().enumerate() {
            device.code = index.to_string();
        }
        let order: Vec<&str> = failing_devices(&devices)
            .into_iter()
            .map(|device| device.code.as_str())
            .collect();
        assert_eq!(order, ["1", "0"]);
    }

    #[test]
    fn the_next_deadline_is_the_first_one_after_now_of_an_approved_device() {
        let now = at("2026-11-16T12:00:00Z");
        let mut late = device(
            "approved",
            Some("in_grace"),
            vec![
                ("a", "2026-11-15T00:00:00Z", Some("2026-11-16T11:00:00Z")),
                ("b", "2026-11-15T00:00:00Z", Some("2026-11-18T00:00:00Z")),
            ],
        );
        let soon = device(
            "approved",
            Some("in_grace"),
            vec![("a", "2026-11-15T00:00:00Z", Some("2026-11-17T00:00:00Z"))],
        );
        let waiting = device(
            "pending",
            Some("in_grace"),
            vec![("a", "2026-11-15T00:00:00Z", Some("2026-11-16T13:00:00Z"))],
        );
        assert_eq!(
            next_deadline(&[late.clone(), soon, waiting], now),
            Some(at("2026-11-17T00:00:00Z"))
        );
        late.failing.truncate(1);
        assert_eq!(next_deadline(&[late], now), None);
    }
}
