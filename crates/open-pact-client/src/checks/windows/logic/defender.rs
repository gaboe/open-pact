//! What windows.ps1 made of the Defender cmdlets `Get-MpComputerStatus`, `Get-MpThreatDetection`
//! and `Get-MpThreat`, which read the WMI classes `MSFT_MpComputerStatus`, `MSFT_MpThreatDetection`
//! and `MSFT_MpThreat`.

use super::cim;

/// The properties of `MSFT_MpComputerStatus` that the checks read. `None` is a property without a value.
#[derive(Debug, Default)]
pub(crate) struct Status {
    pub(crate) running_mode: Option<String>,
    pub(crate) antivirus_enabled: Option<bool>,
    pub(crate) realtime_enabled: Option<bool>,
    pub(crate) service_enabled: Option<bool>,
    /// `AntivirusSignatureLastUpdated`, as CIM date text.
    pub(crate) signature_updated: Option<String>,
    /// `FullScanEndTime`, as CIM date text.
    pub(crate) full_scan_end: Option<String>,
}

impl Status {
    /// `AMRunningMode -eq 'Normal'`; PowerShell compares text without regard to case.
    fn normal(&self) -> bool {
        self.running_mode
            .as_deref()
            .is_some_and(|mode| mode.eq_ignore_ascii_case("Normal"))
    }
}

/// The `antimalware` value when Security Center names no product: `defender=yes` for a Defender
/// that runs as the primary product with real-time protection, else `""`.
pub(crate) fn antimalware_fallback(status: &Status) -> &'static str {
    match (status.antivirus_enabled, status.realtime_enabled) {
        (Some(enabled), Some(realtime)) if status.normal() && enabled && realtime => "defender=yes",
        _ => "",
    }
}

/// Whether Defender runs as the primary product: in normal mode, with the antivirus and the service on.
fn primary(status: &Status) -> bool {
    status.normal()
        && status.antivirus_enabled == Some(true)
        && status.service_enabled == Some(true)
}

/// `signature_days` and `full_scan_days`, or `None` when Defender is not the primary product.
pub(crate) fn ages(status: &Status, now: i64) -> Option<(String, String)> {
    primary(status).then(|| {
        (
            cim::age_days(status.signature_updated.as_deref(), now),
            cim::age_days(status.full_scan_end.as_deref(), now),
        )
    })
}

/// `signature_date` and `full_scan_date`: the days behind `ages`, or `None` when Defender is not
/// the primary product. They explain the ages and decide no value.
pub(crate) fn dates(status: &Status, now: i64) -> Option<(String, String)> {
    primary(status).then(|| {
        (
            cim::day_text(status.signature_updated.as_deref(), now),
            cim::day_text(status.full_scan_end.as_deref(), now),
        )
    })
}

/// `defender_state`: `primary` for a Defender that runs in normal mode with the antivirus and
/// the service on, `off` for one in normal mode that has either off, and `mode:<mode>` for one
/// that another product replaced. It explains an unknown value; no control reads it as a value.
pub(crate) fn state(status: &Status) -> String {
    match status.running_mode.as_deref() {
        None | Some("") => "unknown".to_owned(),
        Some(mode) if !mode.eq_ignore_ascii_case("Normal") => format!("mode:{mode}"),
        Some(_)
            if status.antivirus_enabled == Some(true) && status.service_enabled == Some(true) =>
        {
            "primary".to_owned()
        }
        Some(_) => "off".to_owned(),
    }
}

/// `antimalware_realtime`: `on` or `off`, or `None` for unknown.
pub(crate) fn realtime(status: &Status) -> Option<&'static str> {
    if !status.normal() {
        return None;
    }
    status
        .realtime_enabled
        .map(|enabled| if enabled { "on" } else { "off" })
}

/// `antimalware_active_threats`: the number of active threats, or `None` for unknown. A threat
/// without a state makes the count unknown.
pub(crate) fn active_threats(status: &Status, threats: &[Option<bool>]) -> Option<String> {
    if !status.normal() || status.service_enabled != Some(true) {
        return None;
    }
    let mut active = 0usize;
    for threat in threats {
        if (*threat)? {
            active += 1;
        }
    }
    Some(active.to_string())
}

/// `antimalware_detection_epoch`: the time of the newest detection as Unix seconds, `none` without a
/// detection, or `None` for unknown. A detection without a date, before 2000 or after `now` makes
/// the value unknown.
pub(crate) fn detection_epoch(times: &[Option<String>], now: i64) -> Option<String> {
    let mut newest: Option<i64> = None;
    for text in times {
        let time = cim::parse(text.as_deref()?)?;
        if time.year < 2000 || time.unix > now {
            return None;
        }
        newest = newest.max(Some(time.unix));
    }
    Some(cim::epoch_text(newest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(mode: &str, antivirus: bool, realtime: bool, service: bool) -> Status {
        Status {
            running_mode: Some(mode.to_owned()),
            antivirus_enabled: Some(antivirus),
            realtime_enabled: Some(realtime),
            service_enabled: Some(service),
            signature_updated: Some("20261207063022.000000+000".to_owned()),
            full_scan_end: Some("20261201063022.000000+000".to_owned()),
        }
    }

    const NOW: i64 = 1_796_884_222;

    #[test]
    fn the_state_names_a_defender_that_another_product_replaced() {
        assert_eq!(state(&status("Normal", true, true, true)), "primary");
        assert_eq!(state(&status("normal", true, false, true)), "primary");
        assert_eq!(state(&status("Passive", true, true, true)), "mode:Passive");
        assert_eq!(
            state(&status("EDR Block Mode", true, true, true)),
            "mode:EDR Block Mode"
        );
        // Normal mode with the service or the antivirus off is no other product.
        assert_eq!(state(&status("Normal", false, true, true)), "off");
        assert_eq!(state(&status("Normal", true, true, false)), "off");
        assert_eq!(state(&Status::default()), "unknown");
    }

    #[test]
    fn the_fallback_needs_a_primary_defender_with_real_time_protection() {
        assert_eq!(
            antimalware_fallback(&status("Normal", true, true, true)),
            "defender=yes"
        );
        assert_eq!(
            antimalware_fallback(&status("normal", true, true, true)),
            "defender=yes"
        );
        assert_eq!(
            antimalware_fallback(&status("Passive", true, true, true)),
            ""
        );
        assert_eq!(
            antimalware_fallback(&status("Normal", false, true, true)),
            ""
        );
        assert_eq!(
            antimalware_fallback(&status("Normal", true, false, true)),
            ""
        );
        let mut unknown = status("Normal", true, true, true);
        unknown.realtime_enabled = None;
        assert_eq!(antimalware_fallback(&unknown), "");
    }

    #[test]
    fn ages_need_a_primary_defender() {
        let found = ages(&status("Normal", true, false, true), NOW);
        assert_eq!(found, Some(("3".to_owned(), "9".to_owned())));
        assert_eq!(ages(&status("Passive", true, true, true), NOW), None);
        assert_eq!(ages(&status("Normal", false, true, true), NOW), None);
        assert_eq!(ages(&status("Normal", true, true, false), NOW), None);
    }

    #[test]
    fn the_dates_name_the_day_of_each_event_and_follow_the_same_primary_rule() {
        let found = dates(&status("Normal", true, false, true), NOW);
        assert_eq!(
            found,
            Some(("2026-12-07".to_owned(), "2026-12-01".to_owned()))
        );
        assert_eq!(dates(&status("Passive", true, true, true), NOW), None);
        let mut never = status("Normal", true, true, true);
        never.full_scan_end = Some("16010101000000.000000+000".to_owned());
        never.signature_updated = None;
        assert_eq!(
            dates(&never, NOW),
            Some(("unknown".to_owned(), "unknown".to_owned()))
        );
    }

    #[test]
    fn a_missing_scan_date_is_an_unknown_age() {
        let mut never = status("Normal", true, true, true);
        never.full_scan_end = Some("16010101000000.000000+000".to_owned());
        never.signature_updated = None;
        assert_eq!(
            ages(&never, NOW),
            Some(("unknown".to_owned(), "unknown".to_owned()))
        );
    }

    #[test]
    fn realtime_follows_the_flag_in_normal_mode_only() {
        assert_eq!(realtime(&status("Normal", true, true, true)), Some("on"));
        assert_eq!(realtime(&status("Normal", true, false, true)), Some("off"));
        assert_eq!(realtime(&status("EDR Block Mode", true, true, true)), None);
        let mut unknown = status("Normal", true, true, true);
        unknown.realtime_enabled = None;
        assert_eq!(realtime(&unknown), None);
    }

    #[test]
    fn active_threats_are_counted() {
        let normal = status("Normal", true, true, true);
        assert_eq!(active_threats(&normal, &[]), Some("0".to_owned()));
        assert_eq!(
            active_threats(&normal, &[Some(true), Some(false), Some(true)]),
            Some("2".to_owned())
        );
        assert_eq!(active_threats(&normal, &[Some(true), None]), None);
        assert_eq!(
            active_threats(&status("Passive", true, true, true), &[]),
            None
        );
        assert_eq!(
            active_threats(&status("Normal", true, true, false), &[]),
            None
        );
    }

    #[test]
    fn the_newest_detection_decides() {
        let times = [
            Some("20261201000000.000000+000".to_owned()),
            Some("20261205000000.000000+000".to_owned()),
            Some("20261203000000.000000+000".to_owned()),
        ];
        assert_eq!(detection_epoch(&times, NOW), Some("1796428800".to_owned()));
        assert_eq!(detection_epoch(&[], NOW), Some("none".to_owned()));
    }

    #[test]
    fn a_bad_detection_date_makes_the_epoch_unknown() {
        assert_eq!(detection_epoch(&[None], NOW), None);
        assert_eq!(detection_epoch(&[Some("garbage".to_owned())], NOW), None);
        assert_eq!(
            detection_epoch(&[Some("19991231000000.000000+000".to_owned())], NOW),
            None
        );
        assert_eq!(
            detection_epoch(&[Some("20261210063023.000000+000".to_owned())], NOW),
            None
        );
    }
}
