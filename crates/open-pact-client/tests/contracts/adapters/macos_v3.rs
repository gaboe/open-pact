use super::*;
use crate::checks::contracts::Case;
use open_pact_core::ControlValue;

pub(crate) fn run(id: &str, case: &Case) -> ControlValue {
    let text = case.text(0);
    match id {
        "os_auto_updates" => parse_update_flags(
            case.optional(2)
                .map_or(UpdateSetting::On, parse_update_value),
            case.optional(0)
                .map_or(UpdateSetting::Unknown, parse_update_value),
            case.optional(1)
                .map_or(UpdateSetting::Unknown, parse_update_value),
        ),
        "antimalware_realtime" => parse_realtime(text),
        "work_account" => parse_groups(text, &[80]),
        "password_min_length" => parse_pwpolicy_min_length(text),
        "uptime_days" => parse_boot_time(text, case.now().unix_timestamp()),
        "preboot_auth" => parse_preboot(text).into(),
        "antimalware_active" => parse_xprotect(text, case.optional(1)).into(),
        "antimalware_signature_age_days" => parse_signature_age(text, case.text(1), case.now()),
        "remote_wipe" => {
            if case.code == Some(0) {
                parse_activation_lock(text)
            } else {
                "unknown".into()
            }
        }
        // Version 2 only. The inputs are the stdout of the first and the second `log show` read, and
        // flags in the third: "first-complete" gives the first read as a complete one, and
        // "second-cut" gives the second read as one that was stopped after the limit. A null input
        // is a read that fails.
        "log_oldest_record_days" => {
            let flags = case.text(2);
            let read = |text: Option<&str>, cut: bool| {
                text.map(|text| LogRead {
                    text: text.to_owned(),
                    cut,
                })
            };
            let first = read(case.optional(0), !flags.contains("first-complete"));
            let second = read(case.optional(1), flags.contains("second-cut"));
            let mut reads = [first, second].into_iter();
            oldest_record_age(|_| reads.next().flatten(), case.now())
        }
        // Version 2 only. XProtect keeps no inventory of current threats.
        "antimalware_active_threats" => crate::checks::common::unknown(),
        _ => panic!("unsupported macOS V3 contract {id}"),
    }
}
