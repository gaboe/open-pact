//! The event log reads of windows.ps1: the time of an event, the log that an event 104 cleared, the
//! install time of Windows and the text of the values that come from them.

use super::cim;

/// Seconds from 1601-01-01, where a FILETIME starts, to 1970-01-01.
const FILETIME_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
/// The last FILETIME that `DateTime.FromFileTimeUtc` takes: 9999-12-31 23:59:59.9999999.
const FILETIME_MAX: u64 = 2_650_467_743_999_999_999;
/// 2000-01-01T00:00:00Z: an earlier time is no event time and no install time.
const YEAR_2000: i64 = 946_684_800;

/// The Unix seconds of a FILETIME (100 ns steps since 1601), the fraction cut off. `None` for a time
/// that .NET refuses or that lies before 1970.
pub(crate) fn filetime_to_unix(filetime: u64) -> Option<i64> {
    if filetime > FILETIME_MAX {
        return None;
    }
    let seconds = filetime / 10_000_000;
    i64::try_from(seconds.checked_sub(FILETIME_UNIX_EPOCH_SECONDS)?).ok()
}

/// `Age $date 'days'` of an event time.
pub(crate) fn age_days(unix: Option<i64>, now: i64) -> String {
    match unix {
        Some(unix) if unix >= YEAR_2000 && unix <= now => ((now - unix) / 86_400).to_string(),
        _ => "unknown".to_owned(),
    }
}

/// `log_retention` and `log_oldest_epochs`, from the oldest record of the Security log and of the
/// System log. `None` when they could not be read.
pub(crate) fn retention(oldest: Option<(Option<i64>, Option<i64>)>, now: i64) -> (String, String) {
    match oldest {
        None => ("unknown".to_owned(), "unknown".to_owned()),
        Some((security, system)) => (
            format!("{}|{}", age_days(security, now), age_days(system, now)),
            format!("{}|{}", cim::epoch_text(security), cim::epoch_text(system)),
        ),
    }
}

/// What the check read of the file of one log: the size of the file, the maximum size in force, the
/// maximum that a policy sets (it is in force only after the Event Log service has started), and
/// whether the log keeps its old events when it is full (the retention flag). The sizes are in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LogFileFacts {
    pub(crate) used: u64,
    pub(crate) max: u64,
    pub(crate) policy: Option<u64>,
    pub(crate) retain: bool,
}

/// The maximum size that the machine policy `MaxSize` of a log sets, in bytes. `text` is what the
/// registry read gave: an empty text for no policy, `!` for a key that cannot be read, else a number
/// in kilobytes (measured: the policy is in KB, the local setting is in bytes). A text that is no
/// number is an error, so the card does not offer a command on a guess.
pub(crate) fn policy_max_bytes(text: &str) -> Result<Option<u64>, &'static str> {
    if text.is_empty() {
        return Ok(None);
    }
    text.parse::<u64>()
        .ok()
        .and_then(|kilobytes| kilobytes.checked_mul(1024))
        .map(Some)
        .ok_or("log size policy")
}

/// `log_files`: `<span>,<used>,<max>,<policy>,<retain>` of the Security log, then of the System log,
/// joined by `|`. `span` is the seconds from the oldest record to the newest record of the log (0
/// when the newest is not newer than the oldest: the clock went back), `max` is the maximum in
/// force, `policy` is the maximum that a policy sets (0 for no policy), `retain` is 1 or 0.
/// `unknown` when a log was not read, or when a record time is no time that a record can have. A
/// newest record in the future counts as `now`.
pub(crate) fn log_files(
    oldest: Option<(Option<i64>, Option<i64>)>,
    newest: Option<(Option<i64>, Option<i64>)>,
    files: Option<[LogFileFacts; 2]>,
    now: i64,
) -> String {
    let (
        Some((Some(security), Some(system))),
        Some((Some(security_new), Some(system_new))),
        Some(files),
    ) = (oldest, newest, files)
    else {
        return "unknown".to_owned();
    };
    let span = |oldest: i64, newest: i64| {
        ((YEAR_2000..=now).contains(&oldest) && newest >= YEAR_2000)
            .then(|| (newest.min(now) - oldest).max(0))
    };
    let (Some(security), Some(system)) = (span(security, security_new), span(system, system_new))
    else {
        return "unknown".to_owned();
    };
    let [security_file, system_file] = files;
    let one = |age: i64, file: LogFileFacts| {
        format!(
            "{age},{},{},{},{}",
            file.used,
            file.max,
            file.policy.unwrap_or(0),
            u8::from(file.retain)
        )
    };
    format!(
        "{}|{}",
        one(security, security_file),
        one(system, system_file)
    )
}

/// `os_install_epoch`: `InstallTime` (a FILETIME) when it is a time since 2000, else `InstallDate`
/// (Unix seconds) when that is since 2000, else `unknown`. The texts are the registry values.
pub(crate) fn install_epoch(install_time: &str, install_date: &str) -> String {
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    if digits(install_time) {
        let unix = install_time
            .parse::<u64>()
            .ok()
            .filter(|filetime| *filetime > 0)
            .and_then(filetime_to_unix)
            .filter(|unix| *unix >= YEAR_2000);
        if let Some(unix) = unix {
            return unix.to_string();
        }
    }
    if digits(install_date)
        && install_date
            .parse::<i64>()
            .is_ok_and(|date| date >= YEAR_2000)
    {
        return install_date.to_owned();
    }
    "unknown".to_owned()
}

/// `log_cleared`: the newest of the Security clear event and the System clear event as
/// `yyyy-MM-ddTHH:mm:ssZ`, or `null` without one.
pub(crate) fn log_cleared(security: Option<i64>, system: Option<i64>) -> String {
    let Some(newest) = security.max(system) else {
        return "null".to_owned();
    };
    let Ok(time) = time::OffsetDateTime::from_unix_timestamp(newest) else {
        return "unknown".to_owned();
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

/// `log_clear_events`: `1102:<epoch>` for the newest Security clear event, and `104:<epoch>:<log>`
/// for every clear event of the System log, joined by `;`; `none` without an entry.
pub(crate) fn clear_events(security: Option<i64>, system: &[(i64, String)]) -> String {
    let mut entries: Vec<String> = security
        .map(|epoch| format!("1102:{epoch}"))
        .into_iter()
        .collect();
    entries.extend(
        system
            .iter()
            .map(|(epoch, log)| format!("104:{epoch}:{log}")),
    );
    if entries.is_empty() {
        "none".to_owned()
    } else {
        entries.join(";")
    }
}

/// `ClearedLogName` of windows.ps1 for the XML of an event. `None` when the event is not from
/// `Microsoft-Windows-Eventlog`: it is no clear event. Otherwise the name of the cleared log from
/// `UserData/LogFileCleared/Channel`, with every character cut that is not a letter, a digit, a
/// space, `_` or `-`. A missing name, and XML that does not parse, give `""`.
pub(crate) fn cleared_log_name(xml: &str) -> Option<String> {
    let Some(found) = scan(xml) else {
        return Some(String::new());
    };
    let provider = found.provider?;
    if !provider.eq_ignore_ascii_case("Microsoft-Windows-Eventlog") {
        return None;
    }
    let channel = found.channel.unwrap_or_default();
    Some(
        channel
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-'))
            .collect(),
    )
}

#[derive(Default)]
struct Found {
    /// The `Name` of `Event/System/Provider`.
    provider: Option<String>,
    /// The text of `Event/UserData/LogFileCleared/Channel`.
    channel: Option<String>,
}

/// Reads the two values out of an event XML. `None` for XML that is not well formed. Names are
/// compared by their local part, as the XPath of the script did.
fn scan(xml: &str) -> Option<Found> {
    let mut found = Found::default();
    let mut path: Vec<String> = Vec::new();
    let mut capturing = false;
    let mut saw_root = false;
    let mut rest = xml;
    while !rest.is_empty() {
        let Some(open) = rest.find('<') else {
            // Text after the last tag.
            if capturing {
                return None;
            }
            break;
        };
        let (text, tag_start) = rest.split_at(open);
        if capturing {
            found
                .channel
                .get_or_insert_with(String::new)
                .push_str(&unescape(text)?);
        }
        if let Some(body) = tag_start.strip_prefix("<!--") {
            rest = &body[body.find("-->")? + 3..];
        } else if let Some(body) = tag_start.strip_prefix("<![CDATA[") {
            let end = body.find("]]>")?;
            if capturing {
                found
                    .channel
                    .get_or_insert_with(String::new)
                    .push_str(&body[..end]);
            }
            rest = &body[end + 3..];
        } else if let Some(body) = tag_start.strip_prefix("<?") {
            rest = &body[body.find("?>")? + 2..];
        } else if let Some(body) = tag_start.strip_prefix("<!") {
            rest = &body[body.find('>')? + 1..];
        } else if let Some(body) = tag_start.strip_prefix("</") {
            let end = body.find('>')?;
            let name = local_name(body[..end].trim());
            if path.pop()? != name {
                return None;
            }
            if capturing && path.len() == 3 {
                capturing = false;
            }
            rest = &body[end + 1..];
        } else {
            let body = &tag_start[1..];
            let end = tag_end(body)?;
            let inner = &body[..end];
            let (inner, self_closing) = match inner.strip_suffix('/') {
                Some(inner) => (inner, true),
                None => (inner, false),
            };
            let (name, attributes) = split_name(inner);
            path.push(local_name(name).to_owned());
            saw_root = true;
            let is =
                |expected: &[&str]| path.iter().map(String::as_str).eq(expected.iter().copied());
            if is(&["Event", "System", "Provider"]) && found.provider.is_none() {
                found.provider = attribute(attributes, "Name")?;
            }
            if is(&["Event", "UserData", "LogFileCleared", "Channel"]) && found.channel.is_none() {
                found.channel = Some(String::new());
                capturing = !self_closing;
            }
            if self_closing {
                path.pop();
            }
            rest = &body[end + 1..];
        }
    }
    (saw_root && path.is_empty()).then_some(found)
}

/// The position of the `>` that ends a tag, which a quoted attribute value may contain.
fn tag_end(tag: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (index, c) in tag.char_indices() {
        match (quote, c) {
            (None, '>') => return Some(index),
            (None, '"' | '\'') => quote = Some(c),
            (Some(open), _) if open == c => quote = None,
            _ => {}
        }
    }
    None
}

fn split_name(tag: &str) -> (&str, &str) {
    let tag = tag.trim_start();
    match tag.find(char::is_whitespace) {
        Some(end) => (&tag[..end], &tag[end..]),
        None => (tag, ""),
    }
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// The value of attribute `wanted`. The outer `None` is a malformed attribute list.
fn attribute(mut attributes: &str, wanted: &str) -> Option<Option<String>> {
    let mut found = None;
    loop {
        attributes = attributes.trim_start();
        if attributes.is_empty() {
            return Some(found);
        }
        let (name, after) = attributes.split_once('=')?;
        let after = after.trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let value_and_rest = &after[1..];
        let end = value_and_rest.find(quote)?;
        if local_name(name.trim()) == wanted && found.is_none() {
            found = Some(unescape(&value_and_rest[..end])?);
        }
        attributes = &value_and_rest[end + 1..];
    }
}

/// Replaces the XML entities. `None` for one that XML does not define.
fn unescape(text: &str) -> Option<String> {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        result.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let end = after.find(';')?;
        let entity = &after[..end];
        match entity {
            "lt" => result.push('<'),
            "gt" => result.push('>'),
            "amp" => result.push('&'),
            "quot" => result.push('"'),
            "apos" => result.push('\''),
            _ => {
                let number = entity.strip_prefix('#')?;
                let code = match number.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => number.parse().ok()?,
                };
                result.push(char::from_u32(code)?);
            }
        }
        rest = &after[end + 1..];
    }
    result.push_str(rest);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(header: &str, cleared: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
             <System><Provider Name='Microsoft-Windows-Eventlog' Guid='{{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}}'/>\
             <EventID>104</EventID><Channel>{header}</Channel></System>\
             <UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>\
             <SubjectUserName>user</SubjectUserName><Channel>{cleared}</Channel></LogFileCleared></UserData></Event>"
        )
    }

    #[test]
    fn the_cleared_log_name_comes_from_the_event_data() {
        // The cases of cleared_log_name_comes_from_the_event_data, which ran PowerShell.
        // The System header holds the event; the user data names the cleared log.
        assert_eq!(
            cleared_log_name(&event("System", "Application")).as_deref(),
            Some("Application")
        );
        assert_eq!(
            cleared_log_name(&event("System", "System")).as_deref(),
            Some("System")
        );
        // Another provider is not a clear event at all.
        let other = event("System", "System").replace("Microsoft-Windows-Eventlog", "Other");
        assert_eq!(cleared_log_name(&other), None);
        // No user data, an empty name, or unreadable XML names no log: the client counts a clear.
        assert_eq!(cleared_log_name(&event("System", "")).as_deref(), Some(""));
        assert_eq!(cleared_log_name("<Event").as_deref(), Some(""));
        let bare = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog'/><Channel>System</Channel></System></Event>";
        assert_eq!(cleared_log_name(bare).as_deref(), Some(""));
    }

    #[test]
    fn the_name_is_cut_to_safe_characters_and_entities_are_read() {
        assert_eq!(
            cleared_log_name(&event("System", "Microsoft-Windows-PowerShell/Operational"))
                .as_deref(),
            Some("Microsoft-Windows-PowerShellOperational")
        );
        assert_eq!(
            cleared_log_name(&event("System", "My_Log &amp; &lt;x&gt; 1")).as_deref(),
            Some("My_Log  x 1")
        );
        assert_eq!(
            cleared_log_name(&event("System", "A&#66;&#x43;")).as_deref(),
            Some("ABC")
        );
        // Another case of the provider name is the same provider.
        let upper = event("System", "System")
            .replace("Microsoft-Windows-Eventlog", "MICROSOFT-WINDOWS-EVENTLOG");
        assert_eq!(cleared_log_name(&upper).as_deref(), Some("System"));
    }

    #[test]
    fn xml_that_is_not_well_formed_names_no_log() {
        for xml in [
            "",
            "<Event><System></Event>",
            "<Event><System><Provider Name='x/></System></Event>",
            "<Event><UserData><LogFileCleared><Channel>a&bogus;</Channel></LogFileCleared></UserData></Event>",
            "<Event>",
        ] {
            assert_eq!(cleared_log_name(xml).as_deref(), Some(""), "{xml}");
        }
    }

    #[test]
    fn a_filetime_becomes_unix_seconds() {
        // 2026-10-20T12:40:00Z.
        assert_eq!(
            filetime_to_unix(134_369_736_000_000_000),
            Some(1_792_500_000)
        );
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), Some(0));
        assert_eq!(filetime_to_unix(116_444_736_009_999_999), Some(0));
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(FILETIME_MAX + 1), None);
    }

    #[test]
    fn the_install_time_is_a_filetime_since_2000() {
        assert_eq!(install_epoch("134369736000000000", ""), "1792500000");
        // A time before 2000 is no install time; InstallDate decides.
        assert_eq!(
            install_epoch("100000000000000000", "1700000000"),
            "1700000000"
        );
        assert_eq!(install_epoch("0", "1700000000"), "1700000000");
        assert_eq!(install_epoch("!", "1700000000"), "1700000000");
        assert_eq!(install_epoch("", ""), "unknown");
        assert_eq!(install_epoch("x", "!"), "unknown");
        assert_eq!(install_epoch("", "946684799"), "unknown");
        assert_eq!(install_epoch("", "946684800"), "946684800");
        assert_eq!(
            install_epoch("99999999999999999999", "1700000000"),
            "1700000000"
        );
        assert_eq!(install_epoch("3000000000000000000", ""), "unknown");
    }

    #[test]
    fn ages_follow_the_script() {
        let now = 1_792_500_000 + 3 * 86_400 + 7;
        assert_eq!(age_days(Some(1_792_500_000), now), "3");
        assert_eq!(age_days(None, now), "unknown");
        assert_eq!(age_days(Some(946_684_799), now), "unknown");
        assert_eq!(age_days(Some(now + 1), now), "unknown");
    }

    #[test]
    fn the_oldest_records_give_two_values() {
        let now = 1_792_500_000 + 86_400;
        assert_eq!(
            retention(Some((Some(1_792_500_000), None)), now),
            ("1|unknown".to_owned(), "1792500000|none".to_owned())
        );
        assert_eq!(
            retention(None, now),
            ("unknown".to_owned(), "unknown".to_owned())
        );
    }

    fn facts(used: u64, max: u64, policy: Option<u64>, retain: bool) -> LogFileFacts {
        LogFileFacts {
            used,
            max,
            policy,
            retain,
        }
    }

    #[test]
    fn the_files_of_both_logs_give_one_line_with_the_span_of_the_records_in_seconds() {
        let now = 1_792_500_000 + 3 * 86_400 + 7;
        let files = [
            facts(20_971_520, 20_971_520, None, false),
            // A policy of 3 GB that Windows has not read yet: the maximum in force is still 25 MB.
            facts(1_118_208, 26_214_400, Some(3_221_225_472), true),
        ];
        assert_eq!(
            log_files(
                Some((Some(1_792_500_000), Some(1_792_500_000 + 86_400))),
                Some((Some(1_792_500_000 + 7_200), Some(now - 3_600))),
                Some(files),
                now
            ),
            "7200,20971520,20971520,0,0|169207,1118208,26214400,3221225472,1"
        );
    }

    #[test]
    fn a_log_whose_newest_record_is_not_newer_than_its_oldest_has_a_span_of_zero() {
        let now = 1_792_500_000 + 3 * 86_400;
        let files = Some([facts(1, 2, None, false), facts(1, 2, None, false)]);
        let oldest = Some((Some(1_792_500_000), Some(1_792_500_000)));
        // The clock went back: the newest record is older than the oldest one. The span is 0, so the
        // card has no rate, and the line is still known.
        let back = Some((Some(1_792_500_000 - 600), Some(1_792_500_000)));
        assert_eq!(log_files(oldest, back, files, now), "0,1,2,0,0|0,1,2,0,0");
        // A newest record in the future ends at now.
        let future = Some((Some(now + 99), Some(now + 99)));
        assert_eq!(
            log_files(oldest, future, files, now),
            "259200,1,2,0,0|259200,1,2,0,0"
        );
    }

    #[test]
    fn a_log_that_was_not_read_or_has_no_time_makes_the_whole_line_unknown() {
        let now = 1_792_500_000;
        let files = Some([facts(1, 2, None, false), facts(1, 2, None, false)]);
        let newest = Some((Some(1_792_400_000), Some(1_792_400_000)));
        for (oldest, newest, files) in [
            (None, newest, files),
            (Some((None, Some(1_792_400_000))), newest, files),
            (Some((Some(1_792_400_000), None)), newest, files),
            (
                Some((Some(1_792_400_000), Some(1_792_400_000))),
                None,
                files,
            ),
            (
                Some((Some(1_792_400_000), Some(1_792_400_000))),
                Some((None, Some(1_792_400_000))),
                files,
            ),
            (
                Some((Some(1_792_400_000), Some(1_792_400_000))),
                newest,
                None,
            ),
            // A time before 2000 and a time in the future are no oldest record.
            (
                Some((Some(946_684_799), Some(1_792_400_000))),
                newest,
                files,
            ),
            (Some((Some(1_792_400_000), Some(now + 1))), newest, files),
        ] {
            assert_eq!(log_files(oldest, newest, files, now), "unknown");
        }
    }

    #[test]
    fn the_policy_is_kilobytes_and_a_text_that_is_no_number_is_an_error() {
        assert_eq!(policy_max_bytes(""), Ok(None));
        assert_eq!(policy_max_bytes("20480"), Ok(Some(20_971_520)));
        assert!(policy_max_bytes("!").is_err());
        assert!(policy_max_bytes("lots").is_err());
        assert!(policy_max_bytes("-1").is_err());
        assert!(policy_max_bytes("18446744073709551615").is_err());
    }

    #[test]
    fn clear_events_are_written_as_the_script_wrote_them() {
        assert_eq!(log_cleared(None, None), "null");
        assert_eq!(
            log_cleared(Some(1_792_500_000), None),
            "2026-10-20T12:40:00Z"
        );
        assert_eq!(
            log_cleared(Some(1_792_400_000), Some(1_792_500_000)),
            "2026-10-20T12:40:00Z"
        );
        assert_eq!(clear_events(None, &[]), "none");
        assert_eq!(
            clear_events(
                Some(1_792_500_000),
                &[
                    (1_792_400_000, "Application".to_owned()),
                    (1_792_300_000, String::new())
                ]
            ),
            "1102:1792500000;104:1792400000:Application;104:1792300000:"
        );
    }
}
