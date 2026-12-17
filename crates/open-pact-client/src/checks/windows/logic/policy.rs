//! Machine policy reads that need only a number or two to map.

/// `password_min_length`: the minimum password length that `NetUserModalsGet` reports. The
/// script read it as a signed 32-bit number and refused a negative one.
pub(crate) fn min_password_length(raw: u32) -> Option<String> {
    i32::try_from(raw).ok().map(|length| length.to_string())
}

use super::eventlog::filetime_to_unix;

/// `lock_policy_new`: `0` when Windows started after the key of the inactivity limit was written,
/// so that Windows has read the value and it counts; `1` when it does not count yet, because the
/// key was written after a start (Windows reads the limit at its start); `!` when a time cannot be
/// told. `written` is the last write time of the key in 100 ns steps since 1601 (a FILETIME).
/// `started_event` is the Unix time of the newest System event 12 of Microsoft-Windows-Kernel-General,
/// which Windows wrote at that start. `started_kernel` is the Unix time of the boot that the uptime
/// gives. The limit counts only when both start times are after the write, so a clock that moved
/// during the boot cannot make it count alone. Any other value of the same key moves the write time
/// too, so it also counts as new: that errs on the strict side.
pub(crate) fn lock_policy_new(
    written: Option<u64>,
    started_event: Option<i64>,
    started_kernel: Option<i64>,
) -> &'static str {
    let (Some(written), Some(event), Some(kernel)) = (
        written.and_then(filetime_to_unix),
        started_event,
        started_kernel,
    ) else {
        return "!";
    };
    if event > written && kernel > written {
        "0"
    } else {
        "1"
    }
}

#[cfg(test)]
mod tests {
    use super::{lock_policy_new, min_password_length};

    /// A FILETIME for a Unix time.
    fn filetime(unix: u64) -> Option<u64> {
        Some((unix + 11_644_473_600) * 10_000_000)
    }

    #[test]
    fn a_limit_written_before_both_starts_counts() {
        assert_eq!(
            lock_policy_new(filetime(900_000), Some(1_000_000), Some(1_000_000)),
            "0"
        );
        // Written at 999_990, one second before a start at 1_000_000: the write is before it.
        assert_eq!(
            lock_policy_new(filetime(999_990), Some(1_000_000), Some(1_000_000)),
            "0"
        );
    }

    #[test]
    fn a_limit_written_after_only_the_event_start_does_not_count_yet() {
        assert_eq!(
            lock_policy_new(filetime(1_050_000), Some(1_000_000), Some(1_000_000)),
            "1"
        );
        // Equal times are not after the write, so they keep the limit pending.
        assert_eq!(
            lock_policy_new(filetime(1_000_000), Some(1_000_000), Some(1_100_000)),
            "1"
        );
    }

    #[test]
    fn a_limit_written_after_only_the_kernel_boot_does_not_count_yet() {
        assert_eq!(
            lock_policy_new(filetime(1_050_000), Some(1_100_000), Some(1_000_000)),
            "1"
        );
    }

    #[test]
    fn a_limit_written_after_both_starts_does_not_count_yet() {
        assert_eq!(
            lock_policy_new(filetime(1_050_000), Some(1_000_000), Some(1_000_000)),
            "1"
        );
    }

    #[test]
    fn a_limit_written_after_the_start_of_a_vm_with_a_wrong_early_clock_is_pending() {
        // The event says the start was 18:06:51Z; the uptime gives 19:06:51Z because the clock was
        // an hour ahead at the start and was set back. The key was written at 19:03:54Z, after the
        // real start, so it is pending. The kernel time alone would call it counted.
        let event: i64 = 1_800_000_000;
        let kernel = event + 3_600;
        let written = event as u64 + 3_363;
        assert_eq!(
            lock_policy_new(filetime(written), Some(event), Some(kernel)),
            "1"
        );
    }

    #[test]
    fn a_kernel_boot_time_moved_forward_by_a_clock_jump_does_not_count_alone() {
        // The write comes 10 s after the real start. A clock that moved forward at the boot puts the
        // kernel start after the write, but the event says the write came after the start.
        assert_eq!(
            lock_policy_new(filetime(1_000_010), Some(1_000_000), Some(1_000_020)),
            "1"
        );
    }

    #[test]
    fn a_time_that_cannot_be_read_or_makes_no_sense_is_unreadable() {
        // A missing start, from the event or from the uptime: the limit is neither pending nor active.
        assert_eq!(
            lock_policy_new(filetime(900_000), None, Some(1_000_000)),
            "!"
        );
        assert_eq!(
            lock_policy_new(filetime(900_000), Some(1_000_000), None),
            "!"
        );
        assert_eq!(lock_policy_new(None, Some(1_000_000), Some(1_000_000)), "!");
        // A FILETIME before 1970 is no write time of this key.
        assert_eq!(
            lock_policy_new(Some(0), Some(1_000_000), Some(1_000_000)),
            "!"
        );
    }

    #[test]
    fn the_length_is_a_decimal_number() {
        assert_eq!(min_password_length(0).as_deref(), Some("0"));
        assert_eq!(min_password_length(14).as_deref(), Some("14"));
    }

    #[test]
    fn a_length_that_reads_negative_is_refused() {
        assert_eq!(min_password_length(u32::MAX), None);
    }
}
