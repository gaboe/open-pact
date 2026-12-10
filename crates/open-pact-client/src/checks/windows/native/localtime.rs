//! Local time to UTC, for the time texts that carry no offset.

use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::Time::TzSpecificLocalTimeToSystemTime;

use time::{Date, Month, OffsetDateTime};

/// `local`, a local time written as Unix seconds as if it were UTC, as Unix seconds in UTC. The
/// time zone of this computer and its rules for `local` decide. `None` when the call refuses.
pub(super) fn local_to_utc(local: i64) -> Option<i64> {
    let time = OffsetDateTime::from_unix_timestamp(local).ok()?;
    let from = SYSTEMTIME {
        wYear: u16::try_from(time.year()).ok()?,
        wMonth: u16::from(u8::from(time.month())),
        wDayOfWeek: 0,
        wDay: u16::from(time.day()),
        wHour: u16::from(time.hour()),
        wMinute: u16::from(time.minute()),
        wSecond: u16::from(time.second()),
        wMilliseconds: 0,
    };
    let mut to = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    // SAFETY: both pointers refer to live SYSTEMTIME values; a null zone is the current time zone.
    if unsafe { TzSpecificLocalTimeToSystemTime(std::ptr::null(), &from, &mut to) } == 0 {
        return None;
    }
    system_time_to_unix(&to)
}

/// A SYSTEMTIME as Unix seconds, the zone not looked at.
pub(super) fn system_time_to_unix(time: &SYSTEMTIME) -> Option<i64> {
    let month = Month::try_from(u8::try_from(time.wMonth).ok()?).ok()?;
    let date =
        Date::from_calendar_date(i32::from(time.wYear), month, u8::try_from(time.wDay).ok()?)
            .ok()?;
    let moment = date
        .with_hms(
            u8::try_from(time.wHour).ok()?,
            u8::try_from(time.wMinute).ok()?,
            u8::try_from(time.wSecond).ok()?,
        )
        .ok()?;
    Some(moment.assume_utc().unix_timestamp())
}
