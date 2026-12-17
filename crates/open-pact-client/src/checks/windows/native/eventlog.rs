//! The event log reads: the newest clear events and the oldest records of the Security and System
//! logs, and the install time of Windows. Each section gives the same text as windows.ps1, which
//! used `EventLogReader`.

use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError,
};
use windows_sys::Win32::System::EventLog::{
    EVT_CHANNEL_CONFIG_PROPERTY_ID, EVT_HANDLE, EVT_VARIANT, EvtChannelLoggingConfigMaxSize,
    EvtChannelLoggingConfigRetention, EvtClose, EvtCreateRenderContext,
    EvtGetChannelConfigProperty, EvtGetLogInfo, EvtLogFileSize, EvtNext, EvtOpenChannelConfig,
    EvtOpenChannelPath, EvtOpenLog, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
    EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem, EvtRenderEventValues,
    EvtRenderEventXml, EvtSystemTimeCreated, EvtVarTypeBoolean, EvtVarTypeFileTime,
    EvtVarTypeUInt64,
};
use windows_sys::Win32::System::Threading::INFINITE;

use super::super::logic::eventlog::LogFileFacts;
use super::super::logic::{cim, eventlog};
use super::error::ReadError;
use super::registry::{self, Root};
use super::registry_sections::CURRENT_VERSION;
use super::{Ctx, Output, wide};

const SECURITY_CLEARED: &str = "*[System[EventID=1102]]";
const SYSTEM_CLEARED: &str = "*[System[EventID=104]]";
/// The full starts of Windows: its own record at each start, written in the clock of that moment.
const WINDOWS_STARTED: &str =
    "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]";

/// The end of the log that a read starts at.
#[derive(Clone, Copy)]
enum Start {
    Oldest,
    Newest,
}

/// An event log handle, closed on drop.
struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed once, here.
        unsafe { EvtClose(self.0) };
    }
}

/// A query on `log` for the events that `xpath` selects.
fn query(log: &str, xpath: &str, start: Start) -> Result<Handle, ReadError> {
    let direction = match start {
        Start::Oldest => EvtQueryForwardDirection,
        Start::Newest => EvtQueryReverseDirection,
    };
    let (log, xpath) = (wide(log), wide(xpath));
    // SAFETY: both strings are NUL-terminated and live through the call; a zero session is this machine.
    let handle = unsafe {
        EvtQuery(
            0,
            log.as_ptr(),
            xpath.as_ptr(),
            EvtQueryChannelPath | direction,
        )
    };
    if handle == 0 {
        return Err(ReadError::last_os("EvtQuery"));
    }
    Ok(Handle(handle))
}

/// The next event of a query, or `None` at its end.
fn next(results: &Handle) -> Result<Option<Handle>, ReadError> {
    let mut event: EVT_HANDLE = 0;
    let mut returned = 0u32;
    // SAFETY: one handle is asked for, and `event` and `returned` outlive the call.
    let read = unsafe { EvtNext(results.0, 1, &mut event, INFINITE, 0, &mut returned) };
    if read == 0 {
        // SAFETY: GetLastError only reads the error code of this thread.
        return match unsafe { GetLastError() } {
            ERROR_NO_MORE_ITEMS => Ok(None),
            code => Err(ReadError::Os {
                call: "EvtNext",
                code,
            }),
        };
    }
    Ok((returned == 1).then_some(Handle(event)))
}

/// Renders the `System` properties of events, which hold the time.
struct SystemRenderer(Handle);

impl SystemRenderer {
    fn new() -> Result<Self, ReadError> {
        // SAFETY: no value paths are given, and the flag asks for the system properties.
        let context = unsafe { EvtCreateRenderContext(0, ptr::null(), EvtRenderContextSystem) };
        if context == 0 {
            return Err(ReadError::last_os("EvtCreateRenderContext"));
        }
        Ok(Self(Handle(context)))
    }

    /// `TimeCreated` of the event as Unix seconds.
    fn time(&self, event: &Handle) -> Result<i64, ReadError> {
        let mut used = 0u32;
        let mut count = 0u32;
        // SAFETY: a null buffer of size 0 asks for the size.
        let sized = unsafe {
            EvtRender(
                (self.0).0,
                event.0,
                EvtRenderEventValues,
                0,
                ptr::null_mut(),
                &mut used,
                &mut count,
            )
        };
        // SAFETY: GetLastError only reads the error code of this thread.
        if sized != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            return Err(ReadError::last_os("EvtRender"));
        }
        let words = usize::try_from(used.div_ceil(8))
            .map_err(|_| ReadError::Invalid("event buffer size"))?;
        let mut buffer = vec![0u64; words.max(1)];
        let size = used;
        // SAFETY: `buffer` holds at least `size` bytes and is aligned for EVT_VARIANT.
        let rendered = unsafe {
            EvtRender(
                (self.0).0,
                event.0,
                EvtRenderEventValues,
                size,
                buffer.as_mut_ptr().cast(),
                &mut used,
                &mut count,
            )
        };
        if rendered == 0 {
            return Err(ReadError::last_os("EvtRender"));
        }
        let index = usize::try_from(EvtSystemTimeCreated)
            .map_err(|_| ReadError::Invalid("system property index"))?;
        let count = usize::try_from(count).map_err(|_| ReadError::Invalid("property count"))?;
        if index >= count {
            return Err(ReadError::Missing("event time"));
        }
        // SAFETY: the call wrote `count` EVT_VARIANT values at the start of the buffer, and
        // `index` is below it. The field that is read is the one that `Type` names.
        let filetime = unsafe {
            let value = &*buffer.as_ptr().cast::<EVT_VARIANT>().add(index);
            if i64::from(value.Type) != i64::from(EvtVarTypeFileTime) {
                return Err(ReadError::Invalid("event time type"));
            }
            value.Anonymous.FileTimeVal
        };
        eventlog::filetime_to_unix(filetime).ok_or(ReadError::Invalid("event time"))
    }
}

/// The XML of an event.
fn event_xml(event: &Handle) -> Result<String, ReadError> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: a null buffer of size 0 asks for the size.
    let sized = unsafe {
        EvtRender(
            0,
            event.0,
            EvtRenderEventXml,
            0,
            ptr::null_mut(),
            &mut used,
            &mut count,
        )
    };
    // SAFETY: GetLastError only reads the error code of this thread.
    if sized != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return Err(ReadError::last_os("EvtRender"));
    }
    let units =
        usize::try_from(used.div_ceil(2)).map_err(|_| ReadError::Invalid("event buffer size"))?;
    let mut buffer = vec![0u16; units.max(1)];
    let size = used;
    // SAFETY: `buffer` holds at least `size` bytes.
    let rendered = unsafe {
        EvtRender(
            0,
            event.0,
            EvtRenderEventXml,
            size,
            buffer.as_mut_ptr().cast(),
            &mut used,
            &mut count,
        )
    };
    if rendered == 0 {
        return Err(ReadError::last_os("EvtRender"));
    }
    let end = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..end]))
}

/// `EventDate` of windows.ps1: the time of the first event of the query, or `None` for an empty one.
fn first_time(log: &str, xpath: &str, start: Start) -> Result<Option<i64>, ReadError> {
    let results = query(log, xpath, start)?;
    match next(&results)? {
        Some(event) => Ok(Some(SystemRenderer::new()?.time(&event)?)),
        None => Ok(None),
    }
}

/// The Unix time of the newest full start of Windows, or `None` when the System log holds no record
/// of one. An error is a log that cannot be read.
pub(super) fn windows_started() -> Result<Option<i64>, ReadError> {
    first_time("System", WINDOWS_STARTED, Start::Newest)
}

/// Every System event 104 that `ClearedLogName` takes: its time and the name of the cleared log.
fn system_clear_events() -> Result<Vec<(i64, String)>, ReadError> {
    let results = query("System", SYSTEM_CLEARED, Start::Oldest)?;
    let renderer = SystemRenderer::new()?;
    let mut found = Vec::new();
    while let Some(event) = next(&results)? {
        if let Some(log) = eventlog::cleared_log_name(&event_xml(&event)?) {
            found.push((renderer.time(&event)?, log));
        }
    }
    Ok(found)
}

/// `security_log_cleared_epoch`: the time of the newest clear of the Security log, `none` for no
/// clear. A standard user may not read the log.
pub(super) fn security_cleared(_ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match first_time("Security", SECURITY_CLEARED, Start::Newest) {
        Ok(time) => out.emit("security_log_cleared_epoch", cim::epoch_text(time)),
        Err(error) => {
            out.note("security clear event", &error);
            out.emit("security_log_cleared_epoch", "unknown");
        }
    }
    out
}

/// `log_retention`, `log_oldest_epochs`, `log_files`, `os_install_epoch`, `log_cleared` and
/// `log_clear_events`.
/// The logs may be read by an administrator only.
pub(super) fn logs(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let oldest = ctx
        .admin
        .then(oldest_records)
        .transpose()
        .unwrap_or_else(|error| {
            out.note("oldest records", &error);
            None
        });
    let (retention, epochs) = eventlog::retention(oldest, ctx.now);
    out.emit("log_retention", retention);
    out.emit("log_oldest_epochs", epochs);
    // The files are read only when the oldest records were: the card needs both.
    let files = oldest.and_then(|_| match log_file_facts() {
        Ok(files) => Some(files),
        Err(error) => {
            out.note("log files", &error);
            None
        }
    });
    // The newest records give the span of each log, so a pause in the writing is not counted.
    let newest = files.and_then(|_| match newest_records() {
        Ok(newest) => Some(newest),
        Err(error) => {
            out.note("newest records", &error);
            None
        }
    });
    out.emit(
        "log_files",
        eventlog::log_files(oldest, newest, files, ctx.now),
    );
    out.emit("os_install_epoch", install_epoch());
    let security_clear = ctx
        .admin
        .then(|| first_time("Security", SECURITY_CLEARED, Start::Newest))
        .transpose()
        .unwrap_or_else(|error| {
            out.note("security clear event", &error);
            None
        });
    // None: the Security log was not read, so both outputs are unknown.
    let Some(security_clear) = security_clear else {
        out.emit("log_cleared", "unknown");
        out.emit("log_clear_events", "unknown");
        return out;
    };
    match first_time("System", SYSTEM_CLEARED, Start::Newest) {
        Ok(system) => out.emit("log_cleared", eventlog::log_cleared(security_clear, system)),
        Err(error) => {
            out.note("system clear event", &error);
            out.emit("log_cleared", "unknown");
        }
    }
    match system_clear_events() {
        Ok(events) => out.emit(
            "log_clear_events",
            eventlog::clear_events(security_clear, &events),
        ),
        Err(error) => {
            out.note("system clear events", &error);
            out.emit("log_clear_events", "unknown");
        }
    }
    out
}

/// The variant of one property of an open log or channel configuration, with the type that the call
/// wrote. `get` fills the buffer that it gets, as `EvtGetLogInfo` and `EvtGetChannelConfigProperty` do.
fn variant(
    call: &'static str,
    get: impl FnOnce(*mut EVT_VARIANT, u32, *mut u32) -> i32,
) -> Result<EVT_VARIANT, ReadError> {
    // SAFETY: EVT_VARIANT is a plain struct of integers and a union of them, for which all zero
    // bytes are a valid value.
    let mut variant: EVT_VARIANT = unsafe { std::mem::zeroed() };
    let mut used = 0u32;
    let size =
        u32::try_from(size_of::<EVT_VARIANT>()).map_err(|_| ReadError::Invalid("variant size"))?;
    if get(&mut variant, size, &mut used) == 0 {
        return Err(ReadError::last_os(call));
    }
    Ok(variant)
}

/// The value of a variant that holds an unsigned 64-bit number.
fn as_u64(variant: EVT_VARIANT) -> Result<u64, ReadError> {
    if i64::from(variant.Type) != i64::from(EvtVarTypeUInt64) {
        return Err(ReadError::Invalid("event log property type"));
    }
    // SAFETY: `Type` says that the call wrote the 64-bit unsigned field.
    Ok(unsafe { variant.Anonymous.UInt64Val })
}

/// The value of a variant that holds a Boolean.
fn as_bool(variant: EVT_VARIANT) -> Result<bool, ReadError> {
    if i64::from(variant.Type) != i64::from(EvtVarTypeBoolean) {
        return Err(ReadError::Invalid("event log property type"));
    }
    // SAFETY: `Type` says that the call wrote the Boolean field.
    Ok(unsafe { variant.Anonymous.BooleanVal } != 0)
}

/// The size of the file of the log `name`, in bytes.
fn log_file_size(name: &str) -> Result<u64, ReadError> {
    let path = wide(name);
    // SAFETY: `path` is NUL-terminated and lives through the call; a zero session is this machine.
    let log = unsafe { EvtOpenLog(0, path.as_ptr(), EvtOpenChannelPath) };
    if log == 0 {
        return Err(ReadError::last_os("EvtOpenLog"));
    }
    let log = Handle(log);
    as_u64(variant("EvtGetLogInfo", |buffer, size, used| {
        // SAFETY: `log` is open, and `buffer` holds `size` bytes that outlive the call.
        unsafe { EvtGetLogInfo(log.0, EvtLogFileSize, size, buffer, used) }
    })?)
}

/// One property of the channel configuration of the log `name`.
fn channel_property(
    name: &str,
    property: EVT_CHANNEL_CONFIG_PROPERTY_ID,
) -> Result<EVT_VARIANT, ReadError> {
    let path = wide(name);
    // SAFETY: `path` is NUL-terminated and lives through the call; a zero session is this machine.
    let config = unsafe { EvtOpenChannelConfig(0, path.as_ptr(), 0) };
    if config == 0 {
        return Err(ReadError::last_os("EvtOpenChannelConfig"));
    }
    let config = Handle(config);
    variant("EvtGetChannelConfigProperty", |buffer, size, used| {
        // SAFETY: `config` is open, and `buffer` holds `size` bytes that outlive the call.
        unsafe { EvtGetChannelConfigProperty(config.0, property, 0, size, buffer, used) }
    })
}

/// The file facts of one log. The maximum in force is the one that the channel configuration holds,
/// and a machine policy that sets the maximum is read apart: Windows reads that policy only when the
/// Event Log service starts, so until then the two differ and the policy is not yet in force.
fn log_file(name: &str) -> Result<LogFileFacts, ReadError> {
    let policy = eventlog::policy_max_bytes(&registry::policy_value(
        &Root::Machine,
        &format!(r"SOFTWARE\Policies\Microsoft\Windows\EventLog\{name}"),
        "MaxSize",
    ))
    .map_err(ReadError::Invalid)?;
    Ok(LogFileFacts {
        used: log_file_size(name)?,
        max: as_u64(channel_property(name, EvtChannelLoggingConfigMaxSize)?)?,
        policy,
        retain: as_bool(channel_property(name, EvtChannelLoggingConfigRetention)?)?,
    })
}

/// The file facts of the Security log and of the System log.
fn log_file_facts() -> Result<[LogFileFacts; 2], ReadError> {
    Ok([log_file("Security")?, log_file("System")?])
}

/// The oldest record of the Security log and of the System log.
fn oldest_records() -> Result<(Option<i64>, Option<i64>), ReadError> {
    Ok((
        first_time("Security", "*", Start::Oldest)?,
        first_time("System", "*", Start::Oldest)?,
    ))
}

/// The newest record of the Security log and of the System log.
fn newest_records() -> Result<(Option<i64>, Option<i64>), ReadError> {
    Ok((
        first_time("Security", "*", Start::Newest)?,
        first_time("System", "*", Start::Newest)?,
    ))
}

fn install_epoch() -> String {
    eventlog::install_epoch(
        &registry::reg_value(&Root::Machine, CURRENT_VERSION, "InstallTime"),
        &registry::reg_value(&Root::Machine, CURRENT_VERSION, "InstallDate"),
    )
}
