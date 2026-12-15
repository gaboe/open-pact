//! The sections that ask WMI about security software and the boot time: Security Center, Defender,
//! BitLocker preboot protectors and the uptime.

use super::super::logic::{cim, defender, security};
use super::bitlocker;
use super::defender as reads;
use super::error::ReadError;
use super::wmi::{Input, Wmi};
use super::{Ctx, Output};

/// `antimalware`: the Security Center products, else a primary Defender.
pub(super) fn antimalware(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let products = security_center_states().and_then(|states| {
        security::antimalware_products(&states).ok_or(ReadError::Missing("Security Center product"))
    });
    match products {
        Ok(text) => out.emit("antimalware", text),
        Err(error) => {
            out.note("Security Center", &error);
            match ctx.defender() {
                Ok(status) => out.emit("antimalware", defender::antimalware_fallback(status)),
                Err(error) => {
                    out.note("Defender status", error);
                    out.emit("antimalware", "");
                }
            }
        }
    }
    out
}

fn security_center_states() -> Result<Vec<u32>, ReadError> {
    let wmi = Wmi::connect(r"ROOT\SecurityCenter2")?;
    wmi.query("SELECT productState FROM AntivirusProduct")?
        .iter()
        .map(|row| {
            row.get_u32("productState")?
                .ok_or(ReadError::Missing("productState"))
        })
        .collect()
}

/// `signature_days`, `full_scan_days`, the days of both (`signature_date`, `full_scan_date`) and
/// `antimalware_detection_epoch`.
pub(super) fn defender_ages(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let ages = match ctx.defender() {
        Ok(status) => defender::ages(status, ctx.now).zip(defender::dates(status, ctx.now)),
        Err(error) => {
            out.note("Defender status", error);
            None
        }
    };
    let Some(((signature, full_scan), (signature_date, full_scan_date))) = ages else {
        out.emit("signature_days", "unknown");
        out.emit("full_scan_days", "unknown");
        out.emit("signature_date", "unknown");
        out.emit("full_scan_date", "unknown");
        out.emit("antimalware_detection_epoch", "unknown");
        return out;
    };
    out.emit("signature_days", signature);
    out.emit("full_scan_days", full_scan);
    out.emit("signature_date", signature_date);
    out.emit("full_scan_date", full_scan_date);
    let epoch = match reads::detection_times() {
        Ok(times) => defender::detection_epoch(&times, ctx.now),
        Err(error) => {
            out.note("Defender detections", &error);
            None
        }
    };
    out.emit(
        "antimalware_detection_epoch",
        epoch.unwrap_or_else(|| "unknown".to_owned()),
    );
    out
}

/// `antimalware_realtime` and `antimalware_active_threats`.
pub(super) fn defender_state(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let status = match ctx.defender() {
        Ok(status) => Some(status),
        Err(error) => {
            out.note("Defender status", error);
            None
        }
    };
    let realtime = status.and_then(defender::realtime).unwrap_or("unknown");
    out.emit("antimalware_realtime", realtime);
    out.emit(
        "defender_state",
        status.map_or_else(|| "unknown".to_owned(), defender::state),
    );
    let threats = status.and_then(|status| match reads::threat_states() {
        Ok(states) => defender::active_threats(status, &states),
        Err(error) => {
            out.note("Defender threats", &error);
            None
        }
    });
    out.emit(
        "antimalware_active_threats",
        threats.unwrap_or_else(|| "unknown".to_owned()),
    );
    out
}

/// `uptime_days`: the whole days since the last boot, and `boot_date`: the day of the boot.
pub(super) fn uptime(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match boot_time() {
        Ok(boot) => {
            out.emit("uptime_days", cim::age_days(boot.as_deref(), ctx.now));
            out.emit("boot_date", cim::day_text(boot.as_deref(), ctx.now));
        }
        Err(error) => {
            out.note("uptime", &error);
            out.emit("uptime_days", "unknown");
            out.emit("boot_date", "unknown");
        }
    }
    out
}

fn boot_time() -> Result<Option<String>, ReadError> {
    let wmi = Wmi::connect(r"ROOT\CIMV2")?;
    let rows = wmi.query("SELECT LastBootUpTime FROM Win32_OperatingSystem")?;
    rows.first()
        .ok_or(ReadError::Missing("operating system"))?
        .get_string("LastBootUpTime")
}

/// `preboot`: whether the system volume is protected, and by which key protectors. Only an
/// administrator may ask.
pub(super) fn preboot(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match preboot_record(ctx) {
        Ok(record) => out.emit("preboot", record),
        Err(error) => {
            out.note("preboot", &error);
            out.emit("preboot", "unknown");
        }
    }
    out
}

fn preboot_record(ctx: &Ctx) -> Result<String, ReadError> {
    if !ctx.admin {
        return Err(ReadError::Missing("administrator right"));
    }
    let (wmi, path) = bitlocker::volume(&ctx.system_drive)?;
    let protection = wmi
        .method(&path, "GetProtectionStatus")?
        .get_u32("ProtectionStatus")?
        .ok_or(ReadError::Missing("protection status"))?;
    match protection {
        0 => return Ok("0|".to_owned()),
        1 => {}
        _ => return Err(ReadError::Invalid("protection status")),
    }
    let protectors = wmi
        .method_with(
            &path,
            "GetKeyProtectors",
            &[("KeyProtectorType", Input::U32(0))],
        )?
        .get_strings("VolumeKeyProtectorID")?;
    let mut types = Vec::new();
    for id in &protectors {
        let kind = wmi
            .method_with(
                &path,
                "GetKeyProtectorType",
                &[("VolumeKeyProtectorID", Input::Text(id))],
            )?
            .get_u32("KeyProtectorType")?
            .ok_or(ReadError::Missing("key protector type"))?;
        types.push(kind);
    }
    Ok(security::preboot_protected(&types))
}
