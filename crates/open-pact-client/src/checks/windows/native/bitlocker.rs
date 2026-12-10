//! `bitlocker`: the protection state of the system drive, as the code of the Shell property
//! `System.Volume.BitLockerProtection`. An administrator or SYSTEM asks WMI first, because the
//! Shell property needs an interactive session. When WMI gives no code, or the caller is a standard
//! user, the Shell property answers.

use windows::Win32::Foundation::PROPERTYKEY;
use windows::Win32::System::Variant::{VT_EMPTY, VT_I4, VT_NULL, VT_UI4};
use windows::Win32::UI::Shell::PropertiesSystem::PSGetPropertyKeyFromName;
use windows::Win32::UI::Shell::{IShellItem2, SHCreateItemFromParsingName};
use windows::core::{HSTRING, w};

use super::super::logic::bitlocker;
use super::error::ReadError;
use super::wmi::Wmi;
use super::{Ctx, Output, com};

const NAMESPACE: &str = r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption";

pub(super) fn read(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let mut code = String::new();
    if ctx.admin {
        match wmi_code(&ctx.system_drive) {
            Ok(found) => code = found.to_owned(),
            Err(error) => out.note("bitlocker through WMI", &error),
        }
    }
    if code.is_empty() {
        match shell_code(&ctx.system_drive) {
            Ok(found) => code = found,
            Err(error) => out.note("bitlocker through the Shell", &error),
        }
    }
    out.emit("bitlocker", code);
    out
}

/// The connection to the BitLocker namespace and the WMI path of the volume of `drive`.
pub(super) fn volume(drive: &str) -> Result<(Wmi, String), ReadError> {
    if drive.contains(['\'', '\\']) {
        return Err(ReadError::Invalid("system drive"));
    }
    let wmi = Wmi::connect(NAMESPACE)?;
    let volumes = wmi.query(&format!(
        "SELECT __PATH FROM Win32_EncryptableVolume WHERE DriveLetter='{drive}'"
    ))?;
    let path = volumes
        .first()
        .ok_or(ReadError::Missing("volume result"))?
        .get_string("__PATH")?
        .ok_or(ReadError::Missing("volume path"))?;
    Ok((wmi, path))
}

fn wmi_code(drive: &str) -> Result<&'static str, ReadError> {
    let (wmi, path) = volume(drive)?;
    let conversion = wmi
        .method(&path, "GetConversionStatus")?
        .get_u32("ConversionStatus")?
        .ok_or(ReadError::Missing("conversion status"))?;
    let protection = wmi
        .method(&path, "GetProtectionStatus")?
        .get_u32("ProtectionStatus")?
        .ok_or(ReadError::Missing("protection status"))?;
    Ok(bitlocker::code(conversion, protection))
}

fn shell_code(drive: &str) -> Result<String, ReadError> {
    let root = format!("{drive}\\");
    com::run_sta(move || shell_property(&root))?
}

/// The value of the Shell property of the drive root, in decimal; `""` for an empty value.
fn shell_property(root: &str) -> Result<String, ReadError> {
    let mut key = PROPERTYKEY::default();
    // SAFETY: the name is a NUL-terminated wide string, and `key` outlives the call.
    unsafe { PSGetPropertyKeyFromName(w!("System.Volume.BitLockerProtection"), &mut key)? };
    // SAFETY: the path is a NUL-terminated wide string that lives through the call.
    let item: IShellItem2 = unsafe { SHCreateItemFromParsingName(&HSTRING::from(root), None)? };
    // SAFETY: `key` is the initialized property key of the call above.
    let value = unsafe { item.GetProperty(&key)? };
    let kind = value.vt();
    if kind == VT_EMPTY || kind == VT_NULL {
        Ok(String::new())
    } else if kind == VT_I4 {
        Ok(i32::try_from(&value)?.to_string())
    } else if kind == VT_UI4 {
        Ok(u32::try_from(&value)?.to_string())
    } else {
        Err(ReadError::Invalid("Shell property type"))
    }
}
