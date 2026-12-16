//! The `power_lock` section: when the display turns off and when the computer sleeps, on mains power
//! and on battery, and whether Windows asks for a password afterwards. `logic/power_lock.rs` says what
//! the text means.

use std::ptr;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::System::Power::{
    CallNtPowerInformation, PowerGetActiveScheme, PowerReadACValueIndex, PowerReadDCValueIndex,
    SYSTEM_POWER_CAPABILITIES, SystemPowerCapabilities,
};
use windows_sys::core::GUID;

use super::super::logic::power_lock::{self, Policy, Setting};
use super::error::ReadError;
use super::registry::{self, Raw, Root};
use super::{Ctx, Output};

/// Where a power setting lives: its subgroup and its own GUID in the active scheme. The key below
/// the policy key `Policies\Microsoft\Power\PowerSettings` is named by the same GUID.
struct Ids {
    subgroup: GUID,
    id: GUID,
}

impl Ids {
    fn of(setting: Setting) -> Self {
        match setting {
            // "Turn off my screen after": GUID_VIDEO_SUBGROUP, VIDEOIDLE.
            Setting::Display => Self {
                subgroup: GUID::from_u128(0x7516b95f_f776_4464_8c53_06167f40cc99),
                id: GUID::from_u128(0x3c0bc021_c8a8_4e07_a973_6b14cbcb2b7e),
            },
            // "Put my device to sleep after": GUID_SLEEP_SUBGROUP, STANDBYIDLE.
            Setting::Sleep => Self {
                subgroup: GUID::from_u128(0x238c9fa8_0aad_41ed_83f4_97be242c8f20),
                id: GUID::from_u128(0x29f6c1db_86da_48c5_9fdb_f2b67b1f44da),
            },
            // "Require a password on wakeup": NO_SUBGROUP, CONSOLELOCK.
            Setting::Lock => Self {
                subgroup: GUID::from_u128(0xfea3413e_7e05_4911_9a71_700331f1c294),
                id: GUID::from_u128(0x0e796bdb_100d_47d6_a2d5_f7d2daa51f51),
            },
        }
    }

    /// The registry key of the policy of this setting.
    fn policy_key(&self) -> String {
        let id = &self.id;
        format!(
            r"SOFTWARE\Policies\Microsoft\Power\PowerSettings\{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            id.data1,
            id.data2,
            id.data3,
            id.data4[0],
            id.data4[1],
            id.data4[2],
            id.data4[3],
            id.data4[4],
            id.data4[5],
            id.data4[6],
            id.data4[7],
        )
    }
}

/// `power_lock`: `!` when the settings cannot be read.
pub(super) fn read(_ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match record() {
        Ok(record) => out.emit("power_lock", record),
        Err(error) => {
            out.note("power settings", &error);
            out.emit("power_lock", "!");
        }
    }
    out
}

fn record() -> Result<String, ReadError> {
    let capabilities = capabilities()?;
    let model = if capabilities.AoAc {
        "s0"
    } else if capabilities.SystemS3 {
        "s3"
    } else {
        "none"
    };
    // A computer that cannot sleep has no power lock, so it reads no setting.
    let scheme = if model == "none" {
        None
    } else {
        Some(Scheme::active()?)
    };
    Ok(power_lock::record(
        model,
        capabilities.SystemBatteriesPresent,
        |setting, mains| scheme.as_ref()?.value(setting, mains),
    ))
}

fn capabilities() -> Result<SYSTEM_POWER_CAPABILITIES, ReadError> {
    // SAFETY: the structure holds only numbers, for which all zeros is a valid value.
    let mut capabilities: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
    let size = u32::try_from(size_of::<SYSTEM_POWER_CAPABILITIES>())
        .map_err(|_| ReadError::Invalid("power capabilities size"))?;
    // SAFETY: the output buffer is the structure above, and `size` is its size. The call takes no input.
    let status = unsafe {
        CallNtPowerInformation(
            SystemPowerCapabilities,
            ptr::null(),
            0,
            ptr::from_mut(&mut capabilities).cast(),
            size,
        )
    };
    if status == 0 {
        Ok(capabilities)
    } else {
        Err(ReadError::Os {
            call: "CallNtPowerInformation",
            code: u32::from_ne_bytes(status.to_ne_bytes()),
        })
    }
}

/// The GUID of the active power scheme, which Windows allocated.
struct Scheme(*mut GUID);

impl Scheme {
    fn active() -> Result<Self, ReadError> {
        let mut guid: *mut GUID = ptr::null_mut();
        // SAFETY: a null root key means the local machine, and `guid` is a valid output pointer.
        let status = unsafe { PowerGetActiveScheme(ptr::null_mut(), &mut guid) };
        if status != 0 || guid.is_null() {
            return Err(ReadError::Os {
                call: "PowerGetActiveScheme",
                code: status,
            });
        }
        Ok(Self(guid))
    }

    /// The value of `setting` on mains or battery power, `None` when it cannot be read. A policy
    /// value wins over the scheme, as it does for Windows; a policy that cannot be read hides the
    /// effective value.
    fn value(&self, setting: Setting, mains: bool) -> Option<u32> {
        let ids = Ids::of(setting);
        let name = if mains {
            "ACSettingIndex"
        } else {
            "DCSettingIndex"
        };
        let policy = match registry::read_raw(&Root::Machine, &ids.policy_key(), name) {
            Raw::MissingKey | Raw::MissingValue => power_lock::policy(None),
            Raw::Value(data) => power_lock::policy(Some(&data)),
            Raw::Denied => Policy::Unreadable,
        };
        match policy {
            Policy::Set(value) => return Some(value),
            Policy::Unreadable => return None,
            Policy::Absent => {}
        }
        let mut value = 0u32;
        // SAFETY: `self.0` points to the GUID that PowerGetActiveScheme allocated and that stays valid
        // until Drop. The other GUIDs are constants, and `value` is a valid output pointer.
        let status = unsafe {
            let read = if mains {
                PowerReadACValueIndex
            } else {
                PowerReadDCValueIndex
            };
            read(ptr::null_mut(), self.0, &ids.subgroup, &ids.id, &mut value)
        };
        (status == 0).then_some(value)
    }
}

impl Drop for Scheme {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful PowerGetActiveScheme, which asks for LocalFree,
        // and is freed once, here.
        unsafe { LocalFree(self.0.cast()) };
    }
}
