//! The registry hives of the users whose settings a read looks at.

use std::ptr;

use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaEnumerateLogonSessions, LsaFreeReturnBuffer, LsaGetLogonSessionData,
    SECURITY_LOGON_SESSION_DATA,
};

use super::super::logic::user::{self, UserHive};
use super::error::ReadError;
use super::registry::Root;
use super::token;

/// The roots to read for `system`: see `user::user_hives`.
pub(super) fn roots(system: bool) -> Result<Vec<Root>, ReadError> {
    let sessions = if system {
        logon_sessions()?
    } else {
        Vec::new()
    };
    let hives = user::user_hives(system, sessions).map_err(ReadError::Missing)?;
    Ok(hives
        .into_iter()
        .map(|hive| match hive {
            UserHive::Current => Root::CurrentUser,
            UserHive::Sid(sid) => Root::User(sid),
        })
        .collect())
}

/// Every logon session of the machine as its logon type and the SID of its user.
fn logon_sessions() -> Result<Vec<(u32, String)>, ReadError> {
    let mut count = 0u32;
    let mut list: *mut LUID = ptr::null_mut();
    // SAFETY: both outputs are valid pointers. On success the list holds `count` LUIDs and stays
    // valid until LsaFreeReturnBuffer, which the guard below runs.
    let status = unsafe { LsaEnumerateLogonSessions(&mut count, &mut list) };
    if status != 0 {
        return Err(ReadError::Os {
            call: "LsaEnumerateLogonSessions",
            code: u32::from_ne_bytes(status.to_ne_bytes()),
        });
    }
    let _list = LsaBuffer(list.cast());
    let count = usize::try_from(count).map_err(|_| ReadError::Invalid("logon session count"))?;
    let mut found = Vec::new();
    for index in 0..count {
        // SAFETY: `index` is below the `count` that the list holds.
        let luid = unsafe { list.add(index) };
        let mut data: *mut SECURITY_LOGON_SESSION_DATA = ptr::null_mut();
        // SAFETY: `luid` points into the list, and `data` is a valid output pointer.
        let status = unsafe { LsaGetLogonSessionData(luid, &mut data) };
        if status != 0 {
            // The session ended since the list was made.
            continue;
        }
        let _data = LsaBuffer(data.cast());
        // SAFETY: a successful call gives a valid SECURITY_LOGON_SESSION_DATA until the guard frees it.
        let (kind, sid) = unsafe { ((*data).LogonType, (*data).Sid) };
        if sid.is_null() {
            continue;
        }
        // Win32_LoggedOnUser, which the script used, names only an account that still exists: the
        // session of a deleted user lingers, and its hive is gone.
        if user::is_user_session(kind) && !token::account_exists(sid) {
            continue;
        }
        found.push((kind, token::sid_to_string(sid)?));
    }
    Ok(found)
}

/// A buffer that LSA allocated.
struct LsaBuffer(*const core::ffi::c_void);

impl Drop for LsaBuffer {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an LSA call that succeeded, and is freed once, here.
        unsafe { LsaFreeReturnBuffer(self.0) };
    }
}
