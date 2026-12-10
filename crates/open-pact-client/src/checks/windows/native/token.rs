use std::ptr;

use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, SECURITY_MAX_SID_SIZE, WinBuiltinAdministratorsSid,
};

use super::error::ReadError;

/// Whether the token of this process has BUILTIN\Administrators enabled. It is the answer of
/// `WindowsPrincipal.IsInRole(Administrator)`: an elevated token and SYSTEM say yes, the filtered
/// token of an administrator says no.
pub(super) fn is_administrator() -> Result<bool, ReadError> {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: `sid` has SECURITY_MAX_SID_SIZE bytes and `size` says so. A well-known SID needs no
    // domain SID, so the pointer for it is null.
    let made = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if made == 0 {
        return Err(ReadError::last_os("CreateWellKnownSid"));
    }
    let mut member = 0;
    // SAFETY: a null token handle means the effective token of the calling thread. `sid` holds the
    // valid SID that CreateWellKnownSid wrote, and `member` outlives the call.
    let checked =
        unsafe { CheckTokenMembership(ptr::null_mut(), sid.as_mut_ptr().cast(), &mut member) };
    if checked == 0 {
        return Err(ReadError::last_os("CheckTokenMembership"));
    }
    Ok(member != 0)
}
