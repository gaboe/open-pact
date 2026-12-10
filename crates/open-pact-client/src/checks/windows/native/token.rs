use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::LookupAccountSidW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, IsWellKnownSid, PSID,
    SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER, TokenGroups,
    TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::super::logic::user::Group;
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

/// Whether this process runs as SYSTEM: the user of its token is `S-1-5-18`.
pub(super) fn is_system() -> Result<bool, ReadError> {
    let token = process_token()?;
    let buffer = information(&token, TokenUser)?;
    // SAFETY: a TokenUser answer starts with a TOKEN_USER, and the buffer is aligned for it.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: `sid` points into `buffer`, which is alive.
    Ok(unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0)
}

/// The groups of the token of this process.
pub(super) fn process_groups() -> Result<Vec<Group>, ReadError> {
    groups(&process_token()?)
}

/// The groups of the token of the user at the console. SYSTEM may ask for it.
pub(super) fn console_user_groups() -> Result<Vec<Group>, ReadError> {
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: the call needs no pointer but the output handle, which outlives it.
    let queried = unsafe { WTSQueryUserToken(WTSGetActiveConsoleSessionId(), &mut handle) };
    if queried == 0 {
        return Err(ReadError::last_os("WTSQueryUserToken"));
    }
    groups(&Token(handle))
}

/// A token handle, closed on drop.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed once, here.
        unsafe { CloseHandle(self.0) };
    }
}

fn process_token() -> Result<Token, ReadError> {
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: the pseudo handle of the current process needs no close, and `handle` outlives the call.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) };
    if opened == 0 {
        return Err(ReadError::last_os("OpenProcessToken"));
    }
    Ok(Token(handle))
}

/// `GetTokenInformation` into a buffer that is aligned for the structures it holds.
fn information(token: &Token, class: i32) -> Result<Vec<u64>, ReadError> {
    let mut needed = 0u32;
    // SAFETY: a null buffer of size 0 asks only for the size.
    unsafe { GetTokenInformation(token.0, class, ptr::null_mut(), 0, &mut needed) };
    let words = usize::try_from(needed.div_ceil(8))
        .map_err(|_| ReadError::Invalid("token information size"))?;
    let mut buffer = vec![0u64; words.max(1)];
    let mut size = needed;
    // SAFETY: `buffer` has at least `size` bytes, which is the length that the call gets.
    let read =
        unsafe { GetTokenInformation(token.0, class, buffer.as_mut_ptr().cast(), size, &mut size) };
    if read == 0 {
        return Err(ReadError::last_os("GetTokenInformation"));
    }
    Ok(buffer)
}

fn groups(token: &Token) -> Result<Vec<Group>, ReadError> {
    let buffer = information(token, TokenGroups)?;
    let base = buffer.as_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: a TokenGroups answer starts with a TOKEN_GROUPS, and the buffer is aligned for it.
    let count = unsafe { (*base).GroupCount };
    let count = usize::try_from(count).map_err(|_| ReadError::Invalid("token group count"))?;
    // SAFETY: the structure ends in an array of `GroupCount` entries inside the buffer, and the
    // pointer comes from the pointer to the whole buffer.
    let entries: &[SID_AND_ATTRIBUTES] = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*base).Groups).cast::<SID_AND_ATTRIBUTES>(),
            count,
        )
    };
    entries
        .iter()
        .map(|entry| {
            Ok(Group {
                sid: sid_to_string(entry.Sid)?,
                attributes: entry.Attributes,
            })
        })
        .collect()
}

/// Whether a SID names an account that exists on this computer or its domain.
pub(super) fn account_exists(sid: PSID) -> bool {
    let (mut name_length, mut domain_length, mut kind) = (0u32, 0u32, 0i32);
    // SAFETY: null buffers of length 0 ask only for the lengths; the SID is valid.
    let found = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            ptr::null_mut(),
            &mut name_length,
            ptr::null_mut(),
            &mut domain_length,
            &mut kind,
        )
    };
    // The call fails with ERROR_INSUFFICIENT_BUFFER for a SID that it knows, and with
    // ERROR_NONE_MAPPED for one that it does not.
    // SAFETY: GetLastError only reads the error code of this thread.
    found != 0 || unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER
}

/// The text of a SID, such as `S-1-5-32-544`.
pub(super) fn sid_to_string(sid: PSID) -> Result<String, ReadError> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID, and `text` is a valid output pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(ReadError::last_os("ConvertSidToStringSidW"));
    }
    let mut length = 0;
    // SAFETY: the call gave a NUL-terminated string, so the scan stops at its NUL.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: the `length` units before the NUL are readable.
    let units = unsafe { std::slice::from_raw_parts(text, length) };
    let result = String::from_utf16_lossy(units);
    // SAFETY: the string was allocated by the call, which asks for LocalFree.
    unsafe { LocalFree(text.cast()) };
    Ok(result)
}
