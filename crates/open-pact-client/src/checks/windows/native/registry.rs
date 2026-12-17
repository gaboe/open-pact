//! Registry reads with the answers that `RegValue` and `PolicyValue` of windows.ps1 gave.

use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_QWORD, REG_SZ, RegCloseKey, RegOpenKeyExW, RegQueryInfoKeyW,
    RegQueryValueExW,
};

use super::super::logic::regtext::{self, RegData};
use super::wide;

/// The registry tree that a path starts in.
#[derive(Clone)]
pub(super) enum Root {
    /// `HKLM:`.
    Machine,
    /// `HKCU:`.
    CurrentUser,
    /// `Registry::HKEY_USERS\<SID>`.
    User(String),
}

/// A value as the registry holds it, or why there is none.
pub(super) enum Raw {
    MissingKey,
    MissingValue,
    Value(RegData),
    Denied,
}

/// What reading one value gave.
pub(super) enum Read {
    MissingKey,
    MissingValue,
    Value(String),
    Denied,
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful RegOpenKeyExW and is closed once, here.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Opens `sub` below `root` for reading. The error is the Win32 code.
fn open(root: &Root, sub: &str) -> Result<Key, u32> {
    let (hive, path) = match root {
        Root::Machine => (HKEY_LOCAL_MACHINE, sub.to_owned()),
        Root::CurrentUser => (HKEY_CURRENT_USER, sub.to_owned()),
        Root::User(sid) if sub.is_empty() => (HKEY_USERS, sid.clone()),
        Root::User(sid) => (HKEY_USERS, format!("{sid}\\{sub}")),
    };
    let path = wide(&path);
    let mut handle: HKEY = ptr::null_mut();
    // SAFETY: `path` is NUL-terminated and lives through the call, and `handle` outlives it.
    let status = unsafe { RegOpenKeyExW(hive, path.as_ptr(), 0, KEY_READ, &mut handle) };
    if status == ERROR_SUCCESS {
        Ok(Key(handle))
    } else {
        Err(status)
    }
}

/// Whether the key exists: `Test-Path`. `None` when it could not be told.
pub(super) fn exists(root: &Root, sub: &str) -> Option<bool> {
    match open(root, sub) {
        Ok(_) => Some(true),
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => Some(false),
        Err(_) => None,
    }
}

/// The last write time of key `sub` as a FILETIME (100 ns steps since 1601). `None` when the key
/// cannot be opened or asked.
pub(super) fn last_write(root: &Root, sub: &str) -> Option<u64> {
    let key = open(root, sub).ok()?;
    let mut time = windows_sys::Win32::Foundation::FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: `key` is open, and only the last write time is asked for: every other pointer is null.
    let status = unsafe {
        RegQueryInfoKeyW(
            key.0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut time,
        )
    };
    (status == ERROR_SUCCESS)
        .then(|| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime))
}

/// Reads value `name` of key `sub` as PowerShell would show it.
pub(super) fn read(root: &Root, sub: &str, name: &str) -> Read {
    match read_raw(root, sub, name) {
        Raw::Value(data) => Read::Value(regtext::text(&data)),
        Raw::MissingValue => Read::MissingValue,
        Raw::MissingKey => Read::MissingKey,
        Raw::Denied => Read::Denied,
    }
}

/// A value as the text that `-join "`n"` makes of it. `None` for a missing value or key.
pub(super) fn joined_value(root: &Root, sub: &str, name: &str) -> Option<Option<String>> {
    match read_raw(root, sub, name) {
        Raw::Value(data) => Some(Some(regtext::joined_lines(&data))),
        Raw::MissingValue => Some(None),
        Raw::MissingKey | Raw::Denied => None,
    }
}

pub(super) fn read_raw(root: &Root, sub: &str, name: &str) -> Raw {
    let key = match open(root, sub) {
        Ok(key) => key,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Raw::MissingKey,
        Err(_) => return Raw::Denied,
    };
    let name = wide(name);
    // The value can grow between the size query and the read: ask again a few times.
    for _ in 0..4 {
        let mut kind = 0;
        let mut size = 0u32;
        // SAFETY: a null data pointer asks only for the size; `name` is NUL-terminated.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                ptr::null_mut(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Raw::MissingValue;
        }
        if status != ERROR_SUCCESS {
            return Raw::Denied;
        }
        let Ok(capacity) = usize::try_from(size) else {
            return Raw::Denied;
        };
        let mut buffer = vec![0u8; capacity];
        // SAFETY: `buffer` has `size` bytes, which is the length that the call gets.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                buffer.as_mut_ptr(),
                &mut size,
            )
        };
        if status == ERROR_MORE_DATA {
            continue;
        }
        if status != ERROR_SUCCESS {
            return Raw::Denied;
        }
        buffer.truncate(usize::try_from(size).unwrap_or(0));
        return Raw::Value(data(kind, buffer));
    }
    Raw::Denied
}

/// The value that `bytes` hold for the registry type `kind`. A number of the wrong size is bytes.
fn data(kind: u32, bytes: Vec<u8>) -> RegData {
    let units = |bytes: &[u8]| -> Vec<u16> {
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_ne_bytes(*pair))
            .collect()
    };
    match kind {
        REG_DWORD => match <[u8; 4]>::try_from(bytes.as_slice()) {
            Ok(number) => RegData::Dword(u32::from_ne_bytes(number)),
            Err(_) => RegData::Bytes(bytes),
        },
        REG_QWORD => match <[u8; 8]>::try_from(bytes.as_slice()) {
            Ok(number) => RegData::Qword(u64::from_ne_bytes(number)),
            Err(_) => RegData::Bytes(bytes),
        },
        REG_SZ => RegData::Text(regtext::text_from_utf16(&units(&bytes))),
        REG_EXPAND_SZ => RegData::Text(expand(&regtext::text_from_utf16(&units(&bytes)))),
        REG_MULTI_SZ => RegData::TextList(regtext::multi_text_from_utf16(&units(&bytes))),
        _ => RegData::Bytes(bytes),
    }
}

/// `ExpandEnvironmentStrings`, which .NET applies to a `REG_EXPAND_SZ` value. A failure keeps the
/// text as it is.
fn expand(text: &str) -> String {
    let source = wide(text);
    // SAFETY: `source` is NUL-terminated; a null destination of size 0 asks for the length.
    let needed = unsafe { ExpandEnvironmentStringsW(source.as_ptr(), ptr::null_mut(), 0) };
    let Ok(length) = usize::try_from(needed) else {
        return text.to_owned();
    };
    if length == 0 {
        return text.to_owned();
    }
    let mut buffer = vec![0u16; length];
    // SAFETY: `buffer` has `needed` code units, which is the size that the call gets.
    let written =
        unsafe { ExpandEnvironmentStringsW(source.as_ptr(), buffer.as_mut_ptr(), needed) };
    if written == 0 || written > needed {
        return text.to_owned();
    }
    regtext::text_from_utf16(&buffer)
}

/// `RegValue`: `!` for a key that cannot be read, an empty text for a missing value.
pub(super) fn reg_value(root: &Root, sub: &str, name: &str) -> String {
    match read(root, sub, name) {
        Read::Value(text) => text,
        Read::MissingValue => String::new(),
        Read::MissingKey | Read::Denied => "!".to_owned(),
    }
}

/// `PolicyValue`: like `reg_value`, but a missing key gives an empty text.
pub(super) fn policy_value(root: &Root, sub: &str, name: &str) -> String {
    match read(root, sub, name) {
        Read::Value(text) => text,
        Read::MissingValue | Read::MissingKey => String::new(),
        Read::Denied => "!".to_owned(),
    }
}
