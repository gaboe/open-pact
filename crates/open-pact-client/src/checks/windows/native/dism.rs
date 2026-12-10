//! `Get-WindowsPackage -Online` through the DISM API (`dismapi.dll`). The library is loaded from
//! System32 when it is needed, so a Windows without it costs only this one value.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, SYSTEMTIME};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

use super::super::logic::updates::{Package, Stamp};
use super::error::ReadError;
use super::localtime;

/// `DISM_ONLINE_IMAGE`.
const ONLINE_IMAGE: &str = "DISM_{53BFAE52-B167-4E2F-A258-0A37B57FF845}";
/// `DismLogErrors`.
const LOG_ERRORS: i32 = 0;

type Initialize = unsafe extern "system" fn(i32, *const u16, *const u16) -> i32;
type OpenSession = unsafe extern "system" fn(*const u16, *const u16, *const u16, *mut u32) -> i32;
type GetPackages = unsafe extern "system" fn(u32, *mut *mut DismPackage, *mut u32) -> i32;
type Delete = unsafe extern "system" fn(*mut c_void) -> i32;
type CloseSession = unsafe extern "system" fn(u32) -> i32;
type Shutdown = unsafe extern "system" fn() -> i32;

/// `DismPackage`.
#[repr(C)]
struct DismPackage {
    package_name: *const u16,
    package_state: i32,
    release_type: i32,
    install_time: SYSTEMTIME,
}

/// The loaded library.
struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the module was loaded by LoadLibraryExW and is released once, here.
        unsafe { FreeLibrary(self.0) };
    }
}

impl Library {
    fn open() -> Result<Self, ReadError> {
        let name: Vec<u16> = "dismapi.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: the name is NUL-terminated and lives through the call; the flag limits the search
        // to System32.
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(ReadError::last_os("LoadLibraryExW dismapi.dll"));
        }
        Ok(Self(module))
    }

    /// The address of `name`, which must be NUL-terminated.
    fn symbol(
        &self,
        name: &'static [u8],
    ) -> Result<unsafe extern "system" fn() -> isize, ReadError> {
        // SAFETY: the module is loaded, and the name is a NUL-terminated byte string.
        unsafe { GetProcAddress(self.0, name.as_ptr()) }
            .ok_or_else(|| ReadError::last_os("GetProcAddress"))
    }
}

/// An error from a DISM call, which returns an HRESULT.
fn check(call: &'static str, result: i32) -> Result<(), ReadError> {
    if result < 0 {
        return Err(ReadError::Os {
            call,
            code: u32::from_ne_bytes(result.to_ne_bytes()),
        });
    }
    Ok(())
}

/// Ends the DISM session on drop, and then shuts DISM down.
struct Session<'a> {
    close: CloseSession,
    shutdown: Shutdown,
    id: Option<u32>,
    _library: &'a Library,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        // SAFETY: the session was opened by DismOpenSession, and DISM was initialized by
        // DismInitialize; each is ended once, here.
        unsafe {
            if let Some(id) = self.id {
                (self.close)(id);
            }
            (self.shutdown)();
        }
    }
}

/// Every package of the running Windows.
pub(super) fn packages() -> Result<Vec<Package>, ReadError> {
    let library = Library::open()?;
    // SAFETY: each function has the signature that dismapi.h declares for the name, and the
    // library stays loaded until the end of this function.
    let (initialize, open, get, delete, close, shutdown) = unsafe {
        (
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Initialize>(
                library.symbol(b"DismInitialize\0")?,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, OpenSession>(
                library.symbol(b"DismOpenSession\0")?,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, GetPackages>(
                library.symbol(b"DismGetPackages\0")?,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Delete>(
                library.symbol(b"DismDelete\0")?,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, CloseSession>(
                library.symbol(b"DismCloseSession\0")?,
            ),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Shutdown>(
                library.symbol(b"DismShutdown\0")?,
            ),
        )
    };
    // SAFETY: null paths ask for the default log and scratch folders.
    check("DismInitialize", unsafe {
        initialize(LOG_ERRORS, ptr::null(), ptr::null())
    })?;
    let mut session = Session {
        close,
        shutdown,
        id: None,
        _library: &library,
    };
    let image: Vec<u16> = ONLINE_IMAGE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut id = 0u32;
    // SAFETY: the image name is NUL-terminated; the other paths are null, and `id` is a valid output.
    check("DismOpenSession", unsafe {
        open(image.as_ptr(), ptr::null(), ptr::null(), &mut id)
    })?;
    session.id = Some(id);
    let mut list: *mut DismPackage = ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: the session is open, and both outputs are valid.
    check("DismGetPackages", unsafe { get(id, &mut list, &mut count) })?;
    let _list = List {
        delete,
        list: list.cast(),
    };
    let count = usize::try_from(count).map_err(|_| ReadError::Invalid("package count"))?;
    // SAFETY: a successful call gives an array of `count` packages, valid until DismDelete, which
    // the guard runs after this function has copied what it needs.
    let entries: &[DismPackage] = if list.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(list, count) }
    };
    Ok(entries.iter().map(to_package).collect())
}

/// A buffer that DISM allocated.
struct List {
    delete: Delete,
    list: *mut c_void,
}

impl Drop for List {
    fn drop(&mut self) {
        // SAFETY: the buffer came from DismGetPackages and is freed once, here.
        unsafe { (self.delete)(self.list) };
    }
}

fn to_package(entry: &DismPackage) -> Package {
    let mut length = 0;
    // SAFETY: DISM gives a NUL-terminated name, which this scan stops at.
    while !entry.package_name.is_null() && unsafe { *entry.package_name.add(length) } != 0 {
        length += 1;
    }
    let name = if entry.package_name.is_null() {
        String::new()
    } else {
        // SAFETY: the `length` units before the NUL are readable.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(entry.package_name, length) })
    };
    // The time is read as local time: that is how the PowerShell cmdlet converted it.
    let installed = localtime::system_time_to_unix(&entry.install_time).and_then(|naive| {
        Some(Stamp {
            year: i64::from(entry.install_time.wYear),
            utc: localtime::local_to_utc(naive)?,
        })
    });
    Package {
        name,
        state: entry.package_state,
        installed,
    }
}
