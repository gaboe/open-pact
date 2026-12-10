use std::fmt;

/// Why a native read failed. A section turns it into the fallback value that the `catch` of its
/// PowerShell version gave, and the text goes into the batch diagnostics.
#[derive(Debug)]
pub(super) enum ReadError {
    /// A COM or WMI call failed.
    Win(windows::core::Error),
    /// A plain Win32 call failed with this error code.
    Os { call: &'static str, code: u32 },
    /// The system returned nothing where a value must exist.
    Missing(&'static str),
    /// The system returned a value that no read accepts.
    Invalid(&'static str),
}

impl ReadError {
    /// The error of the Win32 call `call` that has just failed on this thread.
    pub(super) fn last_os(call: &'static str) -> Self {
        // SAFETY: GetLastError reads the calling thread's error code and has no other effect.
        let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        Self::Os { call, code }
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Win(error) => write!(f, "{error}"),
            Self::Os { call, code } => write!(f, "{call} failed with error {code}"),
            Self::Missing(what) => write!(f, "no {what}"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<windows::core::Error> for ReadError {
    fn from(error: windows::core::Error) -> Self {
        Self::Win(error)
    }
}
