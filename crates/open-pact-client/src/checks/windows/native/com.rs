use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize,
};

use super::error::ReadError;

/// The kind of COM apartment that a thread enters.
#[derive(Clone, Copy)]
pub(super) enum Kind {
    /// The collector thread: WMI and most reads work in the multithreaded apartment.
    Multi,
    /// The Shell reads: its objects expect a single-threaded apartment, as the PowerShell host had.
    Single,
}

/// A COM apartment that the current thread entered. Dropping it leaves the apartment again.
pub(super) struct Apartment {
    entered: bool,
}

impl Apartment {
    /// Enters an apartment of this kind. A thread that already has the other kind keeps it: the
    /// call fails, nothing is left on drop, and the reads still work in the apartment it has.
    pub(super) fn enter(kind: Kind) -> Self {
        let flags = match kind {
            Kind::Multi => COINIT_MULTITHREADED,
            Kind::Single => COINIT_APARTMENTTHREADED,
        };
        // SAFETY: CoInitializeEx takes no pointer here. The CoUninitialize in `drop` pairs with it,
        // and runs only when this call succeeded.
        let entered = unsafe { CoInitializeEx(None, flags) }.is_ok();
        Self { entered }
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        if self.entered {
            // SAFETY: the matching CoInitializeEx succeeded on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// Runs `job` on a short-lived thread in a single-threaded apartment and gives its result.
pub(super) fn run_sta<T: Send>(job: impl FnOnce() -> T + Send) -> Result<T, ReadError> {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("windows-sta-read".to_owned())
            .spawn_scoped(scope, move || {
                let _apartment = Apartment::enter(Kind::Single);
                job()
            })
            .map_err(|_| ReadError::Missing("thread for the single-threaded apartment"))?;
        handle
            .join()
            .map_err(|_| ReadError::Invalid("single-threaded apartment read: the thread panicked"))
    })
}
