//! Windows Restart Manager. A silent install of the machine package (an MSI) closes the app,
//! because the app file is in the package, and Windows Installer then asks Restart Manager to
//! restart every application that registered for it. The app registers at start, so an upgrade
//! that the signed-in user runs opens it again. An install that runs as SYSTEM (Intune, Group
//! Policy) does not close the app and does not start it again (measured on Windows 11), so that
//! case needs a start from the Start menu.

/// The restart is allowed for every reason: a patch or an upgrade, a restart of Windows, a crash
/// and a hang. A flag in this word would turn one of them off.
pub const RESTART_FLAGS: u32 = 0;

/// Registers this process with Restart Manager through `register`, which takes the flags and returns
/// an `HRESULT`. The command line is empty: Restart Manager starts the app as the Start menu does,
/// so a join link that started this run is never started again.
pub fn register_for_restart(register: impl FnOnce(u32) -> i32) -> Result<(), String> {
    match register(RESTART_FLAGS) {
        0 => Ok(()),
        hresult => Err(format!(
            "RegisterApplicationRestart failed with HRESULT {:#010x}",
            hresult.cast_unsigned()
        )),
    }
}

/// The call of the app at start: `register` is the Win32 call on Windows and a fake in tests.
pub fn at_start(register: impl FnOnce(u32) -> i32) -> Result<String, String> {
    register_for_restart(register).map(|()| "Windows reopens this app after an upgrade".to_owned())
}

/// `RegisterApplicationRestart` of Windows, with no command line.
#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 FFI")]
pub fn register_application_restart(flags: u32) -> i32 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn RegisterApplicationRestart(command_line: *const u16, flags: u32) -> i32;
    }
    // SAFETY: a null command line is allowed, and the flags are plain data.
    unsafe { RegisterApplicationRestart(std::ptr::null(), flags) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_registers_once_with_flags_that_allow_every_restart() {
        let calls = std::cell::RefCell::new(Vec::new());
        let note = at_start(|flags| {
            calls.borrow_mut().push(flags);
            0
        });
        assert_eq!(calls.into_inner(), [0]);
        assert!(note.is_ok());
    }

    #[test]
    fn a_refusal_of_windows_is_an_error_with_its_hresult() {
        let error = at_start(|_| 0x8007_0057_u32 as i32).unwrap_err();
        assert!(error.contains("0x80070057"), "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_accepts_the_registration_of_this_process() {
        assert_eq!(register_for_restart(register_application_restart), Ok(()));
    }
}
