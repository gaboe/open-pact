//! Child processes of the client on Windows start without a console window.
//!
//! The per-user scheduled task runs `open-pact-client-job.exe`, which has no console. A console
//! program that such a process starts gets a new console of its own, which Windows 11 shows as a
//! Windows Terminal window, once a minute. `CREATE_NO_WINDOW` stops that. Every child the client
//! starts on Windows (a probe, PowerShell, `schtasks`) goes through this file.

/// The Windows process creation flag that gives a console program no console window.
#[cfg(any(windows, test))]
pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A command builder that takes the Windows creation flags. The two builders of this crate implement
/// it on Windows; a test implements it to see which flags the helpers set.
#[cfg(any(windows, test))]
pub(crate) trait CreationFlags {
    fn set_creation_flags(&mut self, flags: u32);
}

#[cfg(windows)]
impl CreationFlags for std::process::Command {
    fn set_creation_flags(&mut self, flags: u32) {
        use std::os::windows::process::CommandExt;
        self.creation_flags(flags);
    }
}

#[cfg(windows)]
impl CreationFlags for tokio::process::Command {
    fn set_creation_flags(&mut self, flags: u32) {
        self.creation_flags(flags);
    }
}

#[cfg(any(windows, test))]
pub(crate) fn without_window(command: &mut impl CreationFlags) {
    command.set_creation_flags(CREATE_NO_WINDOW);
}

/// Starts `command` with no console window on Windows; any other OS leaves it as it is.
pub(crate) fn hide(command: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    without_window(command);
    command
}

/// `hide` for a Tokio command.
pub(crate) fn hide_async(command: &mut tokio::process::Command) -> &mut tokio::process::Command {
    #[cfg(windows)]
    without_window(command);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake(Vec<u32>);

    impl CreationFlags for Fake {
        fn set_creation_flags(&mut self, flags: u32) {
            self.0.push(flags);
        }
    }

    #[test]
    fn the_builder_sets_create_no_window_and_nothing_else() {
        let mut command = Fake::default();
        without_window(&mut command);
        assert_eq!(command.0, [0x0800_0000]);
    }

    #[test]
    fn a_command_of_any_os_stays_usable_after_hide() {
        let mut command = std::process::Command::new("fictional-program");
        hide(&mut command).arg("--version");
        assert_eq!(command.get_program(), "fictional-program");
        let mut tokio = tokio::process::Command::new("fictional-program");
        hide_async(&mut tokio).arg("--version");
        assert_eq!(tokio.as_std().get_program(), "fictional-program");
    }
}
