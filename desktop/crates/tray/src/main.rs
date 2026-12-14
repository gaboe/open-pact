//! The macOS menu bar item of the client app.

#[cfg(target_os = "macos")]
mod appkit;

use std::process::ExitCode;

#[cfg(target_os = "macos")]
fn main() -> ExitCode {
    match open_pact_tray::run::parse(std::env::args().skip(1)) {
        Ok(args) => appkit::main(args),
        Err(error) => {
            eprintln!("open-pact-tray: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> ExitCode {
    eprintln!("menu bar item: macOS only");
    ExitCode::from(2)
}
