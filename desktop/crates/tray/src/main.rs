//! The macOS menu bar item of the client app.

#[cfg(target_os = "macos")]
mod appkit;

use std::process::ExitCode;

fn main() -> ExitCode {
    match open_pact_tray::run::parse(std::env::args().skip(1)) {
        Ok(args) => start(args),
        Err(error) => {
            eprintln!("open-pact-tray: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "macos")]
fn start(args: open_pact_tray::run::Args) -> ExitCode {
    appkit::main(args)
}

#[cfg(not(target_os = "macos"))]
fn start(_args: open_pact_tray::run::Args) -> ExitCode {
    eprintln!("menu bar item: macOS only");
    ExitCode::from(2)
}
