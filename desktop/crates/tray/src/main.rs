//! The menu bar item of the client app. This build has the model only; the item itself comes in a
//! later slice.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("open-pact-tray: the menu bar item is not built yet");
    ExitCode::from(2)
}
