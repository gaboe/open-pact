//! The macOS menu bar item of the client app. The model and the start rules hold no AppKit code, so
//! they run and test on every OS; the AppKit layer is in the binary.

pub mod model;
pub mod run;
