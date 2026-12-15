//! The Info.plist of the helper app that holds the menu bar item. `build-macos.sh` copies it into
//! `Contents/Helpers/open-pact-tray.app`. Without a bundle identifier macOS 27 drops the item when a
//! menu bar manager hides items, and without LSUIElement the item shows a Dock icon: the program
//! no longer sets its activation policy itself.
#![cfg(target_os = "macos")]

use std::path::Path;
use std::process::Command;

fn plist() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/open-pact-tray.Info.plist")
}

fn value(key: &str) -> String {
    let output = Command::new("plutil")
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(plist())
        .output()
        .unwrap();
    assert!(output.status.success(), "{key}: {output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

#[test]
fn the_helper_app_has_its_own_identifier_and_no_dock_icon() {
    assert_eq!(value("CFBundleIdentifier"), "org.open-pact.open-pact-tray");
    assert_eq!(value("CFBundleExecutable"), "open-pact-tray");
    assert_eq!(value("LSUIElement"), "true");
}
