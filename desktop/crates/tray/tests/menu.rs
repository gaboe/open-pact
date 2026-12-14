//! The real menu, read back from AppKit with no screen. `--dump-menu` builds the NSMenu and prints
//! it; it makes no status item. Fictional data only.
#![cfg(target_os = "macos")]

use std::process::{Command, Output};

use serde_json::Value;

/// A temporary HOME with an English settings file, and a home folder inside it.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("open-pact-example-")
            .tempdir()
            .unwrap();
        let settings = dir.path().join("Library/Application Support/open-pact-app");
        std::fs::create_dir_all(&settings).unwrap();
        std::fs::write(settings.join("settings.json"), r#"{"language":"en"}"#).unwrap();
        std::fs::create_dir(dir.path().join("client-home")).unwrap();
        Self { dir }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_open-pact-tray"))
            .env("HOME", self.dir.path())
            .env_remove("XPC_SERVICE_NAME")
            .arg("--home")
            .arg(self.dir.path().join("client-home"))
            .args(args)
            .output()
            .unwrap()
    }

    fn dump(&self, state: Option<&str>) -> Value {
        let mut args = vec!["--dump-menu"];
        if let Some(state) = state {
            args.extend(["--state", state]);
        }
        let output = self.run(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

fn titles(dump: &Value) -> Vec<String> {
    dump["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["title"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn each_state_shows_its_line_and_its_colour() {
    let fixture = Fixture::new();
    for (state, line, icon) in [
        ("ok", "Automatic checks run", "ok"),
        ("not_responding", "Automatic checks do not run", "stale"),
        ("turned_off", "Automatic checks are off", "off"),
        ("not_set_up", "Not set up", "off"),
        ("blocked", "The gateway refused this device", "blocked"),
    ] {
        let dump = fixture.dump(Some(state));
        assert_eq!(titles(&dump)[0], line, "{state}");
        assert_eq!(dump["icon"], icon, "{state}");
    }
}

#[test]
fn the_menu_has_the_items_in_order_with_their_actions() {
    let dump = Fixture::new().dump(Some("ok"));
    assert_eq!(
        titles(&dump),
        [
            "Automatic checks run",
            "No check yet",
            "",
            "Check now",
            "Open OpenPact",
            "",
            "Hide menu bar icon",
        ]
    );
    let rows = dump["items"].as_array().unwrap();
    let enabled: Vec<_> = rows
        .iter()
        .map(|row| row["enabled"].as_bool().unwrap())
        .collect();
    assert_eq!(enabled, [false, false, false, true, true, false, true]);
    let actions: Vec<_> = rows.iter().map(|row| row["action"].as_str()).collect();
    assert_eq!(
        actions,
        [
            None,
            None,
            None,
            Some("checkNow:"),
            Some("openApp:"),
            None,
            Some("hide:")
        ]
    );
    assert_eq!(rows[2]["separator"], true);
}

#[test]
fn the_item_is_an_accessory_with_no_dock_icon() {
    assert_eq!(
        Fixture::new().dump(Some("ok"))["activation_policy"],
        "accessory"
    );
}

#[test]
fn a_home_with_no_setup_reads_as_not_set_up() {
    let dump = Fixture::new().dump(None);
    assert_eq!(dump["state"], "not_set_up");
    assert_eq!(titles(&dump)[0], "Not set up");
}

#[test]
fn a_copy_that_launchd_did_not_start_leaves_at_once() {
    let fixture = Fixture::new();
    let output = fixture.run(&["--client", "/nonexistent/open-pact-client"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("only when launchd starts it"));
    let output = Command::new(env!("CARGO_BIN_EXE_open-pact-tray"))
        .env("HOME", fixture.dir.path())
        .env("XPC_SERVICE_NAME", "application.com.apple.Terminal")
        .arg("--home")
        .arg(fixture.dir.path().join("client-home"))
        .args(["--client", "/nonexistent/open-pact-client"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
