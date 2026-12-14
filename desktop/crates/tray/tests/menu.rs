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
        assert_eq!(dump["state"], state, "{state}");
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

/// A home that joined and turned automatic checks off, with the signed manifest it joined under.
/// The menu reads that state from the home it is given, with no `--state`.
#[test]
fn a_set_up_home_shows_the_state_it_has() {
    let fixture = Fixture::new();
    let home = fixture.dir.path().join("client-home");
    let manifest = include_bytes!("../../../../examples/manifest.toml");
    std::fs::write(home.join("manifest.toml"), manifest).unwrap();
    let enrolment = serde_json::json!({
        "gateway": "https://gateway.example.org",
        "manifest": open_pact_core::ManifestHash::of(manifest).as_str(),
        "device": format!("pseudonym:{}", "0".repeat(64)),
        "salt": "fictional-review-fixture",
    });
    std::fs::write(home.join("enrolment.json"), enrolment.to_string()).unwrap();
    std::fs::write(
        home.join("device.json"),
        r#"{"auto_send":false,"owner_chose_off":true}"#,
    )
    .unwrap();
    let dump = fixture.dump(None);
    assert_eq!(dump["state"], "turned_off");
    assert_eq!(titles(&dump)[0], "Automatic checks are off");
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

/// A start by launchd of a hidden icon removes the agent. The `launchctl` is a stub on `PATH`
/// that logs each call; the agent file is in the temporary HOME.
#[test]
fn a_hidden_icon_removes_its_agent_when_launchd_starts_the_item() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    let root = fixture.dir.path();
    let settings = root.join("Library/Application Support/open-pact-app/settings.json");
    std::fs::write(&settings, r#"{"language":"en","menu_bar":"hidden"}"#).unwrap();
    let home = root.join("client-home");
    let client = root.join("open-pact-client");
    let label = open_pact_client::Session::open(Some(home.clone()), client.clone())
        .unwrap()
        .tray_label()
        .unwrap();
    let agents = root.join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    let plist = agents.join(format!("{label}.plist"));
    std::fs::write(&plist, "<plist/>").unwrap();
    let stub = root.join("bin");
    std::fs::create_dir(&stub).unwrap();
    let calls = root.join("calls");
    let loaded = root.join("loaded");
    std::fs::write(&loaded, "").unwrap();
    let launchctl = stub.join("launchctl");
    std::fs::write(
        &launchctl,
        format!(
            "#!/bin/sh\necho \"$1\" >> '{calls}'\ncase \"$1\" in\n  print) test -f '{loaded}' || exit 113 ;;\n  bootout) rm -f '{loaded}' ;;\n  *) exit 99 ;;\nesac\n",
            calls = calls.display(),
            loaded = loaded.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o700)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_open-pact-tray"))
        .env("HOME", root)
        .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
        .env("XPC_SERVICE_NAME", &label)
        .arg("--home")
        .arg(&home)
        .arg("--client")
        .arg(&client)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!plist.exists(), "the agent file is removed");
    let log = std::fs::read_to_string(&calls).unwrap();
    assert!(log.lines().any(|call| call == "bootout"), "{log}");
}
