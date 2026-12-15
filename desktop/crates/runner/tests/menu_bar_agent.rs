#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed step ends the test"
)]
//! What the app does for the menu bar item agent of a device that an older app set up. The agent
//! file names the bare helper of that app. The test runs `real_menu_bar_agent`, the call that the
//! open of the app makes, with a `launchctl` stub first on PATH and HOME in a temporary folder, so
//! it never reaches the launchd of the person who runs it. It is the only test of this file because
//! it changes the environment of its process.
#![cfg(all(target_os = "macos", feature = "client"))]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use runner::lang::MenuBar;

const OLD: &str = "/Applications/Example.app/Contents/Helpers/open-pact-tray";
const NEW: &str =
    "/Applications/Example.app/Contents/Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_that_names_the_bare_helper_is_rewritten_to_the_helper_app() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let bin = root.join("bin");
    for folder in [
        home.join(".config/open-pact"),
        home.join("Library/LaunchAgents"),
        state.clone(),
        bin.clone(),
    ] {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::write(home.join(".config/open-pact/enrolment.json"), "{}").unwrap();
    let stub = format!(
        "#!/bin/sh\necho \"$1\" >> '{s}/calls'\ncase \"$1\" in\n  print) test -f '{s}/loaded' || exit 113 ;;\n  bootstrap) touch '{s}/loaded' ;;\n  bootout) rm -f '{s}/loaded' ;;\n  *) exit 99 ;;\nesac\n",
        s = state.display()
    );
    let launchctl = bin.join("launchctl");
    std::fs::write(&launchctl, stub).unwrap();
    std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o700)).unwrap();
    // SAFETY: the only test of this file, so no other thread of this process reads the environment.
    #[allow(unsafe_code, reason = "set the environment of a single-test process")]
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var(
            "PATH",
            format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin.display()),
        );
    }

    let installed = PathBuf::from("/Applications/Example.app/Contents/Helpers/open-pact-client");
    let label = runner::engine::session(&installed)
        .unwrap()
        .tray_label()
        .unwrap();
    let plist = home.join(format!("Library/LaunchAgents/{label}.plist"));
    // The agent file of the older app: the bare helper is the program and the watched path. The
    // agent is loaded, and launchd keeps it idle because the watched file is gone.
    std::fs::write(
        &plist,
        format!(
            "<plist><dict><key>ProgramArguments</key><array><string>{OLD}</string></array><key>KeepAlive</key><dict><key>PathState</key><dict><key>{OLD}</key><true/></dict></dict></dict></plist>"
        ),
    )
    .unwrap();
    std::fs::write(state.join("loaded"), "").unwrap();

    let tray = PathBuf::from(NEW);
    let agent_installed = installed.clone();
    runner::engine::blocking(move || {
        runner::engine::real_menu_bar_agent(&agent_installed, &tray, MenuBar::Shown)
    })
    .await
    .unwrap();

    let text = std::fs::read_to_string(&plist).unwrap();
    // The program and the watched path are the helper app, and nothing names the bare helper.
    assert!(text.contains(&format!("<string>{NEW}</string>")), "{text}");
    assert!(text.contains(&format!("<key>{NEW}</key>")), "{text}");
    assert!(!text.contains(&format!("<string>{OLD}</string>")), "{text}");
    assert!(!text.contains(&format!("<key>{OLD}</key>")), "{text}");
    // The old agent was booted out before the new one went in, and the new one is loaded.
    let calls = std::fs::read_to_string(state.join("calls")).unwrap();
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        ["print", "bootout", "bootstrap"]
    );
    assert!(state.join("loaded").exists());
}
