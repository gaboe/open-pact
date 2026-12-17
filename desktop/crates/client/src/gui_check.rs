//! Headless GUI check for agents. It runs a script on the status screen with sample data, writes
//! the element tree and the PNG for each `tree` and `png` step, and fails when a step fails. It does
//! nothing unless OPEN_PACT_GUI_CHECK_SCRIPT and OPEN_PACT_GUI_CHECK_OUT are both set.
//!
//! OPEN_PACT_GUI_CHECK_THEME=light|dark and OPEN_PACT_GUI_CHECK_LANG=cs|en (both optional) set the
//! theme and the language of the window. The default is light, and Czech, except that the fix
//! sample is English unless the variable says otherwise.
//!
//! OPEN_PACT_GUI_CHECK_WIDTH=<px> (optional) replaces the width of the window that the script sets.
//!
//! OPEN_PACT_GUI_CHECK_SAMPLE=lock (optional) shows the screen lock card of a Mac whose screen saver
//! time is the macOS default, instead of the pending rules. OPEN_PACT_GUI_CHECK_SAMPLE=fix shows
//! the cards to fix with their fix buttons, in English. update_available shows an offered update
//! with fictional notes, update_unavailable the same offer whose notes cannot be fetched, and
//! just_updated the notice after an update with fictional embedded notes, and just_updated_nonotes
//! the same notice of a build without a notes file. update_loading keeps the dialog loading for a
//! moment, and update_elevated is an offer that this app cannot start itself. A script named
//! after a sample picks it without the variable. just_updated_esc and just_updated_close end the
//! notice by Esc and by the Close button, and the check then asserts that the notice is gone from
//! the tree named "after" and that the version was saved (to a temp file, not to the settings).
//! just_updated_slow_save does the same while the settings file is locked, and asserts that the
//! save counts as pending, which is what the wait of a quit looks at.
//!
//! A script whose name starts with rules_ opens the Company rules screen of the sample rules, in
//! place of the status screen, with this Mac's section and the signed version open. Each writes a
//! tree named "listed" after it opened a row, and the check then asserts which rows the page
//! lists: the one control that does not apply to this Mac is never among them, and
//! rules_other_system shows that another system still lists its own. rules_explain also writes
//! "closed", after the second press, and the explanation must be gone from it.
//!
//! OPEN_PACT_GUI_CHECK_SCRIPT=<file.json> OPEN_PACT_GUI_CHECK_OUT=<dir> \
//!     cargo test -p open-pact-app gui_check -- --nocapture

#![allow(
    clippy::panic,
    reason = "test harness behind cfg(all(test, macos)): Clippy only treats a plain cfg(test) as test code, and a failed step panics with its message"
)]

// Named imports: a glob would bring in the `#[gpui::test]` macro in place of `#[test]`.
use super::status_view::Agreement;
use super::{AppView, Screen};
use gpui::{AppContext as _, HeadlessAppContext, px, size};
use gpui_component::Root;
use runner::lang::Lang;
use runner::theme::ThemeChoice;
use runner::update::UpdateState;
use runner::{Runner, engine::Engine};

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use rust_gui_testing_core::Script;
use rust_gui_testing_core::run::Pictures;
use rust_gui_testing_gpui::GpuiDriver;

/// The value of an optional variable that has to be one of `allowed`. Any other value stops the
/// check, so a typo never runs a picture in the wrong mode.
fn choice(name: &str, allowed: &[&str]) -> Option<String> {
    let value = std::env::var(name).ok()?;
    assert!(
        allowed.contains(&value.as_str()),
        "{name} is {value:?}; it must be one of {allowed:?}"
    );
    Some(value)
}

/// The notes of the update sample: fictional text, so the check never reads the network.
fn fictional_notes(_: &str) -> Result<String, String> {
    // Long enough that the dialog has to scroll them.
    let mut notes = String::from("## Fictional release\n\n");
    for n in 1..=24 {
        notes.push_str(&format!("- Fictional change {n} for the GUI check.\n"));
    }
    Ok(notes)
}

fn unavailable_notes(_: &str) -> Result<String, String> {
    Err("the GUI check has no network".into())
}

/// The notes that the notice after an update opens, in place of the ones that the build carries.
const EMBEDDED_NOTES: &str = "## Fictional embedded notes\n\n- A fictional change.";

#[test]
fn gui_check() {
    let (Ok(script_path), Ok(out)) = (
        std::env::var("OPEN_PACT_GUI_CHECK_SCRIPT"),
        std::env::var("OPEN_PACT_GUI_CHECK_OUT"),
    ) else {
        return;
    };
    let text =
        std::fs::read_to_string(&script_path).expect("OPEN_PACT_GUI_CHECK_SCRIPT is readable");
    let script = Script::parse(&text).expect("the script parses");
    let (script_width, height) = script.size.unwrap_or((520, 680));
    let width = std::env::var("OPEN_PACT_GUI_CHECK_WIDTH").map_or(script_width, |text| {
        text.parse()
            .unwrap_or_else(|_| panic!("OPEN_PACT_GUI_CHECK_WIDTH is {text:?}; it must be pixels"))
    });
    // Without OPEN_PACT_GUI_CHECK_SAMPLE the script name picks the sample of the update scripts.
    let stem = Path::new(&script_path)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sample = std::env::var("OPEN_PACT_GUI_CHECK_SAMPLE").unwrap_or_else(|_| {
        if stem.starts_with("update_") || stem.starts_with("just_updated") {
            stem.clone()
        } else if stem.starts_with("rules_") {
            "rules".to_owned()
        } else if stem.starts_with("menu-bar") {
            "menu-bar".to_owned()
        } else if stem == "fix_run" {
            "why-pslog".to_owned()
        } else if let Some(why) = stem.strip_prefix("why_") {
            format!("why-{why}")
        } else {
            String::new()
        }
    });
    // A script of the notice that ends it ("just_updated_esc", "just_updated_close") must leave the
    // notice gone and the version saved. The version goes to a temp file, never to the user's settings.
    // "just_updated_slow_save" ends it while the settings file is locked: the version must still be
    // saved before a quit, which waits for the saves that run.
    let dismissed = matches!(
        sample.as_str(),
        "just_updated_esc" | "just_updated_close" | "just_updated_slow_save"
    );
    let saved =
        std::env::temp_dir().join(format!("open-pact-gui-check-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&saved);
    let menu_bar_file = std::env::temp_dir().join(format!(
        "open-pact-gui-check-menu-bar-{}.json",
        std::process::id()
    ));
    remove_saved(&menu_bar_file);
    STUB_AGENT_CALLS.lock().expect("the stub log").clear();
    let lock_sample = sample == "lock";
    let fix_sample = sample == "fix";
    let rules_sample = sample == "rules";
    let menu_bar_sample = sample == "menu-bar";
    let theme = match choice("OPEN_PACT_GUI_CHECK_THEME", &["light", "dark"]).as_deref() {
        Some("dark") => ThemeChoice::Dark,
        _ => ThemeChoice::Light,
    };
    let lang = match choice("OPEN_PACT_GUI_CHECK_LANG", &["cs", "en"]).as_deref() {
        Some("cs") => Lang::Cs,
        Some(_) => Lang::En,
        None if fix_sample => Lang::En,
        None => Lang::Cs,
    };
    let why_sample = sample.starts_with("why-");
    let report = if lock_sample {
        runner::samples::report_screen_lock_default_saver()
    } else if sample == "why-windows" {
        runner::samples::report_why_windows()
    } else if sample == "why-lock" {
        runner::samples::report_why_lock()
    } else if sample == "why-password" {
        runner::samples::report_why_password()
    } else if sample == "why-restart" {
        runner::samples::report_why_restart()
    } else if sample == "why-policy" {
        runner::samples::report_why_policy()
    } else if sample == "why-pslog" {
        runner::samples::report_why_pslog()
    } else if sample == "why-pin" || sample == "why-pin_allowed" {
        runner::samples::report_why_pin()
    } else if sample == "why-admin" {
        runner::samples::report_why_admin()
    } else if sample == "why-nobutton" {
        runner::samples::report_why_nobutton()
    } else if sample == "why-macos" {
        runner::samples::report_why_macos()
    } else if sample == "why-log" || sample == "why-log_wait" {
        runner::samples::report_why_log()
    } else if sample == "why-linux" {
        runner::samples::report_why_linux()
    } else if fix_sample {
        runner::samples::report_needs_action()
    } else {
        runner::samples::report_pending_rules()
    };

    let mut cx = HeadlessAppContext::with_platform(
        Arc::new(gpui_apple::AppleTextSystem::new()),
        Arc::new(runner::desktop::AppAssets),
        gpui_platform::current_headless_renderer,
    );
    cx.update(|cx| runner::desktop::init_with(cx, theme));
    // The driver does not advance time, so a dialog would still be at the start of its fade-in in
    // the PNG. No motion keeps each picture at its end state.
    cx.update(|cx| {
        gpui_component::Theme::update(cx, |theme| {
            theme.motion.duration_normal = std::time::Duration::ZERO
        })
    });
    let app_view = std::rc::Rc::new(std::cell::RefCell::new(None));
    let handle = cx
        .open_window(size(px(width as f32), px(height as f32)), |window, cx| {
            let view = cx.new(|cx| {
                // The tool is a path in the temp directory, so a press never starts a real command.
                let rules = Arc::new(runner::samples::rules_checked());
                let screen = if rules_sample {
                    Screen::Rules(rules.clone())
                } else {
                    Screen::Status(Arc::new(report))
                };
                let mut app = AppView::new(
                    screen,
                    Engine::start(&runner::words::EN).expect("the background runtime"),
                    Runner::default(),
                    crate::test_tool(),
                    crate::test_tool(),
                    window,
                    cx,
                );
                app.clock = Some("2026-11-16T15:00:00Z".into());
                app.lang = lang;
                app.theme = theme;
                if rules_sample {
                    app.agreement = Agreement::Confirmed(rules.signed_hash.clone());
                    app.reset_rules_view(&rules);
                }
                if fix_sample {
                    app.manifest = Some(runner::samples::manifest());
                    app.policy_length = Some(4);
                }
                if why_sample {
                    // The app holds the signed rules and the last check of this computer with the
                    // causes that the check found. Nothing here reads the real system.
                    app.manifest = Some(if sample == "why-macos" {
                        runner::samples::manifest_why_macos()
                    } else {
                        runner::samples::manifest_why()
                    });
                    // The Background task button of this app installs the SYSTEM task, but for the
                    // sample that has no button for it.
                    app.system_route = sample == "why-admin";
                    app.last_check = Some(match sample.as_str() {
                        "why-lock" => runner::samples::why_lock_check(),
                        "why-password" => runner::samples::why_password_check(),
                        "why-policy" => runner::samples::why_policy_check(),
                        "why-restart" => runner::samples::why_restart_check(),
                        "why-pslog" => runner::samples::why_pslog_check(),
                        "why-pin" => runner::samples::why_pin_check(),
                        "why-pin_allowed" => runner::samples::why_pin_allowed_check(),
                        "why-admin" | "why-nobutton" => runner::samples::why_admin_check(),
                        "why-macos" => runner::samples::why_macos_check(),
                        "why-log" => runner::samples::why_log_check(),
                        "why-log_wait" => runner::samples::why_log_wait_check(),
                        "why-linux" => runner::samples::why_linux_check(),
                        _ => runner::samples::why_windows_check(),
                    });
                }
                if menu_bar_sample {
                    // An app with a menu bar item: the choice goes to a temp file and the agent is a
                    // stub, so the check never reaches the settings or the launchd of its runner.
                    app.tray =
                        Some("/Fictional/open-pact.app/Contents/Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray".into());
                    app.menu_bar = runner::lang::MenuBar::Shown;
                    app.menu_bar_settings = Some(menu_bar_file.clone());
                    app.menu_bar_agent = stub_menu_bar_agent;
                }
                match sample.as_str() {
                    s if s.starts_with("update_available") => {
                        app.update = UpdateState::Available("0.12.1".into());
                        app.notes_fetch = fictional_notes;
                    }
                    s if s.starts_with("update_unavailable") => {
                        app.update = UpdateState::Available("0.12.1".into());
                        app.notes_fetch = unavailable_notes;
                    }
                    s if s.starts_with("update_loading") => {
                        app.update = UpdateState::Available("0.12.1".into());
                        app.notes_fetch = fictional_notes;
                    }
                    // An offer that the app cannot start itself still has its notes to read.
                    s if s.starts_with("update_elevated") => {
                        app.update = UpdateState::Elevated("0.12.1".into());
                        app.notes_fetch = fictional_notes;
                    }
                    s if s.starts_with("just_updated") => {
                        app.just_updated = true;
                        app.last_seen_path = Some(saved.clone());
                        // "just_updated_nonotes" is a build without the notes file.
                        app.release_notes = (s != "just_updated_nonotes").then_some(EMBEDDED_NOTES);
                    }
                    _ => {}
                }
                if lock_sample {
                    app.manifest = Some(runner::samples::manifest_lock());
                    app.lock.value = runner::status_text::LockBreakdown::of(
                        &runner::samples::lock_parts_default_saver(),
                    );
                }
                app
            });
            *app_view.borrow_mut() = Some(view.clone());
            cx.new(|cx| Root::new(view, window, cx))
        })
        .expect("headless Metal window");
    // The settings file is locked while the notice ends, so the save of the version has to wait for
    // the lock. The background task of this headless app runs on the thread of the check, so the
    // check cannot watch it from there: a thread of its own asks, as a quit does, whether a save is
    // pending, and the thread that holds the lock lets go when the answer is yes (or after 2.5 s,
    // which is before the save gives up on the lock).
    let pending_seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let held = (sample == "just_updated_slow_save").then(|| {
        let (locked, ready) = std::sync::mpsc::channel();
        let path = saved.clone();
        let seen = pending_seen.clone();
        let holder = std::thread::spawn(move || {
            let _lock = runner::file_lock::lock(&path).expect("the check locks the settings file");
            locked.send(()).expect("the check waits for the lock");
            let begun = std::time::Instant::now();
            while !seen.load(std::sync::atomic::Ordering::SeqCst)
                && begun.elapsed() < std::time::Duration::from_millis(2500)
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        ready.recv().expect("the lock is taken");
        let seen = pending_seen.clone();
        let watcher = std::thread::spawn(move || {
            let begun = std::time::Instant::now();
            while begun.elapsed() < std::time::Duration::from_secs(4) {
                if !runner::file_lock::wait_for_saves(std::time::Duration::from_millis(1)) {
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        (holder, watcher)
    });
    let mut driver = GpuiDriver::from_context(cx, handle.into()).expect("the first frame draws");
    // Every step of a script runs the fetch to its end before it looks, so a script never sees the
    // loading state. This sample opens the dialog here and takes the picture of the loading dialog
    // before the first step; the script then waits for the notes.
    if sample.starts_with("update_loading") {
        std::fs::create_dir_all(&out).expect("the output folder can be created");
        let view = app_view.borrow().clone().expect("the window made the view");
        driver.cx().update(|cx| {
            cx.update_window(handle.into(), |_, window, cx| {
                view.update(cx, |app, cx| app.open_offer_notes(window, cx))
            })
            .expect("the window is open");
        });
        driver
            .cx()
            .capture_screenshot(handle.into())
            .expect("the loading dialog draws")
            .save(Path::new(&out).join("loading.png"))
            .expect("the picture of the loading dialog is written");
    }
    let code = rust_gui_testing_core::run(&mut driver, &script, Path::new(&out), Pictures::Write);
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "a step failed; read {out}/report.jsonl"
    );
    if let Some((holder, watcher)) = held {
        holder.join().expect("the holder ends");
        watcher.join().expect("the watcher ends");
        assert!(
            pending_seen.load(std::sync::atomic::Ordering::SeqCst),
            "the save of the version did not count as pending, so a quit would not wait for it"
        );
    }
    if dismissed {
        let stored = std::fs::read_to_string(&saved).unwrap_or_default();
        remove_saved(&saved);
        assert!(
            stored.contains(&format!(
                "\"last_seen_version\":\"{}\"",
                runner::update::CURRENT
            )),
            "the notice ended, but the version was not saved: {stored:?}"
        );
        let tree = tree_named(&out, "after");
        for gone in [
            "whats-new-notice-button",
            "whats-new-close-button",
            "whats-new-dialog-close",
        ] {
            assert!(
                !tree.contains(gone),
                "{gone} still shows after the notice ended"
            );
        }
    } else {
        remove_saved(&saved);
    }
    if menu_bar_sample {
        let stored = std::fs::read_to_string(&menu_bar_file).unwrap_or_default();
        let last = runner::lang::start_menu_bar(Some(&menu_bar_file));
        remove_saved(&menu_bar_file);
        // The script turns the item off, then on again: each change saved first and ran the agent.
        assert_eq!(
            STUB_AGENT_CALLS.lock().expect("the stub log").as_slice(),
            [runner::lang::MenuBar::Hidden, runner::lang::MenuBar::Shown],
            "the agent did not run once for each change"
        );
        assert_eq!(
            last,
            runner::lang::MenuBar::Shown,
            "the last choice is not saved as shown: {stored:?}"
        );
        let off = tree_named(&out, "off");
        assert!(
            off.contains("menu-bar"),
            "the switch is not on the status card"
        );
    } else {
        remove_saved(&menu_bar_file);
    }
    if rules_sample {
        let listed = tree_named(&out, "listed");
        // The sample's one control that does not apply to this Mac is not listed, and the rules
        // that do apply are.
        assert!(
            !listed.contains("rules-rule-0-antimalware_active_threats"),
            "a control that does not apply to this computer is listed"
        );
        assert!(
            listed.contains("rules-rule-0-firewall"),
            "the rules of this computer are not listed"
        );
        assert!(
            listed.contains("\"rule-description\""),
            "the open rule shows no explanation"
        );
        if stem.starts_with("rules_other_system") {
            assert!(
                listed.contains("rules-rule-1-antimalware_active_threats"),
                "another system lost a rule of its own"
            );
        }
        if stem == "rules_explain" {
            let closed = tree_named(&out, "closed");
            assert!(
                !closed.contains("\"rule-description\""),
                "the second press did not close the rule"
            );
        }
    }
    // A build without the notes file opens the release page: no dialog opens, and the notice stays.
    if sample == "just_updated_nonotes" {
        let tree = tree_named(&out, "after-press");
        assert!(
            tree.contains("whats-new-notice-button"),
            "the notice went away"
        );
        assert!(
            !tree.contains("whats-new-dialog-close"),
            "a dialog opened, where the release page should have opened"
        );
    }
}

/// The choices that the stub agent of the menu bar check was asked for, in order.
static STUB_AGENT_CALLS: std::sync::Mutex<Vec<runner::lang::MenuBar>> =
    std::sync::Mutex::new(Vec::new());

/// Stands for the launchd of the menu bar item: it only records the choice.
fn stub_menu_bar_agent(_: &Path, _: &Path, choice: runner::lang::MenuBar) -> Result<(), String> {
    STUB_AGENT_CALLS
        .lock()
        .map_err(|e| e.to_string())?
        .push(choice);
    Ok(())
}

/// The temp file of the saved version, and the lock file that the save leaves beside it.
fn remove_saved(saved: &Path) {
    let _ = std::fs::remove_file(saved);
    let mut lock = saved.as_os_str().to_owned();
    lock.push(".lock");
    let _ = std::fs::remove_file(lock);
}

/// The newest tree that a step named `name` wrote in `out`. A folder that an earlier run used holds
/// trees of the same name, so the newest one is the one of this run.
fn tree_named(out: &str, name: &str) -> String {
    let suffix = format!("-tree-{name}.json");
    let newest = std::fs::read_dir(out)
        .expect("the output folder")
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(&suffix))
        .max_by_key(|entry| entry.metadata().and_then(|meta| meta.modified()).ok())
        .unwrap_or_else(|| panic!("the script writes a tree named \"{name}\""));
    std::fs::read_to_string(newest.path()).expect("the tree is readable")
}
