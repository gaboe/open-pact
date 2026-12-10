//! Headless GUI check for agents. It runs a script on the status screen with sample data, writes
//! the element tree and the PNG for each `tree` and `png` step, and fails when a step fails. It does
//! nothing unless OPEN_PACT_GUI_CHECK_SCRIPT and OPEN_PACT_GUI_CHECK_OUT are both set.
//!
//! OPEN_PACT_GUI_CHECK_SAMPLE=lock (optional) shows the screen lock card of a Mac whose screen saver
//! time is the macOS default, instead of the pending rules. OPEN_PACT_GUI_CHECK_SAMPLE=fix shows
//! the cards to fix with their fix buttons, in English. update_available shows an offered update
//! with fictional notes, update_unavailable the same offer whose notes cannot be fetched, and
//! just_updated the notice after an update with the notes that the build carries. A script named
//! after a sample picks it without the variable. just_updated_esc and just_updated_close end the
//! notice by Esc and by the Close button, and the check then asserts that the notice is gone from
//! the tree named "after" and that the version was saved (to a temp file, not to the settings).
//!
//! OPEN_PACT_GUI_CHECK_SCRIPT=<file.json> OPEN_PACT_GUI_CHECK_OUT=<dir> \
//!     cargo test -p open-pact-app gui_check -- --nocapture

// Named imports: a glob would bring in the `#[gpui::test]` macro in place of `#[test]`.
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
    let (width, height) = script.size.unwrap_or((520, 680));
    // Without OPEN_PACT_GUI_CHECK_SAMPLE the script name picks the sample of the update scripts.
    let stem = Path::new(&script_path)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sample = std::env::var("OPEN_PACT_GUI_CHECK_SAMPLE").unwrap_or_else(|_| {
        if stem.starts_with("update_") || stem.starts_with("just_updated") {
            stem.clone()
        } else {
            String::new()
        }
    });
    // A script of the notice that ends it ("just_updated_esc", "just_updated_close") must leave the
    // notice gone and the version saved. The version goes to a temp file, never to the user's settings.
    let dismissed = sample.starts_with("just_updated_");
    let saved =
        std::env::temp_dir().join(format!("open-pact-gui-check-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&saved);
    let lock_sample = sample == "lock";
    let fix_sample = sample == "fix";
    let report = if lock_sample {
        runner::samples::report_screen_lock_default_saver()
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
    cx.update(|cx| runner::desktop::init_with(cx, ThemeChoice::Light));
    // The driver does not advance time, so a dialog would still be at the start of its fade-in in
    // the PNG. No motion keeps each picture at its end state.
    cx.update(|cx| {
        gpui_component::Theme::update(cx, |theme| {
            theme.motion.duration_normal = std::time::Duration::ZERO
        })
    });
    let handle = cx
        .open_window(size(px(width as f32), px(height as f32)), |window, cx| {
            let view = cx.new(|cx| {
                // The tool is a path in the temp directory, so a press never starts a real command.
                let mut app = AppView::new(
                    Screen::Status(Arc::new(report)),
                    Engine::start(&runner::words::EN).expect("the background runtime"),
                    Runner::default(),
                    crate::test_tool(),
                    crate::test_tool(),
                    window,
                    cx,
                );
                app.clock = Some("2026-11-16T15:00:00Z".into());
                app.lang = if fix_sample { Lang::En } else { Lang::Cs };
                if fix_sample {
                    app.manifest = Some(runner::samples::manifest());
                    app.policy_length = Some(4);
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
                    s if s.starts_with("just_updated") => {
                        app.just_updated = Some(runner::update::CURRENT.into());
                        app.last_seen_path = Some(saved.clone());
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
            cx.new(|cx| Root::new(view, window, cx))
        })
        .expect("headless Metal window");
    let mut driver = GpuiDriver::from_context(cx, handle.into()).expect("the first frame draws");
    let code = rust_gui_testing_core::run(&mut driver, &script, Path::new(&out), Pictures::Write);
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "a step failed; read {out}/report.jsonl"
    );
    if dismissed {
        let stored = std::fs::read_to_string(&saved).unwrap_or_default();
        let _ = std::fs::remove_file(&saved);
        assert!(
            stored.contains(&format!(
                "\"last_seen_version\":\"{}\"",
                runner::update::CURRENT
            )),
            "the notice ended, but the version was not saved: {stored:?}"
        );
        let after = std::fs::read_dir(&out)
            .expect("the output folder")
            .flatten()
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .ends_with("-tree-after.json")
            })
            .expect("the script writes a tree named \"after\" once the notice ended");
        let tree = std::fs::read_to_string(after.path()).expect("the tree is readable");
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
        let _ = std::fs::remove_file(&saved);
    }
}
