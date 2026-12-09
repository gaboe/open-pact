//! Headless GUI check for agents. It runs a script on the status screen with sample data, writes
//! the element tree and the PNG for each `tree` and `png` step, and fails when a step fails. It does
//! nothing unless OPEN_PACT_GUI_CHECK_SCRIPT and OPEN_PACT_GUI_CHECK_OUT are both set.
//!
//! OPEN_PACT_GUI_CHECK_SAMPLE=lock (optional) shows the screen lock card of a Mac whose screen saver
//! time is the macOS default, instead of the pending rules. OPEN_PACT_GUI_CHECK_SAMPLE=fix shows
//! the cards to fix with their fix buttons, in English.
//!
//! OPEN_PACT_GUI_CHECK_SCRIPT=<file.json> OPEN_PACT_GUI_CHECK_OUT=<dir> \
//!     cargo test -p open-pact-app gui_check -- --nocapture

// Named imports: a glob would bring in the `#[gpui::test]` macro in place of `#[test]`.
use super::{AppView, Screen};
use gpui::{AppContext as _, HeadlessAppContext, px, size};
use gpui_component::Root;
use runner::lang::Lang;
use runner::theme::ThemeChoice;
use runner::{Runner, engine::Engine};

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use rust_gui_testing_core::Script;
use rust_gui_testing_core::run::Pictures;
use rust_gui_testing_gpui::GpuiDriver;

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
    let lock_sample = std::env::var("OPEN_PACT_GUI_CHECK_SAMPLE").as_deref() == Ok("lock");
    let fix_sample = std::env::var("OPEN_PACT_GUI_CHECK_SAMPLE").as_deref() == Ok("fix");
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
}
