//! Headless GUI check of the client app in every mode that its screens ship in: the light and the
//! dark theme, a window of 520 and of 420 px, and the languages a script supports. Each run writes
//! its trees and pictures to <out>/<script>/<lang>-<theme>-<width>/. Exit 0 when every run passed.
//! A failed run is named, and the other runs still run. macOS only (headless Metal).
//!
//! Run from the repository root: `cargo xtask gui-check-modes --out <dir> [--script <name>]`.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(clap::Args)]
pub struct Args {
    /// Folder that receives the trees and pictures (default: target/gui-check-modes)
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Run only the scripts whose name contains this text, such as fix
    #[arg(long)]
    pub script: Option<String>,
}

/// The two themes of the client app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

impl Theme {
    fn as_str(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }
}

const THEMES: [Theme; 2] = [Theme::Light, Theme::Dark];
/// The window widths, in px, that every script runs at.
const WIDTHS: [u32; 2] = [520, 420];

/// One gui_check script and the languages it runs in. A script that waits for text runs only in the
/// language of that text. fix_buttons waits for probe ids, so it runs in both languages.
struct Case {
    script: &'static str,
    sample: Option<&'static str>,
    langs: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        script: "status",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "consent_deadline",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "lock_hint",
        sample: Some("lock"),
        langs: &["cs"],
    },
    Case {
        script: "fix_buttons",
        sample: Some("fix"),
        langs: &["en", "cs"],
    },
    Case {
        script: "why_windows",
        sample: Some("why-windows"),
        langs: &["cs", "en"],
    },
    Case {
        script: "fix_run",
        sample: Some("why-pslog"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_lock",
        sample: Some("why-lock"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_password",
        sample: Some("why-password"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_policy",
        sample: Some("why-policy"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_restart",
        sample: Some("why-restart"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_admin",
        sample: Some("why-admin"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_nobutton",
        sample: Some("why-nobutton"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_macos",
        sample: Some("why-macos"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_pin",
        sample: Some("why-pin"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_pin_allowed",
        sample: Some("why-pin_allowed"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_log",
        sample: Some("why-log"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_log_wait",
        sample: Some("why-log_wait"),
        langs: &["cs", "en"],
    },
    Case {
        script: "why_linux",
        sample: Some("why-linux"),
        langs: &["cs", "en"],
    },
    Case {
        script: "rules_explain",
        sample: None,
        langs: &["cs", "en"],
    },
    Case {
        script: "rules_builtin",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "rules_builtin_en",
        sample: None,
        langs: &["en"],
    },
    Case {
        script: "rules_other_system",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "rules_other_system_en",
        sample: None,
        langs: &["en"],
    },
    Case {
        script: "update_available",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "just_updated",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "just_updated_close",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "just_updated_esc",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "just_updated_nonotes",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "just_updated_slow_save",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "update_available_narrow",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "update_elevated",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "update_loading",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "update_unavailable",
        sample: None,
        langs: &["cs"],
    },
    Case {
        script: "menu-bar-switch",
        sample: None,
        langs: &["en", "cs"],
    },
];

/// The variables that select the mode of a run. They leave the inherited environment first, so a
/// variable that the shell exports never changes a run that does not set it.
const RUN_VARIABLES: [&str; 6] = [
    "OPEN_PACT_GUI_CHECK_SCRIPT",
    "OPEN_PACT_GUI_CHECK_OUT",
    "OPEN_PACT_GUI_CHECK_LANG",
    "OPEN_PACT_GUI_CHECK_THEME",
    "OPEN_PACT_GUI_CHECK_WIDTH",
    "OPEN_PACT_GUI_CHECK_SAMPLE",
];

/// One gui_check run: its name (script/mode) and the environment that selects its mode.
#[derive(Debug, PartialEq, Eq)]
pub struct Run {
    pub name: String,
    pub env: Vec<(&'static str, String)>,
}

/// Every run of the matrix whose script name contains `only`, in table order. The scripts are read
/// from desktop/crates/client/tests/gui_check and the pictures go under `out`.
pub fn matrix(desktop: &Path, out: &Path, only: Option<&str>) -> Vec<Run> {
    let scripts = desktop.join("crates/client/tests/gui_check");
    let mut runs = Vec::new();
    for case in CASES
        .iter()
        .filter(|case| only.is_none_or(|text| case.script.contains(text)))
    {
        for lang in case.langs {
            for theme in THEMES {
                for width in WIDTHS {
                    let name = format!("{}/{lang}-{}-{width}", case.script, theme.as_str());
                    let mut env = vec![
                        (
                            "OPEN_PACT_GUI_CHECK_SCRIPT",
                            scripts
                                .join(format!("{}.json", case.script))
                                .display()
                                .to_string(),
                        ),
                        (
                            "OPEN_PACT_GUI_CHECK_OUT",
                            out.join(&name).display().to_string(),
                        ),
                        ("OPEN_PACT_GUI_CHECK_LANG", (*lang).to_string()),
                        ("OPEN_PACT_GUI_CHECK_THEME", theme.as_str().to_string()),
                        ("OPEN_PACT_GUI_CHECK_WIDTH", width.to_string()),
                    ];
                    if let Some(sample) = case.sample {
                        env.push(("OPEN_PACT_GUI_CHECK_SAMPLE", sample.to_string()));
                    }
                    runs.push(Run { name, env });
                }
            }
        }
    }
    runs
}

/// Runs every matrix entry in order and fails with the names of the runs that failed.
pub fn run(args: Args) -> Result<()> {
    let root = crate::repo::root()?;
    let desktop = root.join("desktop");
    let out = match args.out {
        Some(out) => std::path::absolute(out).context("resolve --out")?,
        None => root.join("target/gui-check-modes"),
    };
    let only = args.script;
    let runs = matrix(&desktop, &out, only.as_deref());
    if runs.is_empty() {
        bail!("no gui_check script matches {:?}", only.unwrap_or_default());
    }

    let mut failed = Vec::new();
    for run in &runs {
        let mut command = Command::new("cargo");
        command
            .args([
                "test",
                "-p",
                "open-pact-app",
                "gui_check",
                "--",
                "--nocapture",
            ])
            .current_dir(&desktop);
        for key in RUN_VARIABLES {
            command.env_remove(key);
        }
        // The output of the run goes straight to the terminal, so a slow build shows its progress.
        let status = command
            .envs(run.env.iter().map(|(key, value)| (*key, value.as_str())))
            .status()
            .with_context(|| format!("start cargo test for {}", run.name))?;
        if status.success() {
            println!("ok   {}", run.name);
        } else {
            println!("FAIL {}", run.name);
            failed.push(run.name.clone());
        }
    }
    println!(
        "{} of {} runs passed",
        runs.len() - failed.len(),
        runs.len()
    );
    if failed.is_empty() {
        Ok(())
    } else {
        bail!(
            "{} of {} runs failed: {}",
            failed.len(),
            runs.len(),
            failed.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: Args,
    }

    fn value<'a>(run: &'a Run, key: &str) -> Option<&'a str> {
        run.env
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }

    fn names(runs: &[Run]) -> Vec<&str> {
        runs.iter().map(|run| run.name.as_str()).collect()
    }

    #[test]
    fn test_full_matrix_has_204_distinct_runs() {
        let runs = matrix(Path::new("/d"), Path::new("/o"), None);
        assert_eq!(runs.len(), 204);
        let mut unique = names(&runs);
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 204);
    }

    #[test]
    fn test_every_gui_check_script_has_a_case_and_every_case_a_script() {
        let scripts = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../desktop/crates/client/tests/gui_check");
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&scripts).expect("the gui_check scripts are readable") {
            let path = entry.expect("a readable directory entry").path();
            if path.extension().is_some_and(|ext| ext == "json") {
                files.push(
                    path.file_stem()
                        .expect("a script has a name")
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        let skipped: Vec<&str> = files
            .iter()
            .map(String::as_str)
            .filter(|file| !CASES.iter().any(|case| case.script == *file))
            .collect();
        assert!(skipped.is_empty(), "scripts without a case: {skipped:?}");
        let missing: Vec<&str> = CASES
            .iter()
            .map(|case| case.script)
            .filter(|script| !files.iter().any(|file| file.as_str() == *script))
            .collect();
        assert!(missing.is_empty(), "cases without a script: {missing:?}");
    }

    #[test]
    fn test_fix_buttons_runs_in_both_languages_with_the_fix_sample() {
        // The filter "fix" also keeps fix_run, which has the sample of its own.
        let all = matrix(Path::new("/d"), Path::new("/o"), Some("fix"));
        assert_eq!(all.len(), 16);
        let runs: Vec<Run> = all
            .into_iter()
            .filter(|run| run.name.starts_with("fix_buttons/"))
            .collect();
        assert_eq!(runs.len(), 8);
        assert!(
            runs.iter()
                .all(|run| value(run, "OPEN_PACT_GUI_CHECK_SAMPLE") == Some("fix"))
        );
        assert!(
            names(&runs)
                .iter()
                .any(|name| name.starts_with("fix_buttons/en-"))
        );
        assert!(
            names(&runs)
                .iter()
                .any(|name| name.starts_with("fix_buttons/cs-"))
        );
    }

    #[test]
    fn test_only_the_scripts_with_a_sample_set_one() {
        let runs = matrix(Path::new("/d"), Path::new("/o"), None);
        let with_sample: Vec<&Run> = runs
            .iter()
            .filter(|run| value(run, "OPEN_PACT_GUI_CHECK_SAMPLE").is_some())
            .collect();
        // lock_hint (cs: 4), fix_buttons (en, cs: 8), fix_run (en, cs: 8), and the thirteen why_
        // scripts (en, cs: 104).
        assert_eq!(with_sample.len(), 4 + 8 + 8 + 104);
        assert!(with_sample.iter().all(|run| {
            run.name.starts_with("lock_hint/")
                || run.name.starts_with("fix_buttons/")
                || run.name.starts_with("fix_run/")
                || run.name.starts_with("why_")
        }));
    }

    #[test]
    fn test_filter_keeps_matching_scripts_only() {
        let status = matrix(Path::new("/d"), Path::new("/o"), Some("status"));
        assert_eq!(status.len(), 4);
        assert!(matrix(Path::new("/d"), Path::new("/o"), Some("no-such-script")).is_empty());
    }

    #[test]
    fn test_run_env_names_the_script_and_the_mode() {
        let runs = matrix(Path::new("/d"), Path::new("/o"), Some("status"));
        let run = runs
            .iter()
            .find(|run| run.name == "status/cs-dark-420")
            .expect("status/cs-dark-420 is in the matrix");
        assert_eq!(
            value(run, "OPEN_PACT_GUI_CHECK_SCRIPT"),
            Some("/d/crates/client/tests/gui_check/status.json")
        );
        assert_eq!(
            value(run, "OPEN_PACT_GUI_CHECK_OUT"),
            Some("/o/status/cs-dark-420")
        );
        assert_eq!(value(run, "OPEN_PACT_GUI_CHECK_LANG"), Some("cs"));
        assert_eq!(value(run, "OPEN_PACT_GUI_CHECK_THEME"), Some("dark"));
        assert_eq!(value(run, "OPEN_PACT_GUI_CHECK_WIDTH"), Some("420"));
        assert_eq!(value(run, "OPEN_PACT_GUI_CHECK_SAMPLE"), None);
    }

    #[test]
    fn test_arguments_parse_out_and_script() {
        let cli = Cli::try_parse_from(["xtask", "--out", "pics", "--script", "fix"]).unwrap();
        assert_eq!(cli.args.out, Some(PathBuf::from("pics")));
        assert_eq!(cli.args.script.as_deref(), Some("fix"));
    }

    #[test]
    fn test_no_arguments_leave_both_defaults_open() {
        let cli = Cli::try_parse_from(["xtask"]).unwrap();
        assert_eq!(cli.args.out, None);
        assert_eq!(cli.args.script, None);
    }

    #[test]
    fn test_an_unknown_flag_is_rejected() {
        assert!(Cli::try_parse_from(["xtask", "--theme", "dark"]).is_err());
    }
}
