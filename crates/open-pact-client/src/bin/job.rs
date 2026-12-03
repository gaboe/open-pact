//! `open-pact-client-job`: what the per-user scheduled task of Windows runs every minute.
//!
//! It is the same `schedule run` as the console client, built for the GUI subsystem. A console
//! program that the Task Scheduler starts in the session of a signed-in user gets a new console,
//! which Windows 11 shows as a Windows Terminal window. This program has no console. The job
//! writes its notes to `schedule.log`, so nothing is lost. It accepts only
//! `--home <path> schedule run`, and `--version` for the install check; any other command line
//! ends with code 2 and does nothing.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use open_pact_client as client;

/// The name of the console client, which this program stands in for.
const CLIENT: &str = "open-pact-client.exe";

/// The home from `--home <path> schedule run`, and nothing from any other command line.
fn parse(args: &[OsString]) -> Option<PathBuf> {
    match args {
        [_, flag, home, schedule, run]
            if flag == "--home" && schedule == "schedule" && run == "run" =>
        {
            Some(PathBuf::from(home))
        }
        _ => None,
    }
}

/// The console client beside this program. The job counts it as its executable, so the receipt
/// and the refresh of the task name one client, whichever binary the task starts.
fn client_beside(current: &Path) -> PathBuf {
    current.with_file_name(CLIENT)
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    // The desktop app installs this file like the client and reads its version the same way.
    if args.len() == 2 && args[1] == "--version" {
        println!("open-pact-client-job {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let Some(home) = parse(&args) else {
        return ExitCode::from(2);
    };
    let executable = client_beside(&std::env::current_exe().unwrap_or_default());
    // The same stack as the console client: Windows gives the main thread 1 MiB.
    std::thread::Builder::new()
        .name("open-pact-client-job".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("build the job runtime");
            let invocation = client::Invocation {
                home: Some(home),
                insecure_dev: false,
                command: client::Command::Schedule {
                    command: client::ScheduleCommand::Run {
                        system: false,
                        user_home: None,
                    },
                },
            };
            let code = runtime.block_on(async {
                client::with_host(client::Host::closed(), async {
                    client::run(invocation, &executable).await
                })
                .await
                .unwrap_or(ExitCode::FAILURE)
            });
            runtime.shutdown_background();
            code
        })
        .expect("start the job thread")
        .join()
        .unwrap_or(ExitCode::FAILURE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_the_job_command_line_runs() {
        assert_eq!(
            parse(&args(&[
                "job",
                "--home",
                "fictional-home",
                "schedule",
                "run"
            ])),
            Some(PathBuf::from("fictional-home"))
        );
        for other in [
            &["job"][..],
            &["job", "status"],
            &["job", "--home", "h", "schedule", "on"],
            &["job", "--home", "h", "schedule", "run", "--system"],
            &["job", "schedule", "run"],
            &["job", "--home", "h", "check"],
        ] {
            assert_eq!(parse(&args(other)), None, "{other:?}");
        }
    }

    #[test]
    fn the_job_counts_the_console_client_beside_it_as_its_executable() {
        assert_eq!(
            client_beside(Path::new("/opt/pact/open-pact-client-job.exe")),
            PathBuf::from("/opt/pact/open-pact-client.exe")
        );
    }
}
