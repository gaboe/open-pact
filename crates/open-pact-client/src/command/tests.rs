use super::*;
use crate::session::{JoinChoices, Session};
use crate::test_support::{executable, listing};
use crate::{VPN_FILES, VPN_REMOVAL_MARKER, check, join, run};
use serde_json::json;
use std::process::ExitCode;
use std::time::Duration;

#[cfg(unix)]
#[test]
fn printed_home_argument_survives_posix_shell_parsing() {
    let path = Path::new("/tmp/client home's;$(fictional)");
    let quoted = shell_quote_arg(&path.display().to_string());
    let output = std::process::Command::new("sh")
        .args(["-c", &format!("printf %s {quoted}")])
        .output()
        .unwrap();
    assert!(output.status.success());
    let expected = path.to_string_lossy();
    assert_eq!(output.stdout, expected.as_bytes());
}

#[cfg(windows)]
#[test]
fn printed_home_argument_uses_powershell_quoting() {
    assert_eq!(shell_quote_arg("C:\\client home's"), "'C:\\client home''s'");
}

#[test]
fn every_command_chooses_what_it_does_to_the_home() {
    let join = |preview, json| Command::Join {
        invitation: Some("opi1:x".into()),
        yes: true,
        software_key: false,
        no_wait: false,
        preview,
        json,
        auto_send: None,
        confirm_first_send: None,
    };
    let check = |dry_run, json| Command::Check {
        dry_run,
        timings: false,
        json,
    };
    let on = |dry_run| Command::Schedule {
        command: schedule::Command::On {
            system: false,
            user: true,
            dry_run,
            user_home: None,
        },
    };
    let off = |dry_run| Command::Schedule {
        command: schedule::Command::Off {
            dry_run,
            system: false,
        },
    };
    let run_tick = |system| Command::Schedule {
        command: schedule::Command::Run {
            system,
            user_home: None,
        },
    };
    let log = |command| Command::Log { command };
    let table = [
        (join(false, false), HomeAccess::Writes),
        (join(false, true), HomeAccess::Writes),
        (join(true, false), HomeAccess::Reads),
        (check(false, false), HomeAccess::Writes),
        (check(false, true), HomeAccess::Writes),
        (check(true, false), HomeAccess::Reads),
        (
            Command::Accept {
                yes: true,
                preview: false,
                hash: None,
            },
            HomeAccess::Writes,
        ),
        (
            Command::Accept {
                yes: false,
                preview: true,
                hash: None,
            },
            HomeAccess::Reads,
        ),
        (on(false), HomeAccess::Writes),
        (on(true), HomeAccess::Reads),
        (off(false), HomeAccess::Writes),
        (off(true), HomeAccess::Reads),
        (run_tick(false), HomeAccess::Tick),
        (run_tick(true), HomeAccess::Own),
        (log(LogCommand::Head), HomeAccess::Reads),
        (
            log(LogCommand::Show {
                json: false,
                limit: None,
            }),
            HomeAccess::Reads,
        ),
        (
            log(LogCommand::Show {
                json: true,
                limit: Some(5),
            }),
            HomeAccess::Reads,
        ),
        (log(LogCommand::Prove { index: None }), HomeAccess::Writes),
        (Command::DeleteDeviceKey, HomeAccess::Writes),
        (
            Command::Uninstall {
                dry_run: true,
                yes: false,
                json: false,
            },
            HomeAccess::Reads,
        ),
        (
            Command::Uninstall {
                dry_run: false,
                yes: true,
                json: false,
            },
            HomeAccess::Own,
        ),
    ];
    for (command, access) in table {
        assert_eq!(home_access(&command), access, "{command:?}");
    }
}

#[tokio::test]
async fn a_writing_command_fails_while_another_holds_the_home_and_a_dry_run_takes_no_lock() {
    home_lock::set_wait_for_tests(Duration::from_millis(150));
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("client");
    let invoke = |command| Invocation {
        home: Some(home.clone()),
        insecure_dev: false,
        command,
    };
    let writing = [
        Command::Join {
            invitation: Some("opi1:x".into()),
            yes: true,
            software_key: false,
            no_wait: false,
            preview: false,
            json: false,
            auto_send: None,
            confirm_first_send: None,
        },
        Command::Join {
            invitation: Some("opi1:x".into()),
            yes: true,
            software_key: false,
            no_wait: true,
            preview: false,
            json: true,
            auto_send: None,
            confirm_first_send: None,
        },
        Command::Check {
            dry_run: false,
            timings: false,
            json: false,
        },
        Command::Check {
            dry_run: false,
            timings: false,
            json: true,
        },
        Command::Accept {
            yes: true,
            preview: false,
            hash: None,
        },
        Command::Schedule {
            command: schedule::Command::On {
                system: false,
                user: true,
                dry_run: false,
                user_home: None,
            },
        },
        Command::Schedule {
            command: schedule::Command::Off {
                dry_run: false,
                system: false,
            },
        },
        Command::Log {
            command: LogCommand::Prove { index: None },
        },
        Command::DeleteDeviceKey,
    ];
    let held = home_lock::exclusive(&home).unwrap();
    for command in writing {
        assert_eq!(home_access(&command), HomeAccess::Writes, "{command:?}");
        let error = run(invoke(command.clone()), &executable())
            .await
            .expect_err(&format!("{command:?} waits and then fails"));
        assert!(
            format!("{error:#}").contains("Nothing was changed"),
            "{command:?}: {error:#}"
        );
    }
    // A tick of the user job skips its run.
    let tick = Command::Schedule {
        command: schedule::Command::Run {
            system: false,
            user_home: None,
        },
    };
    assert_eq!(
        run(invoke(tick), &executable()).await.unwrap(),
        ExitCode::SUCCESS
    );
    assert!(!home.exists(), "nothing wrote the home");
    // An app reaches the same lock through its session.
    let session = Session::open(Some(home.clone()), executable()).unwrap();
    for error in [
        session.schedule(true).await.unwrap_err(),
        session.schedule(false).await.unwrap_err(),
        session.check().await.map(|_| ()).unwrap_err(),
        session.accept(None).await.unwrap_err(),
        session
            .join(
                "opi1:x",
                JoinChoices::default(),
                std::future::pending(),
                |_| {},
            )
            .await
            .map(|_| ())
            .unwrap_err(),
    ] {
        assert!(
            format!("{error:#}").contains("Nothing was changed"),
            "{error:#}"
        );
    }
    drop(held);
}

#[tokio::test]
async fn a_dry_run_makes_no_lock_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("client");
    let lock_file = home_lock::lock_path(&home);
    for command in [
        Command::Schedule {
            command: schedule::Command::Off {
                dry_run: true,
                system: false,
            },
        },
        Command::Uninstall {
            dry_run: true,
            yes: false,
            json: false,
        },
    ] {
        let _ = run(
            Invocation {
                home: Some(home.clone()),
                insecure_dev: false,
                command: command.clone(),
            },
            &executable(),
        )
        .await;
        assert!(!lock_file.exists(), "{command:?} made a lock file");
    }
}

#[tokio::test]
async fn a_command_that_reads_writes_nothing_where_the_vpn_files_are() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    // A home that an interrupted VPN install left: a removal that is marked and not finished, a
    // flat copy and a generation. A command that holds the home lock repairs it; no other one
    // does, whatever its flags say.
    std::fs::create_dir_all(home.file("vpn/111-22")).unwrap();
    std::fs::write(home.file("vpn/111-22/ca.pem"), "ca").unwrap();
    std::fs::write(home.file("vpn/111-22/vpn-cert.pem"), "certificate").unwrap();
    std::fs::write(home.file("vpn/current"), "111-22").unwrap();
    std::fs::write(home.file(VPN_REMOVAL_MARKER), "removing\n").unwrap();
    std::fs::write(home.file(VPN_FILES[0]), "interrupted flat copy").unwrap();
    let before = listing(dir.path());
    let commands = [
        Command::Check {
            dry_run: true,
            timings: false,
            json: false,
        },
        Command::Schedule {
            command: schedule::Command::Status,
        },
        Command::Schedule {
            command: schedule::Command::On {
                system: false,
                user: true,
                dry_run: true,
                user_home: None,
            },
        },
        Command::Schedule {
            command: schedule::Command::Off {
                dry_run: true,
                system: false,
            },
        },
        Command::Log {
            command: LogCommand::Head,
        },
        Command::Log {
            command: LogCommand::Show {
                json: true,
                limit: None,
            },
        },
        Command::Log {
            command: LogCommand::Show {
                json: false,
                limit: None,
            },
        },
        Command::Uninstall {
            dry_run: true,
            yes: false,
            json: true,
        },
    ];
    for command in commands {
        assert!(
            !recovers_vpn_first(&command),
            "{command:?} must not repair the VPN files"
        );
        let _ = run(
            Invocation {
                home: Some(home.0.clone()),
                insecure_dev: false,
                command: command.clone(),
            },
            &executable(),
        )
        .await;
        assert_eq!(
            listing(dir.path()),
            before,
            "{command:?} wrote a file, a marker or a lock file"
        );
    }
}
