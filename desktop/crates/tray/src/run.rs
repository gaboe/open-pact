//! The rules of the item that need no AppKit: its arguments, whether it may start, and when it
//! leaves. They are plain functions, so every OS tests them.

use std::path::{Path, PathBuf};

use open_pact_client::background::State;
use runner::lang::MenuBar;

/// `<client> --home <home> check`, as the tray starts it for Check now. It leads a process group of
/// its own: launchd ends every process of the group of the item at a bootout, and a check that a
/// hide or a removal meets must not go with it.
pub fn check_command(client: &Path, home: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(client);
    command
        .arg("--home")
        .arg(home)
        .arg("check")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command
}

/// The command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    /// The client home that the item shows.
    pub home: PathBuf,
    /// The installed `open-pact-client` that Check now runs. Not needed for `--dump-menu`.
    pub client: Option<PathBuf>,
    /// Build the menu, print it as JSON and exit. It makes no menu bar item.
    pub dump_menu: bool,
    /// With `--dump-menu`: show this state instead of the one the home has.
    pub state: Option<State>,
}

/// Reads the arguments after the program name. The error is the line to print.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut args = args.into_iter();
    let (mut home, mut client, mut dump_menu, mut state) = (None, None, false, None);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--home" => home = Some(PathBuf::from(value(&mut args, &arg)?)),
            "--client" => client = Some(PathBuf::from(value(&mut args, &arg)?)),
            "--state" => {
                let name = value(&mut args, &arg)?;
                state = Some(state_named(&name).ok_or(format!("unknown state: {name}"))?);
            }
            "--dump-menu" => dump_menu = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if state.is_some() && !dump_menu {
        return Err("--state works only with --dump-menu".into());
    }
    let home = home.ok_or("--home <folder> is required")?;
    if client.is_none() && !dump_menu {
        return Err("--client <program> is required".into());
    }
    Ok(Args {
        home,
        client,
        dump_menu,
        state,
    })
}

fn value(args: &mut impl Iterator<Item = String>, name: &str) -> Result<String, String> {
    args.next().ok_or(format!("{name} needs a value"))
}

fn state_named(name: &str) -> Option<State> {
    Some(match name {
        "ok" => State::Ok,
        "not_responding" => State::NotResponding,
        "turned_off" => State::TurnedOff,
        "not_set_up" => State::NotSetUp,
        "blocked" => State::Blocked,
        _ => return None,
    })
}

/// What the item does at its start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// Show the item.
    Run,
    /// launchd did not start it: leave at once. A copy that the owner starts by hand would add a
    /// second icon, and nothing would restart it.
    NotLaunchd,
    /// The owner hid the icon: remove the agent and leave. This covers an agent that an older app
    /// or a failed removal left behind.
    Hidden,
}

/// `service_name` is `XPC_SERVICE_NAME`, which launchd sets to the id of the agent it starts.
/// `label` is the id of this home's agent. The launchd check comes first, so a copy started by
/// hand never touches the agent.
pub fn start(service_name: Option<&str>, label: &str, menu_bar: MenuBar) -> Start {
    if service_name != Some(label) {
        Start::NotLaunchd
    } else if menu_bar == MenuBar::Hidden {
        Start::Hidden
    } else {
        Start::Run
    }
}

/// Which file a path is: device and inode.
pub type FileId = (u64, u64);

/// The identity of the file at `path`, or `None` when it is gone.
#[cfg(unix)]
pub fn file_id(path: &Path) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// The identity of the file at `path`. Only unix has one.
#[cfg(not(unix))]
pub fn file_id(_path: &Path) -> Option<FileId> {
    None
}

/// Why the item leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leave {
    /// The home is gone: remove the agent, then leave.
    HomeGone,
    /// An update replaced the program, or the app is gone: leave, and `KeepAlive` starts the new
    /// program while one exists.
    ProgramChanged,
}

/// Whether the item must leave. A program that is gone counts as a change. While a check runs it
/// stays, because the exit ends the check; the end of the check asks again.
pub fn leave(
    home_exists: bool,
    at_start: FileId,
    now: Option<FileId>,
    check_running: bool,
) -> Option<Leave> {
    if check_running {
        None
    } else if !home_exists {
        Some(Leave::HomeGone)
    } else if Some(at_start) != now {
        Some(Leave::ProgramChanged)
    } else {
        None
    }
}

/// The outermost `.app` folder that holds `exe`: the item is itself a helper app inside the app
/// that the menu opens.
pub fn app_bundle(exe: &Path) -> Option<&Path> {
    exe.ancestors()
        .filter(|part| part.extension().is_some_and(|ext| ext == "app"))
        .last()
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn the_check_runs_in_a_process_group_of_its_own() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let client = dir.path().join("client");
        // The stub writes its own process group and the arguments it got.
        std::fs::write(
            &client,
            "#!/bin/sh\nps -o pgid= -p $$ > \"$2/pgid\"\necho \"$@\" > \"$2/args\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o755)).unwrap();
        let status = super::check_command(&client, dir.path()).status().unwrap();
        assert!(status.success());
        let child: u32 = std::fs::read_to_string(dir.path().join("pgid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let ours = own_pgid();
        assert_ne!(child, ours, "the check leads a group of its own");
        let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
        assert_eq!(
            args.trim(),
            format!("--home {} check", dir.path().display())
        );
    }

    /// The group of this process, read the way the stub reads its own.
    #[cfg(unix)]
    fn own_pgid() -> u32 {
        let out = std::process::Command::new("ps")
            .args(["-o", "pgid=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    use super::*;

    fn args(list: &[&str]) -> Result<Args, String> {
        parse(list.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn a_run_needs_a_home_and_a_client() {
        assert!(args(&["--home", "/h"]).is_err());
        assert!(args(&["--client", "/c"]).is_err());
        let run = args(&["--home", "/h", "--client", "/c"]).unwrap();
        assert_eq!(run.client, Some(PathBuf::from("/c")));
        assert!(!run.dump_menu);
    }

    #[test]
    fn a_menu_dump_needs_no_client_and_may_name_a_state() {
        let dump = args(&["--home", "/h", "--dump-menu", "--state", "blocked"]).unwrap();
        assert_eq!(dump.state, Some(State::Blocked));
        assert_eq!(dump.client, None);
        assert!(args(&["--home", "/h", "--client", "/c", "--state", "ok"]).is_err());
        assert!(args(&["--home", "/h", "--dump-menu", "--state", "green"]).is_err());
        assert!(args(&["--home", "/h", "--dump-menu", "--bogus"]).is_err());
    }

    #[test]
    fn only_launchd_starts_the_item_and_a_hidden_icon_stays_away() {
        let label = "org.open-pact.tray.0123456789abcdef";
        assert_eq!(start(None, label, MenuBar::Shown), Start::NotLaunchd);
        assert_eq!(
            start(
                Some("application.com.apple.Terminal"),
                label,
                MenuBar::Hidden
            ),
            Start::NotLaunchd
        );
        assert_eq!(start(Some(label), label, MenuBar::Shown), Start::Run);
        assert_eq!(start(Some(label), label, MenuBar::Hidden), Start::Hidden);
    }

    #[test]
    fn the_item_leaves_for_a_gone_home_and_a_changed_or_gone_program() {
        let before = (1, 10);
        assert_eq!(leave(true, before, Some(before), false), None);
        assert_eq!(
            leave(false, before, Some(before), false),
            Some(Leave::HomeGone)
        );
        assert_eq!(
            leave(true, before, Some((1, 11)), false),
            Some(Leave::ProgramChanged)
        );
        assert_eq!(
            leave(true, before, None, false),
            Some(Leave::ProgramChanged)
        );
    }

    #[test]
    fn a_running_check_keeps_the_item_until_it_ends() {
        let before = (1, 10);
        assert_eq!(leave(false, before, Some(before), true), None);
        assert_eq!(leave(true, before, Some((1, 11)), true), None);
        assert_eq!(leave(true, before, None, true), None);
    }

    #[test]
    fn the_app_is_the_bundle_that_holds_the_item() {
        let exe = Path::new(
            "/Applications/Example.app/Contents/Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray",
        );
        assert_eq!(
            app_bundle(exe),
            Some(Path::new("/Applications/Example.app")),
            "the outer app, not the helper app of the item"
        );
        assert_eq!(app_bundle(Path::new("/usr/local/bin/open-pact-tray")), None);
    }
}
