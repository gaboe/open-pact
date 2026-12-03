//! `schedule fix-actions --dir <folder>`: the step of an update that moves the action of an
//! existing per-user task from the console client to the job program, before the task wakes again.
//!
//! It touches the action program and nothing else. The arguments of the task (its own `--home`),
//! its triggers and its enabled state stay, because it only calls `schtasks /Change /TR`, never
//! `/Create`. It makes no check, sends no report and writes nothing in a client home.

use std::path::Path;

use anyhow::{Context, Result, bail};

use super::{WINDOWS_CLIENT, WINDOWS_JOB_PROGRAM, windows_arg};

/// The start of the id of every task that `schedule on` registers (see `task_id`).
const TASK_PREFIX: &str = "org.open-pact.report.";

/// One `schtasks /Change` that moves the action of a task to the job program.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ActionFix {
    pub task: String,
    /// The whole command that `/TR` stores: the quoted job program, then the arguments as they were.
    pub command: String,
}

impl ActionFix {
    pub(super) fn schtasks_args(&self) -> Vec<String> {
        vec![
            "/Change".into(),
            "/TN".into(),
            self.task.clone(),
            "/TR".into(),
            self.command.clone(),
        ]
    }
}

/// The text of every `<tag>` element of `xml`: no nesting of one tag in itself, no namespace
/// prefix, as Task Scheduler writes a task.
fn elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find(&open) {
        let after = &rest[at + open.len()..];
        let Some(first) = after.chars().next() else {
            break;
        };
        if !(first == '>' || first == '/' || first.is_whitespace()) {
            rest = after;
            continue;
        }
        let Some(end) = after.find('>') else {
            break;
        };
        if after[..end].ends_with('/') {
            found.push("");
            rest = &after[end + 1..];
            continue;
        }
        let body = &after[end + 1..];
        let Some(stop) = body.find(&close) else {
            break;
        };
        found.push(&body[..stop]);
        rest = &body[stop + close.len()..];
    }
    found
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn runs_as_system(xml: &str) -> bool {
    let Some(principal) = elements(xml, "Principal").first().copied() else {
        return false;
    };
    let user = elements(principal, "UserId")
        .first()
        .map(|user| unescape(user).trim().to_ascii_lowercase())
        .unwrap_or_default();
    let logon = elements(principal, "LogonType")
        .first()
        .map(|kind| kind.trim().to_ascii_lowercase())
        .unwrap_or_default();
    logon == "serviceaccount"
        || matches!(
            user.as_str(),
            "s-1-5-18" | "system" | "nt authority\\system" | "localsystem"
        )
}

/// One folder name for comparing: Windows paths ignore case and the kind of separator.
fn folder_key(path: &str) -> String {
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// The change for the task `name` whose XML is `xml`, when its one action runs the console client
/// from `dir` and the job program of that folder exists. `None` for every other task: another
/// folder, another program, a SYSTEM task, a task with more than one action.
pub(super) fn plan(
    name: &str,
    xml: &str,
    dir: &str,
    exists: impl Fn(&Path) -> bool,
) -> Option<ActionFix> {
    let task = name.trim().trim_start_matches('\\');
    if !task.starts_with(TASK_PREFIX) || task.contains('\\') || runs_as_system(xml) {
        return None;
    }
    let actions = elements(xml, "Actions").first().copied()?;
    if actions.matches("<Exec").count() != 1
        || ["<ComHandler", "<SendEmail", "<ShowMessage"]
            .iter()
            .any(|other| actions.contains(other))
    {
        return None;
    }
    let exec = elements(actions, "Exec").first().copied()?;
    let command = unescape(elements(exec, "Command").first().copied()?);
    let command = command.trim();
    let program = command
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(command);
    let split = program.rfind(['\\', '/']).map_or(0, |index| index + 1);
    let (folder, file) = program.split_at(split);
    if !file.eq_ignore_ascii_case(WINDOWS_CLIENT) || folder_key(folder) != folder_key(dir) {
        return None;
    }
    let job = format!("{folder}{WINDOWS_JOB_PROGRAM}");
    if !exists(Path::new(&job)) {
        return None;
    }
    let arguments = elements(exec, "Arguments")
        .first()
        .map(|text| unescape(text))
        .unwrap_or_default();
    let arguments = arguments.trim();
    let command = if arguments.is_empty() {
        windows_arg(&job)
    } else {
        format!("{} {arguments}", windows_arg(&job))
    };
    Some(ActionFix {
        task: task.to_owned(),
        command,
    })
}

/// The task names that a `schtasks /Query /FO CSV /NH` listing holds and that start like ours.
fn our_tasks(listing: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in listing.lines() {
        let Some(rest) = line.trim().strip_prefix('"') else {
            continue;
        };
        let Some((name, _)) = rest.split_once('"') else {
            continue;
        };
        let name = name.trim_start_matches('\\');
        if name.starts_with(TASK_PREFIX) && !name.contains('\\') && !names.iter().any(|n| n == name)
        {
            names.push(name.to_owned());
        }
    }
    names
}

/// The whole step with the OS as arguments: `list` is the CSV listing of the tasks, `xml` the XML
/// of one task, `change` runs one `schtasks` command line. A failure of one task does not stop
/// the others; the error at the end names each one. Returns the tasks it changed.
pub(super) fn fix_with(
    dir: &str,
    exists: impl Fn(&Path) -> bool,
    list: impl FnOnce() -> Result<String>,
    xml: impl Fn(&str) -> Result<String>,
    change: impl Fn(&[String]) -> Result<()>,
) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    let mut failed = Vec::new();
    for name in our_tasks(&list().context("list the scheduled tasks")?) {
        let xml = match xml(&name) {
            Ok(xml) => xml,
            Err(error) => {
                failed.push(format!("{name}: {error:#}"));
                continue;
            }
        };
        // Text that did not read as UTF-8 could damage the arguments of the task: leave it.
        if xml.contains('\u{fffd}') {
            continue;
        }
        let Some(fix) = plan(&name, &xml, dir, &exists) else {
            continue;
        };
        match change(&fix.schtasks_args()) {
            Ok(()) => changed.push(name),
            Err(error) => failed.push(format!("{name}: {error:#}")),
        }
    }
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    Ok(changed)
}

/// Runs `schtasks.exe` hidden and returns what it printed. A test never reaches the real one.
fn schtasks(args: &[&str]) -> Result<String> {
    #[cfg(test)]
    {
        panic!("a test reached the real schtasks: {args:?}");
    }
    #[cfg(not(test))]
    {
        let program = crate::machine::system_schtasks();
        let output = crate::child_window::hide(&mut std::process::Command::new(&program))
            .args(args)
            .output()
            .with_context(|| format!("start {}", program.display()))?;
        if !output.status.success() {
            bail!(
                "schtasks.exe failed with code {:?}: {} {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// `schedule fix-actions --dir <dir>`. It does nothing off Windows.
pub(super) fn run(dir: &Path) -> Result<()> {
    if crate::current_os()? != open_pact_core::Os::Windows {
        return Ok(());
    }
    let dir = super::text(dir)?;
    let changed = fix_with(
        dir,
        Path::is_file,
        || schtasks(&["/Query", "/FO", "CSV", "/NH"]),
        |name| schtasks(&["/Query", "/TN", name, "/XML"]),
        |args| schtasks(&args.iter().map(String::as_str).collect::<Vec<_>>()).map(drop),
    )?;
    for name in changed {
        println!("Moved the action of {name} to {WINDOWS_JOB_PROGRAM}.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "C:\\Users\\Fictional\\AppData\\Local\\open-pact-desktop";

    fn task(command: &str, arguments: &str, principal: &str, enabled: bool) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
             <Triggers><TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><Enabled>true</Enabled></TimeTrigger></Triggers>\n\
             <Principals><Principal id=\"Author\">{principal}</Principal></Principals>\n\
             <Settings><Enabled>{enabled}</Enabled></Settings>\n\
             <Actions Context=\"Author\"><Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions>\n</Task>"
        )
    }

    const USER: &str = "<UserId>S-1-5-21-1-2-3-1001</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>";
    const SYSTEM: &str = "<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>";
    const NAME: &str = "\\org.open-pact.report.0123456789abcdef";

    fn present(_: &Path) -> bool {
        true
    }

    #[test]
    fn a_task_of_the_folder_gets_the_job_program_and_keeps_its_arguments() {
        let xml = task(
            &format!("\"{DIR}\\open-pact-client.exe\""),
            "\"--home\" \"D:\\Own &amp; Home\\pact\" \"schedule\" \"run\"",
            USER,
            true,
        );
        let fix = plan(NAME, &xml, DIR, present).unwrap();
        assert_eq!(
            fix,
            ActionFix {
                task: "org.open-pact.report.0123456789abcdef".into(),
                command: format!(
                    "\"{DIR}\\open-pact-client-job.exe\" \"--home\" \"D:\\Own & Home\\pact\" \"schedule\" \"run\""
                ),
            }
        );
        assert_eq!(
            fix.schtasks_args(),
            [
                "/Change",
                "/TN",
                "org.open-pact.report.0123456789abcdef",
                "/TR",
                fix.command.as_str()
            ]
        );
    }

    #[test]
    fn a_disabled_task_is_changed_the_same_way_and_never_enabled() {
        let xml = task(
            &format!("{DIR}\\Open-Pact-Client.EXE"),
            "--home C:\\h schedule run",
            USER,
            false,
        );
        let fix = plan(NAME, &xml, &DIR.to_uppercase().replace('\\', "/"), present).unwrap();
        let args = fix.schtasks_args().join(" ");
        assert!(
            !args.contains("/Create") && !args.contains("/ENABLE"),
            "{args}"
        );
        assert!(fix.command.ends_with(" --home C:\\h schedule run"));
    }

    #[test]
    fn tasks_that_are_not_ours_to_move_stay_as_they_are() {
        let args = "--home C:\\h schedule run";
        let console = format!("\"{DIR}\\open-pact-client.exe\"");
        // Another folder.
        let other = task("\"C:\\Other\\open-pact-client.exe\"", args, USER, true);
        assert!(plan(NAME, &other, DIR, present).is_none());
        // A folder that only starts like this one.
        let longer = task(
            &format!("\"{DIR}2\\open-pact-client.exe\""),
            args,
            USER,
            true,
        );
        assert!(plan(NAME, &longer, DIR, present).is_none());
        // The SYSTEM task, by SID and by name.
        assert!(plan(NAME, &task(&console, args, SYSTEM, true), DIR, present).is_none());
        let named = "<UserId>NT AUTHORITY\\SYSTEM</UserId>";
        assert!(plan(NAME, &task(&console, args, named, true), DIR, present).is_none());
        let service = "<UserId>fictional</UserId><LogonType>ServiceAccount</LogonType>";
        assert!(plan(NAME, &task(&console, args, service, true), DIR, present).is_none());
        // Already the job program, or another program of the folder.
        let job = task(
            &format!("\"{DIR}\\open-pact-client-job.exe\""),
            args,
            USER,
            true,
        );
        assert!(plan(NAME, &job, DIR, present).is_none());
        let admin = task(&format!("\"{DIR}\\open-pact-admin.exe\""), args, USER, true);
        assert!(plan(NAME, &admin, DIR, present).is_none());
        // A task of another program with a similar name, and a task in a folder.
        let mine = task(&console, args, USER, true);
        assert!(plan("\\Fictional Backup", &mine, DIR, present).is_none());
        assert!(plan("\\Folder\\org.open-pact.report.01", &mine, DIR, present).is_none());
        // No job program in the folder: the console client keeps the task.
        assert!(plan(NAME, &mine, DIR, |_| false).is_none());
        // More than one action.
        let two = mine.replace(
            "</Exec>",
            "</Exec><Exec><Command>C:\\x.exe</Command></Exec>",
        );
        assert!(plan(NAME, &two, DIR, present).is_none());
        assert!(plan(NAME, &mine, DIR, present).is_some());
    }

    #[test]
    fn the_listing_names_only_our_tasks_once() {
        let listing = "\"\\org.open-pact.report.0123456789abcdef\",\"N/A\",\"Ready\"\r\n\
                       \"\\Fictional Backup\",\"N/A\",\"Ready\"\r\n\
                       \"\\org.open-pact.report.0123456789abcdef\",\"N/A\",\"Ready\"\r\n\
                       \"\\Folder\\org.open-pact.report.1\",\"N/A\",\"Ready\"\r\n\
                       INFO: nothing\r\n";
        assert_eq!(
            our_tasks(listing),
            ["org.open-pact.report.0123456789abcdef"]
        );
        assert!(our_tasks("").is_empty());
    }

    #[test]
    fn the_step_changes_each_matching_task_and_nothing_else() {
        let console = format!("\"{DIR}\\open-pact-client.exe\"");
        let own = task(&console, "--home C:\\a schedule run", USER, true);
        let custom = task(&console, "--home D:\\b schedule run", USER, false);
        let other = task("\"C:\\Other\\open-pact-client.exe\"", "x", USER, true);
        let system = task(&console, "--home C:\\s schedule run", SYSTEM, true);
        let tasks = [
            ("org.open-pact.report.0000000000000001", own),
            ("org.open-pact.report.0000000000000002", custom),
            ("org.open-pact.report.0000000000000003", other),
            ("org.open-pact.report.0000000000000004", system),
        ];
        let listing: String = tasks
            .iter()
            .map(|(name, _)| format!("\"\\{name}\",\"N/A\",\"Ready\"\r\n"))
            .collect();
        let calls = std::cell::RefCell::new(Vec::new());
        let changed = fix_with(
            DIR,
            present,
            || Ok(listing),
            |name| Ok(tasks.iter().find(|(id, _)| *id == name).unwrap().1.clone()),
            |args| {
                calls.borrow_mut().push(args.to_vec());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            changed,
            [
                "org.open-pact.report.0000000000000001",
                "org.open-pact.report.0000000000000002"
            ]
        );
        let calls = calls.borrow();
        assert_eq!(calls.len(), 2);
        assert!(
            calls[1][4].ends_with(" --home D:\\b schedule run"),
            "{:?}",
            calls[1]
        );
        assert!(
            calls
                .iter()
                .all(|call| call[0] == "/Change" && call[3] == "/TR")
        );
    }

    #[test]
    fn nothing_to_do_is_a_success_and_one_failure_does_not_stop_the_others() {
        let none = fix_with(
            DIR,
            present,
            || Ok(String::new()),
            |_| unreachable!(),
            |_| unreachable!(),
        );
        assert!(none.unwrap().is_empty());
        let console = format!("\"{DIR}\\open-pact-client.exe\"");
        let xml = task(&console, "--home C:\\a schedule run", USER, true);
        let listing = "\"\\org.open-pact.report.0000000000000001\",\"N/A\",\"Ready\"\r\n\
                       \"\\org.open-pact.report.0000000000000002\",\"N/A\",\"Ready\"\r\n";
        let calls = std::cell::Cell::new(0);
        let error = fix_with(
            DIR,
            present,
            || Ok(listing.to_owned()),
            |_| Ok(xml.clone()),
            |_| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    bail!("access denied")
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(calls.get(), 2, "the second task was tried");
        assert!(format!("{error:#}").contains("access denied"));
        // A listing that fails is an error, not "nothing to do".
        assert!(
            fix_with(
                DIR,
                present,
                || bail!("no scheduler"),
                |_| unreachable!(),
                |_| { unreachable!() }
            )
            .is_err()
        );
    }

    #[test]
    fn text_that_did_not_read_as_utf8_is_left_alone() {
        let console = format!("\"{DIR}\\open-pact-client.exe\"");
        let xml = task(&console, "--home C:\\\u{fffd}a schedule run", USER, true);
        let listing = "\"\\org.open-pact.report.0000000000000001\",\"N/A\",\"Ready\"\r\n";
        let changed = fix_with(
            DIR,
            present,
            || Ok(listing.to_owned()),
            |_| Ok(xml.clone()),
            |_| unreachable!("a damaged argument is never written back"),
        )
        .unwrap();
        assert!(changed.is_empty());
    }
}
