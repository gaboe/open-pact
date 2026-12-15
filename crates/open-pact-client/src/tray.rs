//! The LaunchAgent of the menu bar item (macOS). The app installs it, the uninstall and the item
//! itself remove it. One agent belongs to one home: its id carries the hash of the home path as
//! given, as the id of the job does. The agent holds no association with the app bundle: the job
//! has one, and one entry in System Settings must not switch both.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::home::Home;
use crate::schedule::{self, text, xml};

/// The exit code of `launchctl print` for a service that launchd does not hold.
const NO_SUCH_SERVICE: i32 = 113;

/// Set by a test of another crate: `Launchd::real` then gives none, so the test never reaches the
/// real launchd. A test of this crate has `cfg!(test)` for that.
static NO_LAUNCHD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Keeps the launchd of this user out of the rest of this process. Only a test calls it.
pub(crate) fn stub_out_launchd() {
    NO_LAUNCHD.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// The counter of the temporary file names of `write_file`.
static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The folder of the LaunchAgents of the user, the `launchctl` program and the launchd domain.
/// A test points all three at a temporary folder and a stub, so it never reaches the real launchd.
pub(crate) struct Launchd {
    agents: PathBuf,
    launchctl: PathBuf,
    domain: String,
}

impl Launchd {
    pub(crate) fn at(agents: PathBuf, launchctl: PathBuf, domain: String) -> Self {
        Self {
            agents,
            launchctl,
            domain,
        }
    }

    /// The launchd of this user. `None` off macOS: the other systems have no menu bar item yet.
    pub(crate) fn real() -> Result<Option<Self>> {
        // A test never reaches the real launchd: it builds a `Launchd::at` with a stub.
        if cfg!(test)
            || NO_LAUNCHD.load(std::sync::atomic::Ordering::SeqCst)
            || crate::claim::current_os()? != open_pact_core::Os::Macos
        {
            return Ok(None);
        }
        Ok(Some(Self::at(
            schedule::user_home()?.join("Library/LaunchAgents"),
            PathBuf::from("launchctl"),
            schedule::launch_domain()?,
        )))
    }

    fn plist_path(&self, label: &str) -> PathBuf {
        self.agents.join(format!("{label}.plist"))
    }

    fn target(&self, label: &str) -> String {
        format!("{}/{label}", self.domain)
    }

    fn launchctl(&self, args: &[&str]) -> Result<std::process::Output> {
        std::process::Command::new(&self.launchctl)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .with_context(|| format!("start {}", self.launchctl.display()))
    }

    /// Whether launchd holds the agent. Only the answer "no such service" (exit 113) is "not
    /// loaded": any other failure is an error that keeps what `launchctl` said, because treating
    /// it as "not loaded" would skip a bootout and report a running agent as removed.
    fn loaded(&self, target: &str) -> Result<bool> {
        let output = self.launchctl(&["print", target])?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(NO_SUCH_SERVICE) => Ok(false),
            _ => bail!(
                "launchctl print {target} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        }
    }

    /// Boots the agent out. A failure is fine when the agent is gone after it: launchd ends the
    /// caller too when the agent is the caller itself.
    fn bootout(&self, target: &str) -> Result<()> {
        let output = self.launchctl(&["bootout", target])?;
        if !output.status.success() && self.loaded(target)? {
            bail!(
                "launchctl bootout {target} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    /// Writes `text` to `path` through a new temporary file in the same folder and a rename. The
    /// temporary file is created exclusively under a name no other file has, so a link that was
    /// there is never followed, and a failed write leaves the file that was there.
    fn write_file(&self, path: &Path, text: &str) -> Result<()> {
        use std::io::Write;
        std::fs::create_dir_all(&self.agents)
            .with_context(|| format!("create {}", self.agents.display()))?;
        let mut temp = path.as_os_str().to_owned();
        temp.push(format!(
            ".{}-{}.tmp",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let temp = PathBuf::from(temp);
        // A name that another file holds fails here, and that file is left as it is.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .with_context(|| format!("write {}", path.display()))?;
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| std::fs::rename(&temp, path))
            .with_context(|| format!("write {}", path.display()));
        if written.is_err() {
            // Best effort: the error above is the one to report. Only a file this call made is here.
            std::fs::remove_file(&temp).ok();
        }
        written
    }

    /// `ensure` for a joined device, under the home lock that the uninstall holds: when the home
    /// is gone or not joined when the lock is taken, nothing is installed. `false` then.
    pub(crate) async fn ensure_joined(
        &self,
        home: &Home,
        tray: &Path,
        client: &Path,
    ) -> Result<bool> {
        let _lock = crate::home_lock::writer(&home.0).await?;
        self.ensure_enrolled(home, tray, client)
    }

    /// `ensure` for a joined device, for a caller that holds the home lock already.
    fn ensure_enrolled(&self, home: &Home, tray: &Path, client: &Path) -> Result<bool> {
        if home.read_text("enrolment.json")?.is_none() {
            return Ok(false);
        }
        self.ensure(&home.0, tray, client)
    }

    /// What the per-minute job does for an agent that is there: when the file differs from the
    /// one that `client` would write for the menu bar item beside it, the agent is rewritten and
    /// booted again, so an upgrade that moved the item (the bare helper into a helper app) never
    /// leaves the agent on a path that is gone. No file, no item beside `client`, or a file that
    /// is the wanted text make no `launchctl` call: only an agent that the owner has not hidden
    /// is there (the hide removes the file first), and the app installs a missing one when it
    /// opens. The caller holds the home lock. `true` when it rewrote the agent.
    pub(crate) fn refresh_beside(&self, home: &Home, client: &Path) -> Result<bool> {
        let Some(tray) = tray_beside(client) else {
            return Ok(false);
        };
        let home_path = absolute_home(&home.0)?;
        let label = label(&home_path)?;
        let Ok(current) = std::fs::read_to_string(self.plist_path(&label)) else {
            return Ok(false);
        };
        if current == plist(&label, &home_path, &tray, client)? {
            return Ok(false);
        }
        self.ensure_enrolled(home, &tray, client)
    }

    /// Installs or refreshes the agent of `home`. When the file has the wanted text and the agent
    /// is loaded, nothing changes (`false`). Otherwise it boots out the old agent (an error
    /// returns before anything is written), writes the new file, and boots the agent in. A
    /// failure after the bootout leaves no agent, and the next call installs it again. `true` when
    /// it changed something. A path inside App Translocation is refused: it is gone after the next
    /// reboot, and the agent would then stop with no message.
    pub(crate) fn ensure(&self, home: &Path, tray: &Path, client: &Path) -> Result<bool> {
        if tray
            .components()
            .any(|part| part.as_os_str() == "AppTranslocation")
        {
            bail!(
                "The menu bar item runs from a temporary copy of the app ({}). Move the app to the Applications folder, open it there, and try again.",
                tray.display()
            );
        }
        let home = &absolute_home(home)?;
        let label = label(home)?;
        let path = self.plist_path(&label);
        schedule::refuse_real_launch_agent(&path);
        let wanted = plist(&label, home, tray, client)?;
        let target = self.target(&label);
        let loaded = self.loaded(&target)?;
        let current = std::fs::read_to_string(&path).ok();
        let same = current.as_deref() == Some(wanted.as_str());
        if same && loaded {
            return Ok(false);
        }
        if loaded {
            self.bootout(&target)?;
        }
        if !same {
            self.write_file(&path, &wanted)?;
        }
        let output = self.launchctl(&["bootstrap", &self.domain, text(&path)?])?;
        if !output.status.success() {
            bail!(
                "launchctl bootstrap {} failed ({}): {}",
                path.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(true)
    }

    /// Removes the agent of `home`: the file first, the bootout last. When the item removes
    /// itself, the bootout ends its process, and with the file gone nothing starts it again at the
    /// next login. `true` when a file or a loaded agent was there. It takes no home lock: a check that the
    /// item started lives in a process group of its own, which the bootout does not end.
    pub(crate) fn remove_held(&self, home: &Path) -> Result<bool> {
        let label = label(home)?;
        let path = self.plist_path(&label);
        schedule::refuse_real_launch_agent(&path);
        let had_file = match std::fs::remove_file(&path) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).with_context(|| format!("remove {}", path.display())),
        };
        let target = self.target(&label);
        let loaded = self.loaded(&target)?;
        if loaded {
            self.bootout(&target)?;
        }
        Ok(had_file || loaded)
    }

    /// What the agent of `home` is and how it is written, when it is there. The uninstall list
    /// names it, and its run removes only an agent written the same way. The second part is the
    /// hash of the file text, or one of two words for a state with no readable file: `loaded`
    /// (launchd holds the agent of this home, whose id carries the hash of the home, and its file
    /// is gone: a bootout that failed after the file was removed) and `unreadable` (the path holds
    /// something that is not a readable file). `unreadable` makes a step whose run reports its
    /// error, so the owner sees what is left, and it never stops the whole list. With no file and
    /// a `launchctl print` that fails, nothing of ours is known there: no state, no step.
    pub(crate) fn observe(&self, home: &Path) -> Result<Option<(String, String)>> {
        let label = label(home)?;
        let path = self.plist_path(&label);
        Ok(match std::fs::read(&path) {
            Ok(bytes) => Some((
                format!("menu bar item ({})", path.display()),
                hex::encode(Sha256::digest(bytes)),
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match self.loaded(&self.target(&label)) {
                    Ok(true) => Some((
                        format!("menu bar item ({label}, loaded; its file is gone)"),
                        "loaded".into(),
                    )),
                    // Not loaded, or launchd cannot say: the same as no agent at all.
                    Ok(false) | Err(_) => None,
                }
            }
            Err(error) => Some((
                format!(
                    "menu bar item ({}; cannot be read: {error})",
                    path.display()
                ),
                "unreadable".into(),
            )),
        })
    }

    /// Refuses an agent that is written differently from the list the owner approved. A gone agent
    /// is fine.
    pub(crate) fn verify(&self, home: &Path, approved: Option<&str>) -> Result<()> {
        match (self.observe(home)?, approved) {
            (None, _) => Ok(()),
            (Some((_, now)), Some(approved)) if now == approved => Ok(()),
            (Some(_), _) => bail!(
                "The menu bar item is not the one in the list you approved. Nothing was removed. Run uninstall again for a new list."
            ),
        }
    }

    /// `remove` for the uninstall step: after `verify`.
    pub(crate) fn remove_approved(&self, home: &Path, approved: &str) -> Result<bool> {
        self.verify(home, Some(approved))?;
        self.remove_held(home)
    }
}

/// The menu bar item of the app that holds `client` in `Contents/Helpers`: its helper app
/// `open-pact-tray.app`. `None` when no such item is there, as for a client in `~/.local/bin`.
fn tray_beside(client: &Path) -> Option<PathBuf> {
    let tray = client
        .parent()?
        .join("open-pact-tray.app/Contents/MacOS/open-pact-tray");
    tray.is_file().then_some(tray)
}

/// The home as an absolute path, without following links, so the plist and the id never depend on
/// the folder that the caller runs in.
fn absolute_home(home: &Path) -> Result<PathBuf> {
    std::path::absolute(home).with_context(|| format!("absolute path of {}", home.display()))
}

/// The id of the agent of `home`, from its absolute path: the path that the agent starts the item
/// with, and that the item hashes again for its own check. A link in it is not followed, so a
/// folder that moves behind a link does not change the id of an agent that is registered.
pub(crate) fn label(home: &Path) -> Result<String> {
    let home = absolute_home(home)?;
    Ok(format!(
        "org.open-pact.tray.{}",
        schedule::home_hash(&home)?
    ))
}

fn plist(label: &str, home: &Path, tray: &Path, client: &Path) -> Result<String> {
    let args = [
        text(tray)?,
        "--home",
        text(home)?,
        "--client",
        text(client)?,
    ]
    .iter()
    .map(|arg| format!("<string>{}</string>", xml(arg)))
    .collect::<Vec<_>>()
    .join("\n");
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array>{args}</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>PathState</key><dict><key>{tray}</key><true/></dict></dict>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>ProcessType</key><string>Interactive</string>
</dict></plist>
"#,
        tray = xml(text(tray)?)
    ))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// A launchd of a temporary folder with a `launchctl` stub. The stub logs each call in
    /// `calls`, keeps "loaded" as a file, and writes into `bootout-saw` whether the agent file
    /// was still there at each bootout. A file `fail-bootout` makes it exit 1 at a bootout, as if
    /// launchd had ended the caller. A file `stuck-bootout` makes a bootout fail and leave the
    /// agent loaded. A file `print-error` makes a print fail with an error, not "no such service".
    struct Fixture {
        dir: tempfile::TempDir,
        launchd: Launchd,
        home: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::Builder::new()
                .prefix("open-pact-example-")
                .tempdir()
                .unwrap();
            let state = dir.path().join("state");
            std::fs::create_dir(&state).unwrap();
            let agents = dir.path().join("agents");
            let home = dir.path().join("home");
            std::fs::create_dir(&home).unwrap();
            let launchctl = dir.path().join("launchctl");
            let plist = agents.join(format!("{}.plist", label(&home).unwrap()));
            let state_text = state.display();
            std::fs::write(
                &launchctl,
                format!(
                    r#"#!/bin/sh
S='{state_text}'
echo "$1" >> "$S/calls"
case "$1" in
  print)
    if test -f "$S/print-error"; then echo 'Operation not permitted' >&2; exit 125; fi
    test -f "$S/loaded" || exit 113 ;;
  bootstrap) touch "$S/loaded" ;;
  bootout)
    if test -f '{plist}'; then echo present >> "$S/bootout-saw"; else echo gone >> "$S/bootout-saw"; fi
    if test -f "$S/stuck-bootout"; then exit 1; fi
    rm -f "$S/loaded"
    ! test -f "$S/fail-bootout" ;;
  *) exit 99 ;;
esac
"#,
                    plist = plist.display()
                ),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                launchd: Launchd::at(agents, launchctl, "gui/501".into()),
                dir,
                home,
            }
        }

        fn state(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.path().join("state").join(name)).unwrap_or_default()
        }

        fn calls(&self) -> Vec<String> {
            self.state("calls").lines().map(str::to_owned).collect()
        }

        fn plist_file(&self) -> PathBuf {
            self.launchd.plist_path(&label(&self.home).unwrap())
        }

        fn ensure(&self, tray: &str) -> Result<bool> {
            self.launchd.ensure(
                &self.home,
                Path::new(tray),
                Path::new("/Applications/Example.app/Contents/MacOS/open-pact-client"),
            )
        }
    }

    const TRAY: &str = "/Applications/Example.app/Contents/Helpers/open-pact-tray";

    #[test]
    fn the_agent_restarts_the_item_only_while_its_program_exists() {
        let fixture = Fixture::new();
        assert!(fixture.ensure(TRAY).unwrap());
        let file = std::fs::read_to_string(fixture.plist_file()).unwrap();
        let value = plist::Value::from_reader_xml(file.as_bytes()).unwrap();
        let dict = value.as_dictionary().unwrap();
        let keep = dict.get("KeepAlive").unwrap().as_dictionary().unwrap();
        let state = keep.get("PathState").unwrap().as_dictionary().unwrap();
        assert_eq!(
            state.get(TRAY).and_then(plist::Value::as_boolean),
            Some(true)
        );
        assert_eq!(
            dict.get("LimitLoadToSessionType")
                .and_then(plist::Value::as_string),
            Some("Aqua")
        );
        assert_eq!(
            dict.get("RunAtLoad").and_then(plist::Value::as_boolean),
            Some(true)
        );
        let args: Vec<_> = dict
            .get("ProgramArguments")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter_map(plist::Value::as_string)
            .collect();
        assert_eq!(args[0], TRAY);
        assert_eq!(args[1], "--home");
        assert_eq!(args[3], "--client");
        for absent in [
            "StartInterval",
            "AssociatedBundleIdentifiers",
            "StandardOutPath",
        ] {
            assert!(!dict.contains_key(absent), "{absent}");
        }
    }

    #[test]
    fn a_second_ensure_changes_nothing() {
        let fixture = Fixture::new();
        assert!(fixture.ensure(TRAY).unwrap());
        assert_eq!(fixture.calls(), ["print", "bootstrap"]);
        assert!(!fixture.ensure(TRAY).unwrap());
        assert_eq!(fixture.calls(), ["print", "bootstrap", "print"]);
    }

    #[test]
    fn a_changed_text_or_an_unloaded_agent_is_booted_again() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let moved = "/Applications/Other.app/Contents/Helpers/open-pact-tray";
        assert!(fixture.ensure(moved).unwrap());
        assert_eq!(
            fixture.calls(),
            ["print", "bootstrap", "print", "bootout", "bootstrap"]
        );
        std::fs::remove_file(fixture.dir.path().join("state/loaded")).unwrap();
        assert!(fixture.ensure(moved).unwrap());
        assert_eq!(
            fixture.calls().last().map(String::as_str),
            Some("bootstrap")
        );
    }

    /// The upgrade of an app that shipped the bare helper: the agent file names it as program and
    /// as watched path, and launchd holds the agent idle because that file is gone.
    #[test]
    fn an_agent_of_the_bare_helper_is_rewritten_to_the_helper_app() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let helper_app = "/Applications/Example.app/Contents/Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray";
        assert!(fixture.ensure(helper_app).unwrap());
        let file = std::fs::read_to_string(fixture.plist_file()).unwrap();
        let value = plist::Value::from_reader_xml(file.as_bytes()).unwrap();
        let dict = value.as_dictionary().unwrap();
        let program = dict
            .get("ProgramArguments")
            .and_then(plist::Value::as_array)
            .and_then(|args| args.first())
            .and_then(plist::Value::as_string);
        assert_eq!(program, Some(helper_app));
        let watched = dict
            .get("KeepAlive")
            .and_then(plist::Value::as_dictionary)
            .and_then(|keep| keep.get("PathState"))
            .and_then(plist::Value::as_dictionary)
            .unwrap();
        assert_eq!(watched.keys().collect::<Vec<_>>(), [helper_app]);
        assert_eq!(
            fixture.calls(),
            ["print", "bootstrap", "print", "bootout", "bootstrap"]
        );
    }

    /// An app that ships the menu bar item as a helper app, and the home of the fixture joined.
    /// Returns the client and the item of the app.
    fn app_with_item(fixture: &Fixture) -> (PathBuf, PathBuf) {
        let helpers = fixture.dir.path().join("Example.app/Contents/Helpers");
        let tray = helpers.join("open-pact-tray.app/Contents/MacOS/open-pact-tray");
        std::fs::create_dir_all(tray.parent().unwrap()).unwrap();
        std::fs::write(&tray, "").unwrap();
        let client = helpers.join("open-pact-client");
        std::fs::write(&client, "").unwrap();
        std::fs::write(fixture.home.join("enrolment.json"), "{}").unwrap();
        (client, tray)
    }

    fn refresh(fixture: &Fixture, client: &Path) -> Result<bool> {
        fixture
            .launchd
            .refresh_beside(&Home(fixture.home.clone()), client)
    }

    /// The upgrade that the open of the app never repaired: the per-minute job rewrites the agent
    /// of the bare helper to the helper app beside its own client.
    #[test]
    fn the_job_rewrites_an_agent_of_the_bare_helper_to_the_helper_app() {
        let fixture = Fixture::new();
        let (client, tray) = app_with_item(&fixture);
        let bare = client.with_file_name("open-pact-tray");
        fixture
            .launchd
            .ensure(&fixture.home, &bare, &client)
            .unwrap();
        assert!(refresh(&fixture, &client).unwrap());
        let file = std::fs::read_to_string(fixture.plist_file()).unwrap();
        assert!(
            file.contains(&format!("<string>{}</string>", tray.display())),
            "{file}"
        );
        assert!(
            !file.contains(&format!("<string>{}</string>", bare.display())),
            "{file}"
        );
        assert_eq!(
            fixture.calls(),
            ["print", "bootstrap", "print", "bootout", "bootstrap"]
        );
    }

    #[test]
    fn the_job_makes_no_launchctl_call_for_an_agent_that_matches() {
        let fixture = Fixture::new();
        let (client, tray) = app_with_item(&fixture);
        fixture
            .launchd
            .ensure(&fixture.home, &tray, &client)
            .unwrap();
        let before = fixture.calls();
        assert!(!refresh(&fixture, &client).unwrap());
        assert_eq!(fixture.calls(), before);
    }

    #[test]
    fn the_job_leaves_a_hidden_item_a_missing_item_and_an_unjoined_home_alone() {
        // Hidden: the hide removed the agent file, and the job does not make it again.
        let fixture = Fixture::new();
        let (client, _) = app_with_item(&fixture);
        assert!(!refresh(&fixture, &client).unwrap());
        assert!(!fixture.plist_file().exists());
        assert!(fixture.calls().is_empty());
        // No item beside the client: the old file stays as it is.
        let bare = client.with_file_name("open-pact-tray");
        fixture
            .launchd
            .ensure(&fixture.home, &bare, &client)
            .unwrap();
        let before = fixture.calls();
        let text = std::fs::read_to_string(fixture.plist_file()).unwrap();
        let direct = fixture.dir.path().join("bin/open-pact-client");
        std::fs::create_dir_all(direct.parent().unwrap()).unwrap();
        assert!(!refresh(&fixture, &direct).unwrap());
        assert_eq!(std::fs::read_to_string(fixture.plist_file()).unwrap(), text);
        assert_eq!(fixture.calls(), before);
        // A home that is not joined.
        std::fs::remove_file(fixture.home.join("enrolment.json")).unwrap();
        assert!(!refresh(&fixture, &client).unwrap());
        assert_eq!(std::fs::read_to_string(fixture.plist_file()).unwrap(), text);
        assert_eq!(fixture.calls(), before);
    }

    #[test]
    fn a_translocated_path_is_refused_and_writes_nothing() {
        let fixture = Fixture::new();
        let error = fixture
            .ensure("/private/var/folders/xx/AppTranslocation/ABC/d/Example.app/Contents/Helpers/open-pact-tray")
            .unwrap_err();
        assert!(format!("{error:#}").contains("temporary copy"), "{error:#}");
        assert!(!fixture.plist_file().exists());
        assert!(fixture.calls().is_empty());
    }

    #[test]
    fn the_file_is_gone_before_the_bootout() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        assert!(fixture.launchd.remove_held(&fixture.home).unwrap());
        assert_eq!(fixture.state("bootout-saw"), "gone\n");
        assert!(!fixture.plist_file().exists());
        assert!(!fixture.launchd.remove_held(&fixture.home).unwrap());
    }

    /// The item removes itself: launchd ends it at the bootout, so the bootout never reports.
    /// A bootout that fails for an agent that is gone is no failure.
    #[test]
    fn a_failed_bootout_of_a_gone_agent_is_fine_and_the_file_is_already_gone() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        std::fs::write(fixture.dir.path().join("state/fail-bootout"), "").unwrap();
        assert!(fixture.launchd.remove_held(&fixture.home).unwrap());
        assert_eq!(fixture.state("bootout-saw"), "gone\n");
        assert!(!fixture.plist_file().exists());
    }

    #[test]
    fn the_uninstall_removes_only_the_agent_it_listed() {
        let fixture = Fixture::new();
        assert_eq!(fixture.launchd.observe(&fixture.home).unwrap(), None);
        fixture.ensure(TRAY).unwrap();
        let (location, identity) = fixture.launchd.observe(&fixture.home).unwrap().unwrap();
        assert!(location.contains(".plist"), "{location}");
        let error = fixture
            .launchd
            .remove_approved(&fixture.home, "another-hash")
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("not the one in the list"),
            "{error:#}"
        );
        assert!(fixture.plist_file().exists());
        assert!(fixture.launchd.verify(&fixture.home, None).is_err());
        assert!(
            fixture
                .launchd
                .remove_approved(&fixture.home, &identity)
                .unwrap()
        );
        assert!(!fixture.plist_file().exists());
        fixture
            .launchd
            .verify(&fixture.home, Some(&identity))
            .unwrap();
    }

    #[test]
    fn each_home_has_its_own_agent() {
        let fixture = Fixture::new();
        let other = fixture.dir.path().join("other-home");
        std::fs::create_dir(&other).unwrap();
        let (one, two) = (label(&fixture.home).unwrap(), label(&other).unwrap());
        assert_ne!(one, two);
        assert!(one.starts_with("org.open-pact.tray."), "{one}");
        assert_eq!(one.len(), "org.open-pact.tray.".len() + 16);
    }

    #[test]
    fn a_home_behind_a_link_keeps_one_agent_for_ensure_remove_and_the_item() {
        let fixture = Fixture::new();
        let moved = fixture.dir.path().join("moved-home");
        std::fs::rename(&fixture.home, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &fixture.home).unwrap();
        assert_ne!(
            label(&fixture.home).unwrap(),
            label(&moved).unwrap(),
            "the id follows the path as given"
        );
        fixture.ensure(TRAY).unwrap();
        let text = std::fs::read_to_string(fixture.plist_file()).unwrap();
        assert!(
            text.contains(&format!("<string>{}</string>", fixture.home.display())),
            "{text}"
        );
        assert!(fixture.launchd.remove_held(&fixture.home).unwrap());
        assert!(!fixture.plist_file().exists());
        assert_eq!(fixture.launchd.observe(&fixture.home).unwrap(), None);
    }

    #[test]
    fn a_relative_home_is_written_as_an_absolute_path() {
        let fixture = Fixture::new();
        let relative = Path::new("relative-client-home");
        let absolute = std::path::absolute(relative).unwrap();
        fixture
            .launchd
            .ensure(
                relative,
                Path::new(TRAY),
                Path::new("/Applications/Example.app/Contents/MacOS/open-pact-client"),
            )
            .unwrap();
        let plist = fixture.launchd.plist_path(&label(&absolute).unwrap());
        let text = std::fs::read_to_string(plist).unwrap();
        assert!(
            text.contains(&format!("<string>{}</string>", absolute.display())),
            "{text}"
        );
        assert!(
            !text.contains("<string>relative-client-home</string>"),
            "{text}"
        );
    }

    #[test]
    fn a_stuck_bootout_leaves_the_loaded_agent_in_the_next_uninstall_list() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let (_, identity) = fixture.launchd.observe(&fixture.home).unwrap().unwrap();
        std::fs::write(fixture.dir.path().join("state/stuck-bootout"), "").unwrap();
        assert!(
            fixture
                .launchd
                .remove_approved(&fixture.home, &identity)
                .is_err()
        );
        assert!(!fixture.plist_file().exists());
        let (location, loaded) = fixture.launchd.observe(&fixture.home).unwrap().unwrap();
        assert_eq!(loaded, "loaded", "{location}");
        std::fs::remove_file(fixture.dir.path().join("state/stuck-bootout")).unwrap();
        assert!(
            fixture
                .launchd
                .remove_approved(&fixture.home, &loaded)
                .unwrap()
        );
        assert_eq!(fixture.launchd.observe(&fixture.home).unwrap(), None);
    }

    #[test]
    fn a_print_error_is_not_a_missing_service() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        std::fs::write(fixture.dir.path().join("state/print-error"), "").unwrap();
        let error = fixture.launchd.remove_held(&fixture.home).unwrap_err();
        assert!(
            format!("{error:#}").contains("Operation not permitted"),
            "{error:#}"
        );
        assert!(!fixture.calls().contains(&"bootout".to_owned()));
        assert!(fixture.ensure(TRAY).is_err());
        assert_eq!(fixture.launchd.observe(&fixture.home).unwrap(), None);
    }

    /// A home without the item, on a launchd that cannot answer for it: no file and no known
    /// agent, so the uninstall plan has no tray step and nothing fails.
    #[test]
    fn a_home_without_the_item_has_no_tray_step_when_launchd_cannot_answer() {
        let fixture = Fixture::new();
        std::fs::write(fixture.dir.path().join("state/print-error"), "").unwrap();
        assert_eq!(fixture.launchd.observe(&fixture.home).unwrap(), None);
        assert!(fixture.launchd.verify(&fixture.home, None).is_ok());
    }

    /// A file that another process made at the next temporary name survives a failed write: only
    /// a temporary file that this write created is removed.
    #[test]
    fn a_foreign_file_at_the_temporary_name_survives_a_failed_write() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let next = NEXT_TEMP.load(std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        let plist = fixture.plist_file().into_os_string();
        let foreign: Vec<PathBuf> = (next..next + 64)
            .map(|n| {
                let mut name = plist.clone();
                name.push(format!(".{pid}-{n}.tmp"));
                PathBuf::from(name)
            })
            .collect();
        for path in &foreign {
            std::fs::write(path, "mine").unwrap();
        }
        assert!(fixture.ensure(MOVED).is_err());
        for path in &foreign {
            assert_eq!(std::fs::read_to_string(path).unwrap(), "mine");
        }
    }

    #[test]
    fn an_equal_file_is_not_written_again_when_the_agent_is_not_loaded() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        std::fs::File::options()
            .write(true)
            .open(fixture.plist_file())
            .unwrap()
            .set_modified(old)
            .unwrap();
        std::fs::remove_file(fixture.dir.path().join("state/loaded")).unwrap();
        assert!(fixture.ensure(TRAY).unwrap());
        assert_eq!(
            fixture.calls().last().map(String::as_str),
            Some("bootstrap")
        );
        assert_eq!(
            std::fs::metadata(fixture.plist_file())
                .unwrap()
                .modified()
                .unwrap(),
            old
        );
    }

    const MOVED: &str = "/Applications/Other.app/Contents/Helpers/open-pact-tray";

    /// A bootout that fails leaves the old file and the loaded agent as they were, so the next
    /// call boots out and installs again instead of finding a new file next to an old agent.
    #[test]
    fn a_stuck_bootout_writes_nothing_and_the_next_ensure_replaces_the_agent() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let before = std::fs::read_to_string(fixture.plist_file()).unwrap();
        let stuck = fixture.dir.path().join("state/stuck-bootout");
        std::fs::write(&stuck, "").unwrap();
        assert!(fixture.ensure(MOVED).is_err());
        assert_eq!(
            std::fs::read_to_string(fixture.plist_file()).unwrap(),
            before
        );
        std::fs::remove_file(stuck).unwrap();
        assert!(fixture.ensure(MOVED).unwrap());
        assert!(
            std::fs::read_to_string(fixture.plist_file())
                .unwrap()
                .contains(MOVED)
        );
        assert_eq!(
            fixture.calls().last().map(String::as_str),
            Some("bootstrap")
        );
        assert_eq!(
            fixture.calls().iter().filter(|c| *c == "bootout").count(),
            2
        );
    }

    /// A write that fails after the bootout leaves the old file and no agent. The next call
    /// installs the agent again.
    #[test]
    #[allow(unsafe_code, reason = "geteuid FFI: one call, no pointers")]
    fn a_failed_write_leaves_no_agent_and_the_next_ensure_installs_it() {
        use std::os::unix::fs::PermissionsExt;
        // Root writes into a folder whatever its mode, so the forced write failure does not happen
        // under root and the test skips.
        // SAFETY: geteuid has no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let before = std::fs::read_to_string(fixture.plist_file()).unwrap();
        let agents = fixture.plist_file().parent().unwrap().to_path_buf();
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o500)).unwrap();
        let failed = fixture.ensure(MOVED);
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(failed.is_err());
        assert_eq!(fixture.calls(), ["print", "bootstrap", "print", "bootout"]);
        assert!(!fixture.dir.path().join("state/loaded").exists());
        assert_eq!(
            std::fs::read_to_string(fixture.plist_file()).unwrap(),
            before
        );
        assert!(fixture.ensure(MOVED).unwrap());
        assert!(fixture.dir.path().join("state/loaded").exists());
    }

    /// The write never follows a link at the old fixed temporary name, and leaves no temporary
    /// file behind.
    #[test]
    fn a_link_next_to_the_agent_file_is_never_written_through() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        let notes = fixture.dir.path().join("notes.txt");
        std::fs::write(&notes, "mine").unwrap();
        let mut old_temp = fixture.plist_file().into_os_string();
        old_temp.push(".tmp");
        std::os::unix::fs::symlink(&notes, &old_temp).unwrap();
        assert!(fixture.ensure(MOVED).unwrap());
        assert_eq!(std::fs::read_to_string(&notes).unwrap(), "mine");
        assert!(
            std::fs::read_to_string(fixture.plist_file())
                .unwrap()
                .contains(MOVED)
        );
        let leftovers = std::fs::read_dir(fixture.plist_file().parent().unwrap())
            .unwrap()
            .filter(|entry| {
                let path = entry.as_ref().unwrap().path();
                path.extension().is_some_and(|ext| ext == "tmp") && path != Path::new(&old_temp)
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn a_path_that_is_not_a_file_is_a_step_for_the_owner_not_a_failed_list() {
        let fixture = Fixture::new();
        std::fs::create_dir_all(fixture.plist_file()).unwrap();
        let (location, identity) = fixture.launchd.observe(&fixture.home).unwrap().unwrap();
        assert_eq!(identity, "unreadable", "{location}");
        assert!(
            fixture
                .launchd
                .remove_approved(&fixture.home, &identity)
                .is_err()
        );
    }

    #[tokio::test]
    async fn an_ensure_waits_for_the_uninstall_and_finds_the_home_gone() {
        let fixture = Fixture::new();
        let home = Home(fixture.home.clone());
        let client = Path::new("/Applications/Example.app/Contents/MacOS/open-pact-client");
        // Not joined: nothing is installed.
        assert!(
            !fixture
                .launchd
                .ensure_joined(&home, Path::new(TRAY), client)
                .await
                .unwrap()
        );
        assert!(fixture.calls().is_empty());
        std::fs::write(fixture.home.join("enrolment.json"), "{}").unwrap();
        let lock = crate::home_lock::exclusive(&fixture.home).unwrap();
        let ensure = fixture
            .launchd
            .ensure_joined(&home, Path::new(TRAY), client);
        tokio::pin!(ensure);
        // One poll while the lock is held: the ensure is pending on the lock, and nothing ran.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            std::future::Future::poll(ensure.as_mut(), &mut cx).is_pending(),
            "the ensure did not wait for the lock"
        );
        assert!(fixture.calls().is_empty());
        std::fs::remove_dir_all(&fixture.home).unwrap();
        drop(lock);
        let installed = ensure.await;
        assert!(!installed.unwrap());
        assert!(fixture.calls().is_empty());
        assert!(!fixture.plist_file().exists());
    }
}
