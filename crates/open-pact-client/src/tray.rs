//! The LaunchAgent of the menu bar item (macOS). The app installs it, the uninstall and the item
//! itself remove it. One agent belongs to one home: its id carries the same hash as the id of the
//! job. The agent holds no association with the app bundle: the job has one, and one entry in
//! System Settings must not switch both.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::schedule::{self, text, xml};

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
        if crate::current_os()? != open_pact_core::Os::Macos {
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

    fn launchctl(&self, args: &[&str]) -> Result<bool> {
        Ok(std::process::Command::new(&self.launchctl)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .with_context(|| format!("start {}", self.launchctl.display()))?
            .status
            .success())
    }

    fn loaded(&self, target: &str) -> Result<bool> {
        self.launchctl(&["print", target])
    }

    /// Boots the agent out. A failure is fine when the agent is gone after it: launchd ends the
    /// caller too when the agent is the caller itself.
    fn bootout(&self, target: &str) -> Result<()> {
        if !self.launchctl(&["bootout", target])? && self.loaded(target)? {
            bail!("launchctl bootout {target} failed");
        }
        Ok(())
    }

    /// Installs or refreshes the agent of `home`. It writes the file only when the text differs
    /// and boots the agent only when the text changed or the agent is not loaded. `true` when it
    /// changed something. A path inside App Translocation is refused: it is gone after the next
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
        let label = label(home)?;
        let path = self.plist_path(&label);
        schedule::refuse_real_launch_agent(&path);
        let wanted = plist(&label, home, tray, client)?;
        let target = self.target(&label);
        let loaded = self.loaded(&target)?;
        if loaded && std::fs::read_to_string(&path).ok().as_deref() == Some(wanted.as_str()) {
            return Ok(false);
        }
        if loaded {
            self.bootout(&target)?;
        }
        std::fs::create_dir_all(&self.agents)
            .with_context(|| format!("create {}", self.agents.display()))?;
        std::fs::write(&path, wanted).with_context(|| format!("write {}", path.display()))?;
        if !self.launchctl(&["bootstrap", &self.domain, text(&path)?])? {
            bail!("launchctl bootstrap {} failed", path.display());
        }
        Ok(true)
    }

    /// Removes the agent of `home`: the file first, the bootout last. When the item removes
    /// itself, the bootout ends its process, and with the file gone nothing starts it again at the
    /// next login. `true` when a file or a loaded agent was there.
    pub(crate) fn remove(&self, home: &Path) -> Result<bool> {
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

    /// Where the agent file of `home` is and how it is written (the hash of its text), when it is
    /// there. The uninstall list names it, and its run removes only an agent written the same way.
    pub(crate) fn observe(&self, home: &Path) -> Result<Option<(String, String)>> {
        let path = self.plist_path(&label(home)?);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some((
                format!("menu bar item ({})", path.display()),
                hex::encode(Sha256::digest(bytes)),
            ))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
        }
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
        self.remove(home)
    }
}

/// The id of the agent of `home`.
fn label(home: &Path) -> Result<String> {
    let home = schedule::schedule_home(home, true)?;
    Ok(format!(
        "org.open-pact.tray.{}",
        schedule::home_hash(&home)?
    ))
}

fn plist(label: &str, home: &Path, tray: &Path, client: &Path) -> Result<String> {
    let home = schedule::schedule_home(home, true)?;
    let args = [
        text(tray)?,
        "--home",
        text(&home)?,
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
    /// launchd had ended the caller.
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
  print) test -f "$S/loaded" ;;
  bootstrap) touch "$S/loaded" ;;
  bootout)
    if test -f '{plist}'; then echo present >> "$S/bootout-saw"; else echo gone >> "$S/bootout-saw"; fi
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
        assert!(fixture.launchd.remove(&fixture.home).unwrap());
        assert_eq!(fixture.state("bootout-saw"), "gone\n");
        assert!(!fixture.plist_file().exists());
        assert!(!fixture.launchd.remove(&fixture.home).unwrap());
    }

    /// The item removes itself: launchd ends it at the bootout, so the bootout never reports.
    /// A bootout that fails for an agent that is gone is no failure.
    #[test]
    fn a_failed_bootout_of_a_gone_agent_is_fine_and_the_file_is_already_gone() {
        let fixture = Fixture::new();
        fixture.ensure(TRAY).unwrap();
        std::fs::write(fixture.dir.path().join("state/fail-bootout"), "").unwrap();
        assert!(fixture.launchd.remove(&fixture.home).unwrap());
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
}
