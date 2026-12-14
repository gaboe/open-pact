use crate::home::Home;
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// The owner's own choices, kept by the client. The owner changes them through the wizard and the
/// `schedule` command, never by editing the file.
pub(crate) const FILE: &str = "device.json";
/// The settings file of an earlier client. It is read only to explain where its values went.
pub(crate) const LEGACY_FILE: &str = "open-pact.toml";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RunAs {
    #[default]
    User,
    System,
}

/// Who runs the job of a device whose owner has not chosen yet. A new Windows device joined from an
/// elevated process runs it as SYSTEM, because only an elevated process can install that job. Every
/// other case keeps `saved`: the default, or what the owner chose.
pub(crate) fn default_run_as(windows: bool, elevated: bool, answered: bool, saved: RunAs) -> RunAs {
    if windows && elevated && !answered {
        RunAs::System
    } else {
        saved
    }
}

/// Where the notice about the ignored `open-pact.toml` was already shown. It has its own file, so a
/// notice never writes the owner's choices.
const NOTICE_FILE: &str = "legacy-notice.json";

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
struct LegacyNoticeGiven {
    #[serde(default)]
    check: bool,
    #[serde(default)]
    job: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Surface {
    Check,
    Job,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceConfig {
    /// The owner agreed to the automatic sending that the signed manifest describes.
    #[serde(default)]
    pub(crate) auto_send: bool,
    /// The owner said no to automatic sending: `schedule off`, `join --auto-send off` or an
    /// unchecked box. `accept` never turns sending on against it. It is never derived from
    /// `auto_send`: a job that failed to install leaves sending off without the owner's no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) owner_chose_off: bool,
    /// Windows only: who runs the scheduled job.
    #[serde(default)]
    pub(crate) run_as: RunAs,
    /// Older clients wrote the repository folders here. This client accepts the key, ignores its
    /// value and never writes it.
    #[serde(default, rename = "folders", skip_serializing)]
    pub(crate) _legacy_folders: serde::de::IgnoredAny,
    /// The owner went through wizard step 5, so `join` does not ask again. A file that an import
    /// or a command created leaves it false.
    #[serde(default)]
    pub(crate) setup_answered: bool,
    /// The owner chose a SYSTEM job in the wizard and it is not installed yet. `run_as` changes
    /// only when the install succeeds.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) system_job_pending: bool,
    /// What the owner approved when they signed, until the first send (step 6) is done. A join
    /// that waits for IT and resumes later does this and nothing else: not what the flags or the
    /// elevation of the later run would choose. A resume of the first send asks again when the
    /// signed manifest is not the one that the approval is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) join_approval: Option<JoinApproval>,
    /// A join stored its approval and step 5 has not finished. Only step 5 clears it: a join that
    /// ends early (`PlanChanged`, a failed install, a refusal) leaves it set, so `accept` leaves
    /// the job to the join even when the approval itself was dropped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) join_unfinished: bool,
    /// A claim of this device was accepted and its log checkpoint passed the verification. The
    /// first send (step 6) is done and asks nothing more. It is set under the claim lock, after the
    /// check, so a send that was cut off before the check never sets it. A file without it reads
    /// as false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) verified_send: bool,
}

/// The choices of wizard step 5 that the owner approved with the list they signed.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JoinApproval {
    /// The manifest the owner signed. An approval is for that manifest only: when the signed
    /// manifest is another one at resume (`accept` ran while the join waited), the approval does
    /// not apply and the owner approves the list again. A record without it applies to nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) manifest: Option<open_pact_core::ManifestHash>,
    pub(crate) auto_send: bool,
    pub(crate) run_as: RunAs,
    /// Older clients wrote the folders of the approved list here. Ignored and never written again.
    #[serde(default, rename = "folders", skip_serializing)]
    pub(crate) _legacy_folders: serde::de::IgnoredAny,
    /// The job that the list stops, because sending is off: the registration that the OS had when
    /// the owner approved. Step 5 stops it only while it is registered the same way, and a job
    /// that the list did not name asks again.
    #[serde(
        default,
        deserialize_with = "stopped_job",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) stops_job: Option<StoppedJob>,
}

/// An OS job that the approved list stops, as the OS registers it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoppedJob {
    pub(crate) id: String,
    /// How the OS registers the user job (see `schedule::installed_jobs`). A SYSTEM job has none:
    /// this account cannot read it, and an elevated command removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) identity: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) system: bool,
}

impl StoppedJob {
    /// The job as one text, for the comparison of what an app showed with what would run: its name,
    /// how the OS registers it, and whether it runs as SYSTEM.
    pub(crate) fn text(&self) -> String {
        format!(
            "{}; {}; {}",
            self.id,
            self.identity
                .as_deref()
                .unwrap_or("not readable by this account"),
            if self.system { "SYSTEM" } else { "user" }
        )
    }
}

/// Reads `stops_job`. A record that an earlier build wrote holds a flag instead of a job: it names
/// no job, and its missing manifest makes the whole approval void anyway.
fn stopped_job<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<StoppedJob>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Job(StoppedJob),
        #[allow(dead_code)]
        Flag(bool),
    }
    Ok(match Option::<Stored>::deserialize(deserializer)? {
        Some(Stored::Job(job)) => Some(job),
        Some(Stored::Flag(_)) | None => None,
    })
}

impl DeviceConfig {
    /// A join stored its approval and step 5 has not finished. A profile that an older client wrote
    /// has the approval and no `join_unfinished` key: an approval with no answered step 5 counts as
    /// unfinished too.
    pub(crate) fn join_is_unfinished(&self) -> bool {
        self.join_unfinished || (self.join_approval.is_some() && !self.setup_answered)
    }

    /// No file means no choices yet.
    pub(crate) fn load(home: &Home) -> Result<Self> {
        Ok(home.read_json(FILE)?.unwrap_or_default())
    }

    /// `load`, and on the first read of a home without `device.json` it carries over a SYSTEM job
    /// that an earlier client installed on Windows. `persist` saves the result; a preview leaves the
    /// home alone.
    pub(crate) fn load_or_migrate(home: &Home, persist: bool) -> Result<Self> {
        Self::migrate(home, persist, cfg!(windows))
    }

    fn migrate(home: &Home, persist: bool, windows: bool) -> Result<Self> {
        if let Some(config) = home.read_json(FILE)? {
            return Ok(config);
        }
        if !(windows && installed_system_job(home)) {
            return Ok(Self::default());
        }
        let config = Self {
            run_as: RunAs::System,
            ..Self::default()
        };
        if persist {
            config.save(home)?;
        }
        Ok(config)
    }

    pub(crate) fn save(&self, home: &Home) -> Result<()> {
        home.write(FILE, &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

fn legacy_value(home: &Home) -> Option<toml::Value> {
    let bytes = crate::home_fs::read(&home.file(LEGACY_FILE)).ok()?;
    Some(toml::Value::Table(
        String::from_utf8(bytes)
            .ok()
            .and_then(|text| toml::from_str::<toml::Table>(&text).ok())
            .unwrap_or_default(),
    ))
}

/// A SYSTEM job that an earlier client installed: its `schedule-applied.json` or its settings file
/// says so.
fn installed_system_job(home: &Home) -> bool {
    let applied = home
        .read_json::<serde_json::Value>(crate::schedule::APPLIED)
        .ok()
        .flatten();
    applied.is_some_and(|applied| applied["run_as"] == "system")
        || legacy_value(home).is_some_and(|value| {
            value
                .get("schedule")
                .and_then(|table| table.get("run_as"))
                .and_then(toml::Value::as_str)
                == Some("system")
        })
}

/// What to tell the owner, once per surface, when an `open-pact.toml` still sits in the home.
/// `config` is what the client read of the owner's choices after it carried the old ones over.
pub(crate) fn legacy_notice(
    home: &Home,
    surface: Surface,
    command: &str,
    config: &DeviceConfig,
) -> Option<String> {
    legacy_notice_with(
        home,
        surface,
        command,
        config,
        crate::machine::read_machine_client,
    )
}

/// `legacy_notice` with the machine client that the SYSTEM line names, read only when a line needs
/// it. A test passes the state that it wants instead of the one of the machine that runs it.
fn legacy_notice_with(
    home: &Home,
    surface: Surface,
    command: &str,
    config: &DeviceConfig,
    machine_client: impl FnOnce() -> crate::machine::MachineClient,
) -> Option<String> {
    let value = legacy_value(home)?;
    let mut given: LegacyNoticeGiven = home
        .read_json(NOTICE_FILE)
        .ok()
        .flatten()
        .unwrap_or_default();
    let flag = match surface {
        Surface::Check => &mut given.check,
        Surface::Job => &mut given.job,
    };
    if *flag {
        return None;
    }
    *flag = true;
    if let Ok(bytes) = serde_json::to_vec(&given) {
        let _ = home.write(NOTICE_FILE, &bytes);
    }
    let has = |table: &str, key: &str| value.get(table).and_then(|table| table.get(key)).is_some();
    let mut lines = vec![format!(
        "{LEGACY_FILE} is ignored now. This client keeps your choices in {FILE}, and the company's signed manifest holds the rest:"
    )];
    if has("schedule", "enabled") || has("schedule", "run_as") {
        lines.push(format!(
            "  [schedule] enabled, run_as: turn automatic sending on with `{command} schedule on`; on Windows add `--user` or `--system`"
        ));
    }
    if has("schedule", "mode") || has("schedule", "vpn_probe") || has("schedule", "vpn_probe_name")
    {
        lines.push(
            "  [schedule] mode, vpn_probe, vpn_probe_name: the company sets them in the signed manifest"
                .into(),
        );
    }
    if config.run_as == RunAs::System {
        lines.push(format!(
            "  An installed SYSTEM job was found. A SYSTEM job runs the machine client only, and this client does not change an older task. From an elevated PowerShell prompt run:\n    {}",
            crate::schedule::system_on_text_for(&home.0, &machine_client())
        ));
    }
    if value.get("report").is_some() {
        lines.push("  [report]: removed; the gateway receives claims".into());
    }
    lines.push(format!(
        "The file stays where it is. Delete it when you no longer need it: {}",
        home.file(LEGACY_FILE).display()
    ));
    Some(lines.join("\n"))
}

pub(crate) fn print_table(
    manifest: &open_pact_core::Manifest,
    os: open_pact_core::Os,
    results: &std::collections::BTreeMap<String, open_pact_core::ControlValue>,
) {
    println!("control | manifest requirement | result");
    for control in &manifest.body().controls {
        let requirement = control
            .required
            .get(&os)
            .map(ToString::to_string)
            .unwrap_or_else(|| "report only".into());
        let result = results
            .get(&control.id)
            .map(ToString::to_string)
            .unwrap_or_else(|| "-".into());
        println!("{} | {requirement} | {result}", control.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_owned());
        (dir, home)
    }

    #[test]
    fn only_an_elevated_new_windows_device_defaults_to_a_system_job() {
        for windows in [false, true] {
            for elevated in [false, true] {
                for answered in [false, true] {
                    for saved in [RunAs::User, RunAs::System] {
                        let expected = if windows && elevated && !answered {
                            RunAs::System
                        } else {
                            saved
                        };
                        assert_eq!(
                            default_run_as(windows, elevated, answered, saved),
                            expected,
                            "windows {windows}, elevated {elevated}, answered {answered}, saved {saved:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_missing_file_means_no_choices_yet() {
        let (_dir, home) = home();
        assert_eq!(DeviceConfig::load(&home).unwrap(), DeviceConfig::default());
        assert!(!DeviceConfig::default().auto_send);
    }

    #[test]
    fn choices_survive_a_save_and_load() {
        let (_dir, home) = home();
        let config = DeviceConfig {
            auto_send: true,
            run_as: RunAs::System,
            ..DeviceConfig::default()
        };
        config.save(&home).unwrap();
        assert_eq!(DeviceConfig::load(&home).unwrap(), config);
    }

    #[test]
    fn a_damaged_file_names_itself() {
        let (_dir, home) = home();
        std::fs::write(home.file(FILE), "{\"unknown\": 1}").unwrap();
        let error = format!("{:#}", DeviceConfig::load(&home).unwrap_err());
        assert!(error.contains(FILE), "{error}");
    }

    #[test]
    fn the_ignored_toml_is_explained_once_per_surface() {
        let (_dir, home) = home();
        let config = DeviceConfig::default();
        assert_eq!(
            legacy_notice(&home, Surface::Check, "client", &config,),
            None
        );
        std::fs::write(
            home.file(LEGACY_FILE),
            "[schedule]\nenabled = true\nrun_as = 'user'\nmode = 'vpn'\nvpn_probe = '10.0.0.1:443'\n[report]\ncollector = 'https://collector.example.org'\n",
        )
        .unwrap();
        let notice = legacy_notice(&home, Surface::Check, "client", &config).unwrap();
        for expected in [
            "open-pact.toml is ignored now",
            "[schedule] enabled, run_as: turn automatic sending on with `client schedule on`",
            "[schedule] mode, vpn_probe, vpn_probe_name: the company sets them",
            "[report]: removed",
        ] {
            assert!(notice.contains(expected), "{notice}");
        }
        assert!(
            !notice.contains("asks for"),
            "`schedule on` takes flags and asks nothing: {notice}"
        );
        assert_eq!(
            legacy_notice(&home, Surface::Check, "client", &config,),
            None
        );
        assert!(legacy_notice(&home, Surface::Job, "client", &config,).is_some());
        assert_eq!(legacy_notice(&home, Surface::Job, "client", &config,), None);
        assert!(home.file(LEGACY_FILE).exists(), "the owner's file stays");
        assert!(
            !home.file(FILE).exists(),
            "the notice flags have their own file and never create device.json"
        );
        assert!(home.file(NOTICE_FILE).exists());
    }

    #[test]
    fn an_unparseable_toml_is_still_ignored_with_a_notice() {
        let (_dir, home) = home();
        std::fs::write(home.file(LEGACY_FILE), "[schedule\n").unwrap();
        let notice =
            legacy_notice(&home, Surface::Check, "client", &DeviceConfig::default()).unwrap();
        assert!(notice.contains("ignored now") && !notice.contains("folders add"));
    }

    #[test]
    fn a_device_json_with_folders_loads_and_saves_without_them() {
        let (_dir, home) = home();
        std::fs::write(
            home.file(FILE),
            r#"{"auto_send":true,"run_as":"user","folders":["/srv/code"],"setup_answered":true}"#,
        )
        .unwrap();
        let config = DeviceConfig::load(&home).unwrap();
        assert!(config.auto_send && config.setup_answered);
        config.save(&home).unwrap();
        let text = std::fs::read_to_string(home.file(FILE)).unwrap();
        assert!(!text.contains("folders"), "{text}");
    }

    #[test]
    fn a_home_with_nothing_to_carry_over_gets_no_device_json() {
        let (_dir, home) = home();
        assert_eq!(
            DeviceConfig::migrate(&home, true, true).unwrap(),
            DeviceConfig::default()
        );
        std::fs::write(home.file(LEGACY_FILE), "[schedule]\nenabled = true\n").unwrap();
        DeviceConfig::migrate(&home, true, true).unwrap();
        assert!(!home.file(FILE).exists());
    }

    #[test]
    fn an_installed_system_job_keeps_run_as_system_on_windows() {
        for (name, content) in [
            (
                crate::schedule::APPLIED,
                "{\"run_as\":\"system\",\"executable\":\"C:/old/open-pact-client.exe\"}",
            ),
            (
                LEGACY_FILE,
                "[schedule]\nenabled = true\nrun_as = 'system'\n",
            ),
        ] {
            let (_dir, home) = home();
            std::fs::write(home.file(name), content).unwrap();
            let config = DeviceConfig::migrate(&home, true, true).unwrap();
            assert_eq!(config.run_as, RunAs::System, "{name}");
            assert_eq!(DeviceConfig::load(&home).unwrap().run_as, RunAs::System);
            let (_other_dir, other) = self::home();
            std::fs::write(other.file(name), content).unwrap();
            let elsewhere = DeviceConfig::migrate(&other, false, false).unwrap();
            assert_eq!(
                elsewhere.run_as,
                RunAs::User,
                "only Windows has SYSTEM jobs"
            );
        }
        let (_dir, home) = home();
        std::fs::write(home.file(crate::schedule::APPLIED), "{\"run_as\":\"user\"}").unwrap();
        assert_eq!(
            DeviceConfig::migrate(&home, true, true).unwrap().run_as,
            RunAs::User
        );
    }

    #[test]
    fn the_notice_names_no_line_that_runs_a_machine_client_that_cannot_be_read() {
        let (_dir, home) = home();
        std::fs::write(
            home.file(LEGACY_FILE),
            "[schedule]\nenabled = true\nrun_as = 'system'\n",
        )
        .unwrap();
        let config = DeviceConfig {
            run_as: RunAs::System,
            ..DeviceConfig::default()
        };
        let unreadable = || crate::machine::MachineClient::Unknown {
            reason: "the check printed no answer".into(),
        };
        let notice =
            legacy_notice_with(&home, Surface::Job, "client", &config, unreadable).unwrap();
        // A machine client that cannot be read gets the package fix alone, whatever machine runs
        // this test. `schedule::tests` covers the line that a usable machine client gets.
        assert!(
            notice.contains("elevated PowerShell prompt run")
                && notice.contains("Cannot read the machine client")
                && !notice.contains("schedule on --system"),
            "{notice}"
        );
    }
}
