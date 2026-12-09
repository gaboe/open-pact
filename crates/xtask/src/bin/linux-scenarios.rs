//! Runs inside the Linux test containers: the scenarios of the Linux v3.1 checks. With the
//! argument journal-fixture <message> it plays a ClamAV on-access scanner for the systemd test.

#[cfg(unix)]
mod unix {
    use anyhow::{Context, Result, bail, ensure};
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const TOOLS: &str = "/tmp/linux-v31-tools";

    struct Scenarios {
        boot_auth_unknown: bool,
        path: String,
    }

    fn command(args: &[&str], input: Option<&str>, path: &str) -> Result<String> {
        let mut child = Command::new(args[0])
            .args(&args[1..])
            .env("PATH", path)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("start {}", args[0]))?;
        if let Some(input) = input {
            child.stdin.take().unwrap().write_all(input.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        ensure!(
            out.status.success(),
            "{} failed: {}{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn write(path: &str, text: &str) -> Result<()> {
        if let Some(parent) = Path::new(path).parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(fs::write(path, text)?)
    }

    fn touch(path: &str) -> Result<()> {
        if let Some(parent) = Path::new(path).parent() {
            fs::create_dir_all(parent)?;
        }
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(())
    }

    fn home() -> String {
        std::env::var("HOME").unwrap_or_else(|_| "/root".into())
    }

    impl Scenarios {
        fn command(&self, args: &[&str]) -> Result<String> {
            command(args, None, &self.path)
        }

        fn check(&self, name: &str, expected: &[(&str, &str)], user: Option<&str>) -> Result<()> {
            let mut args = vec![
                "open-pact-checks",
                "print_run_all_on_this_machine",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ];
            if let Some(user) = user {
                args.splice(0..0, ["runuser", "-u", user, "--"]);
            }
            let output = self.command(&args)?;
            let mut values = HashMap::new();
            for line in output.lines() {
                if let Some((key, value)) = line.split_once(" = ") {
                    values.insert(
                        key.split_whitespace().last().unwrap_or("").to_string(),
                        value.to_string(),
                    );
                }
            }
            let mut resolved = Vec::new();
            for (key, want) in expected {
                let want = if *key == "preboot_auth" && self.boot_auth_unknown {
                    "unknown"
                } else {
                    want
                };
                ensure!(
                    values.get(*key).map(String::as_str) == Some(want),
                    "{name}: {key} is {:?}, want {want}\n{output}",
                    values.get(*key)
                );
                resolved.push(format!("{key:?}: {want:?}"));
            }
            println!("PASS {name}: {{{}}}", resolved.join(", "));
            Ok(())
        }

        fn marker(&self, expected: &str) -> Result<()> {
            let output = self.command(&[
                "open-pact-checks",
                "print_linux_detection_marker",
                "--ignored",
                "--nocapture",
            ])?;
            ensure!(
                output.contains(&format!("linux_detection_marker = {expected}")),
                "{output}"
            );
            println!("PASS detection marker {expected}");
            Ok(())
        }

        fn shim(&self, name: &str, body: &str) -> Result<()> {
            fs::create_dir_all(TOOLS)?;
            let path = format!("{TOOLS}/{name}");
            fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
            Ok(())
        }

        /// A shim that prints a JSON block device tree.
        fn lsblk(&self, tree: &Value) -> Result<()> {
            self.shim("lsblk", &format!("cat <<'TREE'\n{tree}\nTREE"))
        }

        /// The tree plus a plain filesystem answer for a call without --json.
        fn lsblk_plain(&self, tree: &Value) -> Result<()> {
            self.shim("lsblk", &format!("case \"$*\" in *--json*) cat <<'TREE'\n{tree}\nTREE\n;; *) echo \"part ext4\";; esac"))
        }
    }

    fn luks_volume(s: &Scenarios, path: &str, key_input: &str, extra: &[&str]) -> Result<()> {
        let file = fs::File::create(path)?;
        file.set_len(32 * 1024 * 1024)?;
        let mut args = vec![
            "cryptsetup",
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
        ];
        args.extend(extra);
        args.push(path);
        command(&args, Some(key_input), &s.path)?;
        Ok(())
    }

    fn scenarios() -> Result<()> {
        let boot_auth_unknown = match fs::read("/proc/cmdline") {
            Err(error) => {
                println!("HOST /proc/cmdline unreadable ({error}); boot-auth cases expect unknown");
                true
            }
            Ok(cmdline) => {
                let luks = cmdline.windows(4).any(|w| w == b"luks");
                println!(
                    "HOST /proc/cmdline {}; boot-auth cases expect {}",
                    if luks {
                        "contains luks"
                    } else {
                        "does not contain luks"
                    },
                    if luks {
                        "unknown"
                    } else {
                        "fixture expectations"
                    }
                );
                luks
            }
        };
        let s = Scenarios {
            boot_auth_unknown,
            path: format!("{TOOLS}:{}", std::env::var("PATH").unwrap_or_default()),
        };
        let unknown: Vec<(&str, &str)> = [
            "password_set",
            "antimalware_active_threats",
            "antimalware_full_scan_age_days",
            "web_protection",
        ]
        .iter()
        .map(|k| (*k, "unknown"))
        .collect();
        let with_unknown = |extra: &[(&'static str, &'static str)]| -> Vec<(&str, &str)> {
            extra
                .iter()
                .copied()
                .chain(unknown.iter().copied())
                .collect()
        };
        s.check(
            "container without systemd manager",
            &with_unknown(&[
                ("os_auto_updates", "unknown"),
                ("antimalware_realtime", "unknown"),
            ]),
            None,
        )?;
        s.command(&["useradd", "-m", "fictional-standard"])?;
        s.command(&["useradd", "-m", "fictional-admin"])?;
        s.command(&[
            "runuser",
            "-u",
            "fictional-standard",
            "--",
            "open-pact-checks",
            "original_name_preserves_platform_lookup_for_all_script_formats",
            "--nocapture",
        ])?;
        println!("PASS unprivileged PATH permission and interpreter fallback");
        let debian = Path::new("/etc/debian_version").exists();
        let group = if debian { "sudo" } else { "wheel" };
        s.command(&["usermod", "-aG", group, "fictional-admin"])?;
        s.check(
            "standard account",
            &[("work_account", "standard")],
            Some("fictional-standard"),
        )?;
        s.check(
            "admin group account",
            &[("work_account", "admin")],
            Some("fictional-admin"),
        )?;

        // Only the manager is simulated here. apt-config and DNF read real files.
        let unit = if debian {
            "apt-daily-upgrade.timer"
        } else {
            "dnf5-automatic.timer"
        };
        let timer = |active: &str| {
            s.shim("systemctl", &format!("case \"$*\" in *{unit}*) printf \"LoadState=loaded\\nUnitFileState=enabled\\nActiveState={active}\\n\";; *) echo LoadState=not-found;; esac"))
        };
        let config = if debian {
            "/etc/apt/apt.conf.d/zz-fictional-v31"
        } else {
            "/etc/dnf/automatic.conf"
        };
        write(
            config,
            if debian {
                "APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Enable \"1\";\n"
            } else {
                "[commands]\napply_updates = yes\n"
            },
        )?;
        timer("active")?;
        s.check(
            "enabled active install timer",
            &[("os_auto_updates", "on")],
            None,
        )?;
        write(
            config,
            if debian {
                "APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Enable \"0\";\n"
            } else {
                "[commands]\napply_updates = no\n"
            },
        )?;
        s.check(
            "installation disabled in config",
            &[("os_auto_updates", "off")],
            None,
        )?;
        timer("inactive")?;
        s.check("inactive timer", &[("os_auto_updates", "off")], None)?;

        // Linux cannot prove on-access scanning, so antimalware_realtime is unknown whether or not a process
        // named clamonacc runs. The named process is a copied sleep executable: it must not change the value.
        fs::copy("/usr/bin/sleep", "/tmp/clamonacc")?;
        let mut process = Command::new("/tmp/clamonacc").arg("120").spawn()?;
        let present = s.check(
            "clamonacc process present",
            &[("antimalware_realtime", "unknown")],
            None,
        );
        let _ = process.kill();
        let _ = process.wait();
        present?;
        s.check(
            "clamonacc process absent",
            &[("antimalware_realtime", "unknown")],
            None,
        )?;

        let entry = json!({"_COMM": "clamonacc", "MESSAGE": "/fictional/sample: Fictional.Test FOUND", "__REALTIME_TIMESTAMP": "1700000000123456"});
        s.shim("journalctl", &format!("cat <<'ENTRY'\n{entry}\nENTRY"))?;
        s.marker("Read(Some(1700000000123456))")?;
        s.shim("journalctl", "exit 1")?;
        s.marker("Read(None)")?;
        s.shim("journalctl", "echo 'Hint: permission denied' >&2; exit 0")?;
        s.marker("Unknown")?;

        // Real LUKS metadata needs no loop device and contains no volume key.
        let volume = "/tmp/fictional-luks.img";
        luks_volume(&s, volume, "fictional-test-key", &["--key-file", "-"])?;
        let metadata: Value = serde_json::from_str(&s.command(&[
            "cryptsetup",
            "luksDump",
            "--dump-json-metadata",
            volume,
        ])?)?;
        ensure!(
            metadata["keyslots"]
                .as_object()
                .is_some_and(|k| !k.is_empty())
                && metadata["tokens"].as_object().is_some_and(|t| t.is_empty()),
            "{metadata}"
        );
        let mut root = json!({"blockdevices": [{"name": "/dev/mapper/fictional-root", "type": "crypt", "fstype": "ext4", "mountpoints": ["/"], "children": [{"name": volume, "type": "loop", "fstype": "crypto_LUKS", "mountpoints": [null]}]}]});
        s.lsblk(&root)?;
        write("/etc/crypttab", "fictional-root UUID=fictional none luks\n")?;
        s.check(
            "crypttab cannot exclude automatic default keys",
            &[("preboot_auth", "unknown")],
            None,
        )?;
        let key = "/etc/cryptsetup-keys.d/fictional-root.key";
        write(key, "fictional-test-key")?;
        s.command(&[
            "cryptsetup",
            "open",
            "--test-passphrase",
            "--key-file",
            key,
            volume,
        ])?;
        s.check(
            "automatic default key unlock",
            &[("preboot_auth", "unknown")],
            None,
        )?;
        fs::remove_file(key)?;
        write(
            "/etc/crypttab",
            "fictional-root UUID=fictional none try-empty-password=yes\n",
        )?;
        let empty_volume = "/tmp/fictional-empty.img";
        luks_volume(&s, empty_volume, "\n", &["--force-password"])?;
        command(
            &["cryptsetup", "open", "--test-passphrase", empty_volume],
            Some("\n"),
            &s.path,
        )?;
        root["blockdevices"][0]["children"][0]["name"] = json!(empty_volume);
        s.lsblk(&root)?;
        s.check(
            "automatic empty password cannot require secret",
            &[("preboot_auth", "unknown")],
            None,
        )?;
        root["blockdevices"][0]["children"][0]["name"] = json!(volume);
        s.lsblk(&root)?;
        for options in [
            "tpm2-device=auto,tpm2-pin=yes",
            "fido2-device=auto,fido2-cid=fictional,fido2-pin=yes",
        ] {
            write(
                "/etc/crypttab",
                &format!("fictional-root UUID=fictional - {options}\n"),
            )?;
            s.check(
                "manual hardware PIN",
                &[("preboot_auth", "user_secret")],
                None,
            )?;
        }
        for value in ["1", "yes", "y", "true", "t", "on", "TRUE", "Y"] {
            for options in [
                format!("tpm2-device=auto,tpm2-pin={value}"),
                format!("fido2-cid=ZmljdGlvbmFs,fido2-pin={value}"),
            ] {
                write(
                    "/etc/crypttab",
                    &format!("fictional-root UUID=fictional - {options}\n"),
                )?;
                s.check(
                    &format!("manual PIN spelling {options}"),
                    &[("preboot_auth", "user_secret")],
                    None,
                )?;
                write(
                    "/etc/crypttab",
                    &format!(
                        "fictional-root UUID=fictional - {options},try-empty-password={value}\n"
                    ),
                )?;
                s.check(
                    &format!("automatic empty-password spelling {value}"),
                    &[("preboot_auth", "unknown")],
                    None,
                )?;
            }
        }
        for options in [
            "tpm2-device=auto,fido2-pin=yes",
            "fido2-cid=ZmljdGlvbmFs,tpm2-pin=yes",
        ] {
            write(
                "/etc/crypttab",
                &format!("fictional-root UUID=fictional - {options}\n"),
            )?;
            s.check(
                "PIN for another unlock source",
                &[("preboot_auth", "hardware_only")],
                None,
            )?;
        }
        let salt = "/tmp/fictional-fido2-salt";
        fs::write(salt, b"fictional-salt-data-for-fido2-test")?;
        s.shim("findmnt", "echo /dev/fictional-plain")?;
        s.lsblk_plain(&root)?;
        write(
            "/etc/crypttab",
            &format!("fictional-root UUID=fictional {salt} fido2-cid=ZmljdGlvbmFs,fido2-pin=yes\n"),
        )?;
        s.check(
            "implied FIDO2 device with salt on plain filesystem",
            &[("preboot_auth", "user_secret")],
            None,
        )?;
        root["blockdevices"].as_array_mut().unwrap().push(
        json!({"name": "/dev/zram0", "type": "disk", "fstype": "swap", "mountpoints": ["[SWAP]"]}),
    );
        s.lsblk(&root)?;
        s.check(
            "RAM-only swap preserves required hardware PIN",
            &[("preboot_auth", "user_secret")],
            None,
        )?;
        *root["blockdevices"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap() = json!({"name": "/dev/fictional-swap", "type": "part", "fstype": "swap", "mountpoints": ["[SWAP]"]});
        s.lsblk(&root)?;
        s.check(
            "plain persistent swap still removes boot protection",
            &[("preboot_auth", "none")],
            None,
        )?;
        root["blockdevices"].as_array_mut().unwrap().pop();
        s.lsblk(&root)?;
        write(
            "/etc/crypttab",
            "fictional-root UUID=fictional - tpm2-device=auto\n",
        )?;
        s.check(
            "boot TPM unlock",
            &[("preboot_auth", "hardware_only")],
            None,
        )?;
        write(
            "/etc/crypttab",
            "fictional-root UUID=fictional - fido2-device=auto\n",
        )?;
        s.check(
            "boot FIDO unlock",
            &[("preboot_auth", "hardware_only")],
            None,
        )?;
        write("/etc/crypttab", "fictional-root UUID=fictional - clevis\n")?;
        s.check(
            "boot clevis unlock",
            &[("preboot_auth", "hardware_only")],
            None,
        )?;
        fs::remove_file("/etc/crypttab")?;
        s.check("missing boot mapping", &[("preboot_auth", "unknown")], None)?;
        write("/etc/crypttab", "fictional-root UUID=fictional none luks\n")?;
        fs::set_permissions("/etc/crypttab", fs::Permissions::from_mode(0o600))?;
        s.check(
            "unreadable boot configuration",
            &[("preboot_auth", "unknown")],
            Some("fictional-standard"),
        )?;
        fs::set_permissions("/etc/crypttab", fs::Permissions::from_mode(0o644))?;
        write("/tmp/fictional-key", "fictional-test-key")?;
        write(
            "/etc/crypttab",
            "fictional-root UUID=fictional /tmp/fictional-key luks\n",
        )?;
        s.shim("findmnt", "echo /dev/fictional-plain")?;
        s.lsblk_plain(&root)?;
        s.check(
            "keyfile stored on plain filesystem",
            &[("preboot_auth", "none")],
            None,
        )?;
        root["blockdevices"][0] = json!({"name": "/dev/fictional", "type": "part", "fstype": "ext4", "mountpoints": ["/"]});
        s.lsblk(&root)?;
        s.check("unencrypted root", &[("preboot_auth", "none")], None)?;
        s.shim("lsblk", "echo 'permission denied' >&2; exit 1")?;
        s.check(
            "unreadable block tree",
            &[("preboot_auth", "unknown")],
            None,
        )?;
        touch("/opt/google/chrome/chrome")?;
        let profile = format!("{}/.config/google-chrome/Default", home());
        write(
            &format!("{profile}/Preferences"),
            r#"{"safebrowsing":{"enabled":false}}"#,
        )?;
        s.check(
            "Chrome profile disables safe browsing",
            &[("web_protection", "off")],
            None,
        )?;
        let policy = "/etc/opt/chrome/policies/managed";
        write(
            &format!("{policy}/fictional.json"),
            r#"{"SafeBrowsingProtectionLevel":1}"#,
        )?;
        s.check(
            "Chrome mandatory policy overrides profile",
            &[("web_protection", "on")],
            None,
        )?;
        for binary in [
            "/usr/lib64/firefox/firefox",
            "/usr/lib/firefox-esr/firefox-esr",
        ] {
            touch(binary)?;
            let firefox = format!("{}/.mozilla/firefox", home());
            write(
                &format!("{firefox}/profiles.ini"),
                "[Profile0]\nIsRelative=1\nPath=fictional\n",
            )?;
            write(
                &format!("{firefox}/fictional/prefs.js"),
                "user_pref(\"browser.safebrowsing.malware.enabled\", false);\nuser_pref(\"browser.safebrowsing.phishing.enabled\", false);\n",
            )?;
            s.check(
                "packaged Firefox remains in combined result",
                &[("web_protection", "off")],
                None,
            )?;
            fs::remove_file(binary)?;
        }
        touch("/usr/lib64/chromium-browser/chromium-browser")?;
        write(
            "/etc/chromium/policies/managed/fictional.json",
            r#"{"SafeBrowsingEnabled":false}"#,
        )?;
        s.check(
            "Fedora Chromium remains in combined result",
            &[("web_protection", "off")],
            None,
        )?;
        fs::remove_file("/usr/lib64/chromium-browser/chromium-browser")?;
        write(
            &format!("{policy}/conflict.json"),
            r#"{"SafeBrowsingProtectionLevel":0}"#,
        )?;
        s.check(
            "conflicting Chrome mandatory policies",
            &[("web_protection", "unknown")],
            None,
        )?;
        println!("PASS Linux v3.1 scenarios");
        Ok(())
    }

    /// Plays a process named clamonacc that writes one record to the system journal, then waits until
    /// journald shows the record with that process name. Journald reads the trusted process identity
    /// while the sender is still alive.
    fn journal_fixture(message: &str) -> Result<()> {
        let name = b"clamonacc\0";
        #[cfg(target_os = "linux")]
        {
            // SAFETY: PR_SET_NAME reads a NUL-terminated name of at most 16 bytes from a valid pointer.
            let rc =
                unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr() as libc::c_ulong, 0, 0, 0) };
            ensure!(rc == 0, "prctl PR_SET_NAME failed");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = name;
        let socket = UnixDatagram::unbound()?;
        socket.send_to(
            format!("MESSAGE={message}\n").as_bytes(),
            "/run/systemd/journal/socket",
        )?;
        let pid = std::process::id().to_string();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let out = command(
                &[
                    "journalctl",
                    "--no-pager",
                    "--output=json",
                    &format!("_PID={pid}"),
                ],
                None,
                &std::env::var("PATH").unwrap_or_default(),
            )?;
            let seen = out
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .any(|e| e["MESSAGE"] == message && e["_COMM"] == "clamonacc");
            if seen {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        bail!("Journal did not receive trusted fixture record")
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let result = match args.as_slice() {
            [] => {
                // The scenarios overwrite /etc/crypttab and fake system tools: only in a container.
                if !Path::new("/.dockerenv").exists() && !Path::new("/run/.containerenv").exists() {
                    eprintln!("error: linux-scenarios runs only inside the Linux test containers");
                    std::process::exit(2);
                }
                scenarios()
            }
            [verb, message] if verb == "journal-fixture" => journal_fixture(message),
            _ => Err(anyhow::anyhow!(
                "usage: linux-scenarios [journal-fixture <message>]"
            )),
        };
        if let Err(error) = result {
            eprintln!("error: {error:#}");
            std::process::exit(1);
        }
    }
}

#[cfg(unix)]
fn main() {
    unix::main();
}

#[cfg(not(unix))]
fn main() {
    eprintln!("error: linux-scenarios runs only inside the Linux test containers");
    std::process::exit(1);
}
