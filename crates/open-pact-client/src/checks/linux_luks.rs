use std::collections::BTreeSet;

use open_pact_core::ControlValue;
use serde::Deserialize;
use serde_json::Value;

use super::exec::run_status;
use super::{Cause, Reading};

#[derive(Deserialize)]
struct BlockTree {
    blockdevices: Vec<BlockDevice>,
}

#[derive(Deserialize)]
struct BlockDevice {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    fstype: Option<String>,
    mountpoints: Vec<Option<String>>,
    #[serde(default)]
    children: Vec<BlockDevice>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Unlock {
    None,
    Hardware,
    Secret,
    Unknown,
}

impl Unlock {
    fn value(self) -> ControlValue {
        match self {
            Self::None => "none",
            Self::Hardware => "hardware_only",
            Self::Secret => "user_secret",
            Self::Unknown => "unknown",
        }
        .into()
    }
}

pub fn preboot_auth_reading() -> Reading {
    let unknown = |causes: Vec<Cause>| Reading {
        value: Unlock::Unknown.value(),
        causes,
    };
    let Ok(cmdline) = std::fs::read("/proc/cmdline") else {
        return unknown(Vec::new());
    };
    if kernel_cmdline_result(&cmdline).is_some() {
        return unknown(vec![Cause::LuksInKernelCmdline]);
    }
    let crypttab = match std::fs::read_to_string("/etc/crypttab") {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Ok(crypttab) => crypttab,
        Err(_) => return unknown(Vec::new()),
    };
    let config = BootConfig::parse(&crypttab);
    let Some(output) = run_status(
        "lsblk",
        &[
            "--json",
            "--inverse",
            "--paths",
            "--output",
            "NAME,TYPE,FSTYPE,MOUNTPOINTS",
        ],
    )
    .filter(|r| r.success) else {
        return unknown(Vec::new());
    };
    let mut needs_admin = false;
    let mut kinds = Vec::new();
    let unlock = inspect_tree(&output.text, |device, mapping| {
        let ran = run_status("cryptsetup", &["luksDump", "--dump-json-metadata", device]);
        // Only the refusal of cryptsetup itself shows that this run lacks the rights.
        needs_admin |= ran
            .as_ref()
            .is_some_and(|r| !r.success && permission_denied(&r.text));
        let metadata = ran.filter(|r| r.success);
        let unlock = unlock_from(
            config.key(mapping),
            metadata.as_ref().map(|r| r.text.as_str()),
        );
        if unlock == Unlock::Hardware {
            kinds.extend(metadata.and_then(|found| hardware_kind(&found.text)));
        }
        unlock
    });
    Reading {
        value: unlock.value(),
        causes: unlock_causes(unlock, &kinds, config.try_empty_password(), needs_admin),
    }
}

/// The facts that explain the boot unlock: why no passphrase is asked, or why the unlock is not read.
fn unlock_causes(unlock: Unlock, kinds: &[&str], try_empty: bool, needs_admin: bool) -> Vec<Cause> {
    match unlock {
        Unlock::None => vec![Cause::NoLuks],
        Unlock::Hardware => vec![Cause::HardwareKeyOnly {
            source: kinds
                .first()
                .copied()
                .unwrap_or("TPM2, FIDO2 or Clevis")
                .to_owned(),
        }],
        Unlock::Unknown => {
            let mut causes = Vec::new();
            if try_empty {
                causes.push(Cause::TryEmptyPassword);
            }
            if needs_admin {
                causes.push(Cause::NeedsAdmin);
            }
            causes
        }
        Unlock::Secret => Vec::new(),
    }
}

/// The hardware key of a LUKS device that opens it with no PIN, from the token types in its
/// metadata. A key that asks for a PIN does not make the unlock hardware only.
fn hardware_kind(text: &str) -> Option<&'static str> {
    let metadata: Value = serde_json::from_str(text).ok()?;
    metadata
        .get("tokens")?
        .as_object()?
        .values()
        .find_map(|token| match token.get("type")?.as_str()? {
            "systemd-tpm2" if token.get("tpm2-pin").and_then(Value::as_bool) != Some(true) => {
                Some("TPM2")
            }
            "systemd-fido2"
                if token
                    .get("fido2-clientPin-required")
                    .and_then(Value::as_bool)
                    != Some(true) =>
            {
                Some("FIDO2")
            }
            "clevis" => Some("Clevis"),
            _ => None,
        })
}

/// Whether the text of a failed `cryptsetup` says that the account may not read the device.
fn permission_denied(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("permission denied") || text.contains("operation not permitted")
}

/// `cryptsetup_json` is None when the cryptsetup call failed. Then the tokens are unknown, so the
/// crypttab key cannot decide, and only a keyfile still can.
fn unlock_from(boot: BootKey, cryptsetup_json: Option<&str>) -> Unlock {
    match cryptsetup_json {
        Some(json) => boot.unlock(metadata_unlock(json)),
        None if matches!(boot, BootKey::File(_)) => boot.unlock(None),
        None => Unlock::Unknown,
    }
}

fn inspect_tree(text: &str, mut inspect: impl FnMut(&str, &str) -> Unlock) -> Unlock {
    let Ok(tree) = serde_json::from_str::<BlockTree>(text) else {
        return Unlock::Unknown;
    };
    let mut root = false;
    let mut states = Vec::new();
    for device in &tree.blockdevices {
        let is_root = device.mountpoints.iter().any(|m| m.as_deref() == Some("/"));
        let is_swap = device
            .mountpoints
            .iter()
            .any(|m| m.as_deref() == Some("[SWAP]"));
        if !is_root && (!is_swap || device.name.starts_with("/dev/zram")) {
            continue;
        }
        root |= is_root;
        states.push(inspect_device(device, None, &mut inspect));
    }
    if !root || states.contains(&Unlock::Unknown) {
        Unlock::Unknown
    } else if states.contains(&Unlock::None) {
        Unlock::None
    } else if states.contains(&Unlock::Hardware) {
        Unlock::Hardware
    } else {
        Unlock::Secret
    }
}

fn inspect_device(
    device: &BlockDevice,
    mapping: Option<&str>,
    inspect: &mut impl FnMut(&str, &str) -> Unlock,
) -> Unlock {
    let mapping = if device.kind == "crypt" {
        device.name.rsplit('/').next()
    } else {
        mapping
    };
    if device.fstype.as_deref() == Some("crypto_LUKS") {
        return mapping.map_or(Unlock::Unknown, |mapping| inspect(&device.name, mapping));
    }
    if device.children.is_empty() {
        return match device.kind.as_str() {
            "disk" | "part" | "loop" => Unlock::None,
            _ => Unlock::Unknown,
        };
    }
    let states: Vec<_> = device
        .children
        .iter()
        .map(|d| inspect_device(d, mapping, inspect))
        .collect();
    if states.contains(&Unlock::Unknown) {
        Unlock::Unknown
    } else if states.contains(&Unlock::None) {
        Unlock::None
    } else if states.contains(&Unlock::Hardware) {
        Unlock::Hardware
    } else {
        Unlock::Secret
    }
}

#[derive(Debug, Eq, PartialEq)]
enum BootKey<'a> {
    Secret,
    Hardware,
    File(&'a str),
    Unknown,
}

impl BootKey<'_> {
    fn unlock(self, metadata: Option<Unlock>) -> Unlock {
        match self {
            Self::Unknown => Unlock::Unknown,
            Self::Secret => metadata.unwrap_or(Unlock::Secret),
            Self::Hardware => metadata.unwrap_or(Unlock::Hardware),
            Self::File(path) => keyfile_unlock(path),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HardwareSource {
    Tpm2,
    Fido2,
    Clevis,
}

#[derive(Debug)]
struct HardwareKey {
    source: HardwareSource,
    pin: bool,
}

#[derive(Debug)]
struct UnlockOptions {
    hardware: Vec<HardwareKey>,
    try_empty_password: bool,
}

fn systemd_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

impl UnlockOptions {
    fn parse(text: &str) -> Option<Self> {
        let (mut tpm2, mut fido2, mut cid, mut clevis) = (false, false, false, false);
        let (mut tpm2_pin, mut fido2_pin, mut try_empty_password) = (false, false, false);
        for option in text.split(',') {
            let (name, value) = option.split_once('=').unwrap_or((option, ""));
            match name {
                "tpm2-device" => tpm2 = !value.is_empty(),
                "fido2-device" => fido2 = !value.is_empty(),
                "fido2-cid" => cid = !value.is_empty(),
                "clevis" => clevis = true,
                "tpm2-pin" => tpm2_pin = systemd_bool(value)?,
                "fido2-pin" => fido2_pin = systemd_bool(value)?,
                "try-empty-password" => try_empty_password = systemd_bool(value)?,
                _ => (),
            }
        }
        let hardware = [
            (HardwareSource::Tpm2, tpm2, tpm2_pin),
            (HardwareSource::Fido2, fido2 || cid, cid && fido2_pin),
            (HardwareSource::Clevis, clevis, false),
        ]
        .into_iter()
        .filter_map(|(source, enabled, pin)| enabled.then_some(HardwareKey { source, pin }))
        .collect();
        Some(Self {
            hardware,
            try_empty_password,
        })
    }

    fn key<'a>(&self, keyfile: &'a str) -> BootKey<'a> {
        if self.try_empty_password {
            BootKey::Unknown
        } else if !self.hardware.is_empty() {
            if self.hardware.iter().all(|key| match key.source {
                HardwareSource::Tpm2 | HardwareSource::Fido2 => key.pin,
                HardwareSource::Clevis => false,
            }) {
                BootKey::Secret
            } else {
                BootKey::Hardware
            }
        } else if keyfile.starts_with('/') && !keyfile.contains('\\') {
            BootKey::File(keyfile)
        } else {
            BootKey::Unknown
        }
    }
}

struct BootEntry<'a> {
    mapping: String,
    keyfile: &'a str,
    options: &'a str,
    valid: bool,
}

struct BootDevice<'a> {
    mapping: String,
    keyfile: &'a str,
    options: Option<UnlockOptions>,
}

struct BootConfig<'a> {
    devices: Vec<BootDevice<'a>>,
}

impl<'a> BootConfig<'a> {
    fn parse(crypttab: &'a str) -> Self {
        let mut devices = Vec::new();
        for line in crypttab.lines() {
            let fields: Vec<_> = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            if fields.is_empty() {
                continue;
            }
            let entry = BootEntry {
                mapping: fields[0].to_owned(),
                keyfile: fields.get(2).copied().unwrap_or("none"),
                options: fields.get(3).copied().unwrap_or(""),
                valid: (2..=4).contains(&fields.len()),
            };
            devices.push(BootDevice {
                mapping: entry.mapping,
                keyfile: entry.keyfile,
                options: if entry.valid {
                    UnlockOptions::parse(entry.options)
                } else {
                    None
                },
            });
        }
        Self { devices }
    }

    /// Whether a crypttab entry tries an empty passphrase before it asks for one.
    fn try_empty_password(&self) -> bool {
        self.devices.iter().any(|device| {
            device
                .options
                .as_ref()
                .is_some_and(|o| o.try_empty_password)
        })
    }

    fn key(&self, mapping: &str) -> BootKey<'a> {
        let mut devices = self
            .devices
            .iter()
            .filter(|device| device.mapping == mapping);
        let Some(device) = devices.next() else {
            return BootKey::Unknown;
        };
        if devices.next().is_some() {
            return BootKey::Unknown;
        }
        device
            .options
            .as_ref()
            .map_or(BootKey::Unknown, |options| options.key(device.keyfile))
    }
}

fn kernel_cmdline_result(cmdline: &[u8]) -> Option<Unlock> {
    cmdline
        .windows(b"luks".len())
        .any(|sequence| sequence == b"luks")
        .then_some(Unlock::Unknown)
}

#[cfg(test)]
fn parse_crypttab<'a>(text: &'a str, mapping: &str) -> BootKey<'a> {
    BootConfig::parse(text).key(mapping)
}

fn keyfile_unlock(path: &str) -> Unlock {
    if !std::path::Path::new(path).is_file() {
        return Unlock::Unknown;
    }
    let Some(source) = run_status(
        "findmnt",
        &["--noheadings", "--output", "SOURCE", "--target", path],
    )
    .filter(|r| r.success) else {
        return Unlock::Unknown;
    };
    let Some(tree) = run_status(
        "lsblk",
        &[
            "--inverse",
            "--noheadings",
            "--output",
            "TYPE,FSTYPE",
            source.text.trim(),
        ],
    )
    .filter(|r| r.success) else {
        return Unlock::Unknown;
    };
    if tree.text.lines().any(|line| {
        line.split_whitespace()
            .any(|field| field == "crypt" || field == "crypto_LUKS")
    }) {
        Unlock::Unknown
    } else if tree
        .text
        .split_whitespace()
        .any(|field| matches!(field, "disk" | "part" | "loop"))
    {
        Unlock::None
    } else {
        Unlock::Unknown
    }
}

fn metadata_unlock(text: &str) -> Option<Unlock> {
    if let Ok(metadata) = serde_json::from_str::<Value>(text)
        && metadata
            .get("keyslots")
            .and_then(Value::as_object)
            .is_some_and(|s| !s.is_empty())
        && metadata
            .get("tokens")
            .and_then(Value::as_object)
            .is_some_and(|t| t.is_empty())
    {
        return None;
    }
    Some(parse_metadata(text))
}

fn parse_metadata(text: &str) -> Unlock {
    let Ok(metadata) = serde_json::from_str::<Value>(text) else {
        return Unlock::Unknown;
    };
    let Some(slots) = metadata
        .get("keyslots")
        .and_then(Value::as_object)
        .filter(|s| !s.is_empty())
    else {
        return Unlock::Unknown;
    };
    let Some(tokens) = metadata.get("tokens").and_then(Value::as_object) else {
        return Unlock::Unknown;
    };
    let mut covered = BTreeSet::new();
    let mut hardware = false;
    for token in tokens.values() {
        let pin = match token.get("type").and_then(Value::as_str) {
            Some("systemd-tpm2") => token.get("tpm2-pin"),
            Some("systemd-fido2") => token.get("fido2-clientPin-required"),
            Some("clevis") => None,
            _ => return Unlock::Unknown,
        };
        let pin = match pin {
            Some(Value::Bool(pin)) => *pin,
            None => false,
            _ => return Unlock::Unknown,
        };
        let Some(bound) = token
            .get("keyslots")
            .and_then(Value::as_array)
            .filter(|s| !s.is_empty())
        else {
            return Unlock::Unknown;
        };
        for slot in bound {
            let Some(slot) = slot.as_str().filter(|s| slots.contains_key(*s)) else {
                return Unlock::Unknown;
            };
            covered.insert(slot);
        }
        hardware |= !pin;
    }
    // A tokenless slot can contain a passphrase, a recovery key, or an on-disk keyfile.
    if hardware {
        Unlock::Hardware
    } else if covered.len() != slots.len() {
        Unlock::Unknown
    } else {
        Unlock::Secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unlock_requires_all_slots_to_have_known_token_metadata() {
        let metadata = |tokens: Value| json!({"keyslots":{"0":{}},"tokens":tokens}).to_string();
        for (token, expected) in [
            (
                json!({"type":"systemd-tpm2","keyslots":["0"],"tpm2-pin":false}),
                Unlock::Hardware,
            ),
            (
                json!({"type":"systemd-tpm2","keyslots":["0"],"tpm2-pin":true}),
                Unlock::Secret,
            ),
            (
                json!({"type":"systemd-fido2","keyslots":["0"],"fido2-clientPin-required":true}),
                Unlock::Secret,
            ),
            (
                json!({"type":"systemd-fido2","keyslots":["0"]}),
                Unlock::Hardware,
            ),
            (json!({"type":"clevis","keyslots":["0"]}), Unlock::Hardware),
            (
                json!({"type":"systemd-tpm2","keyslots":["1"]}),
                Unlock::Unknown,
            ),
        ] {
            assert_eq!(parse_metadata(&metadata(json!({"0":token}))), expected);
        }
        assert_eq!(parse_metadata(&metadata(json!({}))), Unlock::Unknown);
        assert_eq!(parse_metadata("permission denied"), Unlock::Unknown);
        assert_eq!(
            parse_metadata(r#"{"keyslots":{},"tokens":{}}"#),
            Unlock::Unknown
        );
    }

    #[test]
    fn only_a_refusal_of_cryptsetup_shows_missing_rights() {
        assert!(permission_denied(
            "Cannot open device /dev/sda3, permission denied.\n"
        ));
        assert!(permission_denied("Operation not permitted"));
        // A missing tool, a header that is no LUKS header or a crash show nothing about rights.
        assert!(!permission_denied(
            "Device /dev/sda3 is not a valid LUKS device."
        ));
        assert!(!permission_denied(""));
    }

    #[test]
    fn the_key_that_makes_the_unlock_hardware_only_is_one_with_no_pin() {
        let tokens =
            |tokens: Value| json!({"keyslots":{"0":{},"1":{}},"tokens":tokens}).to_string();
        let tpm2_pin = json!({"type":"systemd-tpm2","keyslots":["0"],"tpm2-pin":true});
        let fido2 =
            json!({"type":"systemd-fido2","keyslots":["1"],"fido2-clientPin-required":false});
        assert_eq!(
            hardware_kind(&tokens(json!({"0":tpm2_pin, "1":fido2}))),
            Some("FIDO2")
        );
        assert_eq!(hardware_kind(&tokens(json!({"0":tpm2_pin}))), None);
        let tpm2 = json!({"type":"systemd-tpm2","keyslots":["0"],"tpm2-pin":false});
        assert_eq!(hardware_kind(&tokens(json!({"0":tpm2}))), Some("TPM2"));
    }

    #[test]
    fn a_password_slot_next_to_a_key_without_pin_leaves_the_unlock_hardware_only() {
        // The step must replace the key: adding a password slot does not change the value.
        let metadata = json!({
            "keyslots":{"0":{},"1":{}},
            "tokens":{"0":{"type":"systemd-tpm2","keyslots":["0"],"tpm2-pin":false}}
        })
        .to_string();
        assert_eq!(parse_metadata(&metadata), Unlock::Hardware);
        // The key with a PIN, and no other slot, reads as a secret.
        let with_pin = json!({
            "keyslots":{"0":{}},
            "tokens":{"0":{"type":"systemd-tpm2","keyslots":["0"],"tpm2-pin":true}}
        })
        .to_string();
        assert_eq!(parse_metadata(&with_pin), Unlock::Secret);
    }

    #[test]
    fn root_and_swap_follow_only_their_inverse_block_branches() {
        let disk = json!({"name":"/dev/fictional","type":"part","fstype":"crypto_LUKS","mountpoints":[null]});
        let root = json!({"name":"/dev/mapper/root","type":"crypt","fstype":"ext4","mountpoints":["/"],"children":[disk]});
        let zram =
            json!({"name":"/dev/zram0","type":"disk","fstype":"swap","mountpoints":["[SWAP]"]});
        assert_eq!(
            inspect_tree(&json!({"blockdevices":[root,zram]}).to_string(), |_, _| {
                Unlock::Secret
            }),
            Unlock::Secret
        );
        let plain_swap = json!({"name":"/dev/fictional-swap","type":"part","fstype":"swap","mountpoints":["[SWAP]"]});
        assert_eq!(
            inspect_tree(&json!({"blockdevices":[root]}).to_string(), |_, _| {
                Unlock::Hardware
            }),
            Unlock::Hardware
        );
        assert_eq!(
            inspect_tree(
                &json!({"blockdevices":[root,plain_swap]}).to_string(),
                |_, _| Unlock::Hardware
            ),
            Unlock::None
        );
        assert_eq!(
            inspect_tree(&json!({"blockdevices":[root]}).to_string(), |_, _| {
                Unlock::Unknown
            }),
            Unlock::Unknown
        );
        assert_eq!(
            inspect_tree(r#"{"blockdevices":[]}"#, |_, _| Unlock::Secret),
            Unlock::Unknown
        );
    }
}

#[cfg(test)]
mod crypttab_tests {
    use super::*;
    #[test]
    fn automatic_sources_do_not_establish_a_required_secret() {
        assert_eq!(
            parse_crypttab("root UUID=fictional none try-empty-password=yes", "root"),
            BootKey::Unknown
        );
        assert_eq!(
            parse_crypttab("root UUID=fictional none luks", "root"),
            BootKey::Unknown
        );
        assert_eq!(
            parse_crypttab("root UUID=fictional none luks", "root").unlock(None),
            Unlock::Unknown
        );
    }

    #[test]
    fn boolean_aliases_and_pin_sources_are_device_specific() {
        for value in ["1", "yes", "y", "true", "t", "on", "TRUE", "Y"] {
            for source in [
                "tpm2-device=auto,tpm2-pin",
                "fido2-cid=ZmljdGlvbmFs,fido2-pin",
            ] {
                let line = format!("root UUID=fictional /fictional/salt {source}={value}");
                assert_eq!(
                    parse_crypttab(&line, "root").unlock(None),
                    Unlock::Secret,
                    "{line}"
                );
                let automatic = format!("{line},try-empty-password={value}");
                assert_eq!(
                    parse_crypttab(&automatic, "root").unlock(None),
                    Unlock::Unknown,
                    "{automatic}"
                );
            }
        }
        for value in ["0", "no", "n", "false", "f", "off", "FALSE", "N"] {
            let line = format!(
                "root UUID=fictional - tpm2-device=auto,tpm2-pin={value},try-empty-password={value}"
            );
            assert_eq!(
                parse_crypttab(&line, "root").unlock(None),
                Unlock::Hardware,
                "{line}"
            );
        }
        for options in [
            "tpm2-device=auto,fido2-pin=yes",
            "fido2-cid=ZmljdGlvbmFs,tpm2-pin=yes",
            "fido2-device=auto,fido2-pin=yes",
        ] {
            let line = format!("root UUID=fictional - {options}");
            assert_eq!(
                parse_crypttab(&line, "root").unlock(None),
                Unlock::Hardware,
                "{line}"
            );
        }
    }

    #[test]
    fn kernel_unlock_parameters_make_boot_auth_unknown() {
        let root_uuid = "11111111-1111-1111-1111-111111111111";
        let crypttab = format!("root UUID={root_uuid} - tpm2-device=auto,tpm2-pin=yes");
        for cmdline in [
            format!("luks.options={root_uuid}=tpm2-device=auto,tpm2-pin=yes"),
            format!("rd.luks.options={root_uuid}=tpm2-device=auto,tpm2-pin=yes"),
            format!("luks.name={root_uuid}=renamed"),
            format!("luks.uuid={root_uuid}"),
            format!("luks.key={root_uuid}=/fictional/missing-key"),
            format!("rd.luks.key={root_uuid}=/fictional/missing-key"),
            "luks=".to_owned(),
            "rd.luks=".to_owned(),
            "luks=off luks=on".to_owned(),
            "rd.luks=FALSE".to_owned(),
            "luks.options=quiet".to_owned(),
        ] {
            assert_eq!(
                kernel_cmdline_result(cmdline.as_bytes()).map(Unlock::value),
                Some("unknown".into()),
                "{cmdline}"
            );
            assert_eq!(
                parse_crypttab(&crypttab, "root").unlock(None),
                Unlock::Secret
            );
        }
    }

    #[test]
    fn any_raw_luks_bytes_make_the_control_result_unknown() {
        let crypttab =
            "root UUID=11111111-1111-1111-1111-111111111111 - tpm2-device=auto,tpm2-pin=yes";
        for cmdline in [
            "\"luks\"=on",
            "\"rd.luks\"=on",
            "\"luks\".options=11111111-1111-1111-1111-111111111111=tpm2-device=auto",
            "note=\"hello luks.options=ignored\"",
            "note='hello luks=off",
            "note='hello luks=off'",
            "'luks'=off",
            "note=x\u{2003}luks=off",
            "note=x\u{2028}luks=off",
            "note=x\u{0120}luks=off",
        ] {
            assert_eq!(
                kernel_cmdline_result(cmdline.as_bytes()).map(Unlock::value),
                Some("unknown".into()),
                "{cmdline}"
            );
        }
        assert_eq!(
            parse_crypttab(crypttab, "root").unlock(None),
            Unlock::Secret
        );
    }

    #[test]
    fn unrelated_kernel_words_do_not_change_crypttab_results() {
        let crypttab =
            "root UUID=fictional - tpm2-device=auto,tpm2-pin=yes\nswap UUID=other - clevis";
        let baseline = BootConfig::parse(crypttab);
        for cmdline in [
            "quiet splash root=UUID=fictional",
            "BOOT_IMAGE=/fictional/kernel ro console=ttyS0",
            "root=UUID=fictional ro console=ttyS0",
            "lu'ks'=off",
        ] {
            assert_eq!(kernel_cmdline_result(cmdline.as_bytes()), None);
            let config = BootConfig::parse(crypttab);
            for mapping in ["root", "swap"] {
                assert_eq!(
                    config.key(mapping).unlock(None),
                    baseline.key(mapping).unlock(None),
                    "{cmdline}"
                );
            }
        }
    }

    #[test]
    fn manual_hardware_pin_is_a_secret() {
        for options in [
            "tpm2-device=auto,tpm2-pin=yes",
            "fido2-device=auto,fido2-cid=fictional,fido2-pin=yes",
        ] {
            assert_eq!(
                parse_crypttab(&format!("root UUID=fictional - {options}"), "root"),
                BootKey::Secret
            );
            assert_eq!(
                parse_crypttab(&format!("root UUID=fictional - {options}"), "root")
                    .unlock(metadata_unlock(r#"{"keyslots":{"0":{}},"tokens":{}}"#)),
                Unlock::Secret
            );
        }
    }

    #[test]
    fn a_failed_cryptsetup_call_is_unknown_not_the_crypttab_key() {
        let pin_in_crypttab = "root UUID=fictional none tpm2-device=auto,tpm2-pin=yes";
        let token_without_pin = r#"{"keyslots":{"0":{}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["0"],"tpm2-pin":false}}}"#;
        assert_eq!(
            unlock_from(parse_crypttab(pin_in_crypttab, "root"), None),
            Unlock::Unknown
        );
        assert_eq!(
            unlock_from(
                parse_crypttab(pin_in_crypttab, "root"),
                Some(r#"{"keyslots":{"0":{}},"tokens":{}}"#)
            ),
            Unlock::Secret
        );
        assert_eq!(
            unlock_from(
                parse_crypttab(pin_in_crypttab, "root"),
                Some(token_without_pin)
            ),
            Unlock::Hardware
        );
    }

    #[test]
    fn boot_mapping_distinguishes_prompts_hardware_and_keyfiles() {
        for (line, expected) in [
            ("root UUID=fictional none luks", BootKey::Unknown),
            ("root UUID=fictional - luks", BootKey::Unknown),
            ("root UUID=fictional", BootKey::Unknown),
            (
                "root UUID=fictional none tpm2-device=auto",
                BootKey::Hardware,
            ),
            ("root UUID=fictional - fido2-device=auto", BootKey::Hardware),
            ("root UUID=fictional none clevis", BootKey::Hardware),
            (
                "root UUID=fictional /fictional/key luks",
                BootKey::File("/fictional/key"),
            ),
            ("other UUID=fictional none luks", BootKey::Unknown),
            ("# root UUID=fictional none luks", BootKey::Unknown),
            (
                "root UUID=fictional none luks\nroot UUID=other -",
                BootKey::Unknown,
            ),
        ] {
            assert_eq!(parse_crypttab(line, "root"), expected);
        }
    }
}

#[cfg(test)]
mod boot_cause_tests {
    use super::*;

    #[test]
    fn a_plain_root_or_swap_is_no_luks_and_a_hardware_key_names_its_source() {
        assert_eq!(
            unlock_causes(Unlock::None, &[], false, false),
            vec![Cause::NoLuks]
        );
        assert_eq!(
            unlock_causes(Unlock::Hardware, &["FIDO2"], false, false),
            vec![Cause::HardwareKeyOnly {
                source: "FIDO2".into()
            }]
        );
        assert_eq!(
            unlock_causes(Unlock::Hardware, &[], false, false),
            vec![Cause::HardwareKeyOnly {
                source: "TPM2, FIDO2 or Clevis".into()
            }]
        );
        assert!(unlock_causes(Unlock::Secret, &[], false, false).is_empty());
    }

    #[test]
    fn an_unread_unlock_names_the_empty_passphrase_and_the_missing_rights() {
        assert_eq!(
            unlock_causes(Unlock::Unknown, &[], true, true),
            vec![Cause::TryEmptyPassword, Cause::NeedsAdmin]
        );
        assert!(unlock_causes(Unlock::Unknown, &[], false, false).is_empty());
    }

    #[test]
    fn the_hardware_source_comes_from_the_token_type() {
        let token = |kind: &str| format!(r#"{{"tokens":{{"0":{{"type":"{kind}"}}}}}}"#);
        assert_eq!(hardware_kind(&token("systemd-tpm2")), Some("TPM2"));
        assert_eq!(hardware_kind(&token("systemd-fido2")), Some("FIDO2"));
        assert_eq!(hardware_kind(&token("clevis")), Some("Clevis"));
        assert_eq!(hardware_kind(&token("unknown-type")), None);
        assert_eq!(hardware_kind(r#"{"tokens":{}}"#), None);
        assert_eq!(hardware_kind("not json"), None);
    }

    #[test]
    fn a_crypttab_empty_passphrase_entry_is_seen_in_the_config() {
        assert!(
            BootConfig::parse("root UUID=fictional none try-empty-password=yes")
                .try_empty_password()
        );
        assert!(!BootConfig::parse("root UUID=fictional none luks").try_empty_password());
    }
}
