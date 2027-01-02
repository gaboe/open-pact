use std::collections::BTreeSet;
use std::path::Path;

use open_pact_core::{BUILTINS, ControlValue, Manifest, Os};
use serde::Deserialize;
use time::OffsetDateTime;

use super::*;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contract {
    pub id: String,
    pub cases: Vec<Case>,
    #[serde(default)]
    pub uncovered: Vec<UncoveredResult>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UncoveredResult {
    pub os: Os,
    pub result: String,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Case {
    pub name: String,
    pub os: Os,
    #[serde(default)]
    pub input: Vec<Option<String>>,
    #[serde(default)]
    pub code: Option<i32>,
    /// The version of the check that the case runs, where a control has versions that differ on
    /// this OS. The default is 1.
    #[serde(default)]
    pub version: Option<u32>,
    pub now: String,
    pub expected: ControlValue,
    #[serde(default)]
    pub observed: Option<ControlValue>,
    #[serde(default)]
    pub difference: Option<String>,
    pub known_diff: Option<String>,
    #[serde(default)]
    pub unrepresentable_input: Option<String>,
}

impl Case {
    pub fn text(&self, index: usize) -> &str {
        self.optional(index).unwrap_or_default()
    }

    pub fn optional(&self, index: usize) -> Option<&str> {
        self.input.get(index).and_then(Option::as_deref)
    }

    pub fn now(&self) -> OffsetDateTime {
        open_pact_core::timestamp::parse_rfc3339(&self.now).expect("case has RFC3339 now")
    }
}

pub(super) fn load() -> Vec<Contract> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts");
    let mut files: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let contract: Contract = serde_json::from_slice(&std::fs::read(&path).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert_eq!(path.file_stem().unwrap().to_str().unwrap(), contract.id);
            for case in &contract.cases {
                if let Some(version) = case.version {
                    assert!(
                        supported_versions(&contract.id, case.os).contains(&version),
                        "{}: case {:?} asks for version {version}, which the platform adapter does not run",
                        path.display(),
                        case.name,
                    );
                }
            }
            contract
        })
        .collect()
}

fn kind(value: &ControlValue) -> String {
    match value {
        ControlValue::Integer(_) => "number".into(),
        ControlValue::Null => "null".into(),
        ControlValue::Text(text) => {
            if open_pact_core::timestamp::is_rfc3339(text) {
                "timestamp".into()
            } else {
                text.into()
            }
        }
    }
}

fn validate_coverage(
    expected: &BTreeSet<String>,
    actual: &BTreeSet<String>,
    uncovered: &[&UncoveredResult],
) -> Result<(), String> {
    let mut declared = BTreeSet::new();
    for item in uncovered {
        if !expected.contains(&item.result) {
            return Err(format!(
                "uncovered result {:?} is not in the table",
                item.result
            ));
        }
        if item.reason.trim().is_empty() {
            return Err(format!("uncovered result {:?} needs a reason", item.result));
        }
        if !declared.insert(item.result.as_str()) {
            return Err(format!("duplicate uncovered result {:?}", item.result));
        }
        if actual.contains(&item.result) {
            return Err(format!(
                "uncovered result {:?} is covered by a runnable case; remove it",
                item.result
            ));
        }
    }

    for result in actual {
        if !expected.contains(result) {
            return Err(format!("case result {result:?} is not in the table"));
        }
    }
    for result in expected {
        if !actual.contains(result) && !declared.contains(result.as_str()) {
            return Err(format!(
                "missing result case or uncovered reason for {result:?}"
            ));
        }
    }
    Ok(())
}

fn coverage_report(id: &str, os: Os, uncovered: &[&UncoveredResult]) -> Vec<String> {
    if uncovered.is_empty() {
        return vec![format!("UNCOVERED {id} {os}: none")];
    }
    uncovered
        .iter()
        .map(|item| format!("UNCOVERED {id} {os} {}: {}", item.result, item.reason))
        .collect()
}

#[derive(Clone, Copy)]
enum Adapter {
    Registry,
    Windows,
    Macos,
    MacosV3,
    Linux,
    LinuxV3,
    Browsers,
}

fn adapter_for(id: &str, os: Os) -> Adapter {
    registry(os)
        .checks
        .iter()
        .find(|(registered, _)| *registered == id)
        .unwrap_or_else(|| panic!("unregistered contract {id}"));
    if registry_constant(id, os) {
        return Adapter::Registry;
    }

    match (os, id) {
        (Os::Macos | Os::Linux, "web_protection") => Adapter::Browsers,
        (
            Os::Macos,
            "os_auto_updates"
            | "antimalware_realtime"
            | "work_account"
            | "uptime_days"
            | "password_min_length"
            | "preboot_auth"
            | "antimalware_active"
            | "antimalware_signature_age_days"
            | "remote_wipe",
        ) => Adapter::MacosV3,
        (
            Os::Linux,
            "os_auto_updates"
            | "work_account"
            | "uptime_days"
            | "password_min_length"
            | "antimalware_signature_age_days"
            | "log_oldest_record_days",
        ) => Adapter::LinuxV3,
        (Os::Windows, _) => Adapter::Windows,
        (Os::Macos, _) => Adapter::Macos,
        (Os::Linux, _) => Adapter::Linux,
    }
}

fn registry_constant(id: &str, os: Os) -> bool {
    registry(os).not_applicable.contains(&id)
        || matches!(
            (os, id),
            (Os::Macos, "password_set" | "secure_boot")
                | (
                    Os::Linux,
                    "antimalware_realtime"
                        | "antimalware_active_threats"
                        | "password_set"
                        | "antimalware_full_scan_age_days"
                )
                | (Os::Windows, "password_set")
        )
}

pub(crate) fn registry_value(id: &str, os: Os, version: u32) -> ControlValue {
    let manifest = Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
    let mut control = manifest.body().controls[0].clone();
    control.id = id.into();
    control.check = format!("builtin:{id}@{version}");
    let check = registry(os)
        .checks
        .iter()
        .find(|(registered, _)| *registered == id)
        .unwrap_or_else(|| panic!("unregistered contract {id}"))
        .1;
    check(&CheckInput {
        control: &control,
        device_config: None,
        home: None,
        run: Run::Foreground,
    })
    .value
}

/// The macOS values that read the unified log or the XProtect Remediator only from version 2 on.
/// Version 1 is `n/a`, which the registry gives.
fn macos_second_version(id: &str, case: &Case) -> bool {
    case.os == Os::Macos && case.version == Some(2) && MACOS_SECOND_VERSION.contains(&id)
}

const MACOS_SECOND_VERSION: &[&str] = &["log_oldest_record_days", "antimalware_active_threats"];

/// The check versions that the platform adapter runs for a control on an OS. Version 2 has an
/// adapter only for the macOS values in `MACOS_SECOND_VERSION`. Every other value runs version 1.
fn supported_versions(id: &str, os: Os) -> &'static [u32] {
    match os {
        Os::Macos if MACOS_SECOND_VERSION.contains(&id) => &[1, 2],
        _ => &[1],
    }
}

fn run_case(id: &str, case: &Case) -> ControlValue {
    if macos_second_version(id, case) {
        return macos_v3::contract_adapter::run(id, case);
    }
    match adapter_for(id, case.os) {
        Adapter::Registry => registry_value(id, case.os, case.version.unwrap_or(1)),
        Adapter::Windows => windows::contract_adapter::run(id, case),
        Adapter::Macos => macos::contract_adapter::run(id, case),
        Adapter::MacosV3 => macos_v3::contract_adapter::run(id, case),
        Adapter::Linux => linux::contract_adapter::run(id, case),
        Adapter::LinuxV3 => linux_v3::contract_adapter::run(id, case),
        Adapter::Browsers => browsers::contract_adapter::run(id, case),
    }
}

#[test]
fn registered_contract_coverage() {
    let contracts = load();
    let manifest = Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
    let registered: BTreeSet<_> = BUILTINS.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        contracts
            .iter()
            .map(|c| c.id.as_str())
            .collect::<BTreeSet<_>>(),
        registered
    );
    assert_eq!(contracts.len(), registered.len(), "duplicate contract ID");
    let document = include_str!("../../../../docs/controls.md");
    let platforms: BTreeSet<_> = Os::ALL.iter().map(ToString::to_string).collect();
    let rows: Vec<Vec<_>> = document
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| line.split('|').map(str::trim).collect())
        .filter(|row: &Vec<_>| {
            row.get(2)
                .is_some_and(|platform| platforms.contains(*platform))
        })
        .collect();
    assert_eq!(rows.len(), registered.len() * Os::ALL.len());
    for contract in &contracts {
        let control = manifest.body().control(&contract.id);
        let mut names = BTreeSet::new();
        for case in &contract.cases {
            let _ = adapter_for(&contract.id, case.os);
            assert!(
                case.expected == "unknown"
                    || control.is_none_or(|control| control.output.contains(&case.expected)),
                "{} {}: result outside signed domain",
                contract.id,
                case.name
            );
            assert!(
                names.insert((&case.os, &case.name)),
                "duplicate case {}",
                case.name
            );
            let _ = case.now();
            if let Some(reason) = &case.known_diff {
                assert!(!reason.trim().is_empty());
            }
            if let Some(observed) = &case.observed {
                assert!(
                    control.is_none_or(|control| control.output.contains(observed)),
                    "{} {}: observed result outside signed domain",
                    contract.id,
                    case.name
                );
                assert!(
                    case.difference
                        .as_ref()
                        .is_some_and(|difference| !difference.trim().is_empty())
                );
            }
        }
        for os in Os::ALL {
            let matching: Vec<_> = rows
                .iter()
                .filter(|row| row[1] == format!("`{}`", contract.id) && row[2] == os.to_string())
                .collect();
            assert_eq!(
                matching.len(),
                1,
                "{} {os}: missing or duplicate table row",
                contract.id
            );
            let expected: BTreeSet<_> = matching[0][3]
                .split(',')
                .map(|s| s.trim().trim_matches('`').to_string())
                .collect();
            let actual: BTreeSet<_> = contract
                .cases
                .iter()
                .filter(|case| {
                    case.os == os
                        && !(case.known_diff.is_some() && case.unrepresentable_input.is_some())
                })
                .map(|case| kind(&case.expected))
                .collect();
            let uncovered: Vec<_> = contract
                .uncovered
                .iter()
                .filter(|item| item.os == os)
                .collect();
            for line in coverage_report(&contract.id, os, &uncovered) {
                eprintln!("{line}");
            }
            validate_coverage(&expected, &actual, &uncovered)
                .unwrap_or_else(|error| panic!("{} {os}: {error}", contract.id));
        }
    }
}

#[test]
fn contract_cases() {
    let mut ran = 0;
    let mut skipped = 0;
    for contract in load() {
        for case in contract.cases {
            match (&case.known_diff, &case.unrepresentable_input) {
                (Some(reason), Some(input)) => {
                    assert!(!reason.trim().is_empty());
                    assert!(!input.trim().is_empty());
                    assert!(case.observed.is_none());
                    assert!(case.difference.is_none());
                    eprintln!(
                        "SKIPPED {} {} {}: {input}; {reason}",
                        contract.id, case.os, case.name
                    );
                    skipped += 1;
                    continue;
                }
                (None, Some(input)) => panic!(
                    "{} {} {}: unrepresentable_input requires known_diff: {input}",
                    contract.id, case.os, case.name
                ),
                (Some(_), None) => {
                    let actual = run_case(&contract.id, &case);
                    if actual == case.expected {
                        panic!(
                            "{} {} {}: known_diff already passes; remove the marker",
                            contract.id, case.os, case.name
                        );
                    }
                    panic!(
                        "{} {} {}: known_diff can skip only input that the adapter cannot represent; use observed and difference for a runnable case",
                        contract.id, case.os, case.name
                    );
                }
                (None, None) => {}
            }

            assert_eq!(case.observed.is_some(), case.difference.is_some());
            let actual = run_case(&contract.id, &case);
            let expected = case.observed.as_ref().unwrap_or(&case.expected);
            assert_eq!(
                &actual, expected,
                "{} {} {}",
                contract.id, case.os, case.name
            );
            if let Some(observed) = &case.observed {
                assert_ne!(observed, &case.expected);
                eprintln!(
                    "DIFFERENCE {} {} {}: contract={:?} current={observed:?}: {}",
                    contract.id,
                    case.os,
                    case.name,
                    case.expected,
                    case.difference.as_deref().unwrap()
                );
            }
            ran += 1;
        }
    }
    eprintln!("contracts: {ran} executed, {skipped} unrepresentable inputs");
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn item(result: &str, reason: &str) -> UncoveredResult {
        UncoveredResult {
            os: Os::Linux,
            result: result.into(),
            reason: reason.into(),
        }
    }

    #[test]
    fn runnable_and_reasoned_uncovered_results_complete_the_table() {
        let expected = BTreeSet::from(["off".into(), "on".into()]);
        let actual = BTreeSet::from(["on".into()]);
        let uncovered = item(
            "off",
            "The adapter cannot read the complete provider inventory.",
        );

        assert_eq!(validate_coverage(&expected, &actual, &[&uncovered]), Ok(()));
    }

    #[test]
    fn missing_result_must_be_covered_or_listed() {
        let expected = BTreeSet::from(["off".into(), "on".into()]);
        let actual = BTreeSet::from(["on".into()]);

        assert_eq!(
            validate_coverage(&expected, &actual, &[]),
            Err("missing result case or uncovered reason for \"off\"".into())
        );
    }

    #[test]
    fn uncovered_result_requires_a_reason() {
        let expected = BTreeSet::from(["off".into()]);
        let actual = BTreeSet::new();
        let uncovered = item("off", "  ");

        assert_eq!(
            validate_coverage(&expected, &actual, &[&uncovered]),
            Err("uncovered result \"off\" needs a reason".into())
        );
    }

    #[test]
    fn newly_covered_result_makes_its_uncovered_entry_stale() {
        let expected = BTreeSet::from(["off".into()]);
        let actual = BTreeSet::from(["off".into()]);
        let uncovered = item(
            "off",
            "The adapter cannot read the complete provider inventory.",
        );

        assert_eq!(
            validate_coverage(&expected, &actual, &[&uncovered]),
            Err("uncovered result \"off\" is covered by a runnable case; remove it".into())
        );
    }

    #[test]
    fn uncovered_list_is_reported_for_each_row() {
        let uncovered = item(
            "off",
            "The adapter cannot read the complete provider inventory.",
        );

        assert_eq!(
            coverage_report("antimalware_active", Os::Linux, &[&uncovered]),
            vec![
                "UNCOVERED antimalware_active linux off: The adapter cannot read the complete provider inventory.".to_owned()
            ]
        );
        assert_eq!(
            coverage_report("firewall", Os::Linux, &[]),
            vec!["UNCOVERED firewall linux: none".to_owned()]
        );
    }

    #[test]
    fn uncovered_result_must_belong_to_the_table() {
        let expected = BTreeSet::from(["off".into()]);
        let actual = BTreeSet::new();
        let uncovered = item("on", "No accepted source provides this result.");

        assert_eq!(
            validate_coverage(&expected, &actual, &[&uncovered]),
            Err("uncovered result \"on\" is not in the table".into())
        );
    }

    #[test]
    fn uncovered_results_cannot_be_duplicated() {
        let expected = BTreeSet::from(["off".into()]);
        let actual = BTreeSet::new();
        let first = item(
            "off",
            "The adapter cannot read the complete provider inventory.",
        );
        let second = item(
            "off",
            "The adapter cannot read the complete provider inventory.",
        );

        assert_eq!(
            validate_coverage(&expected, &actual, &[&first, &second]),
            Err("duplicate uncovered result \"off\"".into())
        );
    }
}

#[cfg(test)]
mod timestamp_pins {
    use super::*;

    #[test]
    fn timestamp_text_is_any_rfc3339_spelling_with_an_offset() {
        for (text, shown) in [
            ("2026-10-12T09:00:00Z", "timestamp"),
            ("2026-10-12T11:00:00.5+02:00", "timestamp"),
            ("2026-10-12 09:00:00Z", "timestamp"),
            ("2026-10-12T23:59:60Z", "timestamp"),
            ("2026-10-12", "2026-10-12"),
            ("2026-10-12T09:00:00", "2026-10-12T09:00:00"),
        ] {
            assert_eq!(kind(&ControlValue::Text(text.into())), shown, "{text}");
        }
    }
}
