use super::*;
use crate::device_config::DeviceConfig;
#[cfg(unix)]
use crate::test_support::action_names;
#[cfg(unix)]
use crate::test_support::without_schedule;
use crate::test_support::{demo_manifest, plan_inputs};

#[cfg(unix)]
#[test]
fn the_join_plan_lists_every_action_in_the_order_join_does_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let manifest = Manifest::parse(demo_manifest().as_bytes()).unwrap();
    let current = DeviceConfig::default();
    let plan = join_plan(&plan_inputs(&home, &manifest, &current, Os::Linux)).unwrap();
    assert_eq!(
        action_names(&plan),
        [
            "\"sign_manifest\"",
            "\"create_device_key\"",
            "\"enrol\"",
            "\"turn_on_job\"",
            "\"first_claim\""
        ]
    );
    let lines: Vec<String> = plan.iter().map(ToString::to_string).collect();
    assert!(lines[0].starts_with("Sign the manifest "), "{lines:?}");
    assert!(lines[0].contains("owner-dev.pem"), "{lines:?}");
    assert_eq!(
        lines[1],
        format!(
            "Create the device key as a file: {}.",
            home.file("device-dev.pem").display()
        )
    );
    assert_eq!(
        lines[2],
        "Enrol this device at https://pact.example.com and wait until IT approves it."
    );
    assert!(
        lines[3].starts_with("After IT approves it, turn on automatic sending. Automatic claims: only while vpn.example.org answers"),
        "{lines:?}"
    );
    assert!(lines[3].contains("org.open-pact.report."), "{lines:?}");
    assert_eq!(lines[4], "Run the checks and send the first claim.");
}

#[test]
fn the_join_plan_follows_the_platform_the_manifest_and_the_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let current = DeviceConfig::default();
    let store = |plan: &[JoinAction]| {
        plan.iter().find_map(|action| match action {
            JoinAction::CreateDeviceKey { store, .. } => Some(*store),
            _ => None,
        })
    };
    let demo = Manifest::parse(demo_manifest().as_bytes()).unwrap();
    #[cfg(unix)]
    {
        let mac = join_plan(&plan_inputs(&home, &demo, &current, Os::Macos)).unwrap();
        assert_eq!(store(&mac), Some(KeyStore::SecureEnclave));
    }
    let mut windows = plan_inputs(&home, &demo, &current, Os::Windows);
    windows.elevated = true;
    let plan = join_plan(&windows).unwrap();
    assert_eq!(store(&plan), Some(KeyStore::Tpm));
    assert!(plan.iter().any(|action| matches!(
        action,
        JoinAction::TurnOnJob {
            runs_as: RunAs::System,
            ..
        }
    )));
    windows.software_key = true;
    assert_eq!(store(&join_plan(&windows).unwrap()), Some(KeyStore::File));
    windows.software_key = false;
    windows.tpm_open = false;
    let plan = join_plan(&windows).unwrap();
    assert_eq!(store(&plan), Some(KeyStore::File));
    assert_eq!(
        plan[1].to_string(),
        format!(
            "Create the device key as a file: {}.",
            home.file("device-dev.pem").display()
        )
    );

    #[cfg(unix)]
    {
        let none = Manifest::parse(without_schedule().as_bytes()).unwrap();
        let plan = join_plan(&plan_inputs(&home, &none, &current, Os::Linux)).unwrap();
        assert!(!action_names(&plan).contains(&"\"turn_on_job\"".to_owned()));
        let mut off = plan_inputs(&home, &demo, &current, Os::Linux);
        off.auto_send = false;
        let plan = join_plan(&off).unwrap();
        assert!(!action_names(&plan).contains(&"\"turn_on_job\"".to_owned()));

        std::fs::create_dir_all(&home.0).unwrap();
        std::fs::write(home.file("device-dev.pem"), "key").unwrap();
        let plan = join_plan(&plan_inputs(&home, &demo, &current, Os::Linux)).unwrap();
        assert_eq!(store(&plan), None, "a home with a key creates no new one");
    }
}
