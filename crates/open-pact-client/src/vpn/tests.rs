use super::*;
use crate::checks;
use crate::fake_gateway::{Company, Witness, checkpoint_of};
use crate::home::Home;
use crate::home::LOG_CHECKPOINT;
use crate::schedule;
use crate::test_support::{
    AGREED, EARLIER_PAIR, VpnPair, ca_pem, check_with_response_checkpoint, claim_fixture_replying,
    claim_posts, earlier_pair, grown_checkpoint, issue_to, issue_with, job_log_text, open_probe,
    schedule_state, test_ca, test_ca_with, tick_once, unchanged, valid_pair, vpn_table,
};
use crate::vpn_names;
#[cfg(windows)]
use crate::{Command, Invocation, home_lock, run};
use open_pact_core::{Checkpoint, Entry, LogHash, Note};
use serde_json::json;
use std::process::ExitCode;

/// A valid pair whose certificate gets the extra leaf settings of `edit`.
fn pair_with(vpn: &KeyPair, edit: impl FnOnce(&mut CertificateParams)) -> VpnPair {
    let ca = test_ca(true);
    VpnPair {
        cert: Some(issue_with(vpn, &ca, edit)),
        ca: ca_pem(&ca),
    }
}

/// A PEM certificate block around `der`.
fn pem_of(der: &[u8]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// R6-L1: a replacement certificate and CA are checked before either installed file
/// changes, so a bad pair in an accepted response leaves the working pair in place.
#[tokio::test]
async fn check_keeps_the_installed_pair_if_the_new_one_is_invalid() {
    type Pair = fn(&KeyPair) -> VpnPair;
    let cases: [(&str, Pair); 14] = [
        ("malformed certificate", |vpn| VpnPair {
            cert: Some("FICTIONAL NOT A CERTIFICATE".into()),
            ..valid_pair(vpn)
        }),
        ("malformed CA", |vpn| VpnPair {
            ca: "FICTIONAL NOT A CA".into(),
            ..valid_pair(vpn)
        }),
        ("certificate for another key", |_| {
            valid_pair(&KeyPair::generate().unwrap())
        }),
        ("certificate from another CA", |vpn| VpnPair {
            ca: ca_pem(&test_ca(true)),
            ..valid_pair(vpn)
        }),
        ("expired certificate", |vpn| {
            let ca = test_ca(true);
            VpnPair {
                cert: Some(issue_to(vpn, &ca, true)),
                ca: ca_pem(&ca),
            }
        }),
        ("CA that is not a CA", |vpn| {
            let ca = test_ca(false);
            VpnPair {
                cert: Some(issue_to(vpn, &ca, false)),
                ca: ca_pem(&ca),
            }
        }),
        ("certificate and CA swapped", |vpn| {
            let pair = valid_pair(vpn);
            VpnPair {
                cert: Some(pair.ca),
                ca: pair.cert.unwrap(),
            }
        }),
        // R7-L1: each pair below is unusable for a VPN client, though the old checks pass it.
        ("no certificate for the request sent", |vpn| VpnPair {
            cert: None,
            ..valid_pair(vpn)
        }),
        ("server-only certificate", |vpn| {
            pair_with(vpn, |leaf| {
                leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            })
        }),
        ("certificate that may not sign", |vpn| {
            pair_with(vpn, |leaf| {
                leaf.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment];
            })
        }),
        ("certificate with an unknown critical extension", |vpn| {
            pair_with(vpn, |leaf| {
                let mut ext = rcgen::CustomExtension::from_oid_content(&[2, 25, 7, 7], vec![5, 0]);
                ext.set_criticality(true);
                leaf.custom_extensions = vec![ext];
            })
        }),
        ("issuer name that is not the CA's", |vpn| {
            let ca = test_ca(true);
            let renamed = test_ca_with(true, |p| {
                p.distinguished_name = rcgen::DistinguishedName::new();
                p.distinguished_name
                    .push(rcgen::DnType::CommonName, "fictional other CA");
            });
            VpnPair {
                cert: Some(issue_to(
                    vpn,
                    &(renamed.0, KeyPair::from_pem(&ca.1.serialize_pem()).unwrap()),
                    false,
                )),
                ca: ca_pem(&ca),
            }
        }),
        ("CA that may not sign certificates", |vpn| {
            let ca = test_ca_with(true, |p| {
                p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            });
            VpnPair {
                cert: Some(issue_to(vpn, &ca, false)),
                ca: ca_pem(&ca),
            }
        }),
        ("certificate with bytes after its DER", |vpn| {
            let pair = valid_pair(vpn);
            let mut der = pem_certificate(pair.cert.as_deref().unwrap()).unwrap();
            der.extend([0, 0]);
            VpnPair {
                cert: Some(pem_of(&der)),
                ..pair
            }
        }),
    ];
    let mut accepted = Vec::new();
    for (case, pair) in cases {
        let (code, before, after, _) =
            check_with_response_checkpoint(grown_checkpoint, pair, None).await;
        let failed = code.as_ref().is_err() || code.as_ref().unwrap() != &ExitCode::SUCCESS;
        let kept = ["ca.pem", "vpn-cert.pem", "vpn-key.pem"]
            .iter()
            .all(|file| after[*file] == before[*file]);
        if !failed || !kept {
            accepted.push(case);
        }
    }
    assert_eq!(accepted, [""; 0], "cases that replaced the installed pair");
}

#[tokio::test]
async fn check_installs_the_certificate_of_a_verified_response_checkpoint() {
    let (code, before, after, pair) =
        check_with_response_checkpoint(grown_checkpoint, valid_pair, None).await;
    assert_eq!(code.unwrap(), ExitCode::SUCCESS);
    assert_eq!(after["ca.pem"], pair.ca.as_bytes());
    assert_eq!(after["vpn-cert.pem"], pair.cert.unwrap().as_bytes());
    let stored = Note::parse(std::str::from_utf8(&after[LOG_CHECKPOINT]).unwrap()).unwrap();
    assert_eq!(Checkpoint::parse(&stored.text).unwrap().size, 3);
    assert_ne!(after[LOG_CHECKPOINT], before[LOG_CHECKPOINT]);
}

#[tokio::test]
async fn check_installs_nothing_if_the_response_checkpoint_fails_verification() {
    type Respond = fn(&Company, &Witness, &[Entry], u64) -> Option<String>;
    fn signed(company: &Company, witness: &Witness, cp: Checkpoint, at: u64) -> Option<String> {
        let mut note = company.sign(&cp);
        witness.cosign(&mut note, at);
        Some(note.to_string())
    }
    let cases: [(&str, Respond); 8] = [
        ("not a checkpoint", |_, _, _, _| {
            Some("NOT A CHECKPOINT".into())
        }),
        ("no checkpoint", |_, _, _, _| None),
        ("a fork at the stored size", |c, w, e, now| {
            let fork = Checkpoint {
                root: LogHash([7; 32]),
                ..checkpoint_of(c.log.origin(), e, 2)
            };
            signed(c, w, fork, now)
        }),
        ("a grown fork", |c, w, e, now| {
            let fork = Checkpoint {
                root: LogHash([7; 32]),
                ..checkpoint_of(c.log.origin(), e, 3)
            };
            signed(c, w, fork, now)
        }),
        ("a rollback", |c, w, e, now| {
            signed(c, w, checkpoint_of(c.log.origin(), e, 1), now)
        }),
        ("no witness cosignature", |c, _, e, _| {
            Some(c.sign(&checkpoint_of(c.log.origin(), e, 3)).to_string())
        }),
        ("a stale cosignature", |c, w, e, now| {
            signed(c, w, checkpoint_of(c.log.origin(), e, 3), now - 2 * 3600)
        }),
        ("another log key", |c, w, e, now| {
            signed(&Company::new(), w, checkpoint_of(c.log.origin(), e, 3), now)
        }),
    ];
    for (case, response) in cases {
        let (code, before, after, _) =
            check_with_response_checkpoint(response, valid_pair, None).await;
        assert_eq!(code.unwrap(), ExitCode::from(2), "{case}: log alarm");
        for file in ["ca.pem", "vpn-cert.pem", LOG_CHECKPOINT] {
            assert_eq!(after[file], before[file], "{case}: {file} unchanged");
        }
    }
}

/// R7-L2: wherever an install of a new VPN pair is interrupted, the recovery at the next
/// start shows one whole pair, the earlier or the new, through the documented paths.
#[cfg(unix)]
#[test]
fn an_interrupted_vpn_install_leaves_one_whole_pair() {
    let read = |home: &Home| {
        ["ca.pem", "vpn-cert.pem"].map(|name| std::fs::read(home.file(name)).unwrap())
    };
    let earlier = [b"earlier CA".to_vec(), b"earlier certificate".to_vec()];
    let new = [b"new CA".to_vec(), b"new certificate".to_vec()];
    type Setup = fn(&Home);
    let layouts: [(&str, Setup); 2] = [
        ("plain files", |home| {
            home.write("ca.pem", b"earlier CA").unwrap();
            home.write("vpn-cert.pem", b"earlier certificate").unwrap();
        }),
        ("an installed pair", |home| {
            home.install_vpn_pair(b"earlier CA", b"earlier certificate")
                .unwrap();
        }),
    ];
    let mut mixed = Vec::new();
    for (layout, setup) in layouts {
        for step in 1.. {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().to_path_buf());
            setup(&home);
            INTERRUPT_AFTER.with(|left| left.set(Some(step)));
            let finished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                home.install_vpn_pair(b"new CA", b"new certificate")
            }))
            .is_ok();
            INTERRUPT_AFTER.with(|left| left.set(None));
            home.recover_vpn().unwrap();
            let pair = read(&home);
            if pair != earlier && pair != new {
                mixed.push(format!("{layout}, step {step}"));
            }
            if finished {
                assert_eq!(pair, new, "{layout}: installed");
                break;
            }
        }
    }
    assert_eq!(
        mixed,
        [""; 0].map(String::from),
        "interruptions that left a mixed pair"
    );
}

#[cfg(windows)]
fn selected_windows_vpn_pair(home: &Home) -> Option<[Vec<u8>; 2]> {
    let vpn = home.file(VPN_DIR);
    let generation = match std::fs::read_to_string(vpn.join(VPN_CURRENT)) {
        Ok(generation) => generation,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => panic!("{error}"),
    };
    Some(VPN_FILES.map(|name| std::fs::read(vpn.join(&generation).join(name)).unwrap()))
}

#[cfg(windows)]
#[test]
fn windows_vpn_install_and_recovery_survive_every_interruption() {
    let earlier = [b"earlier CA".to_vec(), b"earlier certificate".to_vec()];
    let new = [b"new CA".to_vec(), b"new certificate".to_vec()];
    for layout in ["empty", "plain files", "installed"] {
        let mut completed = false;
        for step in 1..=32 {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().join("fictional-home"));
            if layout == "installed" {
                home.install_vpn_pair(&earlier[0], &earlier[1]).unwrap();
            } else if layout == "plain files" {
                for (name, bytes) in VPN_FILES.iter().zip(&earlier) {
                    home.write(name, bytes).unwrap();
                }
            }
            INTERRUPT_AFTER.with(|left| left.set(Some(step)));
            let result = std::panic::catch_unwind(|| home.install_vpn_pair(&new[0], &new[1]));
            INTERRUPT_AFTER.with(|left| left.set(None));
            let finished = match result {
                Ok(result) => {
                    result.unwrap();
                    true
                }
                Err(_) => false,
            };
            let selected = selected_windows_vpn_pair(&home);
            assert!(
                selected.is_none()
                    || selected.as_ref() == Some(&earlier)
                    || selected.as_ref() == Some(&new)
            );
            if layout == "installed" {
                assert!(selected.is_some());
            }
            // Recovery can itself stop while repairing either documented file.
            for recovery_step in 1..=5 {
                INTERRUPT_AFTER.with(|left| left.set(Some(recovery_step)));
                let result = std::panic::catch_unwind(|| home.recover_vpn());
                INTERRUPT_AFTER.with(|left| left.set(None));
                if let Ok(result) = result {
                    result.unwrap();
                }
                assert_eq!(selected_windows_vpn_pair(&home), selected);
            }
            home.recover_vpn().unwrap();
            home.recover_vpn().unwrap();
            if let Some(selected) = &selected {
                assert_eq!(
                    VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
                    *selected
                );
            } else if layout == "plain files" {
                assert_eq!(
                    VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
                    earlier
                );
            } else {
                assert!(VPN_FILES.iter().all(|name| !home.file(name).exists()));
            }
            let generations: Vec<_> = std::fs::read_dir(home.file(VPN_DIR))
                .unwrap()
                .map(|entry| entry.unwrap())
                .filter(|entry| entry.file_type().unwrap().is_dir())
                .collect();
            for entry in &generations {
                let name = entry.file_name().into_string().unwrap();
                assert!(
                    Some(&name) == home.vpn_generation(VPN_CURRENT).unwrap().as_ref()
                        || Some(&name) == home.vpn_generation("previous").unwrap().as_ref()
                );
            }
            assert!(generations.len() <= 2);
            assert!(!std::fs::read_dir(&home.0).unwrap().any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            }));
            if finished {
                assert_eq!(selected, Some(new.clone()));
                completed = true;
                break;
            }
        }
        assert!(completed, "{layout}: did not reach a complete installation");
    }
}

#[test]
fn the_vpn_writer_marks_every_folder_it_makes() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    home.install_vpn_pair(b"CA one", b"certificate one")
        .unwrap();
    let vpn = home.file(VPN_DIR);
    assert!(
        vpn.join(vpn_names::MARKER).is_file(),
        "the vpn folder is marked"
    );
    let generations: Vec<_> = std::fs::read_dir(&vpn)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.path().is_dir())
        .collect();
    assert!(!generations.is_empty());
    for generation in generations {
        assert!(
            generation.path().join(vpn_names::MARKER).is_file(),
            "{:?} is marked",
            generation.path()
        );
    }
}

#[test]
fn removing_the_vpn_pair_deletes_every_generation_and_the_documented_files() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    assert!(!home.remove_vpn_pair().unwrap(), "nothing installed yet");
    home.install_vpn_pair(b"CA one", b"certificate one")
        .unwrap();
    home.install_vpn_pair(b"CA two", b"certificate two")
        .unwrap();
    assert!(home.file(VPN_FILES[1]).exists());
    assert!(home.remove_vpn_pair().unwrap());
    for name in VPN_FILES {
        assert!(
            std::fs::symlink_metadata(home.file(name)).is_err(),
            "{name} is gone"
        );
    }
    let vpn = home.file(VPN_DIR);
    assert!(!vpn.join(VPN_CURRENT).exists());
    assert!(
        std::fs::read_dir(&vpn).unwrap().all(|entry| {
            let name = entry.unwrap().file_name();
            name == "write.lock" || name == vpn_names::MARKER
        }),
        "no generation is left"
    );
    assert!(
        !home.remove_vpn_pair().unwrap(),
        "a second removal finds nothing"
    );
    home.recover_vpn().unwrap();
    assert!(
        !home.file(VPN_FILES[1]).exists(),
        "recovery does not bring it back"
    );
    // A later accepted claim installs a new pair as before.
    home.install_vpn_pair(b"CA three", b"certificate three")
        .unwrap();
    assert_eq!(std::fs::read(home.file(VPN_FILES[0])).unwrap(), b"CA three");
    assert_eq!(
        std::fs::read(home.file(VPN_FILES[1])).unwrap(),
        b"certificate three"
    );
}

/// Every interruption of a removal, then recovery: the pair never comes back, and the
/// marker stays until a later install clears it. Runs on every OS.
#[test]
fn an_interrupted_vpn_removal_is_finished_by_recovery_and_never_restored() {
    let mut completed = false;
    for layout in ["generations", "plain files"] {
        completed = false;
        for step in 1..=32 {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().join("fictional-home"));
            if layout == "generations" {
                home.install_vpn_pair(b"CA one", b"certificate one")
                    .unwrap();
                home.install_vpn_pair(b"CA two", b"certificate two")
                    .unwrap();
            } else {
                std::fs::create_dir_all(&home.0).unwrap();
                for name in VPN_FILES {
                    std::fs::write(home.file(name), b"plain").unwrap();
                }
            }
            INTERRUPT_AFTER.with(|left| left.set(Some(step)));
            let result = std::panic::catch_unwind(|| home.remove_vpn_pair());
            INTERRUPT_AFTER.with(|left| left.set(None));
            let finished = result.is_ok();
            assert!(home.vpn_removal_pending(), "{layout} step {step}: marked");
            // Recovery can be interrupted too.
            for recovery_step in 1..=4 {
                INTERRUPT_AFTER.with(|left| left.set(Some(recovery_step)));
                let _ = std::panic::catch_unwind(|| home.recover_vpn());
                INTERRUPT_AFTER.with(|left| left.set(None));
            }
            home.recover_vpn().unwrap();
            for name in VPN_FILES {
                assert!(
                    std::fs::symlink_metadata(home.file(name)).is_err(),
                    "{layout} step {step}: {name} is gone"
                );
            }
            assert!(
                std::fs::read_dir(home.file(VPN_DIR))
                    .map(|mut entries| entries.all(|entry| {
                        let name = entry.unwrap().file_name();
                        name == "write.lock" || name == vpn_names::MARKER
                    }))
                    .unwrap_or(true),
                "{layout} step {step}: no generation is left"
            );
            assert!(home.vpn_removal_pending());
            // A later accepted claim installs again and clears the marker.
            home.install_vpn_pair(b"CA three", b"certificate three")
                .unwrap();
            assert!(!home.vpn_removal_pending());
            assert_eq!(
                std::fs::read(home.file(VPN_FILES[1])).unwrap(),
                b"certificate three"
            );
            if finished {
                completed = true;
                break;
            }
        }
        assert!(completed, "{layout}: removal never finished");
    }
    assert!(completed);
}

#[test]
fn removing_the_vpn_pair_also_removes_plain_files_of_an_old_install() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    for name in VPN_FILES {
        std::fs::write(home.file(name), b"plain").unwrap();
    }
    assert!(home.remove_vpn_pair().unwrap());
    assert!(VPN_FILES.iter().all(|name| !home.file(name).exists()));
}

const PASSWORD_SET_RULE: &str = r#"[[control]]
id = "password_set"
source = "company_policy"
check = "builtin:password_set@1"
output = ["yes", "no", "unknown"]
required = { macos = "yes", windows = "yes", linux = "yes" }
grace = "1d"
"#;

#[tokio::test]
async fn a_failed_control_past_its_grace_deletes_the_vpn_certificate_and_sends_a_claim_at_once() {
    // `password_set` reads `unknown` on every OS, so it fails the same way everywhere.
    let (_probe, address) = open_probe();
    let table = format!("{PASSWORD_SET_RULE}\n{}", vpn_table(&address));
    let denied = r#"{"status":"denied","reasons":["password_set = unknown, yes required, unknown_grace 7d ended"]}"#;
    let fixture = claim_fixture_replying(
        Some(denied),
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&table),
    )
    .await;
    assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
    // The device has failed `password_set` for thirty days, longer than `unknown_grace`.
    let since = time::OffsetDateTime::now_utc().unix_timestamp() - 30 * 86_400;
    fixture
        .home
        .write(
            "report-state.json",
            json!({ "vpn_up": true, "last_success": null, "first_failed": { "password_set": since } })
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    let schedule = fixture
        .home
        .signed_manifest()
        .unwrap()
        .body()
        .schedule
        .clone()
        .unwrap();
    let authorization = schedule::ScheduleAuthorization {
        manifest_hash: fixture.home.enrolment().unwrap().manifest,
        schedule,
        owner_consented: true,
        self_removal: true,
    };
    let executable = std::env::current_exe().unwrap();
    let tick = || {
        schedule::tick(
            &fixture.home,
            &fixture.home,
            &authorization,
            &executable,
            checks::EventMarkerReads::default,
        )
    };
    tick().await.unwrap();
    for name in ["ca.pem", "vpn-cert.pem"] {
        assert!(
            std::fs::symlink_metadata(fixture.home.file(name)).is_err(),
            "{name} was deleted and the denied claim installed no new one"
        );
    }
    assert_eq!(
        claim_posts(&fixture),
        1,
        "the claim went out in the same wake"
    );
    let log = job_log_text(&fixture);
    assert_eq!(
        log.matches("Removed the VPN certificate").count(),
        1,
        "{log}"
    );
    assert!(log.contains("password_set"), "{log}");
    assert!(schedule_state(&fixture)["last_success"].is_number());
    tick().await.unwrap();
    assert_eq!(claim_posts(&fixture), 1, "nothing is due the next minute");
    assert_eq!(
        job_log_text(&fixture)
            .matches("Removed the VPN certificate")
            .count(),
        1,
        "the removal is logged once"
    );
}

/// A removal that cannot finish (`ca.pem` is a non-empty directory, so deleting it fails on
/// every OS) does not keep the claim from the gateway.
#[tokio::test]
async fn a_blocked_removal_does_not_stop_the_claim_from_reaching_the_gateway() {
    let (_probe, address) = open_probe();
    let denied = r#"{"status":"denied","reasons":["fictional denial"]}"#;
    let fixture = claim_fixture_replying(
        Some(denied),
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        None,
    )
    .await;
    std::fs::remove_file(fixture.home.file(VPN_FILES[0])).unwrap();
    std::fs::create_dir(fixture.home.file(VPN_FILES[0])).unwrap();
    std::fs::write(fixture.home.file(VPN_FILES[0]).join("held"), b"x").unwrap();
    fixture.home.begin_vpn_removal().unwrap();
    assert!(
        fixture.home.recover_vpn().is_err(),
        "the removal is blocked"
    );
    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(claim_posts(&fixture), 1, "the claim reached the gateway");
    let log = job_log_text(&fixture);
    assert!(
        log.contains("Could not finish the VPN certificate removal"),
        "{log}"
    );
}

#[tokio::test]
async fn an_accepted_claim_after_the_removal_installs_a_new_certificate() {
    let (_probe, address) = open_probe();
    let table = format!("{PASSWORD_SET_RULE}\n{}", vpn_table(&address));
    let fixture = claim_fixture_replying(
        None,
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&table),
    )
    .await;
    let since = time::OffsetDateTime::now_utc().unix_timestamp() - 30 * 86_400;
    fixture
        .home
        .write(
            "report-state.json",
            json!({ "vpn_up": true, "last_success": null, "first_failed": { "password_set": since } })
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    let schedule = fixture
        .home
        .signed_manifest()
        .unwrap()
        .body()
        .schedule
        .clone()
        .unwrap();
    let authorization = schedule::ScheduleAuthorization {
        manifest_hash: fixture.home.enrolment().unwrap().manifest,
        schedule,
        owner_consented: true,
        self_removal: true,
    };
    schedule::tick(
        &fixture.home,
        &fixture.home,
        &authorization,
        &std::env::current_exe().unwrap(),
        checks::EventMarkerReads::default,
    )
    .await
    .unwrap();
    let [ca, cert] = earlier_pair(&fixture);
    assert_eq!(ca, fixture.pair.ca.as_bytes());
    assert_eq!(cert, fixture.pair.cert.as_deref().unwrap().as_bytes());
    assert!(job_log_text(&fixture).contains("Removed the VPN certificate"));
}

#[cfg(windows)]
#[test]
fn windows_vpn_recovery_repairs_flat_files_and_removes_stale_generations() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    home.install_vpn_pair(b"fictional CA", b"fictional certificate")
        .unwrap();
    let selected = selected_windows_vpn_pair(&home).unwrap();
    std::fs::write(home.file(VPN_FILES[0]), b"stale CA").unwrap();
    std::fs::remove_file(home.file(VPN_FILES[1])).unwrap();
    let vpn = home.file(VPN_DIR);
    std::fs::create_dir(vpn.join("123-456")).unwrap();
    std::fs::write(vpn.join("123-456/ca.pem"), b"unfinished").unwrap();
    std::fs::write(vpn.join(".current.123.tmp"), b"unfinished").unwrap();
    std::fs::write(home.file(".ca.pem.123.tmp"), b"unfinished").unwrap();
    home.recover_vpn().unwrap();
    assert_eq!(
        VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
        selected
    );
    // The selected generation, the pointer, the write lock and the folder marker.
    assert_eq!(std::fs::read_dir(vpn).unwrap().count(), 4);
    assert!(!home.file(".ca.pem.123.tmp").exists());
}

#[cfg(windows)]
#[test]
fn windows_vpn_reader_retries_after_two_switches() {
    for switches in [1, 2] {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        home.install_vpn_pair(b"CA one", b"certificate one")
            .unwrap();
        let vpn = home.file(VPN_DIR);
        let first = home.vpn_generation(VPN_CURRENT).unwrap().unwrap();
        let mut attempts = 0;
        let pair = loop {
            attempts += 1;
            let before = home.vpn_generation(VPN_CURRENT).unwrap().unwrap();
            let ca = std::fs::read(vpn.join(&before).join(VPN_FILES[0]));
            if attempts == 1 {
                home.install_vpn_pair(b"CA two", b"certificate two")
                    .unwrap();
                assert!(vpn.join(&first).join(VPN_FILES[1]).exists());
                if switches == 2 {
                    home.install_vpn_pair(b"CA three", b"certificate three")
                        .unwrap();
                    assert!(!vpn.join(&first).exists());
                }
            }
            let cert = std::fs::read(vpn.join(&before).join(VPN_FILES[1]));
            let after = home.vpn_generation(VPN_CURRENT).unwrap().unwrap();
            if before == after
                && let (Ok(ca), Ok(cert)) = (ca, cert)
            {
                break [ca, cert];
            }
            assert!(attempts < 10);
        };
        assert_eq!(attempts, 2);
        assert_eq!(Some(pair), selected_windows_vpn_pair(&home));
    }
}

#[cfg(windows)]
#[test]
fn windows_vpn_sharing_violation_keeps_new_generation_and_retries_flat_copies() {
    use std::os::windows::fs::OpenOptionsExt;
    for native in [false, true] {
        for baseline in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().to_path_buf());
            let old = [b"old CA".to_vec(), b"old certificate".to_vec()];
            if baseline {
                for (name, bytes) in VPN_FILES.iter().zip(&old) {
                    home.write(name, bytes).unwrap();
                }
            } else {
                home.install_vpn_pair(&old[0], &old[1]).unwrap();
            }
            let held = if native {
                Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(1 | 2)
                        .open(home.file(VPN_FILES[1]))
                        .unwrap(),
                )
            } else {
                VPN_RENAME_ERROR.with(|target| target.replace(Some(home.file(VPN_FILES[1]))));
                None
            };
            let error = home
                .install_vpn_pair(b"new CA", b"new certificate")
                .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("vpn-cert.pem"), "{message}");
            assert!(
                message.contains("close the program that holds it and run check again"),
                "{message}"
            );
            assert!(
                error
                    .chain()
                    .any(
                        |cause| cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
                            match error.raw_os_error() {
                                Some(32) => true,
                                Some(5) => native,
                                _ => false,
                            }
                        })
                    ),
                "{message}"
            );
            let new = [b"new CA".to_vec(), b"new certificate".to_vec()];
            assert_eq!(selected_windows_vpn_pair(&home), Some(new.clone()));
            assert_eq!(std::fs::read(home.file(VPN_FILES[0])).unwrap(), new[0]);
            assert_eq!(std::fs::read(home.file(VPN_FILES[1])).unwrap(), old[1]);
            assert!(home.file(VPN_DIR).join(VPN_FLAT_STALE).exists());
            drop(held);
            home.recover_vpn().unwrap();
            assert_eq!(
                VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
                new
            );
            assert!(!home.file(VPN_DIR).join(VPN_FLAT_STALE).exists());
        }
    }
}

#[cfg(windows)]
#[test]
fn windows_vpn_lock_serializes_install_and_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    home.install_vpn_pair(b"CA one", b"certificate one")
        .unwrap();
    let guard = home.lock_vpn().unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for recover in [false, true] {
            let home = &home;
            let started = started_tx.clone();
            let done = done_tx.clone();
            scope.spawn(move || {
                started.send(()).unwrap();
                if recover {
                    home.recover_vpn().unwrap();
                } else {
                    home.install_vpn_pair(b"CA two", b"certificate two")
                        .unwrap();
                }
                done.send(()).unwrap();
            });
        }
        started_rx.recv().unwrap();
        started_rx.recv().unwrap();
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .is_err()
        );
        assert_eq!(selected_windows_vpn_pair(&home).unwrap()[0], b"CA one");
        drop(guard);
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
    });
    assert_eq!(selected_windows_vpn_pair(&home).unwrap()[0], b"CA two");
    home.recover_vpn().unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn a_system_run_never_recovers_through_a_junction_at_the_vpn_folder() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let home = root.join("home");
    let target = root.join("target");
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir_all(target.join("generation-1")).unwrap();
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(home.join(VPN_DIR))
        .arg(&target)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");
    let cli = Invocation {
        home: Some(home.clone()),
        insecure_dev: false,
        command: Command::Schedule {
            command: schedule::Command::Run {
                system: true,
                user_home: Some(root.join("user")),
            },
        },
    };
    // The run may fail; the rule is that it never writes through the link.
    let _ = run(cli, Path::new("open-pact-client.exe")).await;
    // From an elevated prompt the run creates a state folder for this temporary home.
    if let Ok(log) = schedule::system_job_log_path(&Home(home)) {
        let state = log.parent().unwrap();
        let _ = std::fs::remove_dir_all(state);
        let _ = std::fs::remove_file(state.with_extension("lock"));
    }
    assert!(
        !target.join("write.lock").exists(),
        "the run locked through the junction"
    );
    assert!(target.join("generation-1").is_dir());
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 1);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_vpn_startup_recovers_for_a_writing_command_and_warns_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    home.install_vpn_pair(b"CA one", b"certificate one")
        .unwrap();
    home.write(LOG_CHECKPOINT, b"fictional checkpoint").unwrap();
    home.write(VPN_FILES[0], b"interrupted flat copy").unwrap();
    let home_path = dir.path().to_path_buf();
    let cli = move || Invocation {
        home: Some(home_path.clone()),
        insecure_dev: false,
        // A command that holds the home lock repairs the VPN files first.
        command: Command::DeleteDeviceKey,
    };
    let executable = std::env::current_exe().unwrap();
    let lock = home.lock_vpn().unwrap();
    assert!(!home.recover_vpn_at_startup().unwrap());
    let handle = tokio::runtime::Handle::current();
    let cli_for_task = cli.clone();
    let executable_for_task = executable.clone();
    let run_while_locked = tokio::task::spawn_blocking(move || {
        handle.block_on(run(cli_for_task(), &executable_for_task))
    });
    let timely = tokio::time::timeout(std::time::Duration::from_secs(1), run_while_locked).await;
    drop(lock);
    assert!(timely.is_ok(), "the command must not wait for the VPN lock");
    assert_eq!(timely.unwrap().unwrap().unwrap(), ExitCode::SUCCESS);
    assert_eq!(
        std::fs::read(home.file(VPN_FILES[0])).unwrap(),
        b"interrupted flat copy"
    );
    assert_eq!(run(cli(), &executable).await.unwrap(), ExitCode::SUCCESS);
    assert_eq!(std::fs::read(home.file(VPN_FILES[0])).unwrap(), b"CA one");
    std::fs::write(home.file(VPN_DIR).join(VPN_CURRENT), b"../invalid").unwrap();
    assert_eq!(run(cli(), &executable).await.unwrap(), ExitCode::SUCCESS);
    let _ = std::fs::remove_file(home_lock::lock_path(&home.0));
}

#[cfg(windows)]
#[test]
fn windows_vpn_recovery_rejects_an_invalid_or_incomplete_selection_before_copying() {
    for pointer in ["../outside", "", "123-456"] {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let vpn = home.file(VPN_DIR);
        std::fs::create_dir_all(vpn.join("123-456")).unwrap();
        std::fs::write(vpn.join("123-456/ca.pem"), b"fictional new CA").unwrap();
        std::fs::write(vpn.join(VPN_CURRENT), pointer).unwrap();
        home.write(VPN_FILES[0], b"fictional old CA").unwrap();
        home.write(VPN_FILES[1], b"fictional old certificate")
            .unwrap();
        assert!(home.recover_vpn().is_err());
        assert_eq!(
            std::fs::read(home.file(VPN_FILES[0])).unwrap(),
            b"fictional old CA"
        );
        assert_eq!(
            std::fs::read(home.file(VPN_FILES[1])).unwrap(),
            b"fictional old certificate"
        );
    }
}

#[test]
fn the_vpn_certificate_request_carries_only_the_public_key() {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer;
    let dir = tempfile::tempdir().unwrap();
    let (pem, der) = vpn_csr(&Home(dir.path().to_path_buf())).unwrap();
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    assert_eq!(parsed.contents, der);
    let (rest, csr) = X509CertificationRequest::from_der(&der).unwrap();
    assert!(rest.is_empty());
    let info = &csr.certification_request_info;
    assert_eq!(info.subject.iter().count(), 0, "empty subject");
    assert!(info.attributes().is_empty(), "no attributes or extensions");
}
