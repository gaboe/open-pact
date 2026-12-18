//! Fictional reports for pictures and tests, built as values of the client library's types. A
//! picture of a screen needs a report in a known state, and the library has no fixture files.

use open_pact_client::background::{Background, State as BackgroundState};
use open_pact_client::status::{
    ApprovalEvidence, ClaimEvidence, Issue, ManifestEvidence, Report, ScheduleEvidence,
    ScheduledClaim, Urgency, Verdict,
};
use open_pact_client::{
    AcceptPreview, ClaimReport, ControlReport, Enrolled, JobStatus, JoinAction, JoinPreview,
    KeyStore, ManifestChange, Notice, PreviewCompany, PreviewControl, RunAs, UninstallPlan,
    UninstallStep,
};
use open_pact_client::{
    CheckedVersion, CompanyRules, Comparison, FailReason, History, RulesTerms, SystemControl,
    SystemRules, VersionCheck,
};
use open_pact_core::{ControlValue, DeviceStatus, ManifestHash, Os, Schedule};
use std::collections::BTreeMap;

/// A fictional invitation, as the gateway page at /join gives it.
pub fn invitation_text() -> String {
    use open_pact_core::{Invitation, InvitationCode, LogKey, PublicKey, dev_key};
    let company = PublicKey::from(&dev_key::generate());
    let log = LogKey::new(
        "pact.example.com/log",
        &PublicKey::from(&dev_key::generate()),
    );
    Invitation::new(
        "https://pact.example.com",
        &company,
        &log,
        InvitationCode::from_bytes([7; 32]),
    )
    .encode()
}

/// A manifest hash from its first hex digits; the rest is zeros.
pub fn hash(digits: &str) -> ManifestHash {
    ManifestHash::try_from(format!("sha256:{digits:0<64}")).expect("a fictional hash")
}

fn issue(
    urgency: Urgency,
    message: &str,
    fix: &str,
    command: Option<&str>,
    deadline: &str,
) -> Issue {
    Issue {
        urgency,
        message: message.into(),
        fix: Some(fix.into()),
        command: command.map(str::to_owned),
        stop_job_command: None,
        deadline: deadline.into(),
    }
}

fn base() -> Report {
    Report {
        schema_version: 1,
        observed_at: "2026-11-16T15:00:00Z".into(),
        mode: "local",
        verdict: Verdict::ActionNeeded,
        exit_code: 2,
        online_command: None,
        current_compliance: "unknown; status does not run checks or send a claim",
        approval: ApprovalEvidence {
            state: Some(DeviceStatus::Approved),
            live: false,
            source: "saved on this device; not refreshed".into(),
        },
        last_claim: Some(ClaimEvidence {
            sent_at: Some("2026-11-16T10:53:00Z".into()),
            response_at: "2026-11-16T10:53:00Z".into(),
            response: "accepted".into(),
            warnings: Vec::new(),
            reasons: Vec::new(),
            manifest: None,
            os: None,
            results: BTreeMap::from([("password_min_length".into(), ControlValue::Integer(4))]),
        }),
        manifest: Some(ManifestEvidence {
            signed: hash("97e1594a7b1c"),
            enforced: None,
            agreement: "unknown; gateway not checked".into(),
            consent_deadline: None,
        }),
        background: Background {
            state: BackgroundState::Ok,
            last_wake: Some(1794841170),
            last_check: Some(1794826380),
            next_check: Some(1794829680),
        },
        schedule: ScheduleEvidence {
            owner_consented: Some(true),
            policy: "only while vpn.example.test answers at 192.0.2.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again".into(),
            policy_defined: true,
            job: "OS job not checked".into(),
            job_status: None,
            system_job: false,
            system_job_pending: false,
            system_job_off: false,
            system_job_last_check: None,
            system_job_results: Default::default(),
            pending_job_status: None,
            machine_client: None,
            machine_fix: None,
            job_fix: None,
            vpn: "not checked".into(),
            last_scheduled_claim: Some(ScheduledClaim {
                answered_at: "2026-11-16T10:53:00Z".into(),
                response: Some("accepted".into()),
            }),
            last_job_note: None,
            last_job_log_line: None,
            last_job_log_note: None,
            system_job_causes: Default::default(),
        },
        log: "not verified by status".into(),
        issues: vec![
            issue(
                Urgency::Action,
                "Gateway at 2026-11-16T10:53:00Z: password_min_length = 4, >= 10 required, access ends in 19h",
                "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
                None,
                "about 2026-11-17T05:53:00Z (gateway said 'access ends in 19h' at 2026-11-16T10:53:00Z)",
            ),
            issue(
                Urgency::Warning,
                "Gateway at 2026-11-16T10:53:00Z: antimalware_signature_age_days = 4, <= 3 required, access ends in 19h",
                "Install any available updates in System Settings > General > Software Update. Under Automatic Updates, keep “Install system data files and security updates” on.",
                None,
                "about 2026-11-17T05:53:00Z (gateway said 'access ends in 19h' at 2026-11-16T10:53:00Z)",
            ),
        ],
        limitations: vec!["Local mode makes no network or OS job queries. Approval, manifest agreement, and live VPN state can have changed.".into()],
        update: None,
    }
}

/// A device that is approved and has sent a claim, with two things to fix.
pub fn report(verdict: Verdict, issues: usize) -> Report {
    let mut report = base();
    report.verdict = verdict;
    report.issues.truncate(issues);
    report
}

/// Everything in order: no issue, and the gateway agrees.
pub fn report_good() -> Report {
    report(Verdict::NoKnownProblem, 0)
}

/// A device with the issues in the form that the command line tool writes them: a gateway finding
/// with a running grace, one with an ended grace, and a fixed text of the client.
pub fn report_cli_issues() -> Report {
    let mut report = online();
    report.issues = vec![
        issue(
            Urgency::Action,
            "Gateway at 2026-11-16T14:10:35Z: password_min_length = 4, >= 10 required, access ends in 19h",
            "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
            Some("open-pact-client check"),
            "The gateway denied that claim at the recorded time.",
        ),
        issue(
            Urgency::Action,
            "Gateway at 2026-11-16T14:10:35Z: screen_lock = none, le_5min required, grace 1d ended",
            "Shorten the time before the screen locks: in System Settings > Lock Screen, set 'Require password after screen saver begins or display is turned off' to a shorter time. Immediately is the usual fix. Ask IT for the longest time it allows.",
            Some("open-pact-client check"),
            "The gateway denied that claim at the recorded time.",
        ),
        issue(
            Urgency::Action,
            "Automatic sending is on, but its job needs installation or update.",
            "Install the job for the signed schedule.",
            Some("open-pact-client schedule on"),
            "Before the next automatic claim can run.",
        ),
        issue(
            Urgency::Action,
            "The last claim response is unconfirmed.",
            "Refresh with a new check. Keep the log if the failure repeats.",
            Some("open-pact-client check"),
            "Unknown; a lost response does not prove rejection.",
        ),
    ];
    report
}

/// An approved device that has not sent its first claim.
pub fn report_approved_without_claim() -> Report {
    let mut report = base();
    report.approval.live = true;
    report.last_claim = None;
    report
}

fn online() -> Report {
    let mut report = base();
    report.mode = "online";
    report.approval.live = true;
    report.approval.source = "gateway refreshed now".into();
    report.manifest = Some(ManifestEvidence {
        signed: manifest().hash().clone(),
        enforced: Some(manifest().hash().clone()),
        agreement: "yes; gateway checked now".into(),
        consent_deadline: None,
    });
    report.last_claim = Some(ClaimEvidence {
        sent_at: Some("2026-11-16T14:10:35Z".into()),
        response_at: "2026-11-16T14:10:35Z".into(),
        response: "accepted".into(),
        warnings: vec![
            "antimalware_signature_age_days = 4, <= 3 required, access ends in 19h".into(),
            "password_min_length = 4, >= 10 required, access ends in 19h".into(),
        ],
        reasons: Vec::new(),
        manifest: None,
        os: None,
        results: BTreeMap::from([
            ("password_min_length".into(), ControlValue::Integer(4)),
            (
                "antimalware_signature_age_days".into(),
                ControlValue::Integer(4),
            ),
        ]),
    });
    report.schedule.policy = "only while vpn.example.test answers at 192.0.2.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again".into();
    report.schedule.job = "installed and current; OS checked now".into();
    report.schedule.job_status = Some(JobStatus::Current);
    report.schedule.vpn = "probe failed now; automatic sending pauses".into();
    report.schedule.last_scheduled_claim = None;
    report.log = "checkpoint verified now; own-entry proofs not requested".into();
    report
}

fn vpn_issue() -> Issue {
    issue(
        Urgency::Action,
        "The signed VPN probe failed.",
        "Connect the company VPN, then retry.",
        Some("open-pact-client check"),
        "No grace deadline follows from the VPN probe.",
    )
}

/// A SYSTEM job that runs another task than the machine client. The app shows no button for it.
pub fn report_system_job_not_ours() -> Report {
    let mut report = online();
    report.schedule.system_job = true;
    report.schedule.job = "a SYSTEM task that is not the machine client's; OS checked now".into();
    report.schedule.job_status = Some(JobStatus::NotOurs);
    report.schedule.machine_client = Some(open_pact_client::machine::MachineState::Current);
    report.schedule.job_fix = Some(
        "A SYSTEM task \\Example\\Task for this home runs C:\\Fictional\\other.exe, not the machine client at C:\\Program Files\\open-pact-client\\open-pact-client.exe. open-pact does not change it.\nRemove it from an elevated PowerShell prompt:\n& { schtasks.exe /Delete /TN '\\Example\\Task' /F }".into(),
    );
    report
}

/// A SYSTEM job for the whole computer that a standard user cannot inspect, whose state shows a check.
pub fn report_system_job_works() -> Report {
    let mut report = online();
    report.schedule.system_job = true;
    report.schedule.job =
        "SYSTEM job; its own state shows a recent check; the task itself is not inspected".into();
    report.schedule.job_status = Some(JobStatus::SystemWorks);
    report.schedule.system_job_last_check = Some("2026-11-16T14:30:00Z".into());
    report.schedule.machine_client = Some(open_pact_client::machine::MachineState::Current);
    report
}

/// Four items with buttons: an out of date job, a failed VPN probe, and two gateway findings.
pub fn report_needs_action() -> Report {
    let mut report = online();
    report.schedule.job = "out of date; OS checked now".into();
    report.schedule.job_status = Some(JobStatus::Outdated);
    report.limitations = vec![open_pact_client::status::CERTIFICATE_LIMITATION.into()];
    let finding = |text: &str, fix: &str| {
        issue(
            Urgency::Warning,
            text,
            fix,
            Some("open-pact-client check"),
            "about 2026-11-17T09:10:35Z (gateway said 'access ends in 19h' at 2026-11-16T14:10:35Z)",
        )
    };
    report.issues = vec![
        issue(
            Urgency::Action,
            "Automatic sending is on, but its job needs installation or update.",
            "Install the job for the signed schedule.",
            Some("open-pact-client schedule on"),
            "Before the next automatic claim can run.",
        ),
        vpn_issue(),
        finding(
            "Gateway at 2026-11-16T14:10:35Z: antimalware_signature_age_days = 4, <= 3 required, access ends in 19h",
            "Install any available updates in System Settings > General > Software Update. Under Automatic Updates, keep “Install system data files and security updates” on.",
        ),
        finding(
            "Gateway at 2026-11-16T14:10:35Z: password_min_length = 4, >= 10 required, access ends in 19h",
            "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
        ),
    ];
    report
}

/// Two items that the company refused at 10:00. The password item has a newer check that passes
/// (see `current_state_check`). The malware item has only the value of the refused claim.
pub fn report_current_state() -> Report {
    let mut report = online();
    report.limitations = Vec::new();
    report.last_claim = Some(ClaimEvidence {
        sent_at: Some("2026-11-16T10:00:00Z".into()),
        response_at: "2026-11-16T10:00:00Z".into(),
        response: "denied".into(),
        warnings: Vec::new(),
        reasons: vec![
            "antimalware_signature_age_days = 6, <= 3 required".into(),
            "password_min_length = 4, >= 10 required".into(),
        ],
        manifest: None,
        os: None,
        results: BTreeMap::from([
            ("password_min_length".into(), ControlValue::Integer(4)),
            (
                "antimalware_signature_age_days".into(),
                ControlValue::Integer(6),
            ),
        ]),
    });
    let finding = |text: &str, fix: &str| {
        issue(
            Urgency::Action,
            text,
            fix,
            Some("open-pact-client check"),
            "The gateway denied that claim at the recorded time.",
        )
    };
    report.issues = vec![
        finding(
            "Gateway at 2026-11-16T10:00:00Z: antimalware_signature_age_days = 6, <= 3 required",
            "Install any available updates in System Settings > General > Software Update. Under Automatic Updates, keep “Install system data files and security updates” on.",
        ),
        finding(
            "Gateway at 2026-11-16T10:00:00Z: password_min_length = 4, >= 10 required",
            "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
        ),
    ];
    report
}

/// A screen lock item that the gateway denied: the company asks for 5 minutes and the Mac locks
/// after more. The app adds the line of how the time adds up.
pub fn report_screen_lock() -> Report {
    let mut report = online();
    report.limitations = Vec::new();
    report.last_claim = Some(ClaimEvidence {
        sent_at: Some("2026-11-16T10:00:00Z".into()),
        response_at: "2026-11-16T10:00:00Z".into(),
        response: "denied".into(),
        warnings: Vec::new(),
        reasons: vec!["screen_lock = 10, max 5 required".into()],
        manifest: None,
        os: None,
        results: BTreeMap::from([("screen_lock".into(), ControlValue::Integer(10))]),
    });
    report.issues = vec![issue(
        Urgency::Action,
        "Gateway at 2026-11-16T10:00:00Z: screen_lock = 10, max 5 required",
        "The two times add up: the screen locks after the screen saver starts or the display turns off (whichever is first) plus the delay before a password is needed. Set the screen saver in System Settings > Wallpaper > Screen Saver… > Start Screen Saver… (on macOS 15 and older: System Settings > Lock Screen > Start Screen Saver when inactive). Set the display in System Settings > Lock Screen: 'Turn display off when inactive' (on a MacBook: 'Turn display off on power adapter when inactive' and 'Turn display off on battery when inactive'). Set the password delay there: 'Require password after screen saver begins or display is turned off'. Setting the password to Immediately is the usual fix. Ask IT for the longest time it allows.",
        Some("open-pact-client check"),
        "The gateway denied that claim at the recorded time.",
    )];
    report
}

/// The manifest of the screen lock card pictures: `screen_lock@2`, at most 5 minutes.
pub fn manifest_lock() -> open_pact_core::Manifest {
    let control = manifest_control(
        "screen_lock",
        "{ integer = { min = 0, max = 1440 } }",
        "{ max = 5 }",
    )
    .replace("screen_lock@1", "screen_lock@2");
    open_pact_core::Manifest::parse(manifest_text(&control).as_bytes())
        .expect("a fictional manifest")
}

/// `report_screen_lock` with the value of the tester Mac (20 minutes), under the signed and
/// enforced manifest of `manifest_lock`, so the app judges the item and words its fix.
pub fn report_screen_lock_default_saver() -> Report {
    let mut report = report_screen_lock();
    let hash = manifest_lock().hash().clone();
    report.manifest = Some(ManifestEvidence {
        signed: hash.clone(),
        enforced: Some(hash),
        agreement: "yes; gateway checked now".into(),
        consent_deadline: None,
    });
    if let Some(claim) = report.last_claim.as_mut() {
        claim
            .results
            .insert("screen_lock".into(), ControlValue::Integer(20));
    }
    report
}

/// The parts of the screen lock time on the Mac of a tester: no screen saver time set (the macOS
/// default of 20 minutes), the display off after 30 minutes on the power adapter and 5 on the
/// battery, and the password at once. Fictional.
#[cfg(target_os = "macos")]
pub fn lock_parts_default_saver() -> open_pact_client::ScreenLockParts {
    use open_pact_client::{DisplaySources, IdleTrigger, Lock};
    open_pact_client::ScreenLockParts {
        saver: Lock::Seconds(1200),
        display: Lock::Seconds(1800),
        first: Some(IdleTrigger::ScreenSaver),
        password: Lock::Seconds(0),
        total: Lock::Seconds(1200),
        sources: Some(DisplaySources {
            adapter: Lock::Seconds(1800),
            battery: Lock::Seconds(300),
            ups: None,
        }),
        saver_default: true,
    }
}

/// The status of a lost response: the one item says the last result is unconfirmed, and no rule
/// is counted as failing.
pub fn report_lost_response() -> Report {
    let mut report = report_cli_issues();
    report.issues = report.issues.split_off(3);
    if let Some(claim) = report.last_claim.as_mut() {
        claim.response = "unknown; response incomplete or unusable".into();
    }
    report
}

/// The status after the refusal of `denied_check`: the saved last claim is that denial, so the
/// headline and the rejection panel read one result.
pub fn report_denied() -> Report {
    let check = denied_check();
    let mut report = report(Verdict::ActionNeeded, 2);
    let deadline = format!("The gateway denied that claim at {}.", check.sent_at);
    report.issues = vec![
        issue(
            Urgency::Action,
            &format!(
                "Gateway at {}: antimalware_signature_age_days = 6, <= 3 required, grace 1d ended",
                check.sent_at
            ),
            "Install any available updates in System Settings > General > Software Update. Under Automatic Updates, keep “Install system data files and security updates” on.",
            Some("open-pact-client check"),
            &deadline,
        ),
        issue(
            Urgency::Action,
            &format!(
                "Gateway at {}: password_min_length = 4, >= 10 required, grace 1d ended",
                check.sent_at
            ),
            "Ask IT to push a password policy with a minimum length, then run the check again.",
            Some("open-pact-client check"),
            &deadline,
        ),
    ];
    report.schedule.last_scheduled_claim = Some(ScheduledClaim {
        answered_at: check.sent_at.clone(),
        response: Some("denied".into()),
    });
    report.last_claim = Some(ClaimEvidence {
        sent_at: Some(check.sent_at.clone()),
        response_at: check.sent_at.clone(),
        response: "denied".into(),
        warnings: Vec::new(),
        reasons: check.reasons.clone(),
        manifest: None,
        os: None,
        results: check
            .controls
            .iter()
            .map(|control| (control.id.clone(), control.value.clone()))
            .collect(),
    });
    report
}

/// A later check of `report_current_state` that measured the password length only: it now meets
/// the requirement, and the company has not seen it.
pub fn current_state_check() -> ClaimReport {
    ClaimReport {
        sent_at: "2026-11-16T14:30:00Z".into(),
        accepted: true,
        warnings: Vec::new(),
        reasons: Vec::new(),
        controls: vec![ControlReport {
            id: "password_min_length".into(),
            value: ControlValue::Integer(12),
            ok: Some(true),
            causes: Vec::new(),
        }],
    }
}

/// The manifest of the pictures of the cards that say why a control fails: the screen lock in whole
/// minutes (at most 5) and the process auditing that Windows asks for.
pub fn manifest_why() -> open_pact_core::Manifest {
    let lock = manifest_control(
        "screen_lock",
        "{ integer = { min = 0, max = 1440 }, values = [\"none\"] }",
        "{ max = 5 }",
    )
    .replace("screen_lock@1", "screen_lock@2");
    let audit = manifest_control("process_audit", r#"["on", "off", "unknown"]"#, r#""on""#);
    let log = manifest_control(
        "log_oldest_record_days",
        "{ integer = { min = 0, max = 3650 } }",
        "{ min = 30 }",
    );
    let pslog = manifest_control(
        "powershell_logging",
        r#"["on", "off", "unknown"]"#,
        r#""on""#,
    );
    let password = manifest_control(
        "password_min_length",
        "{ integer = { min = 0, max = 128 }, values = [\"none\"] }",
        "{ min = 10 }",
    );
    let preboot = manifest_control(
        "preboot_auth",
        r#"["user_secret", "hardware_only", "none", "unknown"]"#,
        r#""user_secret""#,
    );
    open_pact_core::Manifest::parse(
        manifest_text(&format!("{lock}{audit}{log}{pslog}{password}{preboot}")).as_bytes(),
    )
    .expect("a fictional manifest")
}

/// A Windows device that the company refused at 10:00 for one control: `id` has `value` and the
/// manifest of `manifest_why` and the gateway agree. `check` is the later check of the app.
fn why_report(os: Os, finding: &str, fix: &str, id: &str, value: ControlValue) -> Report {
    why_report_on(os, &manifest_why(), finding, fix, id, value)
}

/// `why_report` for the device of `os`, with the manifest that holds the control.
fn why_report_on(
    os: Os,
    manifest: &open_pact_core::Manifest,
    finding: &str,
    fix: &str,
    id: &str,
    value: ControlValue,
) -> Report {
    let mut report = online();
    report.limitations = Vec::new();
    let hash = manifest.hash().clone();
    report.manifest = Some(ManifestEvidence {
        signed: hash.clone(),
        enforced: Some(hash),
        agreement: "yes; gateway checked now".into(),
        consent_deadline: None,
    });
    report.last_claim = Some(ClaimEvidence {
        sent_at: Some("2026-11-16T10:00:00Z".into()),
        response_at: "2026-11-16T10:00:00Z".into(),
        response: "denied".into(),
        warnings: Vec::new(),
        reasons: vec![finding.into()],
        manifest: None,
        os: Some(os),
        results: BTreeMap::from([(id.into(), value)]),
    });
    report.issues = vec![issue(
        Urgency::Action,
        &format!("Gateway at 2026-11-16T10:00:00Z: {finding}"),
        fix,
        Some("open-pact-client check"),
        "The gateway denied that claim at the recorded time.",
    )];
    report
}

/// The check of the app, later than the claim, that measured one control with its causes.
fn why_check(id: &str, value: ControlValue, causes: Vec<open_pact_client::Cause>) -> ClaimReport {
    ClaimReport {
        sent_at: "2026-11-16T14:30:00Z".into(),
        accepted: true,
        warnings: Vec::new(),
        reasons: Vec::new(),
        controls: vec![ControlReport {
            id: id.into(),
            value,
            ok: Some(false),
            causes,
        }],
    }
}

/// The manifest of `report_why_macos`: the firewall must be on.
pub fn manifest_why_macos() -> open_pact_core::Manifest {
    let firewall = manifest_control("firewall", r#"["on", "off", "unknown"]"#, r#""on""#);
    open_pact_core::Manifest::parse(manifest_text(&firewall).as_bytes())
        .expect("a fictional manifest")
}

/// A Mac whose firewall is off: the card says why, and it names the page of the firewall.
pub fn report_why_macos() -> Report {
    why_report_on(
        Os::Macos,
        &manifest_why_macos(),
        "firewall = off, on required",
        "Turn on the Firewall switch: System Settings > Network > Firewall.",
        "firewall",
        ControlValue::from("off"),
    )
}

/// The check of `report_why_macos`: the firewall is turned off.
pub fn why_macos_check() -> ClaimReport {
    why_check(
        "firewall",
        ControlValue::from("off"),
        vec![open_pact_client::Cause::FirewallOff],
    )
}

/// A Windows screen lock that fails because no screen saver is chosen, the default of a new
/// computer: the card says why, names the page that the check reads, and opens it.
pub fn report_why_windows() -> Report {
    why_report(
        Os::Windows,
        "screen_lock = none, max 5 required",
        "This computer must lock after 5 min or less. Run the command below as an administrator. Windows then locks after 5 min without input, and also when the screen turns off. It applies to every user of this computer. Restart the computer after it.\nWithout administrator rights, use the screen saver instead.\nOpen the screen saver settings: Settings > Personalization > Lock screen > Screen saver. Choose a screen saver other than (None). Set Wait to 5 min or less. Turn on 'On resume, display logon screen'. Select OK.",
        "screen_lock",
        ControlValue::from("none"),
    )
}

/// The check of `report_why_windows`: no screen saver is chosen, and the power settings do not lock
/// the computer either.
pub fn why_windows_check() -> ClaimReport {
    why_check(
        "screen_lock",
        ControlValue::from("none"),
        vec![
            open_pact_client::Cause::SaverNone,
            open_pact_client::Cause::PowerNeverLocks {
                source: Some(open_pact_client::PowerSource::Battery),
                some_accounts: false,
            },
        ],
    )
}

/// A Windows screen lock that fails because the screen turns off late and Windows asks for sign-in
/// even later (8 min for a limit of 5): the card gives the machine limit as a command to copy and to
/// run, and keeps the screen saver page for a person without administrator rights.
pub fn report_why_lock() -> Report {
    why_report(
        Os::Windows,
        "screen_lock = 8, max 5 required",
        "This computer must lock after 5 min or less. Run the command below as an administrator. Windows then locks after 5 min without input, and also when the screen turns off. It applies to every user of this computer. Restart the computer after it.\nWithout administrator rights, use the screen saver instead.\nOpen the screen saver settings: Settings > Personalization > Lock screen > Screen saver. Choose a screen saver other than (None). Set Wait to 5 min or less. Turn on 'On resume, display logon screen'. Select OK.",
        "screen_lock",
        ControlValue::Integer(8),
    )
}

/// The check of `report_why_lock`: on battery the screen turns off after 4 min, and the sign-in comes
/// 4 min later; plugged in, the lock comes sooner.
pub fn why_lock_check() -> ClaimReport {
    why_check(
        "screen_lock",
        ControlValue::Integer(8),
        vec![open_pact_client::Cause::ScreenOffLock {
            off: 240,
            delay: 240,
            source: Some(open_pact_client::PowerSource::Battery),
        }],
    )
}

/// A Windows screen lock after the button: the 5 min limit is written, and Windows reads it only
/// after the next restart. The card asks for the restart and offers no command.
pub fn report_why_restart() -> Report {
    why_report(
        Os::Windows,
        "screen_lock = none, max 5 required",
        "The lock limit is set, but Windows counts it only after a restart. Restart the computer, then check again.",
        "screen_lock",
        ControlValue::from("none"),
    )
}

/// The check of `report_why_restart`: the limit is written, and the rest of the computer locks nothing.
pub fn why_restart_check() -> ClaimReport {
    why_check(
        "screen_lock",
        ControlValue::from("none"),
        vec![
            open_pact_client::Cause::LockPolicyAfterRestart { secs: 300 },
            open_pact_client::Cause::SaverNone,
            open_pact_client::Cause::PowerNeverLocks {
                source: None,
                some_accounts: false,
            },
        ],
    )
}

/// A Windows password length that fails because the computer has no minimum: the card says what the
/// rule covers, and gives the command that sets the 10 characters of the manifest.
pub fn report_why_password() -> Report {
    why_report(
        Os::Windows,
        "password_min_length = none, min 10 required",
        "This is a rule of this computer, not your password. Run the command below as an administrator: it sets the minimum password length of local accounts to 10.",
        "password_min_length",
        ControlValue::from("none"),
    )
}

/// The check of `report_why_password`: Windows has no minimum password length.
pub fn why_password_check() -> ClaimReport {
    why_check(
        "password_min_length",
        ControlValue::from("none"),
        vec![open_pact_client::Cause::PasswordMinimum { chars: 0 }],
    )
}

/// A Windows screen lock that fails because a policy locks the computer late: the card gives the
/// command for an administrator terminal.
pub fn report_why_policy() -> Report {
    why_report(
        Os::Windows,
        "screen_lock = 20, max 5 required",
        "Open the screen saver settings: Settings > Personalization > Lock screen > Screen saver.",
        "screen_lock",
        ControlValue::Integer(20),
    )
}

/// The check of `report_why_policy`: a policy decides.
pub fn why_policy_check() -> ClaimReport {
    why_check(
        "screen_lock",
        ControlValue::Integer(20),
        vec![open_pact_client::Cause::LockPolicy { secs: 1200 }],
    )
}

/// A Windows process auditing that is unknown because the app ran without the administrator right.
/// The owner chose the SYSTEM task and it is not installed: the card offers the button that
/// installs it.
pub fn report_why_admin() -> Report {
    let mut report = why_report(
        Os::Windows,
        "process_audit = unknown, on required",
        open_pact_client::NEEDS_ADMIN_STEPS,
        "process_audit",
        ControlValue::from("unknown"),
    );
    report.schedule.system_job = true;
    report.schedule.job_status = Some(JobStatus::Missing);
    report.schedule.machine_client = Some(open_pact_client::machine::MachineState::Current);
    report
}

/// The same value on a computer where the app cannot install the SYSTEM task (the owner chose a
/// task of the user): the card has no button and tells the owner to ask IT.
pub fn report_why_nobutton() -> Report {
    why_report(
        Os::Windows,
        "process_audit = unknown, on required",
        open_pact_client::NEEDS_ADMIN_ASK_IT_STEPS,
        "process_audit",
        ControlValue::from("unknown"),
    )
}

/// The check of `report_why_admin`: the read needs an administrator.
pub fn why_admin_check() -> ClaimReport {
    why_check(
        "process_audit",
        ControlValue::from("unknown"),
        vec![open_pact_client::Cause::NeedsAdmin],
    )
}

/// A Windows device whose PowerShell script block logging is not set: the card gives the command
/// to copy, and the button that runs it as an administrator.
pub fn report_why_pslog() -> Report {
    why_report(
        Os::Windows,
        "powershell_logging = off, on required",
        "Run the command below in an administrator terminal. It turns on script block logging for this computer.",
        "powershell_logging",
        ControlValue::from("off"),
    )
}

/// The check of `report_why_pslog`: script block logging is not set.
pub fn why_pslog_check() -> ClaimReport {
    why_check(
        "powershell_logging",
        ControlValue::from("off"),
        vec![open_pact_client::Cause::ScriptBlockLoggingNotSet],
    )
}

/// A Windows drive that the TPM chip alone unlocks: the card says why, and the steps start with the
/// recovery key. `why_pin_check` and `why_pin_allowed_check` set what the policy allows.
pub fn report_why_pin() -> Report {
    why_report(
        Os::Windows,
        "preboot_auth = hardware_only, user_secret required",
        "This is not the Windows Hello PIN or the account password. It is the PIN BitLocker asks for before Windows starts. Ask IT to set it.",
        "preboot_auth",
        ControlValue::from("hardware_only"),
    )
}

/// The check of `report_why_pin`: nobody set the policy, so Windows offers no startup PIN, and the
/// card has the button that lets it offer one.
pub fn why_pin_check() -> ClaimReport {
    pin_check(open_pact_client::StartupPin::NotSet)
}

/// The check of `report_why_pin` after the button: Windows offers the PIN, and only the owner's
/// step in the BitLocker window is left.
pub fn why_pin_allowed_check() -> ClaimReport {
    pin_check(open_pact_client::StartupPin::Allowed)
}

fn pin_check(startup_pin: open_pact_client::StartupPin) -> ClaimReport {
    why_check(
        "preboot_auth",
        ControlValue::from("hardware_only"),
        vec![open_pact_client::Cause::TpmOnlyProtector {
            has_pin: false,
            startup_pin,
        }],
    )
}

/// A Windows event log history that is too short: the Security log keeps 31 days and the System log
/// 12, and 30 are required. The card names both logs and the day when the check passes.
pub fn report_why_log() -> Report {
    why_report(
        Os::Windows,
        "log_oldest_record_days = 12, min 30 required",
        "Raise the maximum size of the Security and System event logs in Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size. History that is gone does not come back.",
        "log_oldest_record_days",
        ControlValue::Integer(12),
    )
}

/// The check of `report_why_log`: both logs, and the shorter one counts. The Security log holds
/// 60 MB of 64 MB over 31 days, so 30 days need 58 MB and it is large enough. The System log holds
/// 20 MB of 20 MB over 12 days, so 30 days need 50 MB: the card offers a command that sets 256 MB.
pub fn why_log_check() -> ClaimReport {
    log_check(20)
}

/// The check of the sample after the click: the same logs, and the System log is 256 MB large, so
/// both logs are large enough and the card has no command, only the day.
pub fn why_log_wait_check() -> ClaimReport {
    log_check(256)
}

/// A log history of 31 and 12 days, 30 required, where the System log is `system_max_mib` MB large.
fn log_check(system_max_mib: u64) -> ClaimReport {
    let file = |used_mib: u64, max_mib: u64, days: u64| open_pact_client::LogFile {
        span_secs: days * 86_400,
        used: used_mib << 20,
        max: max_mib << 20,
        policy: None,
        retain: false,
    };
    why_check(
        "log_oldest_record_days",
        ControlValue::Integer(12),
        vec![open_pact_client::Cause::LogDays {
            security: 31,
            system: 12,
            // 2026-11-04T14:30:00Z, 12 days before the check: the oldest record of the System log.
            oldest: Some(1793802600),
            files: Some(open_pact_client::LogFiles {
                security: file(60, 64, 31),
                system: file(20, system_max_mib, 12),
            }),
        }],
    )
}

/// A Linux screen lock that is off on KDE: the card says why, and opens the KDE Screen Locking page.
pub fn report_why_linux() -> Report {
    why_report(
        Os::Linux,
        "screen_lock = none, max 5 required",
        "Turn on the automatic screen lock. GNOME: Settings > Privacy > Screen Lock, turn on Automatic Screen Lock, and set the delay. KDE: System Settings > Screen Locking, turn on Lock screen automatically. The screen must lock after 5 min or less.",
        "screen_lock",
        ControlValue::from("none"),
    )
}

/// The check of `report_why_linux`: the automatic lock is off on KDE.
pub fn why_linux_check() -> ClaimReport {
    why_check(
        "screen_lock",
        ControlValue::from("none"),
        vec![open_pact_client::Cause::LockOff {
            desktop: "KDE".into(),
        }],
    )
}

/// The text of a fictional manifest that holds `controls` (the `[[control]]` tables, or a
/// `control = [...]` key).
pub fn manifest_text(controls: &str) -> String {
    format!(
        r#"manifest_version = 1
issuer = "company.example"
valid_from = "2026-10-01"
claim_max_age = "24h"
claim_retention = "12mo"
claim_recipients = ["Company IT security"]
disclosed_metadata = ["manifest_hash", "device_pseudonym", "device_key", "nonce", "time", "client_version", "os", "trust_level", "vpn_certificate_request"]
data_controller = "Company Ltd., dpo@company.example"
min_trust_level = "L0"
unknown_grace = "7d"

{controls}
[log]
allow_split_views = true
witnesses = []
witness_quorum = 0
checkpoint_max_age = "1h"
"#
    )
}

/// One `[[control]]` table that asks the same of every operating system. `output` and `required`
/// are TOML values, such as `["on", "off", "unknown"]` and `"on"`.
pub fn manifest_control(id: &str, output: &str, required: &str) -> String {
    format!(
        "[[control]]\nid = \"{id}\"\ncheck = \"builtin:{id}@1\"\noutput = {output}\nrequired = {{ macos = {required}, windows = {required}, linux = {required} }}\ngrace = \"1d\"\n\n"
    )
}

/// The manifest that the current-state sample holds, read by the core.
pub fn manifest() -> open_pact_core::Manifest {
    let controls = [
        manifest_control(
            "password_min_length",
            "{ integer = { min = 0, max = 2147483647 } }",
            "{ min = 10 }",
        ),
        manifest_control(
            "antimalware_signature_age_days",
            "{ integer = { min = 0, max = 3650 } }",
            "{ max = 3 }",
        ),
        manifest_control(
            "disk_encryption",
            r#"["full", "partial", "none", "unknown"]"#,
            r#"["full", "none"]"#,
        ),
        manifest_control("firewall", r#"["on", "off", "unknown"]"#, r#""on""#),
        manifest_control(
            "screen_lock",
            r#"["le_5min", "le_15min", "gt_15min", "none", "unknown"]"#,
            r#"["le_5min", "le_15min"]"#,
        ),
        manifest_control(
            "log_cleared",
            "{ timestamp = true, nullable = true }",
            r#""null""#,
        ),
    ]
    .concat();
    open_pact_core::Manifest::parse(manifest_text(&controls).as_bytes())
        .expect("a fictional manifest")
}

/// The manifest of the card pictures: six rules, so a ring of six segments, and the screen lock
/// asks for five minutes.
pub fn manifest_card() -> open_pact_core::Manifest {
    let controls = [
        manifest_control(
            "password_min_length",
            "{ integer = { min = 0, max = 2147483647 } }",
            "{ min = 10 }",
        ),
        manifest_control(
            "screen_lock",
            r#"["le_5min", "le_15min", "gt_15min", "none", "unknown"]"#,
            r#"["le_5min"]"#,
        ),
        manifest_control(
            "antimalware_signature_age_days",
            "{ integer = { min = 0, max = 3650 } }",
            "{ max = 3 }",
        ),
        manifest_control(
            "disk_encryption",
            r#"["full", "partial", "none", "unknown"]"#,
            r#"["full"]"#,
        ),
        manifest_control("firewall", r#"["on", "off", "unknown"]"#, r#""on""#),
        manifest_control(
            "log_cleared",
            "{ timestamp = true, nullable = true }",
            r#""null""#,
        ),
    ]
    .concat();
    open_pact_core::Manifest::parse(manifest_text(&controls).as_bytes())
        .expect("a fictional manifest")
}

/// The device holds and signed the manifest of the card pictures, so the rules card shows the badge.
fn sign_card_manifest(report: &mut Report) {
    let card = manifest_card().hash().clone();
    if let Some(evidence) = report.manifest.as_mut() {
        evidence.signed = card.clone();
        evidence.enforced = Some(card);
    }
}

/// Two items to fix of six rules, the company agrees with the manifest, access ends in 14 hours.
pub fn report_card_fix() -> Report {
    let mut report = online();
    sign_card_manifest(&mut report);
    report.limitations = Vec::new();
    report.last_claim = Some(ClaimEvidence {
        sent_at: Some("2026-11-16T10:53:00Z".into()),
        response_at: "2026-11-16T10:53:00Z".into(),
        response: "accepted".into(),
        warnings: Vec::new(),
        reasons: Vec::new(),
        manifest: None,
        os: None,
        results: BTreeMap::from([
            ("password_min_length".into(), ControlValue::Integer(4)),
            ("screen_lock".into(), ControlValue::Text("le_15min".into())),
        ]),
    });
    let finding = |text: &str, fix: &str| {
        issue(
            Urgency::Action,
            text,
            fix,
            None,
            "about 2026-11-17T05:53:00Z (gateway said 'access ends in 19h' at 2026-11-16T10:53:00Z)",
        )
    };
    report.issues = vec![
        finding(
            "Gateway at 2026-11-16T10:53:00Z: password_min_length = 4, >= 10 required, access ends in 19h",
            "Ask IT to push a password policy with a minimum length, then run the check again.",
        ),
        finding(
            "Gateway at 2026-11-16T10:53:00Z: screen_lock = le_15min, le_5min required, access ends in 19h",
            "Display turns off after 5 min, then the password is required after 5 min more.",
        ),
    ];
    report.schedule.job = "installed and current; OS checked now".into();
    report.schedule.vpn = "reachable".into();
    report
}

/// Everything passes, and the gateway enforces a manifest this device has not signed.
pub fn report_card_waiting() -> Report {
    let mut report = report_card_good();
    report.verdict = Verdict::ActionNeeded;
    report.exit_code = 2;
    // The production message and fix, so the Czech picture shows the translated sentence.
    report.issues = vec![issue(
        Urgency::Action,
        "The gateway enforces a manifest you have not signed.",
        "Review the changes and sign if you agree.",
        Some("open-pact-client accept"),
        "",
    )];
    if let Some(manifest) = report.manifest.as_mut() {
        manifest.enforced = Some(hash("b2"));
    }
    report
}

/// New rules wait for the owner and the last answer of the gateway refused them nothing yet: the
/// only open item. The gateway's structured answer names the end of the grace, so the client shows
/// the date; the text of the claim answer is never read for it.
pub fn report_pending_rules() -> Report {
    let mut report = report_pending_rules_undated();
    if let Some(manifest) = report.manifest.as_mut() {
        manifest.consent_deadline = Some("2026-11-23T10:53:00Z".into());
    }
    report
}

/// The same waiting rules when the gateway named no end for the consent: no date is shown, whatever
/// the text of the claim answer says.
pub fn report_pending_rules_undated() -> Report {
    let mut report = report_card_waiting();
    report.issues.push(issue(
        Urgency::Warning,
        "Gateway at 2026-11-16T10:53:00Z: password_min_length is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, access ends in 7d",
        "Review the changes and sign if you agree.",
        None,
        "Exact deadline unknown here; `status --online` gives the consent deadline.",
    ));
    report
}

/// The waiting rules after a denial: access already ended, and the consent is the way back.
pub fn report_pending_denied() -> Report {
    let mut report = report_pending_rules_undated();
    if let Some(claim) = report.last_claim.as_mut() {
        claim.response = "denied".into();
        claim.reasons = vec![
            "Gateway at 2026-11-16T10:53:00Z: password_min_length is required by a new manifest that waits for your acceptance".into(),
        ];
    }
    report.issues[1].message = "Gateway at 2026-11-16T10:53:00Z: password_min_length is required by a new manifest that waits for your acceptance; run `open-pact-client accept`".into();
    report
}

/// The same waiting rules beside the two items to fix of `report_card_fix`.
pub fn report_pending_and_fix() -> Report {
    let mut report = report_card_fix();
    report.issues.extend(report_pending_rules().issues);
    if let Some(manifest) = report.manifest.as_mut() {
        manifest.enforced = Some(hash("b2"));
        manifest.consent_deadline = Some("2026-11-23T10:53:00Z".into());
    }
    report
}

/// A manifest waits for the owner, and the last automatic check named the same manifest in a card
/// of its own. The status screen shows one card for it.
pub fn report_card_waiting_job() -> Report {
    let mut report = report_card_waiting();
    let waiting = hash("b2f4c9e07a31");
    let note = format!(
        "The job last reported a changed manifest: {}",
        waiting.as_str()
    );
    report.issues.push(issue(
        Urgency::Action,
        &note,
        "Refresh status online, then review the manifest if it still differs.",
        Some("open-pact-client status --online"),
        "Unknown; the saved job note has no grace deadline.",
    ));
    if let Some(manifest) = report.manifest.as_mut() {
        manifest.enforced = Some(waiting);
    }
    report
}

/// The same, but the automatic check saw an older manifest than the one that waits now: two cards.
pub fn report_card_waiting_job_older() -> Report {
    let mut report = report_card_waiting_job();
    if let Some(manifest) = report.manifest.as_mut() {
        manifest.enforced = Some(hash("c7d1e5a98b02"));
    }
    report
}

/// Everything passes, but the gateway could not be asked which manifest it enforces: the status
/// failed to confirm the agreement.
pub fn report_gateway_unknown() -> Report {
    let mut report = report_card_good();
    report.verdict = Verdict::ActionNeeded;
    report.exit_code = 2;
    report.issues = vec![issue(
        Urgency::Action,
        "Live approval and manifest agreement could not be confirmed.",
        "Connect the company network and retry.",
        Some("open-pact-client status --online"),
        "",
    )];
    if let Some(manifest) = report.manifest.as_mut() {
        manifest.enforced = None;
        manifest.agreement = "unknown; gateway not checked".into();
    }
    report
}

/// Everything in order, the company agrees with the manifest.
pub fn report_card_good() -> Report {
    let mut report = online();
    sign_card_manifest(&mut report);
    report.limitations = Vec::new();
    report.verdict = Verdict::NoKnownProblem;
    report.exit_code = 0;
    report.issues = Vec::new();
    report.last_claim = Some(ClaimEvidence {
        sent_at: Some("2026-11-16T10:53:00Z".into()),
        response_at: "2026-11-16T10:53:00Z".into(),
        response: "accepted".into(),
        warnings: Vec::new(),
        reasons: Vec::new(),
        manifest: None,
        os: None,
        results: BTreeMap::new(),
    });
    report.schedule.job = "installed and current; OS checked now".into();
    report.schedule.vpn = "reachable".into();
    report
}

/// The status of the dashboard pictures: everything in order, and the device holds the manifest that it
/// signed, so the company card shows the badge.
pub fn report_dashboard() -> Report {
    let mut report = report_card_good();
    let signed = manifest_card().hash().clone();
    if let Some(evidence) = report.manifest.as_mut() {
        evidence.signed = signed.clone();
        evidence.enforced = Some(signed);
    }
    report
}

/// Only the failed VPN probe.
pub fn report_vpn_only() -> Report {
    let mut report = online();
    report
        .last_claim
        .as_mut()
        .expect("a claim")
        .warnings
        .clear();
    report.issues = vec![vpn_issue()];
    report.limitations = vec![open_pact_client::status::CERTIFICATE_LIMITATION.into()];
    report
}

/// A status with a newer command line tool. `command` is what updates it, or `None` when the
/// app update brings it.
pub fn report_with_update(command: Option<&'static str>) -> Report {
    let mut report = base();
    report.update = Some(Notice {
        current: "0.6.0".into(),
        latest: "0.6.1".into(),
        command,
    });
    report
}

/// A first claim the company did not accept.
pub fn denied_check() -> ClaimReport {
    ClaimReport {
        sent_at: "2026-11-16T11:48:00Z".into(),
        accepted: false,
        warnings: Vec::new(),
        reasons: vec![
            "client must be \"open-pact-client <major>.<minor>.<patch>\"".into(),
            "antimalware_signature_age_days = 6, <= 3 required, grace 1d ended".into(),
            "password_min_length = 4, >= 10 required, grace 1d ended".into(),
        ],
        controls: vec![
            ControlReport {
                id: "password_min_length".into(),
                value: ControlValue::Integer(4),
                ok: Some(false),
                causes: Vec::new(),
            },
            ControlReport {
                id: "antimalware_signature_age_days".into(),
                value: ControlValue::Integer(6),
                ok: Some(false),
                causes: Vec::new(),
            },
        ],
    }
}

/// What joining Example Company would sign.
pub fn preview() -> JoinPreview {
    let schedule = serde_json::from_value::<Schedule>(serde_json::json!({
        "mode": "vpn",
        "vpn_probe": "10.0.0.1:443",
        "interval": "55m",
    }))
    .expect("a fictional schedule");
    let home = "/Users/example/.config/open-pact";
    let job = "org.open-pact.report.0123456789abcdef";
    let plan = vec![
        JoinAction::SignManifest {
            owner_key: format!("{home}/owner-dev.pem").into(),
            manifest_hash: hash("97e1594a"),
        },
        JoinAction::CreateDeviceKey {
            store: KeyStore::SecureEnclave,
            path: format!("{home}/device-se.key").into(),
        },
        JoinAction::Enrol {
            gateway: "https://gateway.example.invalid".into(),
            waits: true,
        },
        JoinAction::TurnOnJob {
            consent: schedule.to_string(),
            job: job.into(),
            runs_as: RunAs::User,
            location: format!("LaunchAgent /Users/example/Library/LaunchAgents/{job}.plist"),
        },
        JoinAction::FirstClaim,
    ];
    let control = |id: &str, title: &str, requirement: &str| PreviewControl {
        id: id.into(),
        title: title.into(),
        requirement: requirement.into(),
        rationale: None,
    };
    JoinPreview {
        company: PreviewCompany {
            name: "Example Company".into(),
            key_fingerprint: "7f3a 91c2 04e8".into(),
            matches_invitation: true,
        },
        gateway: "https://pact.example.com".into(),
        manifest_hash: hash("97e1594a"),
        controls: vec![
            control("disk_encryption", "Disk encryption", "on"),
            control("firewall", "Firewall", "on"),
            control("screen_lock", "Screen locks after", "one of le_5min"),
            control("password_min_length", "Password length", ">= 10"),
            control(
                "antimalware_signature_age_days",
                "Antimalware signatures",
                "<= 3",
            ),
        ],
        disclosed_metadata: vec![
            "manifest_hash".into(),
            "device_pseudonym".into(),
            "nonce".into(),
            "time".into(),
            "client_version".into(),
            "os".into(),
        ],
        schedule: Some(schedule),
        plan,
    }
}

/// What removing open-pact from a Mac lists: the client library's steps, and the notes of the app
/// (how to remove the app, the command line tool copy and its PATH line by hand).
pub fn uninstall_plan() -> (UninstallPlan, Vec<crate::client::RemovalNote>) {
    use crate::client::{AppInstall, InstallKind, removal_notes};
    let home = "/Users/example/.config/open-pact";
    let job = "org.open-pact.report.0123456789abcdef";
    let tray = "org.open-pact.tray.0123456789abcdef";
    let plan = UninstallPlan {
        steps: vec![
            UninstallStep::StopTray {
                location: format!(
                    "menu bar item (/Users/example/Library/LaunchAgents/{tray}.plist)"
                ),
                identity: String::new(),
            },
            UninstallStep::StopJob {
                job: job.into(),
                location: format!("LaunchAgent /Users/example/Library/LaunchAgents/{job}.plist"),
                identity: None,
            },
            UninstallStep::DeleteDeviceKey {
                store: KeyStore::SecureEnclave,
                paths: vec![format!("{home}/device-se.key").into()],
                tpm_key: None,
                identities: Vec::new(),
            },
            UninstallStep::RemoveFiles {
                home: home.into(),
                files: [
                    "claim.lock",
                    "claims.jsonl",
                    "device-key.lock",
                    "device.json",
                    "enrolment.json",
                    "manifest.toml",
                    "owner-dev.pem",
                    "report-schedule.lock",
                    "vpn/1700000000-4242/ca.pem",
                    "vpn/1700000000-4242/vpn-cert.pem",
                    "vpn/current",
                ]
                .map(String::from)
                .to_vec(),
                folders: ["vpn/1700000000-4242", "vpn"].map(String::from).to_vec(),
            },
            UninstallStep::RemoveHome { home: home.into() },
        ],
        kept: Vec::new(),
        key_note: None,
        gateway: Some(Enrolled {
            gateway: "https://gateway.example.invalid".into(),
            device: "pseudonym:7bfd0e4453f4".into(),
        }),
        system_job: None,
        package: None,
        lock_file: Some("/Users/example/.config/.open-pact-home-0123456789abcdef.lock".into()),
        identity: Default::default(),
    };
    let app =
        std::path::Path::new("/Users/example/Applications/open-pact.app/Contents/MacOS/open-pact");
    debug_assert!(matches!(
        crate::client::app_install(app, false, InstallKind::Direct),
        AppInstall::MacosBundle(_)
    ));
    let mut notes = removal_notes(app, InstallKind::Direct, None, &[], false);
    notes.extend(crate::client::cli_copy_notes(
        std::path::Path::new("/Users/example/.local/bin/open-pact-client"),
        &["/Users/example/.zprofile".into()],
        false,
    ));
    (plan, notes)
}

/// The manifest the company enforces changed two lines against the one this device signed.
pub fn changes() -> AcceptPreview {
    AcceptPreview {
        signed_hash: hash("a1"),
        published_hash: hash("b2"),
        changes: vec![
            // The texts of a control and of a term as the client library writes them.
            ManifestChange::new(
                "password_min_length",
                Some("must be >= 8 on macos, windows, linux (grace 7d, reports value); check password_min_length".into()),
                Some("must be >= 10 on macos, windows, linux (grace 7d, reports value); check password_min_length".into()),
            ),
            ManifestChange::new(
                "screen_lock",
                Some("not required on macos, windows, linux (grace 3d, reports value); check screen_lock".into()),
                Some("must be le_5min on macos, windows; not required on linux (grace 3d, reports value); check screen_lock".into()),
            ),
            ManifestChange::new("claim_max_age", Some("24h".into()), Some("12h".into())),
            ManifestChange::new(
                "disclosed_metadata",
                Some("manifest_hash, nonce, time".into()),
                Some("manifest_hash, nonce, time, os".into()),
            ),
        ],
        // No schedule line changed here, so the core counts no widening.
        schedule_widened: false,
        schedule: Some(
            "only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again".into(),
        ),
    }
}

/// The terms of the sample manifest: this Mac has six controls and one of them does not apply to
/// it, Windows has six, Linux two. The password length carries the text and the reference that its
/// manifest gives; every other control has none, so the apps say its built-in check.
pub fn rules_terms() -> RulesTerms {
    let schedule = serde_json::from_value::<Schedule>(serde_json::json!({
        "mode": "vpn",
        "vpn_probe": "10.0.0.1:443",
        "interval": "55m",
    }))
    .expect("a fictional schedule");
    let control = |id: &str, title: &str, requirement: &str, grace: &str| SystemControl {
        id: id.into(),
        title: title.into(),
        requirement: requirement.into(),
        grace: grace.into(),
        description: None,
        reference: None,
        not_applicable: requirement == "n/a",
    };
    // What a manifest writes for a control: it wins over the built-in text, whatever the language.
    let written = |control: SystemControl| SystemControl {
        description: Some(
            "Krátké heslo útočník prolomí za pár minut, proto firma žádá aspoň deset znaků.".into(),
        ),
        reference: Some("Příloha 2 smlouvy s Example Corp, čl. 4.2".into()),
        ..control
    };
    let system =
        |os: Os, here: bool, controls: Vec<SystemControl>| SystemRules { os, here, controls };
    RulesTerms {
        issuer: "Example Corp".into(),
        gateway: "https://pact.example.com".into(),
        recipients: vec!["pact.example.com".into()],
        disclosed_metadata: vec![
            "manifest_hash".into(),
            "device_pseudonym".into(),
            "nonce".into(),
            "time".into(),
            "client_version".into(),
            "os".into(),
        ],
        retention: "180d".into(),
        schedule: Some(schedule),
        systems: vec![
            system(
                Os::Macos,
                true,
                vec![
                    control("disk_encryption", "Disk encryption", "one of full", "3d"),
                    control("firewall", "Firewall", "on", "3d"),
                    control("screen_lock", "Screen locks after", "one of le_5min", "1d"),
                    written(control(
                        "password_min_length",
                        "Password length",
                        ">= 10",
                        "7d",
                    )),
                    control(
                        "antimalware_signature_age_days",
                        "Antimalware signatures",
                        "<= 3",
                        "2d",
                    ),
                    // The check reports n/a on macOS, so this computer does not list it.
                    control("antimalware_active_threats", "Active threats", "n/a", "90d"),
                ],
            ),
            system(
                Os::Windows,
                false,
                vec![
                    control("disk_encryption", "Disk encryption", "one of full", "3d"),
                    control("firewall", "Firewall", "on", "3d"),
                    control("screen_lock", "Screen locks after", "one of le_15min", "1d"),
                    written(control(
                        "password_min_length",
                        "Password length",
                        ">= 12",
                        "7d",
                    )),
                    control(
                        "antimalware_signature_age_days",
                        "Antimalware signatures",
                        "<= 3",
                        "2d",
                    ),
                    control("antimalware_active_threats", "Active threats", "<= 0", "2d"),
                ],
            ),
            system(
                Os::Linux,
                false,
                vec![
                    control("disk_encryption", "Disk encryption", "one of full", "7d"),
                    control("firewall", "Firewall", "report only", "7d"),
                ],
            ),
        ],
    }
}

/// The company rules with one row of each check, newest first, and the changes between the rows.
pub fn rules_checked() -> CompanyRules {
    let entry = |version: Option<i64>,
                 digits: &str,
                 check: VersionCheck,
                 comparison: Comparison| CheckedVersion {
        version,
        manifest_hash: hash(digits),
        created_at: version.map(|version| {
            match version {
                6 => "2026-11-28T09:00:00Z",
                5 => "2026-11-02T09:00:00Z",
                4 => "2026-10-14T09:00:00Z",
                3 => "2026-09-18T09:00:00Z",
                2 => "2026-09-02T09:00:00Z",
                _ => "2026-08-18T09:00:00Z",
            }
            .to_owned()
        }),
        stored_active: version == Some(6),
        in_force: version == Some(6) && !matches!(check, VersionCheck::Failed { .. }),
        check,
        comparison,
    };
    let rows = vec![
        entry(
            Some(6),
            "a1",
            VersionCheck::SignedHere,
            Comparison::Against {
                version: 5,
                changes: changes().changes,
            },
        ),
        entry(
            Some(5),
            "b2",
            VersionCheck::AcceptedInLog { log_index: 9 },
            Comparison::Against {
                version: 4,
                changes: vec![ManifestChange::new(
                    "claim_max_age",
                    Some("24h".into()),
                    Some("12h".into()),
                )],
            },
        ),
        // Version 3 failed its check, so version 4 is compared with version 2.
        entry(
            Some(4),
            "c3",
            VersionCheck::Published { log_index: 6 },
            Comparison::Against {
                version: 2,
                changes: vec![ManifestChange::new(
                    "disclosed_metadata",
                    Some("manifest_hash, nonce, time".into()),
                    Some("manifest_hash, nonce, time, os".into()),
                )],
            },
        ),
        entry(
            Some(3),
            "d4",
            VersionCheck::Failed {
                reason: FailReason::HashMismatch {
                    computed: hash("f6"),
                },
            },
            Comparison::NotCompared,
        ),
        // Version 1 cannot be read, so nothing verified lies below version 2.
        entry(
            Some(2),
            "e5",
            VersionCheck::NotInLog,
            Comparison::NoEarlierVerified,
        ),
        entry(
            Some(1),
            "f6",
            VersionCheck::Failed {
                reason: FailReason::Unreadable {
                    error: "missing key".into(),
                },
            },
            Comparison::NotCompared,
        ),
        entry(None, "07", VersionCheck::NotStored, Comparison::NotCompared),
    ];
    CompanyRules {
        signed_hash: hash("a1"),
        current: preview().controls,
        terms: rules_terms(),
        history: History::Checked {
            versions: rows,
            more: false,
            enforced: hash("a1"),
            enforced_version: None,
        },
        split_views_allowed: false,
    }
}

/// The company rules of a company that allows split views: the same history, with the note.
pub fn rules_split_views() -> CompanyRules {
    CompanyRules {
        split_views_allowed: true,
        ..rules_checked()
    }
}

/// The company rules while a new version waits: the gateway enforces the waiting version "b2", and
/// this device still has the version it signed.
pub fn rules_waiting() -> CompanyRules {
    let mut rules = rules_checked();
    if let History::Checked { enforced, .. } = &mut rules.history {
        *enforced = hash("b2");
    }
    rules
}

/// The company rules when the gateway has no history route.
pub fn rules_unavailable() -> CompanyRules {
    CompanyRules {
        signed_hash: hash("a1"),
        current: preview().controls,
        terms: rules_terms(),
        history: History::Unavailable,
        split_views_allowed: false,
    }
}

/// The company rules when the history failed the log check.
pub fn rules_alarm() -> CompanyRules {
    CompanyRules {
        signed_hash: hash("a1"),
        current: preview().controls,
        terms: rules_terms(),
        history: History::Alarm {
            reason: "the gateway returned an entry outside the checkpoint".into(),
        },
        split_views_allowed: false,
    }
}

/// The change of a flat VPN schedule to the place form with the same address and interval, in the
/// words that the library writes for it. The core counts it as wider: a connect no longer waits
/// for the interval. The words are long, so the screen has to wrap them.
/// The second value is whether agreeing turns automatic sending on: it does not, because the sample
/// device had a schedule already, so its choice stays.
pub fn changes_vpn_schedule() -> (AcceptPreview, bool) {
    let schedule = |json: serde_json::Value| -> open_pact_core::Schedule {
        serde_json::from_value(json).expect("a fictional schedule")
    };
    let words = |schedule: &open_pact_core::Schedule| {
        let text = schedule.to_string();
        text.strip_prefix("Automatic claims: ")
            .unwrap_or(&text)
            .to_owned()
    };
    let old = schedule(serde_json::json!({
        "mode": "vpn",
        "vpn_probe": "10.0.0.1:443",
        "vpn_probe_name": "vpn.example.org",
        "interval": "55m",
    }));
    let new = schedule(serde_json::json!({
        "vpn": {
            "probe": "10.0.0.1:443",
            "probe_name": "vpn.example.org",
            "interval": "55m",
        },
    }));
    let widened = open_pact_core::schedule_widened(Some(&old), Some(&new));
    let preview = AcceptPreview {
        signed_hash: hash("a1"),
        published_hash: hash("b2"),
        changes: vec![ManifestChange::new(
            "schedule",
            Some(words(&old)),
            Some(words(&new)),
        )],
        schedule_widened: widened,
        schedule: Some(words(&new)),
    };
    assert!(widened);
    (preview, false)
}

/// One fictional send for the Sent data screen. `claim` is the claim that its JWS carries; the raw
/// text is what went on the wire: the JWS and the certificate request.
fn sent_item(
    id: usize,
    time: &str,
    result: Option<open_pact_client::SendResult>,
    claim: Option<serde_json::Value>,
    response: serde_json::Value,
    digits: &str,
    destination: Option<&str>,
) -> open_pact_client::Sent {
    let jws = format!(
        "{}.{}.{}",
        "eyJhbGciOiJFUzI1NiIsInR5cCI6Im9wZW4tcGFjdC1jbGFpbStqd3MifQ",
        "ZmljdGlvbmFsLWNsYWltLXBheWxvYWQtZm9yLXRoZS1waWN0dXJlcw".repeat(6),
        "ZmljdGlvbmFsLXNpZ25hdHVyZQ",
    );
    let raw = serde_json::json!({
        "jws": jws,
        "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nZmljdGlvbmFsIHJlcXVlc3Q=\n-----END CERTIFICATE REQUEST-----\n",
    });
    let claim_origin = claim
        .as_ref()
        .map(|_| open_pact_client::ClaimOrigin::ThisDevice);
    open_pact_client::Sent {
        id,
        time: time.into(),
        sent_sha256: format!("{digits:0<64}"),
        destination: destination.map(str::to_owned),
        result,
        checks: claim
            .as_ref()
            .and_then(|claim| claim["results"].as_object())
            .map(|results| results.len()),
        claim,
        claim_origin,
        raw: raw.to_string(),
        response,
    }
}

fn sent_claim(time: &str, nonce: &str, firewall: &str) -> serde_json::Value {
    serde_json::json!({
        "client": "open-pact-client 0.10.3",
        "device": "p-3f9c1a7e5b2d",
        "device_key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfictional",
        "manifest": hash("a1").as_str(),
        "nonce": nonce,
        "os": "macos",
        "results": {
            "disk_encryption": "on",
            "firewall": firewall,
            "os_updates": "current",
            "screen_lock": 300,
            "vpn_client": "installed",
        },
        "time": time,
        "trust_level": "L1",
    })
}

/// Three sends, newest first: an accepted one, a denied one, and one whose answer was lost.
pub fn sent_data() -> open_pact_client::SentData {
    use open_pact_client::SendResult;
    open_pact_client::SentData {
        sends: vec![
            sent_item(
                2,
                "2026-11-16T14:30:12Z",
                Some(SendResult::Accepted),
                Some(sent_claim("2026-11-16T14:30:11Z", "n-0003", "on")),
                serde_json::json!({
                    "status": "accepted",
                    "warnings": [],
                    "certificate_pem": "-----BEGIN CERTIFICATE-----\nZmljdGlvbmFsIGNlcnRpZmljYXRl\n-----END CERTIFICATE-----\n",
                    "ca_pem": "-----BEGIN CERTIFICATE-----\nZmljdGlvbmFsIGNh\n-----END CERTIFICATE-----\n",
                    "log_checkpoint": "pact.example.com/log\n41\nZmljdGlvbmFsIHJvb3Q=\n",
                }),
                "9f2c",
                Some("https://pact.example.com"),
            ),
            sent_item(
                1,
                "2026-11-15T09:02:40Z",
                Some(SendResult::Denied),
                Some(sent_claim("2026-11-15T09:02:39Z", "n-0002", "off")),
                serde_json::json!({
                    "status": "denied",
                    "reasons": ["firewall = off, on required, grace 1d ended"],
                }),
                "4b7e",
                Some("https://pact.example.com"),
            ),
            sent_item(
                0,
                "2026-11-14T08:15:03Z",
                None,
                Some(sent_claim("2026-11-14T08:15:02Z", "n-0001", "on")),
                serde_json::Value::String("upstream unavailable".into()),
                "c01d",
                Some("https://old-gateway.example.com:8443"),
            ),
        ],
        damaged: false,
    }
}

/// Sends with a claim that is not from this device on the newest, and no recorded destination on
/// the one after it.
pub fn sent_data_foreign() -> open_pact_client::SentData {
    let mut data = sent_data();
    data.sends[0].claim = None;
    data.sends[0].checks = None;
    data.sends[0].claim_origin = Some(open_pact_client::ClaimOrigin::Mismatch);
    data.sends[1].destination = None;
    data
}

/// A log that holds no send.
pub fn sent_data_empty() -> open_pact_client::SentData {
    open_pact_client::SentData {
        sends: Vec::new(),
        damaged: false,
    }
}

/// The sends that could be read, and the note that part of the log could not be.
pub fn sent_data_damaged() -> open_pact_client::SentData {
    let mut data = sent_data();
    data.sends.truncate(2);
    data.damaged = true;
    data
}

/// A send of this many hours before `now`, for a list of more than one page.
pub fn sent_data_long(count: usize) -> open_pact_client::SentData {
    let mut data = sent_data();
    let template = data.sends[0].clone();
    data.sends = (0..count)
        .map(|index| {
            let mut send = template.clone();
            send.time = format!(
                "2026-10-{:02}T08:{:02}:00Z",
                1 + index / 60 % 28,
                index % 60
            );
            send.sent_sha256 = format!("{index:0>64x}");
            send.id = index;
            send
        })
        .collect();
    data.sends.reverse();
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_sample_builds() {
        let vpn = changes_vpn_schedule();
        assert_eq!(vpn.0.changes.len(), 1);
        // The change is one that the core counts as wider, so the note on the screen is true.
        assert!(vpn.0.schedule_widened && !vpn.1);
        assert!(!changes().schedule_widened);
        report_good();
        report_approved_without_claim();
        report_needs_action();
        report_card_fix();
        report_card_good();
        report_card_waiting();
        report_pending_rules();
        report_pending_and_fix();
        manifest_card();
        report_vpn_only();
        report_with_update(None);
        denied_check();
        assert_eq!(changes().changes.len(), 4);
        assert!(preview().schedule.is_some());
        assert_eq!(preview().plan.len(), 5);
        let (plan, notes) = uninstall_plan();
        assert_eq!(plan.steps.len(), 5);
        assert_eq!(notes.len(), 3);
    }
}
