use open_pact_core::{
    Claim, ControlValue, Decision, FirstFailures, Manifest, Os, Pseudonym, PublicKey, TrustLevel,
    Violation, dev_key, evaluate, is_narrowing, sign_claim, verify_claim,
};

const DEMO: &str = include_str!("../../../examples/manifest.toml");

fn manifest(text: &str) -> Manifest {
    Manifest::parse(text.as_bytes()).unwrap()
}

fn claim(m: &Manifest, value: ControlValue) -> Claim {
    let key = dev_key::generate();
    let device_key = PublicKey::from(&key);
    Claim {
        manifest: m.hash().clone(),
        device: Pseudonym::of(&device_key),
        device_key,
        nonce: "fictional-nonce".into(),
        time: open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap(),
        client: "open-pact-client 0.2.0".into(),
        os: Os::Linux,
        trust_level: TrustLevel::L0,
        virtualized: None,
        csr_sha256: None,
        log_checkpoint: None,
        results: [
            ("disk_encryption", "full".into()),
            ("firewall", "on".into()),
            ("screen_lock", "le_5min".into()),
            ("os_supported", "yes".into()),
            ("os_patch_age_days", value),
            ("antimalware_signature_age_days", 0.into()),
            ("antimalware_active", "yes".into()),
            ("preboot_auth", "user_secret".into()),
            ("os_auto_updates", "on".into()),
            ("antimalware_realtime", "on".into()),
            ("antimalware_active_threats", "n/a".into()),
            ("log_oldest_record_days", "n/a".into()),
            ("process_audit", "n/a".into()),
            ("remote_wipe", "n/a".into()),
            ("powershell_logging", "n/a".into()),
            ("log_cleared", "n/a".into()),
            ("password_min_length", 12.into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v))
        .collect(),
    }
}

#[test]
fn integer_claim_signs_and_verifies_as_a_json_number() {
    let m = manifest(DEMO);
    let key = dev_key::generate();
    let mut c = claim(&m, 30.into());
    c.device_key = PublicKey::from(&key);
    c.device = Pseudonym::of(&c.device_key);
    let json = String::from_utf8(c.canonical_json()).unwrap();
    assert!(json.contains("\"os_patch_age_days\":30"));
    let verified = verify_claim(&sign_claim(&c, &key).unwrap()).unwrap();
    assert_eq!(verified.claim(), &c);
    assert_eq!(
        evaluate(&m, verified.claim(), c.time, &FirstFailures::new()).decision,
        Decision::Allow { warnings: vec![] }
    );
}

#[test]
fn integer_limits_and_unknown_use_existing_grace_rules() {
    let m = manifest(DEMO);
    for n in [0, 30] {
        let c = claim(&m, n.into());
        assert_eq!(
            evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
            Decision::Allow { warnings: vec![] }
        );
    }
    for value in [31.into(), 3650.into(), "unknown".into()] {
        let c = claim(&m, value);
        let e = evaluate(&m, &c, c.time, &FirstFailures::new());
        assert!(matches!(e.decision, Decision::Allow { warnings } if warnings.len() == 1));
        let later = c.time + time::Duration::days(8);
        let mut c = c;
        c.time = later;
        assert!(matches!(
            evaluate(&m, &c, later, &e.first_failures).decision,
            Decision::Deny { .. }
        ));
    }
}

fn with_password_min_length(m: &Manifest, value: ControlValue) -> Claim {
    let mut c = claim(m, 14.into());
    c.results.insert("password_min_length".into(), value);
    c
}

#[test]
fn password_min_length_requires_the_signed_minimum_and_none_never_satisfies_it() {
    let m = manifest(DEMO);
    for n in [10, 12, 128] {
        let c = with_password_min_length(&m, n.into());
        assert_eq!(
            evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
            Decision::Allow { warnings: vec![] },
            "{n}"
        );
    }
    for value in [0.into(), 9.into(), "none".into(), "unknown".into()] {
        let c = with_password_min_length(&m, value);
        let e = evaluate(&m, &c, c.time, &FirstFailures::new());
        assert!(matches!(e.decision, Decision::Allow { warnings } if warnings.len() == 1));
        assert!(e.first_failures.contains_key("password_min_length"));
        let mut later = c.clone();
        later.time = c.time + time::Duration::days(8);
        assert!(matches!(
            evaluate(&m, &later, later.time, &e.first_failures).decision,
            Decision::Deny { .. }
        ));
    }
    let c = with_password_min_length(&m, "short".into());
    assert!(matches!(
        evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
        Decision::Deny { reasons } if reasons.iter().any(|r| r.breaks_disclosure_contract())
    ));
}

#[test]
fn outside_disclosure_range_and_wrong_kinds_are_refused() {
    let m = manifest(DEMO);
    for value in [(-1).into(), 3651.into(), "30".into(), "other".into()] {
        let c = claim(&m, value);
        let e = evaluate(&m, &c, c.time, &FirstFailures::new());
        assert!(
            matches!(e.decision, Decision::Deny { reasons } if reasons.iter().any(|r| r.breaks_disclosure_contract()))
        );
        assert!(e.first_failures.is_empty());
    }
    for raw in ["1.5", "true", "[]", "{}", "2147483648", "-2147483649"] {
        assert!(serde_json::from_str::<ControlValue>(raw).is_err(), "{raw}");
    }
}

#[test]
fn integer_output_and_requirement_shapes_are_closed() {
    for (from, to) in [
        ("min = 0, max = 3650", "min = 3651, max = 3650"),
        ("min = 0, max = 3650", "min = 0"),
        ("min = 0, max = 3650", "max = 3650"),
        ("min = 0, max = 3650", "min = 0, max = 3650, extra = 1"),
        ("{ max = 30 }", "{ max = 30, min = 0 }"),
        ("{ max = 30 }", "{ max = 3651 }"),
        ("{ max = 30 }", "\"unknown\""),
    ] {
        assert!(
            Manifest::parse(DEMO.replace(from, to).as_bytes()).is_err(),
            "{to}"
        );
    }
}

#[test]
fn narrowing_rejects_wider_ranges_and_stricter_limits() {
    let old = manifest(DEMO);
    for (from, to, allowed) in [
        ("min = 0, max = 3650", "min = 1, max = 3650", true),
        ("min = 0, max = 3650", "min = 0, max = 365", true),
        ("min = 0, max = 3650", "min = -1, max = 3650", false),
        ("min = 0, max = 3650", "min = 0, max = 3651", false),
        ("{ max = 30 }", "{ max = 31 }", true),
        ("{ max = 30 }", "{ max = 29 }", false),
        ("{ max = 30 }", "{ min = 30 }", false),
    ] {
        let new = manifest(&DEMO.replace(from, to));
        assert_eq!(is_narrowing(&old, &new).is_ok(), allowed, "{to}");
        assert_ne!(old.hash(), new.hash());
    }
    let min = DEMO.replace("{ max = 30 }", "{ min = 30 }");
    let old = manifest(&min);
    assert!(
        is_narrowing(
            &old,
            &manifest(&min.replace("{ min = 30 }", "{ min = 29 }"))
        )
        .is_ok()
    );
    assert!(
        matches!(is_narrowing(&old,&manifest(&min.replace("{ min = 30 }","{ min = 31 }"))), Err(v) if v.iter().all(|v| matches!(v, Violation::RequiredStricter { .. })))
    );
    let m = manifest(&min);
    for (n, passes) in [(29, false), (30, true), (31, true)] {
        let c = claim(&m, n.into());
        let e = evaluate(&m, &c, c.time, &FirstFailures::new());
        assert!(
            matches!(e.decision, Decision::Allow { warnings } if warnings.is_empty() == passes)
        );
    }
}

#[test]
fn declared_not_applicable_is_evaluated_as_an_ordinary_value() {
    let text = DEMO
        .replace(
            "output = [\"yes\", \"no\", \"unknown\"]",
            "output = [\"yes\", \"no\", \"unknown\", \"n/a\"]",
        )
        .replacen(
            "required = { macos = \"yes\", windows = \"yes\", linux = \"yes\" }",
            "required = { macos = \"yes\", windows = \"yes\", linux = \"n/a\" }",
            1,
        );
    let m = manifest(&text);
    let mut c = claim(&m, 14.into());
    c.results.insert("os_supported".into(), "n/a".into());
    assert_eq!(
        evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
        Decision::Allow { warnings: vec![] }
    );
    c.os = Os::Macos;
    c.results.insert("remote_wipe".into(), "on".into());
    assert!(
        matches!(evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
        Decision::Allow { warnings } if warnings.len() == 1)
    );
    let plain = manifest(DEMO);
    c.manifest = plain.hash().clone();
    assert!(
        matches!(evaluate(&plain, &c, c.time, &FirstFailures::new()).decision,
        Decision::Deny { reasons } if reasons.iter().any(|r| r.breaks_disclosure_contract()))
    );
}

#[test]
fn screen_lock_none_replaces_off() {
    let m = manifest(DEMO);
    let mut c = claim(&m, 14.into());
    c.results.insert("screen_lock".into(), "none".into());
    assert!(
        matches!(evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
        Decision::Allow { warnings } if warnings.len() == 1)
    );
    c.results.insert("screen_lock".into(), "off".into());
    assert!(
        matches!(evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
        Decision::Deny { reasons } if reasons.iter().any(|r| r.breaks_disclosure_contract()))
    );
}

#[test]
fn numeric_shapes_require_named_fields() {
    for (from, to) in [
        (
            "output = { integer = { min = 0, max = 3650 } }",
            "output = [[0, 3650]]",
        ),
        (
            "output = { integer = { min = 0, max = 3650 } }",
            "output = { integer = [0, 3650] }",
        ),
        ("{ max = 30 }", "[30]"),
    ] {
        assert!(DEMO.contains(from));
        assert!(
            Manifest::parse(DEMO.replacen(from, to, 1).as_bytes()).is_err(),
            "{to}"
        );
    }
}

#[test]
fn reported_only_values_are_disclosed_without_access_requirements() {
    let m = manifest(DEMO);
    assert!(
        m.body()
            .control("antimalware_full_scan_age_days")
            .unwrap()
            .required
            .is_empty()
    );
    let mut c = claim(&m, 14.into());
    c.results
        .insert("antimalware_full_scan_age_days".into(), 5.into());
    assert_eq!(
        evaluate(&m, &c, c.time, &FirstFailures::new()).decision,
        Decision::Allow { warnings: vec![] }
    );
    c.results
        .insert("antimalware_full_scan_age_days".into(), 10001.into());
    assert!(
        matches!(evaluate(&m, &c, c.time, &FirstFailures::new()).decision, Decision::Deny { reasons } if reasons.iter().any(|r| r.breaks_disclosure_contract()))
    );
}

fn since_install_manifest(output_values: &str, required: &str) -> String {
    since_install_manifest_with(output_values, required, "")
}

/// `other` is appended to the requirement of Windows, such as `, linux = { max = 90 }`.
fn since_install_manifest_with(output_values: &str, required: &str, other: &str) -> String {
    DEMO.replace(
        "builtin:log_oldest_record_days@1",
        "builtin:log_oldest_record_days@3",
    )
    .replace(
        r#"output = { integer = { min = 0, max = 2147483647 }, values = ["n/a"] }
required = { windows = { min = 90 }, macos = "n/a" }"#,
        &format!(
            "output = {{ integer = {{ min = 0, max = 2147483647 }}, values = {output_values} }}\nrequired = {{ windows = {required}{other} }}"
        ),
    )
}

#[test]
fn a_minimum_accepts_a_number_at_or_above_it_or_a_listed_value() {
    let m = manifest(&since_install_manifest(
        r#"["n/a", "since_install"]"#,
        r#"{ min = 90, values = ["since_install"] }"#,
    ));
    let required = &m.body().control("log_oldest_record_days").unwrap().required[&Os::Windows];
    for value in [
        ControlValue::Integer(90),
        ControlValue::Integer(2_000),
        "since_install".into(),
    ] {
        assert!(required.contains(&value), "{value:?}");
    }
    for value in [
        ControlValue::Integer(89),
        ControlValue::Integer(13),
        "unknown".into(),
        "n/a".into(),
        "since_installed".into(),
        ControlValue::Null,
    ] {
        assert!(!required.contains(&value), "{value:?}");
    }
    assert_eq!(required.to_string(), ">= 90 or since_install");
}

#[test]
fn a_minimum_without_listed_values_ignores_text() {
    let m = manifest(DEMO);
    let required = &m.body().control("log_oldest_record_days").unwrap().required[&Os::Windows];
    assert!(required.contains(&ControlValue::Integer(90)));
    assert!(!required.contains(&"since_install".into()));
    assert_eq!(required.to_string(), ">= 90");
}

#[test]
fn a_listed_value_must_be_in_the_output_and_needs_a_minimum() {
    let required = r#"{ min = 90, values = ["since_install"] }"#;
    // The output does not list the value.
    assert!(Manifest::parse(since_install_manifest(r#"["n/a"]"#, required).as_bytes()).is_err());
    // A value that no builtin reports.
    assert!(
        Manifest::parse(
            since_install_manifest(r#"["n/a", "other"]"#, r#"{ min = 90, values = ["other"] }"#)
                .as_bytes()
        )
        .is_err()
    );
    // A list with no minimum is not a shape.
    assert!(
        Manifest::parse(
            since_install_manifest(
                r#"["n/a", "since_install"]"#,
                r#"{ values = ["since_install"] }"#
            )
            .as_bytes()
        )
        .is_err()
    );
}

#[test]
fn a_requirement_must_name_a_string_that_the_rule_version_reports() {
    let required = r#"{ min = 90, values = ["since_install"] }"#;
    let at = |version: u32, output: &str, required: &str| {
        since_install_manifest(output, required).replace("@3", &format!("@{version}"))
    };
    let both = r#"["n/a", "since_install"]"#;
    // Version 3 reports since_install; versions 1 and 2 never do.
    assert!(Manifest::parse(at(3, both, required).as_bytes()).is_ok());
    for version in [1, 2] {
        let error = Manifest::parse(at(version, both, required).as_bytes()).unwrap_err();
        assert!(error.to_string().contains("never reports"), "{error}");
        assert!(Manifest::parse(at(version, both, r#""since_install""#).as_bytes()).is_err());
    }
    // A plain minimum is fine at every version, with an output that does not list it.
    for version in [1, 2, 3] {
        assert!(Manifest::parse(at(version, r#"["n/a"]"#, "{ min = 90 }").as_bytes()).is_ok());
    }
}

#[test]
fn an_output_that_lists_since_install_needs_a_windows_requirement_that_accepts_it() {
    let both = r#"["n/a", "since_install"]"#;
    // A plain minimum, or a requirement of other values, would fail a full history.
    for required in ["{ min = 90 }", "{ max = 90 }"] {
        let error = Manifest::parse(since_install_manifest(both, required).as_bytes()).unwrap_err();
        assert!(
            error.to_string().contains("required.windows must accept"),
            "{required}: {error}"
        );
    }
    // The value is accepted in a minimum, in a list, or as a string.
    for required in [
        r#"{ min = 90, values = ["since_install"] }"#,
        r#"["since_install"]"#,
        r#""since_install""#,
    ] {
        assert!(
            Manifest::parse(since_install_manifest(both, required).as_bytes()).is_ok(),
            "{required}"
        );
    }
    // No Windows requirement at all.
    let none = since_install_manifest(both, "{ min = 90 }").replace("windows = { min = 90 }", "");
    assert!(Manifest::parse(none.as_bytes()).is_err());
}

#[test]
fn version_three_needs_an_integer_output() {
    // The two list-only outputs of review round 3.
    let list = r#"["since_install", "unknown", "n/a"]"#;
    let list_only = |required: &str| {
        since_install_manifest(list, required).replace(
            r#"{ integer = { min = 0, max = 2147483647 }, values = ["since_install", "unknown", "n/a"] }"#,
            list,
        )
    };
    for required in ["{}", r#""since_install""#] {
        let text = list_only(required).replace("windows = {}", "");
        let error = Manifest::parse(text.as_bytes()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("output must be an integer range"),
            "{required}: {error}"
        );
    }
    // The same rule with an integer output is fine.
    assert!(
        Manifest::parse(
            since_install_manifest(
                r#"["n/a", "since_install"]"#,
                r#"{ min = 90, values = ["since_install"] }"#
            )
            .as_bytes()
        )
        .is_ok()
    );
}

#[test]
fn n_a_is_accepted_only_for_an_os_whose_adapter_reports_it() {
    let at = |version: u32, os: &str, required: &str| {
        since_install_manifest_with(
            r#"["n/a"]"#,
            "{ min = 90 }",
            &format!(", {os} = {required}"),
        )
        .replace("@3", &format!("@{version}"))
    };
    // Version 1 reports n/a on macOS only; versions 2 and 3 report it nowhere.
    assert!(Manifest::parse(at(1, "macos", r#""n/a""#).as_bytes()).is_ok());
    for (version, os) in [
        (1, "linux"),
        (2, "macos"),
        (2, "linux"),
        (3, "macos"),
        (3, "linux"),
    ] {
        let error = Manifest::parse(at(version, os, r#""n/a""#).as_bytes()).unwrap_err();
        assert!(
            error.to_string().contains("never reports"),
            "@{version} {os}: {error}"
        );
    }
    for (version, text) in [
        (1, "{ min = 90, values = [\"n/a\"] }"),
        (3, "{ min = 90, values = [\"n/a\", \"since_install\"] }"),
    ] {
        let manifest = since_install_manifest(r#"["n/a", "since_install"]"#, text)
            .replace("@3", &format!("@{version}"));
        assert!(
            Manifest::parse(manifest.as_bytes()).is_err(),
            "@{version} windows"
        );
    }
}

#[test]
fn since_install_is_accepted_only_by_the_windows_requirement() {
    let both = r#"["n/a", "since_install"]"#;
    let windows = r#"{ min = 90, values = ["since_install"] }"#;
    assert!(Manifest::parse(since_install_manifest(both, windows).as_bytes()).is_ok());
    for other in [
        r#""since_install""#,
        r#"["n/a", "since_install"]"#,
        r#"{ min = 1, values = ["since_install"] }"#,
    ] {
        let text = since_install_manifest_with(both, windows, &format!(", macos = {other}"));
        let error = Manifest::parse(text.as_bytes()).unwrap_err();
        assert!(
            error.to_string().contains("only required.windows can"),
            "{other}: {error}"
        );
        let linux = since_install_manifest_with(both, windows, &format!(", linux = {other}"));
        assert!(Manifest::parse(linux.as_bytes()).is_err(), "{other}");
    }
}

#[test]
fn dropping_the_listed_values_of_a_minimum_is_stricter() {
    let with = manifest(&since_install_manifest(
        r#"["n/a", "since_install"]"#,
        r#"{ min = 90, values = ["since_install"] }"#,
    ));
    // The output must stop listing the value with it, or the manifest is refused.
    let without = manifest(&since_install_manifest(r#"["n/a"]"#, "{ min = 90 }"));
    // Dropping the listed value makes the rule stricter. Adding it widens the output too.
    assert!(is_narrowing(&with, &without).is_err());
}

#[test]
fn evaluation_treats_the_listed_value_like_a_passing_number() {
    let m = manifest(&since_install_manifest(
        r#"["n/a", "since_install"]"#,
        r#"{ min = 90, values = ["since_install"] }"#,
    ));
    let decision = |value: ControlValue| {
        let mut c = claim(&m, 14.into());
        c.os = Os::Windows;
        c.results.insert("log_oldest_record_days".into(), value);
        let e = evaluate(&m, &c, c.time, &FirstFailures::new());
        (
            e.decision,
            e.first_failures.contains_key("log_oldest_record_days"),
        )
    };
    let (_, failed) = decision(90.into());
    assert!(!failed);
    assert_eq!(decision("since_install".into()), decision(90.into()));
    for value in [13.into(), "unknown".into()] {
        assert!(
            decision(value).1,
            "a number below the minimum or unknown fails"
        );
    }
    // A value that the output does not list breaks the disclosure contract.
    let (decision, _) = self::decision_for(&m, "cleared");
    assert!(matches!(
        decision,
        Decision::Deny { reasons } if reasons.iter().any(|r| r.breaks_disclosure_contract())
    ));
}

fn decision_for(m: &Manifest, text: &str) -> (Decision, bool) {
    let mut c = claim(m, 14.into());
    c.os = Os::Windows;
    c.results
        .insert("log_oldest_record_days".into(), text.into());
    let e = evaluate(m, &c, c.time, &FirstFailures::new());
    (
        e.decision,
        e.first_failures.contains_key("log_oldest_record_days"),
    )
}
