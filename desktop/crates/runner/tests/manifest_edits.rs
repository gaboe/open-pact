#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed step ends the test"
)]
//! Edits of the Form view that must keep the text and the meaning of the manifest.
use runner::manifest::{self, Form, Os, Requirement};

const MANIFEST: &str = include_str!("../../../tests/fixtures/manifest.toml");

fn form(text: &str) -> Form {
    Form::parse(text).unwrap()
}

fn replaced(from: &str, to: &str) -> String {
    assert!(MANIFEST.contains(from), "the fixture has no {from}");
    MANIFEST.replace(from, to)
}

#[test]
fn a_built_in_check_keeps_its_id() {
    let screen_lock = &form(MANIFEST).controls[2];
    assert_eq!(screen_lock.id, "screen_lock");
    assert!(screen_lock.id_locked());
    let error = manifest::set_control_text(MANIFEST, 2, "id", "screen_lock_custom").unwrap_err();
    assert!(error.contains("keeps its ID"), "{error}");
    let text = manifest::set_control_text(MANIFEST, 2, "grace", "2d").unwrap();
    assert_eq!(form(&text).controls[2].grace, "2d");
}

#[test]
fn a_check_that_is_not_built_in_can_be_renamed() {
    let text = replaced(
        "check = \"builtin:firewall@1\"",
        "check = \"custom:firewall\"",
    );
    let control = &form(&text).controls[1];
    assert!(!control.id_locked());
    let renamed = manifest::set_control_text(&text, 1, "id", "firewall_custom").unwrap();
    assert_eq!(form(&renamed).controls[1].id, "firewall_custom");
    assert!(manifest::set_control_text(&text, 1, "id", "screen_lock").is_err());
    assert!(manifest::set_control_text(&text, 1, "id", "").is_err());
}

#[test]
fn an_os_number_keeps_its_own_operator() {
    let text = replaced(
        "check = \"builtin:uptime_days@1\"\noutput = { integer = { min = 0, max = 2147483647 } }\nrequired = {}",
        "check = \"builtin:uptime_days@1\"\noutput = { integer = { min = 0, max = 2147483647 } }\nrequired = { macos = { max = 90 }, windows = { min = 30 } }",
    );
    let form = form(&text);
    let uptime = form.control("uptime_days").unwrap();
    assert_eq!(uptime.requirement(Os::Macos), &Requirement::Max(90));
    assert_eq!(
        uptime.requirement(Os::Windows),
        &Requirement::Min(30, vec![])
    );
    assert_eq!(uptime.limit(Os::Windows, 31), Requirement::Min(31, vec![]));
    assert_eq!(uptime.limit(Os::Macos, 91), Requirement::Max(91));
    assert_eq!(uptime.limit(Os::Linux, 5), Requirement::Max(5));
    let index = form
        .controls
        .iter()
        .position(|c| c.id == "uptime_days")
        .unwrap();
    let written =
        manifest::set_requirement(&text, index, Os::Windows, &uptime.limit(Os::Windows, 31))
            .unwrap();
    assert!(written.contains("windows = { min = 31 }"), "{written}");
    assert!(written.contains("macos = { max = 90 }"), "{written}");
}

#[test]
fn a_control_without_a_bound_uses_the_default_of_its_check() {
    let form = form(MANIFEST);
    let password = form.control("password_min_length").unwrap();
    let mut unset = password.clone();
    unset.required = [
        Requirement::Reported,
        Requirement::Reported,
        Requirement::Reported,
    ];
    assert_eq!(unset.limit(Os::Macos, 8), Requirement::Min(8, vec![]));
    let mut uptime = form.control("uptime_days").unwrap().clone();
    uptime.required = [
        Requirement::Reported,
        Requirement::Reported,
        Requirement::Reported,
    ];
    assert_eq!(uptime.limit(Os::Macos, 8), Requirement::Max(8));
}

const MULTILINE: &str = "manifest_version = 1
claim_recipients = [
    # The company
    \"Company IT security\",
    \"Auditor on request\", # trailing
]
disclosed_metadata = [\"nonce\", \"time\"] # always sent
";

#[test]
fn adding_to_a_list_keeps_the_comments_inside_it() {
    let items: Vec<String> = ["Company IT security", "Auditor on request", "Third"]
        .map(String::from)
        .into();
    let text = manifest::set_top_list(MULTILINE, "claim_recipients", &items).unwrap();
    assert_eq!(
        text,
        "manifest_version = 1
claim_recipients = [
    # The company
    \"Company IT security\",
    \"Auditor on request\", # trailing
    \"Third\",
]
disclosed_metadata = [\"nonce\", \"time\"] # always sent
"
    );
}

#[test]
fn removing_from_a_list_keeps_the_decor_of_the_other_items() {
    let items = vec!["Auditor on request".to_owned()];
    let text = manifest::set_top_list(MULTILINE, "claim_recipients", &items).unwrap();
    assert!(
        text.contains("\"Auditor on request\", # trailing"),
        "{text}"
    );
    assert!(!text.contains("Company IT security"), "{text}");
    assert!(text.contains("disclosed_metadata = [\"nonce\", \"time\"] # always sent"));
    let both = ["Company IT security", "Auditor on request"].map(String::from);
    let kept = manifest::set_top_list(MULTILINE, "claim_recipients", &both).unwrap();
    assert_eq!(kept, MULTILINE);
}

#[test]
fn a_single_line_list_stays_on_one_line_and_keeps_its_comment() {
    let items = ["nonce", "time", "os"].map(String::from);
    let text = manifest::set_top_list(MULTILINE, "disclosed_metadata", &items).unwrap();
    assert!(
        text.contains("disclosed_metadata = [\"nonce\", \"time\", \"os\"] # always sent"),
        "{text}"
    );
    let fewer = vec!["time".to_owned()];
    let text = manifest::set_top_list(MULTILINE, "disclosed_metadata", &fewer).unwrap();
    assert!(
        text.contains("disclosed_metadata = [\"time\"] # always sent"),
        "{text}"
    );
    let missing = manifest::set_top_list("a = 1\n", "claim_recipients", &fewer).unwrap();
    assert!(
        missing.contains("claim_recipients = [\"time\"]"),
        "{missing}"
    );
}

#[test]
fn a_new_minimum_keeps_the_values_that_the_rule_also_accepts() {
    let text = replaced(
        "required = { windows = { min = 90 }, macos = \"n/a\" }",
        "required = { windows = { min = 90, values = [\"since_install\"] }, macos = \"n/a\" }",
    );
    let index = form(&text)
        .controls
        .iter()
        .position(|control| control.id == "log_oldest_record_days")
        .unwrap();
    // The editor builds the new requirement from the current one, so the listed values stay.
    let current = form(&text).controls[index].clone();
    let requirement = current.limit(Os::Windows, 60);
    assert_eq!(
        requirement,
        Requirement::Min(60, vec!["since_install".into()])
    );
    let edited = manifest::set_requirement(&text, index, Os::Windows, &requirement).unwrap();
    assert!(
        edited.contains("windows = { min = 60, values = [\"since_install\"] }"),
        "{edited}"
    );
    assert_eq!(
        form(&edited).controls[index].requirement(Os::Windows),
        &requirement
    );
}

#[test]
fn the_summary_and_the_table_read_in_the_app_language() {
    use runner::words::{CS, EN};
    let with = replaced(
        "required = { windows = { min = 90 }, macos = \"n/a\" }",
        "required = { windows = { min = 90, values = [\"since_install\"] }, macos = \"n/a\" }",
    );
    let without = replaced(
        "required = { windows = { min = 90 }, macos = \"n/a\" }",
        "required = { windows = { min = 90 }, macos = \"n/a\" }",
    );
    let control = form(&with)
        .controls
        .into_iter()
        .find(|control| control.id == "log_oldest_record_days")
        .unwrap();
    assert_eq!(
        control.requirement_words(&EN, Os::Windows),
        control.requirement_text(Os::Windows)
    );
    assert_eq!(
        control.requirement_words(&CS, Os::Windows),
        "≥ 90 dní, nebo úplné od instalace systému"
    );
    assert_eq!(
        manifest::listed_words(&CS, &control, &["since_install".to_owned()]),
        "nebo úplné od instalace systému"
    );
    assert_eq!(
        manifest::listed_words(&EN, &control, &["since_install".to_owned()]),
        "or Complete since the system was installed"
    );
    let czech = manifest::changes_between_in(&CS, &with, &without);
    assert_eq!(czech.len(), 1, "{czech:?}");
    assert!(
        czech[0].contains("≥ 90 dní, nebo úplné od instalace systému → ≥ 90 dní"),
        "{czech:?}"
    );
    assert!(
        !czech[0].contains("days") && !czech[0].contains(" or "),
        "{czech:?}"
    );
    let lower = with.replace("min = 90, values", "min = 60, values");
    let czech = manifest::changes_between_in(&CS, &with, &lower);
    assert!(czech[0].ends_with("90 → 60 dní"), "{czech:?}");
}

#[test]
fn the_listed_values_of_a_minimum_compare_as_a_set() {
    let order = |values: &str| {
        replaced(
            "required = { windows = { min = 90 }, macos = \"n/a\" }",
            &format!(
                "required = {{ windows = {{ min = 90, values = {values} }}, macos = \"n/a\" }}"
            ),
        )
    };
    let a = order("[\"n/a\", \"since_install\"]");
    let b = order("[\"since_install\", \"n/a\"]");
    assert!(manifest::changes(&form(&a), &form(&b)).is_empty());
    let c = order("[\"since_install\"]");
    assert_eq!(manifest::changes(&form(&a), &form(&c)).len(), 1);
}

#[test]
fn a_change_of_the_listed_values_of_a_minimum_shows_in_the_summary() {
    let with = replaced(
        "required = { windows = { min = 90 }, macos = \"n/a\" }",
        "required = { windows = { min = 90, values = [\"since_install\"] }, macos = \"n/a\" }",
    );
    let without = replaced(
        "required = { windows = { min = 90 }, macos = \"n/a\" }",
        "required = { windows = { min = 90 }, macos = \"n/a\" }",
    );
    let index = form(&with)
        .controls
        .iter()
        .position(|control| control.id == "log_oldest_record_days")
        .unwrap();
    assert_eq!(
        form(&with).controls[index].requirement(Os::Windows),
        &Requirement::Min(90, vec!["since_install".into()])
    );
    assert_eq!(
        form(&with).controls[index].requirement_text(Os::Windows),
        "≥ 90 days or Complete since the system was installed"
    );
    let changes = manifest::changes_between(&with, &without);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert!(
        changes[0].contains("Windows")
            && changes[0]
                .contains("≥ 90 days or Complete since the system was installed → ≥ 90 days"),
        "{changes:?}"
    );
    assert!(!changes[0].contains("Layout changed"));
    // Only the number changes: the short form.
    let lower = with.replace("min = 90, values", "min = 60, values");
    let changes = manifest::changes_between(&with, &lower);
    assert!(changes[0].ends_with("90 → 60 days"), "{changes:?}");
}

/// The fixture without its own `log_oldest_record_days`, plus a new one of the latest version.
fn with_new_log_check() -> (String, usize) {
    let old = form(MANIFEST)
        .controls
        .iter()
        .position(|control| control.id == "log_oldest_record_days")
        .unwrap();
    let text = manifest::remove_control(MANIFEST, old).unwrap();
    manifest::add_control(&text, "log_oldest_record_days").unwrap()
}

fn errors_of(text: &str) -> Vec<String> {
    runner::admin::check_draft(text)
        .into_iter()
        .map(|error| error.message)
        .collect()
}

#[test]
fn the_draft_stays_valid_through_every_step_of_the_windows_minimum() {
    let (added, index) = with_new_log_check();
    // A new check has an integer output without since_install and no Windows minimum.
    assert_eq!(errors_of(&added), Vec::<String>::new());
    assert!(!added.contains("since_install"), "{added}");
    let control = form(&added).controls[index].clone();
    assert!(control.check.ends_with("@3"));
    assert_eq!(control.requirement(Os::Windows), &Requirement::Reported);
    // The Windows minimum adds since_install to the minimum and to the output together.
    let requirement = control.limit(Os::Windows, 90);
    assert_eq!(
        requirement,
        Requirement::Min(90, vec!["since_install".into()])
    );
    let set = manifest::set_requirement(&added, index, Os::Windows, &requirement).unwrap();
    assert_eq!(errors_of(&set), Vec::<String>::new(), "{set}");
    assert!(
        set.contains("windows = { min = 90, values = [\"since_install\"] }"),
        "{set}"
    );
    assert!(set.contains("values = [\"since_install\"] }"), "{set}");
    // A new number keeps both.
    let again = form(&set).controls[index].limit(Os::Windows, 60);
    let lower = manifest::set_requirement(&set, index, Os::Windows, &again).unwrap();
    assert_eq!(errors_of(&lower), Vec::<String>::new(), "{lower}");
    // Not required removes both.
    let removed =
        manifest::set_requirement(&set, index, Os::Windows, &Requirement::Reported).unwrap();
    assert_eq!(errors_of(&removed), Vec::<String>::new(), "{removed}");
    assert!(!removed.contains("since_install"), "{removed}");
    // The same rule for a minimum of another OS: no since_install anywhere.
    let linux = form(&added).controls[index].limit(Os::Linux, 30);
    assert_eq!(linux, Requirement::Min(30, Vec::new()));
    let other = manifest::set_requirement(&added, index, Os::Linux, &linux).unwrap();
    assert_eq!(errors_of(&other), Vec::<String>::new(), "{other}");
    assert!(!other.contains("since_install"), "{other}");
}

#[test]
fn a_windows_minimum_is_never_a_maximum_from_another_os() {
    let (added, index) = with_new_log_check();
    let control = form(&added).controls[index].clone();
    let linux = manifest::set_requirement(&added, index, Os::Linux, &Requirement::Max(90)).unwrap();
    assert_eq!(errors_of(&linux), Vec::<String>::new(), "{linux}");
    let control_with_linux = form(&linux).controls[index].clone();
    assert!(!control_with_linux.limit_is_max());
    assert_eq!(control_with_linux.limit_symbol(Os::Windows), "≥");
    let requirement = control_with_linux.limit(Os::Windows, 90);
    assert_eq!(
        requirement,
        Requirement::Min(90, vec!["since_install".into()])
    );
    let set = manifest::set_requirement(&linux, index, Os::Windows, &requirement).unwrap();
    assert_eq!(errors_of(&set), Vec::<String>::new(), "{set}");
    // Not required afterwards leaves the Linux maximum and drops since_install.
    let removed =
        manifest::set_requirement(&set, index, Os::Windows, &Requirement::Reported).unwrap();
    assert_eq!(errors_of(&removed), Vec::<String>::new(), "{removed}");
    assert!(removed.contains("linux = { max = 90 }"), "{removed}");
    assert!(!removed.contains("since_install"), "{removed}");
    let _ = control;
}

#[test]
fn the_heading_follows_the_requirement_that_exists() {
    let (added, index) =
        manifest::add_control("manifest_version = 1\n", "log_oldest_record_days").unwrap();
    // Without a bound, the heading shows the direction of a new bound: a minimum.
    assert!(!form(&added).controls[index].shown_limit_is_max());
    let linux = manifest::set_requirement(&added, index, Os::Linux, &Requirement::Max(90)).unwrap();
    let control = form(&linux).controls[index].clone();
    // A new bound stays a minimum, and the heading of the existing maximum shows "at most".
    assert!(!control.limit_is_max());
    assert!(control.shown_limit_is_max());
    let windows = manifest::set_requirement(
        &added,
        index,
        Os::Windows,
        &form(&added).controls[index].limit(Os::Windows, 90),
    )
    .unwrap();
    assert!(!form(&windows).controls[index].shown_limit_is_max());
}

#[test]
fn a_new_windows_minimum_accepts_the_value_that_the_output_lists() {
    let (text, index) =
        manifest::add_control("manifest_version = 1\n", "log_oldest_record_days").unwrap();
    let control = form(&text).controls[index].clone();
    assert!(control.check.ends_with("@3"));
    // The gate refuses an output that lists since_install under a requirement that does not accept it.
    let requirement = control.limit(Os::Windows, 90);
    assert_eq!(
        requirement,
        Requirement::Min(90, vec!["since_install".into()])
    );
    let edited = manifest::set_requirement(&text, index, Os::Windows, &requirement).unwrap();
    assert!(
        edited.contains("windows = { min = 90, values = [\"since_install\"] }"),
        "{edited}"
    );
    // Another system keeps a plain minimum, which only Windows can report.
    assert_eq!(
        control.limit(Os::Linux, 90),
        Requirement::Min(90, Vec::new())
    );
}

#[test]
fn removing_the_last_item_of_a_list_without_a_trailing_comma_leaves_valid_toml() {
    let text = "manifest_version = 1
claim_recipients = [
    # first
    \"Company IT security\", # keep
    \"Auditor on request\"
]
disclosed_metadata = [
    \"nonce\", # keep
    \"time\"
]
";
    let one = vec!["Company IT security".to_owned()];
    let out = manifest::set_top_list(text, "claim_recipients", &one).unwrap();
    assert!(out.contains("Company IT security"), "{out}");
    assert!(!out.contains("Auditor"), "{out}");
    manifest::Form::parse(&out).unwrap();
    let one = vec!["nonce".to_owned()];
    let out = manifest::set_top_list(text, "disclosed_metadata", &one).unwrap();
    manifest::Form::parse(&out).unwrap();
    assert!(!out.contains("\"time\""), "{out}");
}
