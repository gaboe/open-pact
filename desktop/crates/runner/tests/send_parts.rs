#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed step ends the test"
)]
//! The sending section: each part on or off, the values a part keeps while it is off, the older
//! flat [schedule] it converts, and the forgetting of kept values when the draft is replaced.
use runner::manifest::{self, Form, KeptSends, Pending, SeenSchedule, SendPart};

const FLAT_VPN: &str = "manifest_version = 1

[schedule]
mode = \"vpn\"
vpn_probe = \"10.0.0.2:443\"
vpn_probe_name = \"Office VPN\"
interval = \"1h\"
";

const FLAT_ALWAYS: &str = "manifest_version = 1

[schedule]
mode = \"always\"
interval = \"6h\"
";

const NONE: &str = "manifest_version = 1\n";

fn form(text: &str) -> Form {
    Form::parse(text).unwrap()
}

#[test]
fn an_older_vpn_schedule_converts_when_its_section_is_edited() {
    assert_eq!(form(FLAT_VPN).schedule.unwrap().vpn.unwrap().interval, "1h");
    let text = manifest::set_send_text(FLAT_VPN, SendPart::Vpn, "interval", "2h").unwrap();
    assert!(!text.contains("mode ="), "{text}");
    assert!(!text.contains("vpn_probe"), "{text}");
    assert!(text.contains("[schedule.vpn]"), "{text}");
    let schedule = form(&text).schedule.unwrap();
    let vpn = schedule.vpn.unwrap();
    assert_eq!(vpn.probes[0].address, "10.0.0.2:443");
    assert_eq!(vpn.probes[0].name, "Office VPN");
    assert_eq!(vpn.interval, "2h");
    assert!(schedule.always.is_none());
}

#[test]
fn an_older_always_schedule_becomes_the_any_network_part() {
    let mut kept = KeptSends::default();
    let text = manifest::switch_send(FLAT_ALWAYS, SendPart::Vpn, true, &mut kept).unwrap();
    let schedule = form(&text).schedule.unwrap();
    assert_eq!(schedule.always.unwrap().interval, "6h");
    assert_eq!(schedule.vpn.unwrap().probes[0].address, "");
    assert!(text.contains("[schedule.always]"), "{text}");
}

#[test]
fn a_part_keeps_its_values_while_it_is_off_and_restores_them() {
    let mut kept = KeptSends::default();
    let off = manifest::switch_send(FLAT_VPN, SendPart::Vpn, false, &mut kept).unwrap();
    assert!(form(&off).schedule.is_none());
    assert_eq!(kept.vpn.as_ref().unwrap().probes[0].address, "10.0.0.2:443");
    let on = manifest::switch_send(&off, SendPart::Vpn, true, &mut kept).unwrap();
    let vpn = form(&on).schedule.unwrap().vpn.unwrap();
    assert_eq!(vpn.probes[0].address, "10.0.0.2:443");
    assert_eq!(vpn.probes[0].name, "Office VPN");
    assert_eq!(vpn.interval, "1h");
    assert_eq!(vpn.check, "5m");
}

#[test]
fn both_parts_off_leave_no_schedule_and_both_on_write_two_tables() {
    let mut kept = KeptSends::default();
    let both = manifest::switch_send(NONE, SendPart::Always, true, &mut kept).unwrap();
    let both = manifest::switch_send(&both, SendPart::Vpn, true, &mut kept).unwrap();
    let schedule = form(&both).schedule.unwrap();
    assert_eq!(schedule.always.unwrap().interval, "24h");
    assert_eq!(schedule.vpn.unwrap().interval, "1h");
    let none = manifest::switch_send(&both, SendPart::Always, false, &mut kept).unwrap();
    let none = manifest::switch_send(&none, SendPart::Vpn, false, &mut kept).unwrap();
    assert!(form(&none).schedule.is_none());
    assert!(!none.contains("[schedule"), "{none}");
    assert_eq!(kept.always.unwrap().interval, "24h");
}

#[test]
fn a_part_switched_on_from_nothing_gets_its_defaults() {
    let mut kept = KeptSends::default();
    let text = manifest::switch_send(NONE, SendPart::Vpn, true, &mut kept).unwrap();
    let vpn = form(&text).schedule.unwrap().vpn.unwrap();
    assert_eq!(
        (
            vpn.probes[0].address.as_str(),
            vpn.check.as_str(),
            vpn.interval.as_str()
        ),
        ("", "5m", "1h")
    );
    assert!(
        !text.contains("check"),
        "the default check is not written: {text}"
    );
}

#[test]
fn a_section_value_edit_keeps_the_other_part() {
    let mut kept = KeptSends::default();
    let both = manifest::switch_send(FLAT_ALWAYS, SendPart::Vpn, true, &mut kept).unwrap();
    let edited =
        manifest::set_probe_text(&both, 0, manifest::ProbeKey::Address, "10.0.0.9:443").unwrap();
    let schedule = form(&edited).schedule.unwrap();
    assert_eq!(schedule.vpn.unwrap().probes[0].address, "10.0.0.9:443");
    assert_eq!(schedule.always.unwrap().interval, "6h");
    assert!(manifest::set_send_text(NONE, SendPart::Vpn, "interval", "1h").is_err());
}

#[test]
fn a_remembered_pair_is_gone_after_the_draft_is_replaced_as_a_whole() {
    // Discard, Refresh, Setup and Apply or Restore each replace the draft with another text and
    // forget the remembered values. A turned-on part then starts from its defaults.
    let replacements = [
        ("discard", FLAT_ALWAYS),
        ("refresh", FLAT_ALWAYS),
        ("setup for another gateway", NONE),
        ("restore", FLAT_ALWAYS),
    ];
    for (case, replacement) in replacements {
        let mut kept = KeptSends::default();
        manifest::switch_send(FLAT_VPN, SendPart::Vpn, false, &mut kept).unwrap();
        assert!(kept.vpn.is_some(), "{case}: the pair is remembered first");
        kept.forget();
        let text = manifest::switch_send(replacement, SendPart::Vpn, true, &mut kept).unwrap();
        let vpn = form(&text).schedule.and_then(|s| s.vpn);
        assert_eq!(
            vpn.map(|v| v.probes[0].address.clone()),
            Some(String::new()),
            "{case}"
        );
    }
}

#[test]
fn a_toml_edit_that_changes_the_schedule_forgets_the_pair() {
    let mut kept = KeptSends::default();
    manifest::switch_send(FLAT_VPN, SendPart::Vpn, false, &mut kept).unwrap();
    let edited = FLAT_VPN.replace("10.0.0.2:443", "10.0.0.7:443");
    manifest::sends_after_edit(FLAT_VPN, &edited, &mut kept, &mut SeenSchedule::default());
    assert_eq!(kept, KeptSends::default());
}

#[test]
fn a_toml_edit_that_keeps_the_schedule_keeps_the_pair() {
    let mut kept = KeptSends::default();
    manifest::switch_send(FLAT_VPN, SendPart::Vpn, false, &mut kept).unwrap();
    let before = kept.clone();
    let edited = format!("{FLAT_VPN}# a comment\n").replace("issuer", "issuer");
    manifest::sends_after_edit(FLAT_VPN, &edited, &mut kept, &mut SeenSchedule::default());
    assert_eq!(kept, before);
}

/// The text of one [[control]] table, counted from zero.
fn control_block(text: &str, index: usize) -> &str {
    text.split("[[control]]").nth(index + 1).unwrap()
}

#[test]
fn a_written_control_takes_the_current_names_and_drops_source() {
    let before = manifest::set_control_text(
        include_str!("../../../tests/fixtures/manifest.toml"),
        1,
        "description",
        "Keep it on.",
    )
    .unwrap();
    assert_eq!(form(&before).controls[1].description, "Keep it on.");
    assert!(control_block(&before, 1).contains("description = \"Keep it on.\""));
    assert!(!control_block(&before, 1).contains("source ="), "{before}");
    let text = manifest::set_control_text(&before, 0, "reference", "Annex 4.2").unwrap();
    let disk = control_block(&text, 0);
    assert!(disk.contains("reference = \"Annex 4.2\""), "{disk}");
    assert!(
        disk.contains("description = \"A lost laptop must not expose client data.\""),
        "{disk}"
    );
    assert!(!disk.contains("source"), "{disk}");
    assert!(!disk.contains("rationale"), "{disk}");
    let read = &form(&text).controls[0];
    assert_eq!(
        (read.reference.as_str(), read.description.as_str()),
        ("Annex 4.2", "A lost laptop must not expose client data.")
    );
}

#[test]
fn a_screen_lock_check_offers_minutes_as_its_newest_version() {
    let offered = manifest::addable(&form(NONE));
    let lock = offered
        .iter()
        .find(|known| known.id == "screen_lock")
        .unwrap();
    assert_eq!(lock.version, 2);
    let (text, index) = manifest::add_control(NONE, "screen_lock").unwrap();
    let added = &form(&text).controls[index];
    assert_eq!(added.check, "builtin:screen_lock@2");
    assert_eq!(
        added.output,
        manifest::Output::Integer {
            min: 0,
            max: 2147483647,
            values: vec!["none".to_owned()],
        }
    );
    assert_eq!(added.limit_unit(), "minutes");
    assert!(added.limit_is_max());
    let old = form(include_str!("../../../tests/fixtures/manifest.toml"));
    let screen = old.control("screen_lock").unwrap();
    assert_eq!(screen.check, "builtin:screen_lock@1");
    assert_eq!(screen.name(), "Screen lock");
    assert!(
        !manifest::addable(&old)
            .iter()
            .any(|known| known.id == "screen_lock")
    );
}

#[test]
fn a_new_screen_lock_check_is_written_as_core_accepts_it() {
    let (text, index) = manifest::add_control(NONE, "screen_lock").unwrap();
    assert!(
        text.contains("output = { integer = { min = 0, max = 2147483647 }, values = [\"none\"] }"),
        "{text}"
    );
    assert_eq!(index, 0);
}

#[test]
fn every_added_check_follows_the_core_output_rules() {
    // Core rejects an output that is not a non-empty unique list, an integer range whose explicit
    // words are only `n/a` or `none`, or a timestamp domain with words other than `n/a`.
    // `unknown` is always allowed and never listed in a range.
    for known in manifest::BUILTINS.iter() {
        let (text, index) = manifest::add_control(NONE, known.id).unwrap();
        match &form(&text).controls[index].output {
            manifest::Output::Choices(values) => {
                let unique: std::collections::BTreeSet<_> = values.iter().collect();
                assert!(
                    !values.is_empty() && unique.len() == values.len(),
                    "{}",
                    known.id
                );
            }
            manifest::Output::Integer { min, max, values } => {
                assert!(min <= max, "{}", known.id);
                assert!(*max <= i64::from(i32::MAX), "{}", known.id);
                let unique: std::collections::BTreeSet<_> = values.iter().collect();
                assert_eq!(unique.len(), values.len(), "{}", known.id);
                assert!(
                    values
                        .iter()
                        .all(|v| matches!(v.as_str(), "n/a" | "none" | "since_install")),
                    "{}: {values:?}",
                    known.id
                );
            }
            manifest::Output::Timestamp { values, .. } => {
                assert!(values.iter().all(|v| v == "n/a"), "{}", known.id);
            }
            manifest::Output::Unreadable => panic!("{}: the output does not read", known.id),
        }
    }
}

#[test]
fn a_part_switched_off_leaves_no_unread_error_behind() {
    let mut pending = Pending::default();
    pending.record(
        manifest::Field::VpnCheck,
        Err("Type a whole number.".into()),
    );
    pending.record(
        manifest::Field::VpnInterval,
        Err("Type a whole number.".into()),
    );
    pending.record(
        manifest::Field::AlwaysInterval,
        Err("Type a whole number.".into()),
    );
    pending.record(manifest::Field::Issuer, Err("kept".into()));
    let mut kept = KeptSends::default();
    let both = manifest::switch_send(FLAT_ALWAYS, SendPart::Vpn, true, &mut kept).unwrap();
    pending.drop_absent_sends(form(&both).schedule.as_ref());
    assert_eq!(
        pending.errors().len(),
        4,
        "both parts are on: every error stays"
    );
    let vpn_off = manifest::switch_send(&both, SendPart::Vpn, false, &mut kept).unwrap();
    pending.drop_absent_sends(form(&vpn_off).schedule.as_ref());
    assert!(pending.get(&manifest::Field::VpnCheck).is_none());
    assert!(pending.get(&manifest::Field::VpnInterval).is_none());
    assert!(pending.get(&manifest::Field::AlwaysInterval).is_some());
    let always_off = manifest::switch_send(&vpn_off, SendPart::Always, false, &mut kept).unwrap();
    pending.drop_absent_sends(form(&always_off).schedule.as_ref());
    assert_eq!(
        pending.errors().len(),
        1,
        "only the error of an input that exists stays"
    );
    assert!(pending.get(&manifest::Field::Issuer).is_some());
}

const INLINE_ALL: &str = "manifest_version = 1
schedule = { vpn = { probe = \"10.0.0.2:443\", interval = \"1h\" } }
";

const INLINE_PART: &str = "manifest_version = 1

[schedule]
vpn = { probe = \"10.0.0.2:443\", interval = \"1h\" }
";

#[test]
fn an_inline_sending_table_takes_a_value_edit() {
    for (case, text) in [
        ("inline schedule", INLINE_ALL),
        ("inline part", INLINE_PART),
    ] {
        let edited = manifest::set_send_text(text, SendPart::Vpn, "interval", "2h").unwrap();
        let vpn = form(&edited).schedule.unwrap().vpn.unwrap();
        assert_eq!(vpn.interval, "2h", "{case}: {edited}");
        assert_eq!(vpn.probes[0].address, "10.0.0.2:443", "{case}: {edited}");
        let named =
            manifest::set_probe_text(&edited, 0, manifest::ProbeKey::Name, "Office").unwrap();
        assert_eq!(
            form(&named).schedule.unwrap().vpn.unwrap().probes[0].name,
            "Office",
            "{case}"
        );
    }
}

#[test]
fn an_inline_sending_table_switches_off_and_on() {
    for (case, text) in [
        ("inline schedule", INLINE_ALL),
        ("inline part", INLINE_PART),
    ] {
        let mut kept = KeptSends::default();
        let off = manifest::switch_send(text, SendPart::Vpn, false, &mut kept).unwrap();
        assert!(form(&off).schedule.is_none(), "{case}: {off}");
        assert!(!off.contains("schedule"), "{case}: {off}");
        assert_eq!(
            kept.vpn.as_ref().unwrap().probes[0].address,
            "10.0.0.2:443",
            "{case}"
        );
        let on = manifest::switch_send(&off, SendPart::Vpn, true, &mut kept).unwrap();
        assert_eq!(
            form(&on).schedule.unwrap().vpn.unwrap().probes[0].address,
            "10.0.0.2:443",
            "{case}"
        );
    }
    let mut kept = KeptSends::default();
    let both = manifest::switch_send(INLINE_ALL, SendPart::Always, true, &mut kept).unwrap();
    let schedule = form(&both).schedule.unwrap();
    assert!(
        schedule.vpn.is_some() && schedule.always.is_some(),
        "{both}"
    );
}

#[test]
fn a_syntax_error_outside_the_schedule_keeps_the_pair() {
    let base = "manifest_version = 1\nissuer = \"Example Org\"\n\n[schedule.vpn]\nprobe = \"10.0.0.2:443\"\ninterval = \"1h\"\n\n[schedule.always]\ninterval = \"24h\"\n";
    let mut kept = KeptSends::default();
    let off = manifest::switch_send(base, SendPart::Vpn, false, &mut kept).unwrap();
    let before = kept.clone();
    assert!(before.vpn.is_some());
    let mut seen = SeenSchedule::default();
    // The user deletes the closing quote of issuer and types it again.
    let broken = off.replace("issuer = \"Example Org\"", "issuer = \"Example Org");
    assert!(Form::parse(&broken).is_err());
    manifest::sends_after_edit(&off, &broken, &mut kept, &mut seen);
    assert_eq!(kept, before, "the broken text is not a schedule change");
    manifest::sends_after_edit(&broken, &off, &mut kept, &mut seen);
    assert_eq!(kept, before, "the same schedule is back");
    let on = manifest::switch_send(&off, SendPart::Vpn, true, &mut kept).unwrap();
    assert_eq!(
        form(&on).schedule.unwrap().vpn.unwrap().probes[0].address,
        "10.0.0.2:443"
    );
}

#[test]
fn a_schedule_change_across_a_syntax_error_still_forgets_the_pair() {
    let mut kept = KeptSends::default();
    let off = manifest::switch_send(FLAT_VPN, SendPart::Vpn, false, &mut kept).unwrap();
    assert!(kept.vpn.is_some());
    let mut seen = SeenSchedule::default();
    let broken = format!("{off}\nbroken = \"");
    let changed = format!("{off}\n[schedule.always]\ninterval = \"6h\"\n");
    manifest::sends_after_edit(&off, &broken, &mut kept, &mut seen);
    assert!(kept.vpn.is_some());
    manifest::sends_after_edit(&broken, &changed, &mut kept, &mut seen);
    assert_eq!(kept, KeptSends::default());
}

#[test]
fn an_existing_screen_lock_check_keeps_its_version() {
    let old = form(include_str!("../../../tests/fixtures/manifest.toml"));
    let check = old.control("screen_lock").unwrap().builtin().unwrap();
    assert_eq!(check.version, 1);
    let (text, index) = manifest::add_control(NONE, "screen_lock").unwrap();
    assert_eq!(form(&text).controls[index].builtin().unwrap().version, 2);
}

#[test]
fn probe_rows_are_added_set_and_removed_as_a_list() {
    let text = "[schedule.vpn]\nprobes = [{ address = \"10.0.0.1:443\", name = \"vpn.example.org\" }]\ninterval = \"1h\"\n";
    let added = manifest::add_probe(text).unwrap();
    let rows = form(&added).schedule.unwrap().vpn.unwrap().probes;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1], manifest::ProbeRow::default());
    let set =
        manifest::set_probe_text(&added, 1, manifest::ProbeKey::Address, "10.0.0.1:53").unwrap();
    let set = manifest::set_probe_text(&set, 1, manifest::ProbeKey::Name, "").unwrap();
    assert_eq!(
        form(&set).schedule.unwrap().vpn.unwrap().probes[1],
        manifest::ProbeRow {
            address: "10.0.0.1:53".into(),
            name: String::new(),
        }
    );
    assert!(
        !set.contains("probe_name"),
        "an empty name is no name: {set}"
    );
    let removed = manifest::remove_probe(&set, 0).unwrap();
    let rows = form(&removed).schedule.unwrap().vpn.unwrap().probes;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].address, "10.0.0.1:53");
}

#[test]
fn the_last_probe_row_stays_and_an_index_out_of_range_is_refused() {
    let text = "[schedule.vpn]\nprobes = [{ address = \"10.0.0.1:443\" }]\ninterval = \"1h\"\n";
    let error = manifest::remove_probe(text, 0).unwrap_err();
    assert!(error.contains("at least one address"), "{error}");
    assert!(manifest::remove_probe(text, 3).is_err());
    assert!(manifest::set_probe_text(text, 3, manifest::ProbeKey::Name, "x").is_err());
}

#[test]
fn the_old_probe_keys_become_a_probes_list_on_the_first_edit() {
    let text = "[schedule.vpn]\nprobe = \"10.0.0.1:443\"\nprobe_name = \"vpn.example.org\"\ninterval = \"1h\"\n";
    let added = manifest::add_probe(text).unwrap();
    assert!(!added.contains("probe ="), "{added}");
    assert!(!added.contains("probe_name ="), "{added}");
    let rows = form(&added).schedule.unwrap().vpn.unwrap().probes;
    assert_eq!(
        rows[0],
        manifest::ProbeRow {
            address: "10.0.0.1:443".into(),
            name: "vpn.example.org".into(),
        }
    );
    assert_eq!(rows.len(), 2);
}

#[test]
fn an_indexed_probe_key_names_the_probes_field() {
    assert_eq!(
        manifest::field_of("schedule.vpn.probes[1].address"),
        Some(manifest::Field::VpnProbes)
    );
    assert_eq!(
        manifest::field_of("schedule.vpn.probes"),
        Some(manifest::Field::VpnProbes)
    );
}

const TWO_PROBES: &str = "manifest_version = 1

[schedule.vpn]
probes = [
  { address = \"10.0.0.1:443\" }, # first line
  { address = \"10.0.0.1:53\" },
] # one answer is enough
interval = \"1h\"
";

const OLD_PROBE_KEYS: &str = "manifest_version = 1

[schedule.vpn]
probe = \"10.0.0.1:443\"
probe_name = \"vpn.example.org\"
interval = \"1h\" # hourly
";

#[test]
fn editing_one_probe_keeps_the_comments_of_the_other_entries() {
    let text = manifest::set_probe_text(TWO_PROBES, 1, manifest::ProbeKey::Address, "10.0.0.2:53")
        .unwrap();
    assert!(text.contains("# first line"), "{text}");
    assert!(text.contains("# one answer is enough"), "{text}");
    let vpn = form(&text).schedule.unwrap().vpn.unwrap();
    assert_eq!(vpn.probes[1].address, "10.0.0.2:53");
}

#[test]
fn adding_a_probe_keeps_the_comments_of_the_other_entries() {
    let text = manifest::add_probe(TWO_PROBES).unwrap();
    assert!(text.contains("# first line"), "{text}");
    assert!(text.contains("# one answer is enough"), "{text}");
    assert_eq!(form(&text).schedule.unwrap().vpn.unwrap().probes.len(), 3);
}

#[test]
fn removing_a_probe_keeps_the_comments_of_the_other_entries() {
    let text = manifest::remove_probe(TWO_PROBES, 1).unwrap();
    assert!(text.contains("# one answer is enough"), "{text}");
    assert_eq!(form(&text).schedule.unwrap().vpn.unwrap().probes.len(), 1);
}

#[test]
fn the_first_edit_of_an_old_probe_table_keeps_the_interval_comment() {
    let text = manifest::set_send_text(OLD_PROBE_KEYS, SendPart::Vpn, "interval", "2h").unwrap();
    assert!(text.contains("interval = \"2h\" # hourly"), "{text}");
    assert!(
        text.contains("probes = [{ address = \"10.0.0.1:443\", name = \"vpn.example.org\" }]"),
        "{text}"
    );
    assert!(!text.contains("probe = "), "{text}");
    assert!(!text.contains("probe_name"), "{text}");
    let text = manifest::set_probe_text(
        OLD_PROBE_KEYS,
        0,
        manifest::ProbeKey::Address,
        "10.0.0.2:443",
    )
    .unwrap();
    assert!(text.contains("# hourly"), "{text}");
    let vpn = form(&text).schedule.unwrap().vpn.unwrap();
    assert_eq!(vpn.probes[0].address, "10.0.0.2:443");
}

#[test]
fn an_interval_edit_of_an_old_probe_table_is_no_other_edit() {
    let after = manifest::set_send_text(OLD_PROBE_KEYS, SendPart::Vpn, "interval", "2h").unwrap();
    let changes = manifest::changes_between(OLD_PROBE_KEYS, &after);
    assert!(
        changes
            .iter()
            .all(|change| !change.starts_with("Other edits")),
        "{changes:?}"
    );
}

const TABLE_ARRAY: &str = "manifest_version = 1

[schedule.vpn]
interval = \"1h\"

[[schedule.vpn.probes]]
address = \"10.0.0.1:443\" # first line

[[schedule.vpn.probes]]
address = \"10.0.0.1:53\"

[schedule.always]
interval = \"6h\"
";

#[test]
fn an_interval_edit_leaves_the_probes_as_written() {
    let text = manifest::set_send_text(TABLE_ARRAY, SendPart::Vpn, "interval", "2h").unwrap();
    assert_eq!(text, TABLE_ARRAY.replace("\"1h\"", "\"2h\""));
    let text = manifest::set_send_text(TABLE_ARRAY, SendPart::Always, "interval", "7h").unwrap();
    assert_eq!(text, TABLE_ARRAY.replace("\"6h\"", "\"7h\""));
}

#[test]
fn the_probe_edits_keep_an_array_of_tables_in_place() {
    let text = manifest::set_probe_text(TABLE_ARRAY, 1, manifest::ProbeKey::Name, "dns").unwrap();
    assert!(
        text.contains("address = \"10.0.0.1:443\" # first line"),
        "{text}"
    );
    assert!(text.contains("name = \"dns\""), "{text}");
    assert!(!text.contains("probes = ["), "{text}");
    let text = manifest::add_probe(TABLE_ARRAY).unwrap();
    assert!(text.contains("# first line"), "{text}");
    assert_eq!(text.matches("[[schedule.vpn.probes]]").count(), 3, "{text}");
    let text = manifest::remove_probe(TABLE_ARRAY, 1).unwrap();
    assert!(text.contains("# first line"), "{text}");
    assert_eq!(text.matches("[[schedule.vpn.probes]]").count(), 1, "{text}");
    assert_eq!(form(&text).schedule.unwrap().vpn.unwrap().probes.len(), 1);
}

#[test]
fn removing_the_last_probe_without_a_trailing_comma_leaves_valid_toml() {
    let text = "[schedule.vpn]
probes = [
  # the office
  { address = \"10.0.0.1:443\" }, # keep
  { address = \"10.0.0.1:53\" }
]
interval = \"1h\"
";
    let removed = manifest::remove_probe(text, 1).unwrap();
    let rows = form(&removed).schedule.unwrap().vpn.unwrap().probes;
    assert_eq!(rows.len(), 1, "{removed}");
    assert_eq!(rows[0].address, "10.0.0.1:443");
    assert!(removed.contains("interval = \"1h\""), "{removed}");
}

#[test]
fn a_mixed_layout_of_the_probes_array_stays_valid_and_keeps_every_entry() {
    let text = "[schedule.vpn]
probes = [{ address = \"10.0.0.1:443\" },
  # the second line
  { address = \"10.0.0.1:53\" }
]
interval = \"1h\"
";
    let removed = manifest::remove_probe(text, 0).unwrap();
    let rows = form(&removed).schedule.unwrap().vpn.unwrap().probes;
    assert_eq!(rows.len(), 1, "{removed}");
    assert_eq!(rows[0].address, "10.0.0.1:53");
    let added = manifest::add_probe(text).unwrap();
    let rows = form(&added).schedule.unwrap().vpn.unwrap().probes;
    assert_eq!(rows.len(), 3, "{added}");
    assert_eq!(rows[0].address, "10.0.0.1:443");
    assert_eq!(rows[1].address, "10.0.0.1:53");
    let closed = "[schedule.vpn]
probes = [{ address = \"10.0.0.1:443\" }, # first
]
interval = \"1h\"
";
    let added = manifest::add_probe(closed).unwrap();
    assert_eq!(
        form(&added).schedule.unwrap().vpn.unwrap().probes.len(),
        2,
        "{added}"
    );
}

#[test]
fn a_probe_row_number_never_addresses_another_entry() {
    let text = "[schedule.vpn]
probes = [false, { address = \"10.0.0.1:443\" }, { address = \"10.0.0.1:53\" }]
interval = \"1h\"
";
    assert_eq!(form(text).schedule.unwrap().vpn.unwrap().probes.len(), 2);
    assert!(manifest::set_probe_text(text, 1, manifest::ProbeKey::Address, "10.0.0.9:1").is_err());
    assert!(manifest::remove_probe(text, 1).is_err());
}
