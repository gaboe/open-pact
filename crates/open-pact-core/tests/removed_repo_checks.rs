use open_pact_core::Manifest;

const DEMO: &str = include_str!("../../../examples/manifest.toml");

#[test]
fn manifest_that_names_a_removed_repository_check_is_rejected() {
    for check in [
        "builtin:managed_repos_outside@1",
        "builtin:managed_repos_total@1",
    ] {
        let text = DEMO.replacen(
            r#"check = "builtin:firewall@1""#,
            &format!(r#"check = "{check}""#),
            1,
        );
        let error = Manifest::parse(text.as_bytes())
            .expect_err(check)
            .to_string();
        assert!(error.contains(check), "unexpected error: {error}");
    }
}
