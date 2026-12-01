use open_pact_core::{Manifest, check_supported};

const DEMO: &str = include_str!("../../../examples/manifest.toml");

#[test]
fn manifest_that_names_a_removed_repository_check_is_rejected() {
    let text = DEMO.replacen(
        r#"check = "builtin:firewall@1""#,
        r#"check = "builtin:managed_repos_total@1""#,
        1,
    );
    let manifest = Manifest::parse(text.as_bytes()).unwrap();
    let error = check_supported(&manifest).unwrap_err();
    assert!(
        error.contains("managed_repos_total"),
        "unexpected error: {error}"
    );
}
