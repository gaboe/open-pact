//! `os`: the Windows version record of windows.ps1.

/// `CurrentBuild|version|EditionID|InstallationType`. The version is `DisplayVersion`, or
/// `ReleaseId` where a Windows version has no `DisplayVersion`.
pub(crate) fn record(
    build: &str,
    display_version: &str,
    release_id: &str,
    edition: &str,
    installation_type: &str,
) -> String {
    let version = if display_version.is_empty() {
        release_id
    } else {
        display_version
    };
    format!("{build}|{version}|{edition}|{installation_type}")
}

#[cfg(test)]
mod tests {
    use super::record;

    #[test]
    fn release_id_reaches_the_legacy_lifecycle_row() {
        // windows_fix_tests.ps1, case 8.
        assert_eq!(
            record("17763", "", "1809", "EnterpriseS", "Client"),
            "17763|1809|EnterpriseS|Client"
        );
    }

    #[test]
    fn display_version_wins() {
        assert_eq!(
            record("26100", "24H2", "2009", "Professional", "Client"),
            "26100|24H2|Professional|Client"
        );
        assert_eq!(record("", "", "", "", ""), "|||");
    }
}
