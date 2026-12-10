//! Who the reads are about: the users whose registry hives to read, and the token groups of the
//! work account.

/// The user whose registry hive a read looks at.
#[derive(Debug, PartialEq)]
pub(crate) enum UserHive {
    /// `HKCU`: the account that runs the check.
    Current,
    /// `HKEY_USERS\<SID>`: an interactive user, read by SYSTEM.
    Sid(String),
}

/// `ScreenUserRoots` of windows.ps1. A user's own run reads its `HKCU`. SYSTEM has no desktop of
/// its own, so it reads the hive of every interactive user: the logon sessions of type 2
/// (interactive), 10 (remote interactive) and 11 (cached interactive) whose SID is a local or
/// Microsoft account. Without such a user the read is an error. The SIDs are sorted and unique.
pub(crate) fn user_hives(
    system: bool,
    sessions: impl IntoIterator<Item = (u32, String)>,
) -> Result<Vec<UserHive>, &'static str> {
    if !system {
        return Ok(vec![UserHive::Current]);
    }
    let mut sids: Vec<String> = sessions
        .into_iter()
        .filter(|(kind, sid)| is_user_session(*kind) && is_user_sid(sid))
        .map(|(_, sid)| sid)
        .collect();
    sids.sort_unstable();
    sids.dedup();
    if sids.is_empty() {
        return Err("no interactive user");
    }
    Ok(sids.into_iter().map(UserHive::Sid).collect())
}

/// Whether a logon session of this type belongs to an interactive user: 2 (interactive), 10 (remote
/// interactive) or 11 (cached interactive).
pub(crate) fn is_user_session(kind: u32) -> bool {
    matches!(kind, 2 | 10 | 11)
}

/// `^S-1-(5-21|12-1)-`: the SID of a local, domain or Microsoft account.
fn is_user_sid(sid: &str) -> bool {
    let lower = sid.to_ascii_lowercase();
    lower.starts_with("s-1-5-21-") || lower.starts_with("s-1-12-1-")
}

/// One group of an access token.
pub(crate) struct Group {
    pub(crate) sid: String,
    pub(crate) attributes: u32,
}

const GROUP_ENABLED: u32 = 0x4;
const GROUP_LOGON_ID: u32 = 0xC000_0000;
const BUILTIN_ADMINISTRATORS: &str = "S-1-5-32-544";

/// `work_account`: `admin` when the groups that .NET lists for the token (`WindowsIdentity.Groups`:
/// enabled ones, without the logon ID) hold BUILTIN\Administrators. The filtered token of an
/// administrator has it as deny-only, so that account is `standard`.
pub(crate) fn work_account(groups: &[Group]) -> &'static str {
    let listed =
        |group: &&Group| group.attributes & (GROUP_ENABLED | GROUP_LOGON_ID) == GROUP_ENABLED;
    if groups
        .iter()
        .filter(listed)
        .any(|group| group.sid == BUILTIN_ADMINISTRATORS)
    {
        "admin"
    } else {
        "standard"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sessions(list: &[(u32, &str)]) -> Vec<(u32, String)> {
        list.iter()
            .map(|(kind, sid)| (*kind, (*sid).to_owned()))
            .collect()
    }

    #[test]
    fn a_user_run_reads_its_own_hive() {
        assert_eq!(
            user_hives(false, sessions(&[])),
            Ok(vec![UserHive::Current])
        );
        assert_eq!(
            user_hives(false, sessions(&[(2, "S-1-5-21-1-2-3-1001")])),
            Ok(vec![UserHive::Current])
        );
    }

    #[test]
    fn system_resolves_all_interactive_users_and_no_system_hive() {
        // windows_fix_tests.ps1, cases 11.
        let found = user_hives(
            true,
            sessions(&[
                (2, "S-1-5-21-111-222-333-2"),
                (10, "S-1-5-21-111-222-333-10"),
                (2, "S-1-5-21-111-222-333-2"),
                (2, "S-1-5-18"),
                (0, "S-1-5-21-111-222-333-9"),
                (3, "S-1-5-21-111-222-333-8"),
                (11, "S-1-12-1-5-6-7-8"),
            ]),
        );
        assert_eq!(
            found,
            Ok(vec![
                UserHive::Sid("S-1-12-1-5-6-7-8".into()),
                UserHive::Sid("S-1-5-21-111-222-333-10".into()),
                UserHive::Sid("S-1-5-21-111-222-333-2".into()),
            ])
        );
    }

    #[test]
    fn system_without_an_interactive_user_is_an_error() {
        assert!(
            user_hives(
                true,
                sessions(&[(5, "S-1-5-21-1-2-3-4"), (2, "S-1-5-90-0-1")])
            )
            .is_err()
        );
        assert!(user_hives(true, sessions(&[])).is_err());
    }

    fn group(sid: &str, attributes: u32) -> Group {
        Group {
            sid: sid.to_owned(),
            attributes,
        }
    }

    #[test]
    fn an_enabled_administrators_group_makes_an_admin() {
        // SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED | SE_GROUP_OWNER.
        let groups = [group("S-1-1-0", 0x7), group("S-1-5-32-544", 0xF)];
        assert_eq!(work_account(&groups), "admin");
    }

    #[test]
    fn deny_only_and_logon_id_groups_are_not_listed() {
        // The filtered token: Administrators is SE_GROUP_USE_FOR_DENY_ONLY.
        assert_eq!(work_account(&[group("S-1-5-32-544", 0x10)]), "standard");
        assert_eq!(
            work_account(&[group("S-1-5-32-544", 0xC000_0007)]),
            "standard"
        );
        assert_eq!(work_account(&[group("S-1-5-32-545", 0x7)]), "standard");
        assert_eq!(work_account(&[]), "standard");
    }
}
