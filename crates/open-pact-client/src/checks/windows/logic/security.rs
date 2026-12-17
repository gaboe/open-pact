//! The text of the firewall, Security Center and BitLocker preboot reads, and what the policy of the
//! startup authentication means for a drive that the TPM chip alone unlocks.

use super::super::super::cause::StartupPin;

/// `firewall`: `True` or `False` for the Domain, Private and Public profile, joined by a space.
pub(crate) fn firewall(profiles: [bool; 3]) -> String {
    let word = |enabled: bool| if enabled { "True" } else { "False" };
    profiles.map(word).join(" ")
}

/// `antimalware`: the `productState` of every Security Center product, joined by a space. `None` when
/// it names no product.
pub(crate) fn antimalware_products(states: &[u32]) -> Option<String> {
    if states.is_empty() {
        return None;
    }
    Some(
        states
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// `preboot` for a volume with protection: `1|` and the types of its key protectors, joined by a comma.
pub(crate) fn preboot_protected(types: &[u32]) -> String {
    let types: Vec<String> = types.iter().map(u32::to_string).collect();
    format!("1|{}", types.join(","))
}

/// The type of a numerical recovery password protector in the `preboot` read.
const RECOVERY_PASSWORD: &str = "3";

/// Whether the owner can set a startup PIN in Windows. `home` is the edition of the `os` read,
/// `preboot` the text `1|<types>`, and `policy` the `fve_startup` read: `UseAdvancedStartup`,
/// `UseTPM`, `UseTPMPIN`, `UseTPMKey` and `UseTPMKeyPIN` joined by `|`, each empty for a value that is
/// missing and `!` for one that cannot be read. The first rule that fits decides.
pub(crate) fn startup_pin(home: bool, preboot: &str, policy: Option<&str>) -> StartupPin {
    if home {
        return StartupPin::Home;
    }
    let has_recovery_password = preboot
        .split_once('|')
        .is_some_and(|(_, types)| types.split(',').any(|kind| kind == RECOVERY_PASSWORD));
    if !has_recovery_password {
        return StartupPin::NoRecoveryKey;
    }
    let Some([advanced, tpm, pin, key, key_pin]) = policy
        .map(|text| text.split('|').collect::<Vec<_>>())
        .and_then(|fields| <[&str; 5]>::try_from(fields).ok())
        .filter(|fields| !fields.contains(&"!"))
    else {
        return StartupPin::Unknown;
    };
    if advanced.is_empty() {
        return StartupPin::NotSet;
    }
    let required = |field: &str| field == "1";
    if advanced == "1" && matches!(pin, "1" | "2") && ![tpm, key, key_pin].into_iter().any(required)
    {
        StartupPin::Allowed
    } else {
        StartupPin::Blocked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_startup_pin_follows_the_first_rule_that_fits() {
        let pin = |home, preboot, policy| startup_pin(home, preboot, Some(policy));
        // Nobody set the policy.
        assert_eq!(pin(false, "1|1,3", "||||"), StartupPin::NotSet);
        // The six values that the button writes.
        assert_eq!(pin(false, "1|1,3", "1|2|2|0|0"), StartupPin::Allowed);
        assert_eq!(pin(false, "1|1,3", "1|2|1|0|0"), StartupPin::Allowed);
        // Somebody set a policy that does not allow a PIN.
        assert_eq!(pin(false, "1|1,3", "0||||"), StartupPin::Blocked);
        assert_eq!(pin(false, "1|1,3", "1|1|2|0|0"), StartupPin::Blocked);
        assert_eq!(pin(false, "1|1,3", "1|2|2|1|0"), StartupPin::Blocked);
        assert_eq!(pin(false, "1|1,3", "1|2|2|0|1"), StartupPin::Blocked);
        assert_eq!(pin(false, "1|1,3", "1|2|0|0|0"), StartupPin::Blocked);
        assert_eq!(pin(false, "1|1,3", "1||||"), StartupPin::Blocked);
        // Windows Home wins over a policy, and no recovery password wins over an unset policy.
        assert_eq!(pin(true, "1|1,3", "1|2|2|0|0"), StartupPin::Home);
        assert_eq!(pin(false, "1|1", "||||"), StartupPin::NoRecoveryKey);
        assert_eq!(pin(true, "1|1", "||||"), StartupPin::Home);
    }

    #[test]
    fn a_policy_that_cannot_be_read_gives_an_unknown_startup_pin() {
        assert_eq!(startup_pin(false, "1|1,3", None), StartupPin::Unknown);
        for text in ["", "||||!", "!||||", "1|2|2|0", "1|2|2|0|0|0", "unknown"] {
            assert_eq!(
                startup_pin(false, "1|1,3", Some(text)),
                StartupPin::Unknown,
                "{text}"
            );
        }
    }

    #[test]
    fn firewall_profiles_are_written_as_powershell_wrote_them() {
        assert_eq!(firewall([true, true, true]), "True True True");
        assert_eq!(firewall([true, false, true]), "True False True");
    }

    #[test]
    fn security_center_states_are_joined() {
        assert_eq!(antimalware_products(&[]), None);
        assert_eq!(antimalware_products(&[397_568]).as_deref(), Some("397568"));
        assert_eq!(
            antimalware_products(&[397_568, 266_240]).as_deref(),
            Some("397568 266240")
        );
    }

    #[test]
    fn preboot_lists_the_protector_types() {
        assert_eq!(preboot_protected(&[]), "1|");
        assert_eq!(preboot_protected(&[4]), "1|4");
        assert_eq!(preboot_protected(&[4, 3, 8]), "1|4,3,8");
    }
}
