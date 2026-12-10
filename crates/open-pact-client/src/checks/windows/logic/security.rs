//! The text of the firewall, Security Center and BitLocker preboot reads.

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

#[cfg(test)]
mod tests {
    use super::*;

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
