//! Machine policy reads that need only a number or two to map.

/// `password_min_length`: the minimum password length that `NetUserModalsGet` reports. The
/// script read it as a signed 32-bit number and refused a negative one.
pub(crate) fn min_password_length(raw: u32) -> Option<String> {
    i32::try_from(raw).ok().map(|length| length.to_string())
}

#[cfg(test)]
mod tests {
    use super::min_password_length;

    #[test]
    fn the_length_is_a_decimal_number() {
        assert_eq!(min_password_length(0).as_deref(), Some("0"));
        assert_eq!(min_password_length(14).as_deref(), Some("14"));
    }

    #[test]
    fn a_length_that_reads_negative_is_refused() {
        assert_eq!(min_password_length(u32::MAX), None);
    }
}
