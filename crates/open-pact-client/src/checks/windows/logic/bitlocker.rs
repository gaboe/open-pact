/// The code of `BitLockerCode` in windows.ps1: it maps the answer of the volume's WMI methods to the
/// value that the Shell property `System.Volume.BitLockerProtection` gives, so `parse_bitlocker`
/// stays the same. `""` is no code.
pub(crate) fn code(conversion: u32, protection: u32) -> &'static str {
    match conversion {
        0 => "2",
        1 => match protection {
            1 => "1",
            0 => "5",
            _ => "",
        },
        2 | 4 => "3",
        3 | 5 => "4",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::code;

    #[test]
    fn wmi_status_maps_to_the_shell_codes() {
        // The cases of windows_fix_tests.ps1, case 12.
        for (conversion, protection, expected) in [
            (1, 1, "1"),
            (1, 0, "5"),
            (0, 0, "2"),
            (2, 1, "3"),
            (3, 1, "4"),
        ] {
            assert_eq!(
                code(conversion, protection),
                expected,
                "{conversion} {protection}"
            );
        }
    }

    #[test]
    fn the_rest_of_the_table_follows_the_script() {
        assert_eq!(code(0, 1), "2");
        assert_eq!(code(4, 0), "3");
        assert_eq!(code(5, 0), "4");
        assert_eq!(code(1, 2), "");
        assert_eq!(code(6, 1), "");
        assert_eq!(code(u32::MAX, 1), "");
    }
}
