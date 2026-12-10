//! The text that PowerShell makes of a registry value: `[string]$item.$name` after
//! `Get-ItemProperty`.

/// A registry value, read as .NET reads it: `REG_EXPAND_SZ` is already expanded.
pub(crate) enum RegData {
    /// `REG_DWORD`. PowerShell shows it as a signed 32-bit number.
    Dword(u32),
    /// `REG_QWORD`. PowerShell shows it as a signed 64-bit number.
    Qword(u64),
    /// `REG_SZ` and the expanded `REG_EXPAND_SZ`.
    Text(String),
    /// `REG_MULTI_SZ`. A string array: PowerShell joins it with a space.
    TextList(Vec<String>),
    /// `REG_BINARY` and every other type: a byte array, shown as decimal numbers joined by a space.
    Bytes(Vec<u8>),
}

/// `[string]` of the value.
pub(crate) fn text(data: &RegData) -> String {
    match data {
        RegData::Dword(value) => i32::from_ne_bytes(value.to_ne_bytes()).to_string(),
        RegData::Qword(value) => i64::from_ne_bytes(value.to_ne_bytes()).to_string(),
        RegData::Text(value) => value.clone(),
        RegData::TextList(values) => values.join(" "),
        RegData::Bytes(bytes) => bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// `$raw -join "`n"`: the value as the text that PowerShell makes when it joins the lines of an array;
/// a text and a number stay as they are.
pub(crate) fn joined_lines(data: &RegData) -> String {
    match data {
        RegData::TextList(values) => values.join("\n"),
        RegData::Bytes(bytes) => bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
        other => text(other),
    }
}

/// The string in UTF-16 code units, up to the first NUL.
pub(crate) fn text_from_utf16(units: &[u16]) -> String {
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// The strings of a `REG_MULTI_SZ` buffer: NUL-separated, ended by an empty string.
pub(crate) fn multi_text_from_utf16(units: &[u16]) -> Vec<String> {
    let mut strings: Vec<String> = units
        .split(|unit| *unit == 0)
        .map(String::from_utf16_lossy)
        .collect();
    while strings.last().is_some_and(String::is_empty) {
        strings.pop();
    }
    strings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_signed_decimals() {
        assert_eq!(text(&RegData::Dword(1)), "1");
        assert_eq!(text(&RegData::Dword(u32::MAX)), "-1");
        assert_eq!(
            text(&RegData::Qword(133_000_000_000_000_000)),
            "133000000000000000"
        );
        assert_eq!(text(&RegData::Qword(u64::MAX)), "-1");
    }

    #[test]
    fn arrays_are_joined_by_a_space() {
        assert_eq!(
            text(&RegData::TextList(vec!["a".into(), "b".into()])),
            "a b"
        );
        assert_eq!(text(&RegData::TextList(Vec::new())), "");
        assert_eq!(text(&RegData::Bytes(vec![1, 2, 255])), "1 2 255");
        assert_eq!(text(&RegData::Bytes(Vec::new())), "");
        assert_eq!(text(&RegData::Text("C:\\Windows".into())), "C:\\Windows");
    }

    #[test]
    fn lines_are_joined_by_a_line_feed() {
        assert_eq!(
            joined_lines(&RegData::TextList(vec!["a".into(), "b".into()])),
            "a\nb"
        );
        assert_eq!(joined_lines(&RegData::Bytes(vec![1, 2])), "1\n2");
        assert_eq!(joined_lines(&RegData::Text("x y".into())), "x y");
        assert_eq!(joined_lines(&RegData::Dword(7)), "7");
    }

    #[test]
    fn utf16_stops_at_the_first_nul() {
        let units: Vec<u16> = "ab\0cd".encode_utf16().collect();
        assert_eq!(text_from_utf16(&units), "ab");
        let units: Vec<u16> = "ab".encode_utf16().collect();
        assert_eq!(text_from_utf16(&units), "ab");
        assert_eq!(text_from_utf16(&[]), "");
    }

    #[test]
    fn a_multi_string_ends_at_its_empty_string() {
        let units: Vec<u16> = "one\0two\0\0".encode_utf16().collect();
        assert_eq!(multi_text_from_utf16(&units), ["one", "two"]);
        assert!(multi_text_from_utf16(&[0, 0]).is_empty());
    }
}
