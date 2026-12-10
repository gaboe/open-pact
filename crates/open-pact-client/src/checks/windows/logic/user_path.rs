//! Rules about the text of a path of a user that need no file system, and the rule of
//! `native/user_file.rs` as a test. They compile on every platform, so `cargo test` checks them
//! on any machine.

/// Whether a part of `path` is spelled like an 8.3 short name: `~` and digits, then the end of the
/// part or a dot (`PROGRA~1`, `JOHNDO~1.TXT`). Windows answers for a short name only through a
/// lookup of names, and a SYSTEM run does no lookup of a name of a user after the open, so it cannot
/// tell whether a short spelling names the folder that the open handle reports. The caller refuses
/// such a path when the handle reports another path.
pub(crate) fn has_short_name(path: &str) -> bool {
    path.split(['\\', '/']).any(|part| {
        part.match_indices('~').any(|(at, _)| {
            let rest = &part[at + 1..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            digits > 0 && rest[digits..].chars().next().is_none_or(|next| next == '.')
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_with_tilde_and_digits_is_a_short_name() {
        for path in [
            r"C:\Users\JOHNDO~1\AppData",
            r"C:\PROGRA~1\x",
            "C:/Users/RUNNER~1/a",
            r"C:\a\FILE~12.TXT",
            r"D:\X~1",
        ] {
            assert!(has_short_name(path), "{path}");
        }
    }

    #[test]
    fn a_long_name_is_not_a_short_name() {
        for path in [
            r"C:\Users\fictional\AppData",
            r"C:\a\~backup",
            r"C:\a\x~y",
            r"C:\a\x~1y",
            r"C:\a\name~",
            "",
        ] {
            assert!(!has_short_name(path), "{path}");
        }
    }
}

/// The rule of `native/user_file.rs`: in a SYSTEM run, once `open` has returned a handle, no code
/// touches that path by name again. A race on a name (a junction or an object manager link that a
/// user swaps) can send a by-name call to a pipe that the user serves, and the server gets the
/// token of the caller. The scan reads the source because the native code calls Win32 directly, so
/// a counter or a mock has nothing to hook.
#[cfg(test)]
mod by_name_rule {
    use std::path::{Path, PathBuf};

    /// What reaches a file system object by its name. `open` in `user_file.rs` is the one place
    /// that may, and it does it through `OpenOptions`, which the next test counts.
    const BY_NAME: &[&str] = &[
        "std::fs::read",
        "std::fs::write",
        "fs::metadata",
        "fs::symlink_metadata",
        "fs::canonicalize",
        "File::open",
        "File::create",
        "read_dir",
        "canonicalize",
        "CreateFile",
        "GetFileAttributes",
        "FindFirstFile",
        "GetLongPathName",
        "GetShortPathName",
        "GetCompressedFileSize",
        "SetFileAttributes",
        "GetFileSecurity",
        "GetNamedSecurityInfo",
        ".exists()",
        ".is_dir()",
        ".is_file()",
        ".try_exists()",
    ];

    /// The functions of `user_file.rs` that run after `open`, so they take a handle.
    const AFTER_THE_OPEN: &[&str] = &[
        "check_plain",
        "file_information",
        "reparse_data",
        "final_path",
    ];

    /// The calls that start from a name, and so must not appear in a function that runs after
    /// `open`.
    const STARTS_FROM_A_NAME: &[&str] = &[
        "open(",
        "probe(",
        "is_file(",
        "directories(",
        "read_text(",
        "options(",
        "OpenOptions",
    ];

    fn native() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/checks/windows/native")
    }

    /// The source of a native file without its test module. Windows checkouts may hold CRLF line
    /// ends, so the text is read as LF before any cut or search.
    fn production(path: &Path) -> String {
        let text = std::fs::read_to_string(path).expect("a native source file");
        production_text(&text)
    }

    fn production_text(raw: &str) -> String {
        let text = raw.replace("\r\n", "\n");
        let end = text.find("#[cfg(test)]\nmod tests {").unwrap_or(text.len());
        text[..end].to_owned()
    }

    #[test]
    fn crlf_source_is_cut_and_scanned_the_same_as_lf() {
        let lf = "fn a() {\n    x();\n}\n\n#[cfg(test)]\nmod tests {\n    fn t() { std::fs::read(\"p\"); }\n}\n";
        let crlf = lf.replace('\n', "\r\n");
        assert_eq!(production_text(&crlf), production_text(lf));
        assert_eq!(production_text(lf), "fn a() {\n    x();\n}\n\n");
    }

    fn production_sources() -> Vec<(String, String)> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(native()).expect("the native folder") {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|extension| extension == "rs") {
                let name = path
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned();
                found.push((name, production(&path)));
            }
        }
        assert!(found.len() > 10, "the scan found the native sources");
        found
    }

    fn body<'a>(source: &'a str, name: &str) -> &'a str {
        let start = source
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("fn {name} is in user_file.rs"));
        let rest = &source[start..];
        &rest[..rest.find("\n}\n").expect("the end of the function")]
    }

    #[test]
    fn no_native_code_reaches_a_file_system_object_by_name_except_the_opener() {
        for (name, source) in production_sources() {
            for call in BY_NAME {
                assert!(!source.contains(call), "{name} calls {call}");
            }
        }
    }

    #[test]
    fn the_opener_is_the_one_place_that_opens_a_name() {
        for (name, source) in production_sources() {
            let opens = source.matches(".open(").count();
            let expected = usize::from(name == "user_file.rs");
            assert_eq!(opens, expected, "{name} has {opens} calls of .open(");
        }
        let user_file = production(&native().join("user_file.rs"));
        assert_eq!(user_file.matches("OpenOptions::new()").count(), 1);
        assert!(body(&user_file, "open").contains(".open(path)"));
    }

    #[test]
    fn what_runs_after_the_open_takes_the_handle_and_starts_from_no_name() {
        let user_file = production(&native().join("user_file.rs"));
        for function in AFTER_THE_OPEN {
            let text = body(&user_file, function);
            for call in STARTS_FROM_A_NAME {
                assert!(!text.contains(call), "{function} calls {call}");
            }
        }
    }
}
