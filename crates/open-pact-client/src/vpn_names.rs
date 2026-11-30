//! The names that the client writes for its VPN files, and the rules that tell them. The code
//! that writes the files and `uninstall` use these one set of rules: a name that the writer makes
//! is a name that uninstall knows, and a name that the owner makes (such as `notes.txt` or
//! `.current.notes.tmp`) is not.

/// The folder of the client home that holds the VPN generations.
pub(crate) const DIR: &str = "vpn";
/// The pointer to the selected generation: a link on Unix, a file on Windows.
pub(crate) const CURRENT: &str = "current";
pub(crate) const PREVIOUS: &str = "previous";
/// The lock that the writer holds while it changes the folder.
pub(crate) const WRITE_LOCK: &str = "write.lock";
/// Marks flat copies of the documented files that a Windows recovery must rewrite.
pub(crate) const FLAT_STALE: &str = "flat-copies-stale";
/// An empty file that the writer puts in every folder it makes (`vpn/` and each generation), so
/// that uninstall can tell a folder of the client from a folder of the owner with the same name.
pub(crate) const MARKER: &str = ".open-pact-vpn";
/// The two files of a generation. The client home holds a copy of each, or a link to it.
pub(crate) const FILES: [&str; 2] = ["ca.pem", "vpn-cert.pem"];
/// The names of the pointers in `vpn/`.
pub(crate) const POINTERS: [&str; 2] = [CURRENT, PREVIOUS];

/// The name of a generation: the time in nanoseconds, a dash and the process number.
pub(crate) fn generation(nanos: i64, process: u32) -> String {
    format!("{nanos}-{process}")
}

/// The name of the half-written file that replaces `base`: a dot, `base`, the id of the write
/// and `.tmp`.
pub(crate) fn temporary(base: &str, id: &str) -> String {
    format!(".{base}.{id}.tmp")
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// A generation folder: `<digits>-<digits>`.
pub(crate) fn is_generation(name: &str) -> bool {
    name.split_once('-')
        .is_some_and(|(left, right)| digits(left) && digits(right))
}

/// The id of a write of the VPN files: a process number (Unix), or a process number, a dash and
/// the time (Windows).
fn is_write_id(id: &str) -> bool {
    digits(id) || is_generation(id)
}

/// Splits `.<base>.<id>.tmp` into its base and id.
fn split_temporary(name: &str) -> Option<(&str, &str)> {
    name.strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')
}

/// A half-written file that the VPN writer makes for one of `bases`.
pub(crate) fn is_temporary_of(name: &str, bases: &[&str]) -> bool {
    split_temporary(name).is_some_and(|(base, id)| bases.contains(&base) && is_write_id(id))
}

/// A half-written pointer in `vpn/`.
pub(crate) fn is_pointer_temporary(name: &str) -> bool {
    is_temporary_of(name, &POINTERS)
}

/// A half-written copy of a documented file in the client home.
pub(crate) fn is_flat_temporary(name: &str) -> bool {
    is_temporary_of(name, &FILES)
}

/// A name in `vpn/` that the client writes: a pointer, the write lock, the stale marker, or a
/// half-written pointer.
pub(crate) fn is_folder_file(name: &str) -> bool {
    POINTERS.contains(&name)
        || name == MARKER
        || name == WRITE_LOCK
        || name == FLAT_STALE
        || is_pointer_temporary(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_the_writer_makes_is_a_name_the_rules_know() {
        let process = 4242;
        assert!(is_generation(&generation(
            1_700_000_000_123_456_789,
            process
        )));
        for pointer in POINTERS {
            // Unix writes the process number, Windows the process number and the time.
            assert!(is_pointer_temporary(&temporary(
                pointer,
                &process.to_string()
            )));
            assert!(is_pointer_temporary(&temporary(
                pointer,
                &format!("{process}-{}", 1_700_000_000_123_456_789_i64)
            )));
        }
        for file in FILES {
            assert!(is_flat_temporary(&temporary(file, &process.to_string())));
            assert!(is_flat_temporary(&temporary(
                file,
                "4242-1700000000123456789"
            )));
        }
        for name in [CURRENT, PREVIOUS, WRITE_LOCK, FLAT_STALE] {
            assert!(is_folder_file(name), "{name}");
        }
    }

    #[test]
    fn names_the_owner_makes_are_not_the_writers() {
        for name in [
            ".current.notes.tmp",
            ".previous.mine.tmp",
            ".current..tmp",
            ".current.12a.tmp",
            ".current.12-.tmp",
            "current.12.tmp",
            ".current.12",
            "notes.txt",
            ".other.12.tmp",
        ] {
            assert!(!is_pointer_temporary(name), "{name}");
            assert!(!is_folder_file(name) || name == "current", "{name}");
        }
        for name in [
            ".ca.pem.notes.tmp",
            ".vpn-cert.pem.12a.tmp",
            "ca.pem.12.tmp",
            ".ca.pem.tmp",
        ] {
            assert!(!is_flat_temporary(name), "{name}");
        }
        assert!(!is_generation("12-"));
        assert!(!is_generation("-12"));
        assert!(!is_generation("12-34-56"));
        assert!(!is_generation("notes"));
    }
}
