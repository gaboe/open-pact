//! Reading a file of a user. A user can plant a junction, a symbolic link or a hard link where
//! the job expects a file, so a SYSTEM run reads a file only when the open handle names the path
//! that it was given and the file has one link. A user run reads what the user can read.

use std::fs::File;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetFullPathNameW, GetLongPathNameW,
};

use super::super::logic::browsers::Failure;
use super::error::ReadError;
use crate::home_fs::{self, Kind, Opened};

/// The text of the file at `path`. `system` is a SYSTEM run, which checks the open file.
pub(super) fn read_text(path: &str, system: bool) -> Result<String, Failure> {
    let mut file = File::open(path).map_err(|_| Failure("Unreadable user file"))?;
    if system {
        check_plain(&file, path).map_err(|_| Failure("Linked user file"))?;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| Failure("Unreadable user file"))?;
    Ok(decode(&bytes))
}

/// What `StreamReader` makes of the bytes: a byte order mark picks UTF-16 or UTF-8, and a bad
/// byte becomes U+FFFD.
fn decode(bytes: &[u8]) -> String {
    let units = |data: &[u8], read: fn([u8; 2]) -> u16| -> String {
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| read(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => units(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => units(rest, u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Fails unless the open file is the file at `path`, with no other hard link.
fn check_plain(file: &File, path: &str) -> Result<(), ReadError> {
    let handle: HANDLE = file.as_raw_handle();
    let opened = final_path(handle)?;
    let expected = long_path(&full_path(&path.replace('/', "\\"))?)?;
    if !home_fs::same_path(&opened, &expected) {
        return Err(ReadError::Invalid("file path: a link leads elsewhere"));
    }
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value for the call to fill.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle belongs to the open file, and `info` outlives the call.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(ReadError::last_os("GetFileInformationByHandle"));
    }
    home_fs::check(
        Opened {
            link: false,
            directory: false,
            links: info.nNumberOfLinks,
        },
        Kind::File,
    )
    .map_err(|_| ReadError::Invalid("file: another hard link"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Calls a Win32 function that fills a buffer and returns its length: a length above the buffer
/// is the size that it needs, and 0 is a failure.
fn into_text(
    call: &'static str,
    mut fill: impl FnMut(*mut u16, u32) -> u32,
) -> Result<String, ReadError> {
    let mut size = 1024u32;
    for _ in 0..3 {
        let capacity = usize::try_from(size).map_err(|_| ReadError::Invalid("path length"))?;
        let mut buffer = vec![0u16; capacity];
        let written = fill(buffer.as_mut_ptr(), size);
        if written == 0 {
            return Err(ReadError::last_os(call));
        }
        if written < size {
            let length = usize::try_from(written).map_err(|_| ReadError::Invalid("path length"))?;
            return Ok(String::from_utf16_lossy(&buffer[..length]));
        }
        size = written.saturating_add(1);
    }
    Err(ReadError::Invalid("path length"))
}

/// `GetFinalPathNameByHandle`: the path that Windows reports for an open file.
fn final_path(handle: HANDLE) -> Result<String, ReadError> {
    into_text("GetFinalPathNameByHandleW", |buffer, size| {
        // SAFETY: `buffer` holds `size` UTF-16 units, and the handle is open.
        unsafe { GetFinalPathNameByHandleW(handle, buffer, size, 0) }
    })
}

/// `GetFullPathName`, without a final separator.
fn full_path(path: &str) -> Result<String, ReadError> {
    let path = wide(path);
    let full = into_text("GetFullPathNameW", |buffer, size| {
        // SAFETY: `path` is NUL-terminated, and `buffer` holds `size` UTF-16 units.
        unsafe { GetFullPathNameW(path.as_ptr(), size, buffer, ptr::null_mut()) }
    })?;
    Ok(full.trim_end_matches('\\').to_owned())
}

/// `GetLongPathName`: the path with every short 8.3 name written in full.
fn long_path(path: &str) -> Result<String, ReadError> {
    let path = wide(path);
    into_text("GetLongPathNameW", |buffer, size| {
        // SAFETY: `path` is NUL-terminated, and `buffer` holds `size` UTF-16 units.
        unsafe { GetLongPathNameW(path.as_ptr(), buffer, size) }
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    /// A folder tree for the cases. The final path Windows reports is used, so a short 8.3 name in
    /// TEMP does not count as a link.
    fn tree() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = std::fs::canonicalize(dir.path()).expect("canonical path");
        let root = PathBuf::from(root.to_str().expect("text").trim_start_matches(r"\\?\"));
        (dir, root)
    }

    fn write_file(path: &Path, text: &str) -> String {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folders");
        std::fs::write(path, text).expect("file");
        path.to_str().expect("text").to_owned()
    }

    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("cmd");
        assert!(status.success(), "mklink /J failed");
    }

    const PREFERENCES: &str = r#"{"safebrowsing":{"enabled":false}}"#;

    #[test]
    fn a_plain_file_is_read_by_a_system_run() {
        let (_dir, root) = tree();
        let path = write_file(
            &root.join(r"system-plain\AppData\Local\Preferences"),
            PREFERENCES,
        );
        assert_eq!(read_text(&path, true).as_deref(), Ok(PREFERENCES));
        assert_eq!(
            read_text(&path.replace('\\', "/"), true).as_deref(),
            Ok(PREFERENCES)
        );
    }

    #[test]
    fn a_short_8_3_name_names_the_same_file() {
        let (_dir, root) = tree();
        let path = write_file(
            &root.join("a-long-folder-name-for-the-case\\Preferences"),
            PREFERENCES,
        );
        let long = Path::new(&path).parent().expect("parent").to_path_buf();
        let Some(short) = crate::home_fs::short_spelling(&long) else {
            eprintln!("skipped: no 8.3 names on this volume");
            return;
        };
        let through_short = short.join("Preferences");
        assert_eq!(
            read_text(through_short.to_str().expect("text"), true).as_deref(),
            Ok(PREFERENCES)
        );
    }

    #[test]
    fn a_system_run_refuses_a_junction_at_any_level_and_a_user_run_reads_through_it() {
        let (_dir, root) = tree();
        let outside = root.join("outside-appdata");
        write_file(
            &outside.join(r"Local\Google\Chrome\User Data\Default\Preferences"),
            PREFERENCES,
        );
        let home = root.join("system-junction");
        std::fs::create_dir_all(&home).expect("home");
        junction(&home.join("AppData"), &outside);
        let through = home.join(r"AppData\Local\Google\Chrome\User Data\Default\Preferences");
        let through = through.to_str().expect("text");
        assert_eq!(read_text(through, true), Err(Failure("Linked user file")));
        assert_eq!(read_text(through, false).as_deref(), Ok(PREFERENCES));
        // A junction at the vendor folder.
        let vendor_home = root.join("system-vendor");
        std::fs::create_dir_all(vendor_home.join(r"AppData\Local")).expect("folders");
        let outside_google = root.join("outside-google");
        write_file(
            &outside_google.join(r"Chrome\User Data\Default\Preferences"),
            PREFERENCES,
        );
        junction(&vendor_home.join(r"AppData\Local\Google"), &outside_google);
        let vendor = vendor_home.join(r"AppData\Local\Google\Chrome\User Data\Default\Preferences");
        assert_eq!(
            read_text(vendor.to_str().expect("text"), true),
            Err(Failure("Linked user file"))
        );
        // A junction at the profile folder of Firefox.
        let target = root.join("outside-user-js");
        write_file(
            &target.join("user.js"),
            "user_pref(\"browser.safebrowsing.phishing.enabled\", false);",
        );
        let profile = root.join(r"system-userjs\Profiles\fictional.default");
        std::fs::create_dir_all(profile.parent().expect("parent")).expect("folders");
        junction(&profile, &target);
        let user_js = profile.join("user.js");
        assert_eq!(
            read_text(user_js.to_str().expect("text"), true),
            Err(Failure("Linked user file"))
        );
    }

    #[test]
    fn a_system_run_refuses_a_symbolic_link_and_a_hard_link() {
        let (_dir, root) = tree();
        let target = write_file(&root.join("symlink-target.json"), PREFERENCES);
        let link = root.join(r"system-symlink\Preferences");
        std::fs::create_dir_all(link.parent().expect("parent")).expect("folders");
        match std::os::windows::fs::symlink_file(&target, &link) {
            Ok(()) => assert_eq!(
                read_text(link.to_str().expect("text"), true),
                Err(Failure("Linked user file"))
            ),
            Err(error) => eprintln!("skipped the symbolic link: {error}"),
        }
        let outside = write_file(&root.join("outside-profiles.ini"), "[Profile0]");
        let hard = root.join(r"system-hardlink\profiles.ini");
        std::fs::create_dir_all(hard.parent().expect("parent")).expect("folders");
        std::fs::hard_link(&outside, &hard).expect("hard link");
        assert_eq!(
            read_text(hard.to_str().expect("text"), true),
            Err(Failure("Linked user file"))
        );
        assert_eq!(
            read_text(hard.to_str().expect("text"), false).as_deref(),
            Ok("[Profile0]")
        );
    }

    #[test]
    fn text_is_decoded_as_a_stream_reader_does() {
        assert_eq!(decode(b"abc"), "abc");
        assert_eq!(decode(&[0xEF, 0xBB, 0xBF, b'a']), "a");
        assert_eq!(decode(&[0xFF, 0xFE, b'a', 0]), "a");
        assert_eq!(decode(&[0xFE, 0xFF, 0, b'a']), "a");
        assert_eq!(decode(&[b'a', 0xFF]), "a\u{FFFD}");
    }
}
