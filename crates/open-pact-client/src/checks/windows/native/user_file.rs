//! Reading what a user owns. A user can plant a junction, a symbolic link, a hard link, or a
//! named pipe where the job expects a file, and the job reads it with more rights than the user
//! has. So every open of a path of a user, in a SYSTEM run or not, goes through `open`:
//!
//! - the open carries `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`, so a pipe server that the user
//!   runs gets an anonymous token and cannot impersonate the caller (the .NET `FileStream` that
//!   windows.ps1 used did the same, and `std::fs` does not);
//! - the open handle must be a file on a disk (`GetFileType`), not a pipe, a device or a console;
//! - a SYSTEM run refuses a path that starts with two separators (a share, `\\.\pipe\x`,
//!   `\\?\`) or with `\??\`, and does not follow a link at the last name.
//!
//! A SYSTEM run then reads a file only when the open handle names the path that it was given, and
//! the file has one link. A user run reads what the user can read.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_READ_ATTRIBUTES, FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType,
    GetFinalPathNameByHandleW, GetFullPathNameW, GetLongPathNameW, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT,
};

use super::super::logic::browsers::Failure;
use super::error::ReadError;
use super::wide;
use crate::home_fs::{self, Kind, Opened};

/// The most bytes of a file of a user that a run reads. Chrome's `Preferences` and Firefox's
/// `prefs.js` hold some hundred KiB. A file above the limit counts as unreadable, so a user cannot
/// make the run allocate without bound.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// What a path of a user is.
pub(super) struct Info {
    pub(super) directory: bool,
    pub(super) reparse_point: bool,
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

/// A path that starts with two separators names a share or a device (`\\server\share`,
/// `\\.\pipe\x`, `\\?\C:\`), and `\??\` is the object manager spelling of one.
fn names_a_share_or_device(path: &str) -> bool {
    let separator = |byte: u8| matches!(byte, b'\\' | b'/');
    let bytes = path.as_bytes();
    let two_separators = bytes.len() >= 2 && separator(bytes[0]) && separator(bytes[1]);
    let object_manager = path
        .get(..4)
        .is_some_and(|head| head.replace('/', "\\") == r"\??\");
    two_separators || object_manager
}

/// The options of every open of a path of a user. `follow` is whether a link at the last name is
/// followed.
fn options(access: u32, follow: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .access_mode(access)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS
                | if follow {
                    0
                } else {
                    FILE_FLAG_OPEN_REPARSE_POINT
                },
        );
    options
}

/// Opens a path of a user. Fails for a path that a SYSTEM run must not touch, and for a handle
/// that is not a file on a disk.
fn open(path: &str, system: bool, access: u32, follow: bool) -> io::Result<File> {
    if system && names_a_share_or_device(path) {
        return Err(refused("a path that names a share or a device"));
    }
    let file = options(access, follow).open(path)?;
    // SAFETY: the handle belongs to the open file.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(refused("not a file on a disk"));
    }
    Ok(file)
}

fn file_information(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION, ReadError> {
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value for the call to fill.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle belongs to the open file, and `info` outlives the call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(ReadError::last_os("GetFileInformationByHandle"));
    }
    Ok(info)
}

/// What the name at `path` is, without following a link at the last name. It reads the attributes
/// only, so a file that the user cannot read still answers.
pub(super) fn probe(path: &str, system: bool) -> Result<Info, ReadError> {
    let file = open(path, system, FILE_READ_ATTRIBUTES, false)
        .map_err(|_| ReadError::Missing("user path"))?;
    let attributes = file_information(&file)?.dwFileAttributes;
    Ok(Info {
        directory: attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        reparse_point: attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
    })
}

/// The text of the file at `path`. `system` is a SYSTEM run, which checks the open file.
pub(super) fn read_text(path: &str, system: bool) -> Result<String, Failure> {
    read_text_limited(path, system, MAX_FILE_BYTES)
}

fn read_text_limited(path: &str, system: bool, limit: u64) -> Result<String, Failure> {
    let unreadable = || Failure("Unreadable user file");
    let mut file = open(path, system, FILE_GENERIC_READ, !system).map_err(|_| unreadable())?;
    if system {
        check_plain(&file, path).map_err(|_| Failure("Linked user file"))?;
    }
    let mut bytes = Vec::new();
    // One byte more than the limit tells a file that is too big from one that fits.
    (&mut file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if !u64::try_from(bytes.len()).is_ok_and(|length| length <= limit) {
        return Err(unreadable());
    }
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
    let info = file_information(file)?;
    // The file was opened without following a link at the last name, so a link is the handle.
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(ReadError::Invalid("file: a link"));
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

    /// A named pipe that a test serves, as a user could.
    struct Pipe {
        handle: HANDLE,
        name: String,
    }

    impl Pipe {
        fn serve(tag: &str) -> Self {
            use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
            use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
            use windows_sys::Win32::System::Pipes::{
                CreateNamedPipeW, PIPE_NOWAIT, PIPE_TYPE_BYTE,
            };
            let name = format!(r"\\.\pipe\open-pact-test-{tag}-{}", std::process::id());
            let wide_name = wide(&name);
            // SAFETY: the name is NUL-terminated and lives through the call; the attributes are null.
            let handle = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_NOWAIT,
                    1,
                    512,
                    512,
                    0,
                    ptr::null(),
                )
            };
            assert_ne!(
                handle,
                INVALID_HANDLE_VALUE,
                "the test pipe: {}",
                io::Error::last_os_error()
            );
            Self { handle, name }
        }

        /// Whether a client has opened the pipe (the pipe does not wait).
        fn has_client(&self) -> bool {
            use windows_sys::Win32::Foundation::{
                ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError,
            };
            use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
            // SAFETY: the handle is the open server end of this pipe; no overlapped structure.
            let connected = unsafe { ConnectNamedPipe(self.handle, ptr::null_mut()) };
            // SAFETY: reads the error code of the call above.
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => true,
                ERROR_PIPE_LISTENING => false,
                code => panic!("ConnectNamedPipe gave {connected} and error {code}"),
            }
        }

        /// What the server end can make of the client that is connected and has written one byte:
        /// the impersonation level of the token it gets, or `None` when it gets no token.
        fn impersonation_level(&self) -> Option<u32> {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::Security::{
                GetTokenInformation, RevertToSelf, TOKEN_QUERY, TokenImpersonationLevel,
            };
            use windows_sys::Win32::Storage::FileSystem::ReadFile;
            use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
            use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
            let mut byte = 0u8;
            let mut read = 0u32;
            // SAFETY: `byte` and `read` are valid outputs for a one-byte read of the open pipe.
            let read_ok =
                unsafe { ReadFile(self.handle, &mut byte, 1, &mut read, ptr::null_mut()) };
            assert!(read_ok != 0 && read == 1, "the client wrote one byte first");
            // SAFETY: the handle is the open server end, and the server has read from it.
            if unsafe { ImpersonateNamedPipeClient(self.handle) } == 0 {
                eprintln!("no impersonation: {}", io::Error::last_os_error());
                return None;
            }
            let mut token: HANDLE = ptr::null_mut();
            // SAFETY: `token` is a valid output; the thread has an impersonation token now.
            let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
            let level = if opened == 0 {
                // An anonymous token cannot be opened at all.
                eprintln!("no thread token: {}", io::Error::last_os_error());
                None
            } else {
                let mut level = 0u32;
                let mut size = 0u32;
                // SAFETY: `level` holds the u32 that this class returns.
                let got = unsafe {
                    GetTokenInformation(
                        token,
                        TokenImpersonationLevel,
                        ptr::from_mut(&mut level).cast(),
                        4,
                        &mut size,
                    )
                };
                // SAFETY: the token handle was opened above and is closed once.
                unsafe { CloseHandle(token) };
                assert_ne!(
                    got,
                    0,
                    "GetTokenInformation: {}",
                    io::Error::last_os_error()
                );
                Some(level)
            };
            // SAFETY: ends the impersonation of this thread.
            unsafe { RevertToSelf() };
            level
        }
    }

    impl Drop for Pipe {
        fn drop(&mut self) {
            // SAFETY: the handle is the open server end and is closed once.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.handle) };
        }
    }

    #[test]
    fn a_system_run_never_connects_to_a_pipe_or_a_device_path() {
        let pipe = Pipe::serve("system");
        assert!(probe(&pipe.name, true).is_err());
        assert_eq!(
            read_text(&pipe.name, true),
            Err(Failure("Unreadable user file"))
        );
        let object_manager = pipe.name.replace(r"\\.\", r"\??\");
        assert!(probe(&object_manager, true).is_err());
        assert!(!pipe.has_client(), "the server was never reached");
    }

    #[test]
    fn a_user_run_that_reaches_a_pipe_refuses_it_after_the_open() {
        let pipe = Pipe::serve("user-run");
        // A user run may name a path that starts with two separators (a redirected profile can be a
        // share), so the type check after the open is what refuses a pipe here.
        assert!(probe(&pipe.name, false).is_err());
        assert_eq!(
            read_text(&pipe.name, false),
            Err(Failure("Unreadable user file"))
        );
    }

    #[test]
    fn a_pipe_server_gets_no_more_than_an_anonymous_token_from_the_opener_options() {
        use std::io::Write;
        use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
        let pipe = Pipe::serve("anonymous");
        // The options of every open of a user path, with write access to send one byte.
        let mut client = options(FILE_GENERIC_READ | FILE_GENERIC_WRITE, false)
            .open(&pipe.name)
            .expect("the pipe opens");
        client.write_all(b"x").expect("one byte");
        let level = pipe.impersonation_level();
        assert!(
            level.is_none_or(|level| level == 0),
            "the server got impersonation level {level:?}, and only SecurityAnonymous (0) is allowed"
        );
    }

    #[test]
    fn a_file_over_the_limit_is_unreadable_and_one_at_the_limit_is_read() {
        let (_dir, root) = tree();
        let path = write_file(&root.join("limit\\prefs.js"), "12345");
        assert_eq!(read_text_limited(&path, true, 5).as_deref(), Ok("12345"));
        assert_eq!(
            read_text_limited(&path, true, 4),
            Err(Failure("Unreadable user file"))
        );
        assert_eq!(
            read_text_limited(&path, false, 4),
            Err(Failure("Unreadable user file"))
        );
    }

    #[test]
    fn the_paths_that_name_a_share_or_a_device_are_found_in_every_spelling() {
        for path in [
            r"\\server\share\a",
            r"\\.\pipe\x",
            r"\\?\C:\a",
            "//server/share/a",
            r"/\server",
            r"\??\pipe\x",
            "/??/pipe/x",
        ] {
            assert!(names_a_share_or_device(path), "{path}");
        }
        for path in [r"C:\a\b", "C:/a/b", r"\Windows\a.scr", "", "é", "ééé"] {
            assert!(!names_a_share_or_device(path), "{path}");
        }
    }

    #[test]
    fn a_probe_reports_a_folder_and_a_link_without_following_it() {
        let (_dir, root) = tree();
        let target = root.join("probe-target");
        std::fs::create_dir_all(&target).expect("target");
        let link = root.join("probe-junction");
        junction(&link, &target);
        let info = probe(link.to_str().expect("text"), true).expect("the junction");
        assert!(info.reparse_point && info.directory);
        let info = probe(target.to_str().expect("text"), true).expect("the folder");
        assert!(!info.reparse_point && info.directory);
        assert!(probe(root.join("probe-missing").to_str().expect("text"), true).is_err());
    }
}
