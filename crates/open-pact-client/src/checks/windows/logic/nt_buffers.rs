//! The two byte buffers that the native reads get from Windows and must take apart: a folder
//! listing (`FILE_ID_BOTH_DIR_INFO`) and a reparse point (`REPARSE_DATA_BUFFER`). They hold no handle,
//! so they compile and run on every platform. A buffer that does not hold what its header says is
//! refused, never indexed past its end.

use super::browsers::Directory;

const ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Offsets in `FILE_ID_BOTH_DIR_INFO`; a Windows test checks them against the struct.
const NEXT_ENTRY_OFFSET: usize = 0;
const FILE_ATTRIBUTES: usize = 56;
const FILE_NAME_LENGTH: usize = 60;
const FILE_NAME: usize = 104;

const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const SYMLINK_FLAG_RELATIVE: u32 = 1;
/// Offsets in `REPARSE_DATA_BUFFER`: the tag, then for a symbolic link the substitute name's offset
/// and length, the flags, and the path buffer that the offsets count from.
const REPARSE_TAG: usize = 0;
const SUBSTITUTE_NAME_OFFSET: usize = 8;
const SUBSTITUTE_NAME_LENGTH: usize = 10;
const SYMLINK_FLAGS: usize = 16;
const SYMLINK_PATH_BUFFER: usize = 20;

fn u32_at(buffer: &[u8], at: usize) -> Option<u32> {
    let bytes = buffer.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn u16_at(buffer: &[u8], at: usize) -> Option<u16> {
    let bytes = buffer.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn utf16_at(buffer: &[u8], start: usize, length: usize) -> Option<String> {
    let bytes = buffer.get(start..start.checked_add(length)?)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// The folders in one buffer of `GetFileInformationByHandleEx(FileIdBothDirectoryInfo)`, without
/// `.` and `..` (`Get-ChildItem -Directory -Force` does not list them). `None` for a buffer that is cut off.
pub(crate) fn directories(buffer: &[u8]) -> Option<Vec<Directory>> {
    let mut found = Vec::new();
    let mut at = 0usize;
    loop {
        let next = usize::try_from(u32_at(buffer, at.checked_add(NEXT_ENTRY_OFFSET)?)?).ok()?;
        let attributes = u32_at(buffer, at.checked_add(FILE_ATTRIBUTES)?)?;
        let length = usize::try_from(u32_at(buffer, at.checked_add(FILE_NAME_LENGTH)?)?).ok()?;
        let name = utf16_at(buffer, at.checked_add(FILE_NAME)?, length)?;
        if attributes & ATTRIBUTE_DIRECTORY != 0 && name != "." && name != ".." {
            found.push(Directory {
                name,
                reparse_point: attributes & ATTRIBUTE_REPARSE_POINT != 0,
            });
        }
        if next == 0 {
            return Some(found);
        }
        at = at.checked_add(next)?;
    }
}

/// What a reparse point is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Link {
    /// Not a symbolic link: a file with a reparse attribute (a cloud placeholder, a compressed
    /// file) is still a file.
    NotASymlink,
    /// The target as a path that `CreateFile` takes.
    Target(String),
    /// A symbolic link whose target cannot be told, or is not on a drive letter.
    Unreadable,
}

/// The target of a symbolic link, from the buffer of `FSCTL_GET_REPARSE_POINT`. `link` is the path
/// of the link, which a relative target is joined to. A target in the object manager spelling
/// (`\??\C:\x`) loses its prefix; a share, a device or a volume GUID is `Unreadable`, so the caller
/// never opens it.
pub(crate) fn symlink_target(buffer: &[u8], link: &str) -> Link {
    match u32_at(buffer, REPARSE_TAG) {
        Some(IO_REPARSE_TAG_SYMLINK) => {}
        Some(_) => return Link::NotASymlink,
        None => return Link::Unreadable,
    }
    let name = (|| {
        let offset = usize::from(u16_at(buffer, SUBSTITUTE_NAME_OFFSET)?);
        let length = usize::from(u16_at(buffer, SUBSTITUTE_NAME_LENGTH)?);
        let flags = u32_at(buffer, SYMLINK_FLAGS)?;
        let name = utf16_at(buffer, SYMLINK_PATH_BUFFER.checked_add(offset)?, length)?;
        Some((name, flags & SYMLINK_FLAG_RELATIVE != 0))
    })();
    let Some((name, relative)) = name else {
        return Link::Unreadable;
    };
    if relative {
        let parent = link.rfind(['\\', '/']).map_or("", |end| &link[..end]);
        return Link::Target(if parent.is_empty() {
            name
        } else {
            format!("{parent}\\{name}")
        });
    }
    let Some(path) = name.strip_prefix(r"\??\") else {
        return Link::Target(name);
    };
    let mut letters = path.chars();
    match (letters.next(), letters.next(), letters.next()) {
        (Some(drive), Some(':'), Some('\\')) if drive.is_ascii_alphabetic() => {
            Link::Target(path.to_owned())
        }
        _ => Link::Unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(next: u32, attributes: u32, name: &str) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut bytes = vec![0u8; FILE_NAME];
        bytes[NEXT_ENTRY_OFFSET..][..4].copy_from_slice(&next.to_le_bytes());
        bytes[FILE_ATTRIBUTES..][..4].copy_from_slice(&attributes.to_le_bytes());
        bytes[FILE_NAME_LENGTH..][..4]
            .copy_from_slice(&u32::try_from(units.len()).expect("length").to_le_bytes());
        bytes.extend(units);
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        bytes
    }

    fn listing(entries: &[(u32, &str)]) -> Vec<u8> {
        let mut buffer = Vec::new();
        for (position, (attributes, name)) in entries.iter().enumerate() {
            let mut one = entry(0, *attributes, name);
            if position + 1 < entries.len() {
                let size = u32::try_from(one.len()).expect("size");
                one[NEXT_ENTRY_OFFSET..][..4].copy_from_slice(&size.to_le_bytes());
            }
            buffer.extend(one);
        }
        buffer
    }

    #[test]
    fn a_listing_gives_the_folders_and_their_reparse_flag_and_skips_files_and_dot_entries() {
        let buffer = listing(&[
            (0x10, "."),
            (0x10, ".."),
            (0x20, "Preferences"),
            (0x10, "Default"),
            (0x10 | 0x400, "Profile 1"),
            (0x10 | 0x2, "é ünï"),
        ]);
        let found = directories(&buffer).expect("a listing");
        let names: Vec<(&str, bool)> = found
            .iter()
            .map(|dir| (dir.name.as_str(), dir.reparse_point))
            .collect();
        assert_eq!(
            names,
            [("Default", false), ("Profile 1", true), ("é ünï", false)]
        );
    }

    #[test]
    fn a_cut_off_listing_is_refused() {
        let buffer = listing(&[(0x10, "Default"), (0x10, "Profile 1")]);
        assert!(directories(&buffer[..buffer.len() / 2]).is_none());
        assert!(directories(&buffer[..FILE_NAME - 1]).is_none());
        assert!(directories(&[]).is_none());
        // A name length that points past the end.
        let mut long = entry(0, 0x10, "a");
        long[FILE_NAME_LENGTH..][..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(directories(&long).is_none());
        // A next-entry offset that points past the end.
        let mut far = entry(0, 0x10, "a");
        far[NEXT_ENTRY_OFFSET..][..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(directories(&far).is_none());
    }

    fn symlink(substitute: &str, flags: u32) -> Vec<u8> {
        let units: Vec<u8> = substitute
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let length = u16::try_from(units.len()).expect("length");
        let mut bytes = vec![0u8; SYMLINK_PATH_BUFFER];
        bytes[REPARSE_TAG..][..4].copy_from_slice(&IO_REPARSE_TAG_SYMLINK.to_le_bytes());
        bytes[SUBSTITUTE_NAME_OFFSET..][..2].copy_from_slice(&0u16.to_le_bytes());
        bytes[SUBSTITUTE_NAME_LENGTH..][..2].copy_from_slice(&length.to_le_bytes());
        bytes[SYMLINK_FLAGS..][..4].copy_from_slice(&flags.to_le_bytes());
        bytes.extend(units);
        bytes
    }

    #[test]
    fn a_symbolic_link_target_is_a_path_that_createfile_takes() {
        let link = r"C:\Users\fictional\x.scr";
        assert_eq!(
            symlink_target(&symlink(r"\??\C:\Tools\real.scr", 0), link),
            Link::Target(r"C:\Tools\real.scr".to_owned())
        );
        assert_eq!(
            symlink_target(&symlink(r"real.scr", SYMLINK_FLAG_RELATIVE), link),
            Link::Target(r"C:\Users\fictional\real.scr".to_owned())
        );
        assert_eq!(
            symlink_target(
                &symlink(r"..\real.scr", SYMLINK_FLAG_RELATIVE),
                "C:/Users/fictional/x.scr"
            ),
            Link::Target(r"C:/Users/fictional\..\real.scr".to_owned())
        );
        assert_eq!(
            symlink_target(&symlink(r"real.scr", SYMLINK_FLAG_RELATIVE), "x.scr"),
            Link::Target("real.scr".to_owned())
        );
    }

    #[test]
    fn a_target_that_is_a_share_a_device_or_a_volume_is_never_handed_back() {
        for target in [
            r"\??\UNC\server\share\x.scr",
            r"\??\pipe\x",
            r"\??\GLOBALROOT\Device\x",
            r"\??\Volume{00000000-0000-0000-0000-000000000000}\x.scr",
            r"\??\C:",
            r"\??\",
        ] {
            assert_eq!(
                symlink_target(&symlink(target, 0), r"C:\a.scr"),
                Link::Unreadable,
                "{target}"
            );
        }
    }

    #[test]
    fn another_reparse_tag_is_a_file_and_a_broken_buffer_is_unreadable() {
        let mut other = symlink(r"\??\C:\x", 0);
        other[REPARSE_TAG..][..4].copy_from_slice(&0x8000_0017u32.to_le_bytes());
        assert_eq!(symlink_target(&other, r"C:\a.scr"), Link::NotASymlink);
        let cut = symlink(r"\??\C:\x.scr", 0);
        assert_eq!(
            symlink_target(&cut[..cut.len() - 2], r"C:\a.scr"),
            Link::Unreadable
        );
        assert_eq!(symlink_target(&[], r"C:\a.scr"), Link::Unreadable);
    }

    #[cfg(windows)]
    #[test]
    fn the_offsets_are_those_of_the_windows_structs() {
        use std::mem::offset_of;
        use windows_sys::Win32::Storage::FileSystem::FILE_ID_BOTH_DIR_INFO;
        assert_eq!(
            NEXT_ENTRY_OFFSET,
            offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset)
        );
        assert_eq!(
            FILE_ATTRIBUTES,
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes)
        );
        assert_eq!(
            FILE_NAME_LENGTH,
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength)
        );
        assert_eq!(FILE_NAME, offset_of!(FILE_ID_BOTH_DIR_INFO, FileName));
    }
}
