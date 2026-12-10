//! `smartscreen` and `browsers`: the SmartScreen settings of Windows, and the protection that each
//! browser of each user has. A SYSTEM run looks at every user profile and reads their files only
//! when no link leads away from the path.

use std::os::windows::fs::MetadataExt;

use super::super::logic::browsers::{self, Directory, Failure, Hive, Probe, User};
use super::error::ReadError;
use super::registry::{self, Root};
use super::wmi::Wmi;
use super::{Ctx, Output, user_file};

const ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

pub(super) fn read(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let machine = Machine { system: ctx.system };
    out.emit("smartscreen", browsers::smartscreen(&machine));
    let found = users(ctx).and_then(|users| {
        browsers::browsers(&machine, &users).map_err(|Failure(reason)| ReadError::Invalid(reason))
    });
    match found {
        Ok(value) => out.emit("browsers", value.to_string()),
        Err(error) => {
            out.note("browsers", &error);
            out.emit("browsers", "unknown");
        }
    }
    out
}

/// The users to read: the account that runs the check, or for SYSTEM every profile that is not a
/// system profile.
fn users(ctx: &Ctx) -> Result<Vec<User>, ReadError> {
    if !ctx.system {
        return Ok(vec![User {
            home: std::env::var("USERPROFILE").unwrap_or_default(),
            hive: Hive::CurrentUser,
        }]);
    }
    let wmi = Wmi::connect(r"ROOT\CIMV2")?;
    let mut users = Vec::new();
    for profile in wmi.query("SELECT LocalPath, SID, Special FROM Win32_UserProfile")? {
        if profile.get_bool("Special")?.unwrap_or(false) {
            continue;
        }
        users.push(User {
            home: profile.get_string("LocalPath")?.unwrap_or_default(),
            hive: Hive::User(profile.get_string("SID")?.unwrap_or_default()),
        });
    }
    if users.is_empty() {
        return Err(ReadError::Missing("user profile"));
    }
    Ok(users)
}

/// This machine as the rules see it.
struct Machine {
    system: bool,
}

fn root(hive: &Hive) -> Root {
    match hive {
        Hive::Machine => Root::Machine,
        Hive::CurrentUser => Root::CurrentUser,
        Hive::User(sid) => Root::User(sid.clone()),
    }
}

impl Probe for Machine {
    fn policy_value(&self, hive: &Hive, key: &str, name: &str) -> String {
        registry::policy_value(&root(hive), key, name)
    }

    fn key_exists(&self, hive: &Hive, key: &str) -> Result<bool, Failure> {
        registry::exists(&root(hive), key).ok_or(Failure("Unreadable registry key"))
    }

    fn joined_value(&self, hive: &Hive, key: &str, name: &str) -> Result<Option<String>, Failure> {
        registry::joined_value(&root(hive), key, name).ok_or(Failure("Unreadable registry value"))
    }

    fn exists(&self, path: &str) -> bool {
        std::fs::metadata(path).is_ok()
    }

    fn is_directory(&self, path: &str) -> bool {
        std::fs::metadata(path).is_ok_and(|meta| meta.is_dir())
    }

    fn is_reparse_point(&self, path: &str) -> Result<bool, Failure> {
        std::fs::symlink_metadata(path)
            .map(|meta| meta.file_attributes() & ATTRIBUTE_REPARSE_POINT != 0)
            .map_err(|_| Failure("Unreadable folder"))
    }

    fn directories(&self, path: &str) -> Result<Vec<Directory>, Failure> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(path).map_err(|_| Failure("Unreadable folder"))? {
            let entry = entry.map_err(|_| Failure("Unreadable folder"))?;
            let attributes = entry
                .metadata()
                .map_err(|_| Failure("Unreadable folder"))?
                .file_attributes();
            if attributes & ATTRIBUTE_DIRECTORY != 0 {
                found.push(Directory {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    reparse_point: attributes & ATTRIBUTE_REPARSE_POINT != 0,
                });
            }
        }
        Ok(found)
    }

    fn read_text(&self, path: &str) -> Result<String, Failure> {
        user_file::read_text(path, self.system)
    }

    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}
