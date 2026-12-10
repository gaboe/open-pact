//! The sections that make one Win32 call: the audit policy, the password policy and the work
//! account.

use std::ptr;

use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserModalsGet, USER_MODALS_INFO_0,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy,
};
use windows_sys::core::GUID;

use super::super::logic::{policy, user};
use super::error::ReadError;
use super::registry::{self, Root};
use super::{Ctx, Output, token};

/// The audit subcategory Process Creation.
const PROCESS_CREATION: GUID = GUID::from_u128(0x0cce922b_69ae_11d9_bed3_505054503030);

/// `process_audit`: `flags|command line policy`. Only an administrator may read the audit policy.
pub(super) fn process_audit(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match process_audit_record(ctx) {
        Ok(record) => out.emit("process_audit", record),
        Err(error) => {
            out.note("process audit", &error);
            out.emit("process_audit", "unknown");
        }
    }
    out
}

fn process_audit_record(ctx: &Ctx) -> Result<String, ReadError> {
    if !ctx.admin {
        return Err(ReadError::Missing("administrator right"));
    }
    let flags = process_creation_flags()?;
    let command_line = registry::policy_value(
        &Root::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        "ProcessCreationIncludeCmdLine_Enabled",
    );
    Ok(format!("{flags}|{command_line}"))
}

fn process_creation_flags() -> Result<u32, ReadError> {
    let mut policy: *mut AUDIT_POLICY_INFORMATION = ptr::null_mut();
    // SAFETY: one GUID is passed with a count of 1, and `policy` is a valid output pointer.
    let queried = unsafe { AuditQuerySystemPolicy(&PROCESS_CREATION, 1, &mut policy) };
    if !queried || policy.is_null() {
        return Err(ReadError::last_os("AuditQuerySystemPolicy"));
    }
    // SAFETY: a successful call gives one AUDIT_POLICY_INFORMATION, which stays valid until AuditFree.
    let flags = unsafe { (*policy).AuditingInformation };
    // SAFETY: the buffer came from AuditQuerySystemPolicy and is freed once, here.
    unsafe { AuditFree(policy.cast()) };
    Ok(flags)
}

/// `password_min_length`: the minimum length of the local password policy.
pub(super) fn password_min_length(_ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match minimum_password_length() {
        Ok(length) => out.emit("password_min_length", length),
        Err(error) => {
            out.note("password_min_length", &error);
            out.emit("password_min_length", "unknown");
        }
    }
    out
}

fn minimum_password_length() -> Result<String, ReadError> {
    let mut buffer: *mut u8 = ptr::null_mut();
    // SAFETY: a null server name means this computer, and `buffer` is a valid output pointer.
    let status = unsafe { NetUserModalsGet(ptr::null(), 0, &mut buffer) };
    if status != 0 {
        return Err(ReadError::Os {
            call: "NetUserModalsGet",
            code: status,
        });
    }
    // SAFETY: level 0 gives one USER_MODALS_INFO_0, valid until NetApiBufferFree.
    let raw = unsafe { (*buffer.cast::<USER_MODALS_INFO_0>()).usrmod0_min_passwd_len };
    // SAFETY: the buffer came from NetUserModalsGet and is freed once, here.
    unsafe { NetApiBufferFree(buffer.cast()) };
    policy::min_password_length(raw).ok_or(ReadError::Invalid("minimum length"))
}

/// `work_account`: whether the account that works at this computer is an administrator. SYSTEM
/// looks at the user at the console.
pub(super) fn work_account(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let groups = if ctx.system {
        token::console_user_groups()
    } else {
        token::process_groups()
    };
    match groups {
        Ok(groups) => out.emit("work_account", user::work_account(&groups)),
        Err(error) => {
            out.note("work account", &error);
            out.emit("work_account", "unknown");
        }
    }
    out
}
