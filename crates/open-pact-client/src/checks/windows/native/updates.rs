//! `os_auto_updates` and `patch_date`.

use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::UpdateAgent::{AutomaticUpdates, IAutomaticUpdates};

use super::super::logic::updates::{self, Sources};
use super::error::ReadError;
use super::registry::{self, Root};
use super::registry_sections::CURRENT_VERSION;
use super::{Ctx, Output, dism, localtime};

/// `os_auto_updates`: `on`, `off` or `unknown`. The pause keys are read first, so an active pause
/// decides before the agent's level is asked. When the Windows Update agent cannot be created or
/// read, the result is `off` if a pause is active and `unknown` otherwise; windows.ps1 returns
/// `unknown` in that case.
pub(super) fn auto_updates(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let agent = settings();
    if let Err(error) = &agent {
        out.note("Windows Update agent", error);
    }
    let (value, why) = updates::auto_updates_with_why(&Sources {
        policy: &|key, name| registry::policy_value(&Root::Machine, key, name),
        notification_level: &|| {
            let settings = agent.as_ref().ok()?;
            // SAFETY: a plain COM call on an interface that is alive.
            unsafe { settings.NotificationLevel() }
                .ok()
                .map(|level| level.0)
        },
        now: ctx.now,
        local_to_utc: &localtime::local_to_utc,
    });
    out.emit("os_auto_updates", value);
    out.emit("os_auto_updates_why", why);
    out
}

/// `Microsoft.Update.AutoUpdate` and its `Settings`.
fn settings() -> Result<windows::Win32::System::UpdateAgent::IAutomaticUpdatesSettings, ReadError> {
    // SAFETY: plain COM calls on this thread, which has entered an apartment.
    unsafe {
        let agent: IAutomaticUpdates =
            CoCreateInstance(&AutomaticUpdates, None, CLSCTX_INPROC_SERVER)?;
        Ok(agent.Settings()?)
    }
}

/// `patch_date`: the date of the newest cumulative update of the running build. Only an
/// administrator may list the packages: DISM refuses a standard user.
pub(super) fn patch_date(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match patch_date_text(ctx) {
        Ok(Some(date)) => out.emit("patch_date", date),
        Ok(None) => out.emit("patch_date", ""),
        Err(error) => {
            out.note("patch date", &error);
            out.emit("patch_date", "");
        }
    }
    out
}

fn patch_date_text(ctx: &Ctx) -> Result<Option<String>, ReadError> {
    if !ctx.admin {
        return Err(ReadError::Missing("administrator right"));
    }
    let packages = dism::packages()?;
    let value = |name: &str| match registry::read(&Root::Machine, CURRENT_VERSION, name) {
        registry::Read::Value(text) => text,
        _ => String::new(),
    };
    Ok(updates::patch_date(
        &packages,
        &value("CurrentBuild"),
        &value("UBR"),
        ctx.now,
    ))
}
