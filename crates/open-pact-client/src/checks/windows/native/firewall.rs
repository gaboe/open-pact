//! `firewall`: whether the Domain, Private and Public profiles are on, as `Get-NetFirewallProfile
//! -PolicyStore ActiveStore` showed them. `INetFwPolicy2` gives the effective state, in which a
//! group policy counts.

use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, NET_FW_PROFILE_TYPE2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC, NetFwPolicy2,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};

use super::super::logic::security;
use super::error::ReadError;
use super::{Ctx, Output};

pub(super) fn read(_ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match profiles() {
        Ok(enabled) => out.emit("firewall", security::firewall(enabled)),
        Err(error) => {
            out.note("firewall", &error);
            out.emit("firewall", "");
        }
    }
    out
}

fn profiles() -> Result<[bool; 3], ReadError> {
    // SAFETY: plain COM calls on this thread, which has entered an apartment.
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let enabled = |profile: NET_FW_PROFILE_TYPE2| -> Result<bool, ReadError> {
            Ok(policy.get_FirewallEnabled(profile)?.as_bool())
        };
        Ok([
            enabled(NET_FW_PROFILE2_DOMAIN)?,
            enabled(NET_FW_PROFILE2_PRIVATE)?,
            enabled(NET_FW_PROFILE2_PUBLIC)?,
        ])
    }
}
