//! Native read of the system drive's BitLocker state through WMI. It gives the same code as
//! `BitLockerCode` in windows.ps1, which `parse_bitlocker` then maps to the control value.
//! Like the PowerShell path, it needs an administrator: the namespace refuses a standard user.
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Variant::{VARIANT, VariantClear};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, IWbemServices, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE, WbemLocator,
};
use windows::core::{BSTR, PCWSTR, w};

/// The code of `BitLockerCode`, or `""` when WMI gives no answer.
pub fn disk_encryption_native() -> String {
    // SAFETY: plain COM calls on this thread; CoUninitialize pairs the successful CoInitializeEx.
    unsafe {
        let init = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
        let code = read().ok().flatten().unwrap_or("");
        if init {
            CoUninitialize();
        }
        code.to_string()
    }
}

unsafe fn read() -> windows::core::Result<Option<&'static str>> {
    unsafe {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
        let services = locator.ConnectServer(
            &BSTR::from("ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption"),
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        )?;
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )?;
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let rows = services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(format!(
                "SELECT __PATH FROM Win32_EncryptableVolume WHERE DriveLetter='{drive}'"
            )),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )?;
        let mut row = [None];
        let mut got = 0;
        rows.Next(WBEM_INFINITE, &mut row, &mut got).ok()?;
        let Some(volume) = row[0].take() else {
            return Ok(None);
        };
        let mut path_variant = VARIANT::default();
        volume.Get(w!("__PATH"), 0, &mut path_variant, None, None)?;
        let path = BSTR::clone(&path_variant.Anonymous.Anonymous.Anonymous.bstrVal);
        VariantClear(&mut path_variant)?;
        let conversion = call(
            &services,
            &path,
            "GetConversionStatus",
            w!("ConversionStatus"),
        )?;
        let protection = call(
            &services,
            &path,
            "GetProtectionStatus",
            w!("ProtectionStatus"),
        )?;
        Ok(match (conversion, protection) {
            (0, _) => Some("2"),
            (1, 1) => Some("1"),
            (1, 0) => Some("5"),
            (2 | 4, _) => Some("3"),
            (3 | 5, _) => Some("4"),
            _ => None,
        })
    }
}

/// Runs a method without arguments; `ReturnValue` must be 0, then it gives `out`.
unsafe fn call(
    services: &IWbemServices,
    path: &BSTR,
    method: &str,
    out: PCWSTR,
) -> windows::core::Result<u32> {
    unsafe {
        let mut result: Option<IWbemClassObject> = None;
        services.ExecMethod(
            path,
            &BSTR::from(method),
            Default::default(),
            None,
            None,
            Some(&mut result),
            None,
        )?;
        let result = result.ok_or(windows::core::Error::empty())?;
        let get = |name: PCWSTR| -> windows::core::Result<u32> {
            let mut value = VARIANT::default();
            result.Get(name, 0, &mut value, None, None)?;
            let number = value.Anonymous.Anonymous.Anonymous.lVal as u32;
            VariantClear(&mut value)?;
            Ok(number)
        };
        if get(w!("ReturnValue"))? != 0 {
            return Err(windows::core::Error::empty());
        }
        get(out)
    }
}
