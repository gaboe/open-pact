//! WMI through its COM interface: one connection to a namespace, WQL queries, and methods without
//! input parameters. Every read checks the type of the VARIANT it gets.

use std::ptr;

use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Variant::{
    VARENUM, VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I4, VT_NULL, VT_UI4,
};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, IWbemServices, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_TIMEDOUT, WbemLocator,
};
use windows::core::{BSTR, HSTRING, PCWSTR};

use super::error::ReadError;

/// An input parameter of a WMI method.
pub(super) enum Input<'a> {
    /// A `uint32`.
    U32(u32),
    Text(&'a str),
}

/// How long one `Next` call of a result set waits, in milliseconds. A WMI provider that hangs
/// must not hold the collector for the whole batch budget.
const NEXT_TIMEOUT_MS: i32 = 5_000;

/// A connection to one WMI namespace.
pub(super) struct Wmi {
    services: IWbemServices,
}

/// One WMI object: a row of a query, or the output of a method.
pub(super) struct Row(IWbemClassObject);

impl Wmi {
    /// Connects to `namespace`, such as `ROOT\CIMV2`.
    pub(super) fn connect(namespace: &str) -> Result<Self, ReadError> {
        // SAFETY: plain COM calls on this thread, which has entered an apartment. Every pointer
        // argument is a reference or null as the call allows.
        unsafe {
            let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
            let services = locator.ConnectServer(
                &BSTR::from(namespace),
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
            Ok(Self { services })
        }
    }

    /// Runs a WQL query and gives every row.
    pub(super) fn query(&self, wql: &str) -> Result<Vec<Row>, ReadError> {
        // SAFETY: `ExecQuery` and `Next` get references to live values. `returned` outlives each
        // call, and `Next` writes only the first `returned` slots of `slot`.
        unsafe {
            let rows = self.services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(wql),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )?;
            let mut found = Vec::new();
            loop {
                let mut slot = [None];
                let mut returned = 0;
                let status = rows.Next(NEXT_TIMEOUT_MS, &mut slot, &mut returned);
                if status.0 == WBEM_S_TIMEDOUT.0 {
                    return Err(ReadError::Invalid(
                        "WMI result: the provider did not answer",
                    ));
                }
                status.ok()?;
                match slot {
                    [Some(row)] if returned == 1 => found.push(Row(row)),
                    _ => return Ok(found),
                }
            }
        }
    }

    /// Calls the method `name` of the object at `path`, which has no input parameters. The call
    /// must also report `ReturnValue` 0.
    pub(super) fn method(&self, path: &str, name: &str) -> Result<Row, ReadError> {
        self.call(path, name, None)
    }

    /// Like `method`, with input parameters.
    pub(super) fn method_with(
        &self,
        path: &str,
        name: &str,
        inputs: &[(&str, Input)],
    ) -> Result<Row, ReadError> {
        // The class of the object has the signature of the method. The path is
        // `\\host\namespace:Class.Key="value"`, and the connection is in that namespace already.
        let class = path.split_once(':').map_or(path, |(_, rest)| rest);
        let class = class.split('.').next().unwrap_or(class);
        let mut signature: Option<IWbemClassObject> = None;
        // SAFETY: the `GetObject` and `GetMethod` outputs outlive the calls, and the property
        // names and values are references that live through them.
        let parameters = unsafe {
            let mut definition: Option<IWbemClassObject> = None;
            self.services.GetObject(
                &BSTR::from(class),
                Default::default(),
                None,
                Some(&mut definition),
                None,
            )?;
            let definition = definition.ok_or(ReadError::Missing("WMI class"))?;
            definition.GetMethod(
                PCWSTR(HSTRING::from(name).as_ptr()),
                0,
                &mut signature,
                ptr::null_mut(),
            )?;
            let parameters = signature
                .ok_or(ReadError::Missing("WMI method signature"))?
                .SpawnInstance(0)?;
            for (property, input) in inputs {
                let value = match input {
                    Input::U32(number) => VARIANT::from(i32::from_ne_bytes(number.to_ne_bytes())),
                    Input::Text(text) => VARIANT::from(*text),
                };
                parameters.Put(PCWSTR(HSTRING::from(*property).as_ptr()), 0, &value, 0)?;
            }
            parameters
        };
        self.call(path, name, Some(&parameters))
    }

    fn call(
        &self,
        path: &str,
        name: &str,
        parameters: Option<&IWbemClassObject>,
    ) -> Result<Row, ReadError> {
        let mut output: Option<IWbemClassObject> = None;
        // SAFETY: `output` outlives the call, which writes an interface pointer or leaves it empty.
        unsafe {
            self.services.ExecMethod(
                &BSTR::from(path),
                &BSTR::from(name),
                Default::default(),
                None,
                parameters,
                Some(&mut output),
                None,
            )?;
        }
        let row = Row(output.ok_or(ReadError::Missing("WMI method output"))?);
        match row.get_u32("ReturnValue")? {
            Some(0) => Ok(row),
            Some(_) => Err(ReadError::Invalid("WMI method: ReturnValue is not 0")),
            None => Err(ReadError::Missing("WMI method ReturnValue")),
        }
    }
}

impl Row {
    fn variant(&self, name: &str) -> Result<VARIANT, ReadError> {
        let name = HSTRING::from(name);
        let mut value = VARIANT::default();
        // SAFETY: `name` is a NUL-terminated wide string that lives through the call, and `value`
        // is an empty VARIANT that the call fills and its Drop clears.
        unsafe {
            self.0
                .Get(PCWSTR(name.as_ptr()), 0, &mut value, None, None)?
        };
        Ok(value)
    }

    /// A 32-bit number. WMI hands a `uint32` over as a signed VARIANT, so the bits are kept.
    pub(super) fn get_u32(&self, name: &str) -> Result<Option<u32>, ReadError> {
        let value = self.variant(name)?;
        let kind = value.vt();
        // SAFETY: the union field that is read is the one that `vt` names.
        unsafe {
            if kind == VT_NULL || kind == VT_EMPTY {
                Ok(None)
            } else if kind == VT_I4 {
                Ok(Some(u32::from_ne_bytes(
                    value.Anonymous.Anonymous.Anonymous.lVal.to_ne_bytes(),
                )))
            } else if kind == VT_UI4 {
                Ok(Some(value.Anonymous.Anonymous.Anonymous.ulVal))
            } else {
                Err(ReadError::Invalid("WMI value: not a 32-bit number"))
            }
        }
    }

    /// A Boolean value.
    pub(super) fn get_bool(&self, name: &str) -> Result<Option<bool>, ReadError> {
        let value = self.variant(name)?;
        let kind = value.vt();
        if kind == VT_NULL || kind == VT_EMPTY {
            return Ok(None);
        }
        if kind != VT_BOOL {
            return Err(ReadError::Invalid("WMI value: not a Boolean"));
        }
        // SAFETY: `vt` says that the Boolean field is the live one.
        let flag = unsafe { value.Anonymous.Anonymous.Anonymous.boolVal };
        Ok(Some(flag.as_bool()))
    }

    /// An array of strings. A property without a value is an empty array.
    pub(super) fn get_strings(&self, name: &str) -> Result<Vec<String>, ReadError> {
        let value = self.variant(name)?;
        let kind = value.vt();
        if kind == VT_NULL || kind == VT_EMPTY {
            return Ok(Vec::new());
        }
        if kind != VARENUM(VT_ARRAY.0 | VT_BSTR.0) {
            return Err(ReadError::Invalid("WMI value: not an array of strings"));
        }
        // SAFETY: `vt` says that the array field is the live one. Each element is copied into a
        // BSTR that this function owns, and the indexes stay between the bounds of the array.
        unsafe {
            let array = value.Anonymous.Anonymous.Anonymous.parray;
            let first = SafeArrayGetLBound(array, 1)?;
            let last = SafeArrayGetUBound(array, 1)?;
            let mut found = Vec::new();
            for index in first..=last {
                let mut item = BSTR::new();
                SafeArrayGetElement(array, &index, ptr::from_mut(&mut item).cast())?;
                found.push(item.to_string());
            }
            Ok(found)
        }
    }

    /// A string value.
    pub(super) fn get_string(&self, name: &str) -> Result<Option<String>, ReadError> {
        let value = self.variant(name)?;
        let kind = value.vt();
        if kind == VT_NULL || kind == VT_EMPTY {
            return Ok(None);
        }
        if kind != VT_BSTR {
            return Err(ReadError::Invalid("WMI value: not a string"));
        }
        // SAFETY: `vt` says that the BSTR field is the live one.
        let text = unsafe { value.Anonymous.Anonymous.Anonymous.bstrVal.to_string() };
        Ok(Some(text))
    }
}
