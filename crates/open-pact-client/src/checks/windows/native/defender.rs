//! The Defender cmdlets of windows.ps1 read these WMI classes, so the native reads do too.

use super::super::logic::defender::Status;
use super::error::ReadError;
use super::wmi::Wmi;

const NAMESPACE: &str = r"ROOT\Microsoft\Windows\Defender";

/// `Get-MpComputerStatus`.
pub(super) fn status() -> Result<Status, ReadError> {
    let wmi = Wmi::connect(NAMESPACE)?;
    let rows = wmi.query(
        "SELECT AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AMServiceEnabled, \
         AntivirusSignatureLastUpdated, FullScanEndTime FROM MSFT_MpComputerStatus",
    )?;
    let row = rows.first().ok_or(ReadError::Missing("Defender status"))?;
    Ok(Status {
        running_mode: row.get_string("AMRunningMode")?,
        antivirus_enabled: row.get_bool("AntivirusEnabled")?,
        realtime_enabled: row.get_bool("RealTimeProtectionEnabled")?,
        service_enabled: row.get_bool("AMServiceEnabled")?,
        signature_updated: row.get_string("AntivirusSignatureLastUpdated")?,
        full_scan_end: row.get_string("FullScanEndTime")?,
    })
}

/// `Get-MpThreatDetection`: the `InitialDetectionTime` of every detection, as CIM date text.
pub(super) fn detection_times() -> Result<Vec<Option<String>>, ReadError> {
    let wmi = Wmi::connect(NAMESPACE)?;
    wmi.query("SELECT InitialDetectionTime FROM MSFT_MpThreatDetection")?
        .iter()
        .map(|row| row.get_string("InitialDetectionTime"))
        .collect()
}

/// `Get-MpThreat`: `IsActive` of every threat.
pub(super) fn threat_states() -> Result<Vec<Option<bool>>, ReadError> {
    let wmi = Wmi::connect(NAMESPACE)?;
    wmi.query("SELECT IsActive FROM MSFT_MpThreat")?
        .iter()
        .map(|row| row.get_bool("IsActive"))
        .collect()
}
