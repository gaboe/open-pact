
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
function Emit($key, $value) { if ($null -eq $value) { $value = '' }; Write-Output "$key`t$value" }
function RunSection([scriptblock]$work) { & $work }
function RegValue($path, $name) {
    try {
        $item = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        if ($null -eq $item.PSObject.Properties[$name]) { return '' }
        return [string]$item.$name
    } catch { return '!' }
}
function PolicyValue($path, $name) {
    try {
        if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return '' }
        return RegValue $path $name
    } catch { return '!' }
}
function ScreenUserRoots($isSystem) {
    if (-not $isSystem) { return 'HKCU:' }
    $sessions = @(Get-CimInstance Win32_LogonSession -Filter 'LogonType=2 OR LogonType=10 OR LogonType=11' -ErrorAction Stop)
    $sids = @(foreach ($session in $sessions) {
        Get-CimAssociatedInstance -InputObject $session -Association Win32_LoggedOnUser -ResultClassName Win32_Account -ErrorAction Stop | ForEach-Object {
            if ($_.SID -match '^S-1-(5-21|12-1)-') { $_.SID }
        }
    }) | Sort-Object -Unique
    if (@($sids).Count -eq 0) { throw 'No interactive user' }
    foreach ($sid in $sids) { 'Registry::HKEY_USERS\' + $sid }
}
function UserScreenSaver($userRoot) {
    $local = $userRoot + '\Control Panel\Desktop'
    $policy = $userRoot + '\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
    $values = @{}
    foreach ($name in @('ScreenSaveActive','ScreenSaverIsSecure','ScreenSaveTimeOut','SCRNSAVE.EXE')) {
        $value = PolicyValue $policy $name
        if ($value -eq '') { $value = RegValue $local $name }
        $values[$name] = $value
    }
    $exe = $values['SCRNSAVE.EXE']
    $valid = 'unknown'
    if ($exe -eq '') { $valid = 'none' }
    if ($exe -ne '' -and $exe -ne '!') {
        $exe = $exe.Trim('"')
        $exe = $exe -replace '(?i)%windir%|%systemroot%', $env:windir
        if ($exe -notmatch '%' -and [IO.Path]::GetExtension($exe) -eq '.scr') {
            if (-not [IO.Path]::IsPathRooted($exe)) { $exe = Join-Path $env:windir ('System32\' + $exe) }
            try {
                if (Test-Path -LiteralPath $exe -PathType Leaf -ErrorAction Stop) { $valid = 'valid' } else { $valid = 'missing' }
            } catch {}
        }
    }
    return (@($values['ScreenSaveActive'], $values['ScreenSaverIsSecure'], $values['ScreenSaveTimeOut'], $valid) -join '|')
}
# The Shell property needs an interactive session: a job that runs as SYSTEM gets nothing from it.
# An administrator or SYSTEM reads the volume through WMI instead, and the answer is mapped to the
# codes that the Shell property gives, so the parser stays the same.
function BitLockerCode($conversion, $protection) {
    switch ([int]$conversion) {
        0 { return '2' }
        1 { if ([int]$protection -eq 1) { return '1' } elseif ([int]$protection -eq 0) { return '5' } else { return '' } }
        { $_ -in 2, 4 } { return '3' }
        { $_ -in 3, 5 } { return '4' }
        default { return '' }
    }
}
$admin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
RunSection {
    $bitlocker = ''
    if ($admin) {
        try {
            $volume = Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -ErrorAction Stop
            if ($null -eq $volume) { throw 'No volume result' }
            $conversion = Invoke-CimMethod -InputObject $volume -MethodName GetConversionStatus -ErrorAction Stop
            if ($conversion.ReturnValue -ne 0) { throw 'Conversion query failed' }
            $protection = Invoke-CimMethod -InputObject $volume -MethodName GetProtectionStatus -ErrorAction Stop
            if ($protection.ReturnValue -ne 0) { throw 'Protection query failed' }
            $bitlocker = BitLockerCode $conversion.ConversionStatus $protection.ProtectionStatus
        } catch { $bitlocker = '' }
    }
    if ($bitlocker -eq '') {
        try { $bitlocker = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { $bitlocker = '' }
    }
    Emit 'bitlocker' $bitlocker
}
RunSection {
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Sort-Object Name)
        if ($profiles.Count -eq 3) { Emit 'firewall' (($profiles | ForEach-Object { $_.Enabled.ToString() }) -join ' ') } else { Emit 'firewall' '' }
    } catch { Emit 'firewall' '' }
}
RunSection {
    try {
        $products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop)
        if ($products.Count -gt 0) { Emit 'antimalware' (($products | ForEach-Object { $_.productState }) -join ' ') }
        else { throw 'No Security Center products' }
    } catch {
        try {
            $status = Get-MpComputerStatus -ErrorAction Stop
            if ($null -ne $status.AntivirusEnabled -and $null -ne $status.RealTimeProtectionEnabled) {
                if ($status.AMRunningMode -eq 'Normal' -and $status.AntivirusEnabled -and $status.RealTimeProtectionEnabled) { Emit 'antimalware' 'defender=yes' }
                else { Emit 'antimalware' '' }
            } else { Emit 'antimalware' '' }
        } catch { Emit 'antimalware' '' }
    }
}
RunSection {
    Emit 'secure_boot' (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled')
    Emit 'lock_policy' (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs')
    try {
        $isSystem = $identity.IsSystem
        $savers = @(foreach ($userRoot in ScreenUserRoots $isSystem) { UserScreenSaver $userRoot })
        Emit 'screen_savers' ($savers -join ';')
    } catch { Emit 'screen_savers' 'unknown' }
    Emit 'autologin' (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon')
}
RunSection {
    $current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $version = $current.DisplayVersion
    if (-not $version) { $version = $current.ReleaseId }
    Emit 'os' (@($current.CurrentBuild, $version, $current.EditionID, $current.InstallationType) -join '|')
}
RunSection {
    try {
        $rollups = @(Get-WindowsPackage -Online -ErrorAction Stop | Where-Object {
            $_.PackageName -match '^Package_for_RollupFix~31bf3856ad364e35~(amd64|arm64|x86)~~[0-9.]+$'
        })
        # Between Patch Tuesday and the restart, the running build's package is UninstallPending and
        # the new one is InstallPending, so no package is Installed. The running build still decides.
        $packages = @()
        try {
            $current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            if ([string]$current.CurrentBuild -match '^[0-9]+$' -and [string]$current.UBR -match '^[0-9]+$') {
                $prefix = '~~{0}.{1}.' -f $current.CurrentBuild, $current.UBR
                $packages = @($rollups | Where-Object { $_.PackageState -ne 'NotPresent' -and $_.PackageName.Contains($prefix) })
            }
        } catch { $packages = @() }
        if ($packages.Count -eq 0) { $packages = @($rollups | Where-Object { $_.PackageState -eq 'Installed' }) }
        $selected = $null
        $now = [DateTime]::UtcNow
        foreach ($package in $packages) {
            $date = $package.InstallTime
            if ($date -isnot [DateTime] -or $date.Year -lt 2000 -or $date.ToUniversalTime() -gt $now) { throw 'Invalid OS rollup timestamp' }
            if ($null -eq $selected -or $date -gt $selected) { $selected = $date }
        }
        if ($null -ne $selected) { Emit 'patch_date' $selected.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
        else { Emit 'patch_date' '' }
    } catch { Emit 'patch_date' '' }
}

$now = [DateTime]::UtcNow
function Age($date, $unit) {
    if ($null -eq $date -or $date -isnot [DateTime] -or $date.Year -lt 2000) { return 'unknown' }
    $span = $now - $date.ToUniversalTime()
    if ($span.Ticks -lt 0) { return 'unknown' }
    if ($unit -eq 'days') { return [Math]::Floor($span.TotalDays).ToString([Globalization.CultureInfo]::InvariantCulture) }
    return [Math]::Floor($span.TotalHours).ToString([Globalization.CultureInfo]::InvariantCulture)
}
function EventEpoch($date) {
    if ($null -eq $date) { return 'none' }
    return [DateTimeOffset]::new($date.ToUniversalTime()).ToUnixTimeSeconds().ToString([Globalization.CultureInfo]::InvariantCulture)
}
RunSection {
    try {
        if (-not $admin) { throw 'Privilege required' }
        $volume = Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -ErrorAction Stop
        if ($null -eq $volume) { throw 'No volume result' }
        $protection = Invoke-CimMethod -InputObject $volume -MethodName GetProtectionStatus -ErrorAction Stop
        if ($protection.ReturnValue -ne 0) { throw 'Protection query failed' }
        if ($protection.ProtectionStatus -eq 0) { Emit 'preboot' '0|'; return }
        if ($protection.ProtectionStatus -ne 1) { throw 'Unknown protection' }
        $ids = Invoke-CimMethod -InputObject $volume -MethodName GetKeyProtectors -Arguments @{KeyProtectorType=[uint32]0} -ErrorAction Stop
        if ($ids.ReturnValue -ne 0) { throw 'Protector query failed' }
        $types = @(foreach ($id in $ids.VolumeKeyProtectorID) {
            $type = Invoke-CimMethod -InputObject $volume -MethodName GetKeyProtectorType -Arguments @{VolumeKeyProtectorID=$id} -ErrorAction Stop
            if ($type.ReturnValue -ne 0) { throw 'Protector type query failed' }
            [string]$type.KeyProtectorType
        })
        Emit 'preboot' ('1|' + ($types -join ','))
    } catch { Emit 'preboot' 'unknown' }
}
RunSection {
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        if ($defender.AMRunningMode -ne 'Normal' -or -not $defender.AntivirusEnabled -or -not $defender.AMServiceEnabled) { throw 'Defender not primary' }
        Emit 'signature_days' (Age $defender.AntivirusSignatureLastUpdated 'days')
        Emit 'full_scan_days' (Age $defender.FullScanEndTime 'days')
        try {
            $detections = @(Get-MpThreatDetection -ErrorAction Stop)
            $dates = @(foreach ($detection in $detections) {
                $date = $detection.InitialDetectionTime
                if ($null -eq $date -or $date -isnot [DateTime] -or $date.Year -lt 2000 -or $date.ToUniversalTime() -gt $now) { throw 'Invalid detection date' }
                $date.ToUniversalTime()
            })
            Emit 'antimalware_detection_epoch' (EventEpoch ($dates | Sort-Object -Descending | Select-Object -First 1))
        } catch { Emit 'antimalware_detection_epoch' 'unknown' }
    } catch {
        Emit 'signature_days' 'unknown'; Emit 'full_scan_days' 'unknown'
        Emit 'antimalware_detection_epoch' 'unknown'
    }
}
# Event 104 of the System log is also written when another log is cleared. The name of the cleared
# log is in the event data (UserData/LogFileCleared/Channel), not in the System header, whose
# Channel is the log that holds the event. An event of another provider gives $null: it is not a
# clear event. An event of Microsoft-Windows-Eventlog whose cleared log is empty or unreadable gives
# '', and the client counts that as a clear of an unknown log.
function ClearedLogName([string]$xml) {
    try {
        $doc = [xml]$xml
        $provider = $doc.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']/*[local-name()='Provider']")
        if ($null -eq $provider -or $provider.GetAttribute('Name') -ne 'Microsoft-Windows-Eventlog') { return $null }
        $node = $doc.SelectSingleNode("/*[local-name()='Event']/*[local-name()='UserData']/*[local-name()='LogFileCleared']/*[local-name()='Channel']")
        if ($null -eq $node) { return '' }
        return ([string]$node.InnerText) -replace '[^A-Za-z0-9 _-]', ''
    } catch { return '' }
}
function EventDate($log, $xpath, $newest) {
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new($log, [Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
    $query.ReverseDirection = $newest
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        $event = $reader.ReadEvent()
        if ($null -eq $event) { return $null }
        try { return $event.TimeCreated } finally { $event.Dispose() }
    } finally { $reader.Dispose() }
}
RunSection {
    try { Emit 'security_log_cleared_epoch' (EventEpoch (EventDate 'Security' '*[System[EventID=1102]]' $true)) }
    catch { Emit 'security_log_cleared_epoch' 'unknown' }
}
RunSection {
    # Each oldest record is read once. Both outputs come from it.
    $oldestSecurity = $null; $oldestSystem = $null; $oldestRead = $false
    try {
        if (-not $admin) { throw 'Privilege required' }
        $oldestSecurity = EventDate 'Security' '*' $false
        $oldestSystem = EventDate 'System' '*' $false
        $oldestRead = $true
    } catch { }
    try {
        if (-not $oldestRead) { throw 'Unreadable oldest record' }
        Emit 'log_retention' ((Age $oldestSecurity 'days') + '|' + (Age $oldestSystem 'days'))
    } catch { Emit 'log_retention' 'unknown' }
    try {
        if (-not $oldestRead) { throw 'Unreadable oldest record' }
        Emit 'log_oldest_epochs' ((EventEpoch $oldestSecurity) + '|' + (EventEpoch $oldestSystem))
    } catch { Emit 'log_oldest_epochs' 'unknown' }
    # InstallTime is a FILETIME (QWORD); InstallDate is Unix seconds (DWORD). Both are readable without elevation.
    # Each has its own try, so a bad InstallTime falls back to InstallDate.
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $install = 'unknown'
    try {
        $time = RegValue $key 'InstallTime'
        if ($time -match '^[0-9]+$' -and [long]$time -gt 0) {
            $stamp = [DateTime]::FromFileTimeUtc([long]$time)
            # A time before 2000-01-01 is not an install time; InstallDate then decides.
            if ($stamp.Year -ge 2000) { $install = EventEpoch $stamp }
        }
    } catch { }
    if ($install -eq 'unknown') {
        try {
            $date = RegValue $key 'InstallDate'
            if ($date -match '^[0-9]+$' -and [long]$date -ge 946684800) { $install = $date }
        } catch { }
    }
    Emit 'os_install_epoch' $install
    # The newest Security clear event is read once for log_cleared@1 and log_clear_events.
    $securityClear = $null; $securityClearRead = $false
    try {
        if (-not $admin) { throw 'Privilege required' }
        $securityClear = EventDate 'Security' '*[System[EventID=1102]]' $true
        $securityClearRead = $true
    } catch { }
    # log_cleared@1 keeps its read: the newest record of each log, as before.
    try {
        if (-not $securityClearRead) { throw 'Unreadable Security clear event' }
        $clears = @($securityClear; EventDate 'System' '*[System[EventID=104]]' $true) | Where-Object { $null -ne $_ }
        if (@($clears).Count -eq 0) { Emit 'log_cleared' 'null' }
        else { Emit 'log_cleared' (($clears | Sort-Object -Descending | Select-Object -First 1).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)) }
    } catch { Emit 'log_cleared' 'unknown' }
    # log_clear_events feeds log_oldest_record_days@3 only.
    try {
        if (-not $securityClearRead) { throw 'Unreadable Security clear event' }
        # Entries: 1102:<epoch> for the newest Security clear, 104:<epoch>:<Channel> for every System
        # clear event. Event 104 also records the clearing of other logs, so it names the log it cleared.
        $entries = @()
        if ($null -ne $securityClear) { $entries += ('1102:' + (EventEpoch $securityClear)) }
        $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('System', [Diagnostics.Eventing.Reader.PathType]::LogName, '*[System[EventID=104]]')
        $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        try {
            while ($null -ne ($event = $reader.ReadEvent())) {
                try {
                    $channel = ClearedLogName $event.ToXml()
                    if ($null -ne $channel) { $entries += ('104:' + (EventEpoch $event.TimeCreated) + ':' + $channel) }
                } finally { $event.Dispose() }
            }
        } finally { $reader.Dispose() }
        if ($entries.Count -eq 0) { Emit 'log_clear_events' 'none' } else { Emit 'log_clear_events' ($entries -join ';') }
    } catch { Emit 'log_clear_events' 'unknown' }
}
RunSection {
    try {
        if (-not $admin) { throw 'Privilege required' }
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PactAudit {
    [StructLayout(LayoutKind.Sequential)]
    public struct Policy { public Guid Subcategory; public uint Flags; public Guid Category; }
    [DllImport("advapi32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.U1)]
    public static extern bool AuditQuerySystemPolicy(ref Guid guid, uint count, out IntPtr policy);
    [DllImport("advapi32.dll")] public static extern void AuditFree(IntPtr buffer);
    public static uint ProcessCreation() {
        Guid guid = new Guid("0cce922b-69ae-11d9-bed3-505054503030");
        IntPtr buffer;
        if (!AuditQuerySystemPolicy(ref guid, 1, out buffer)) { throw new System.ComponentModel.Win32Exception(); }
        try { return ((Policy)Marshal.PtrToStructure(buffer, typeof(Policy))).Flags; }
        finally { AuditFree(buffer); }
    }
}
'@ -ErrorAction Stop
        $flags = [PactAudit]::ProcessCreation()
        $commandLine = PolicyValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
        Emit 'process_audit' ([string]$flags + '|' + $commandLine)
    } catch { Emit 'process_audit' 'unknown' }
}
RunSection {
    $machine = PolicyValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    try {
        $users = @(foreach ($userRoot in ScreenUserRoots $identity.IsSystem) {
            PolicyValue ($userRoot + '\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging') 'EnableScriptBlockLogging'
        })
        Emit 'powershell_logging' ($machine + '|' + ($users -join ';'))
    } catch { Emit 'powershell_logging' ($machine + '|!') }
}
RunSection {
    try {
        $au = New-Object -ComObject Microsoft.Update.AutoUpdate
        $settings = $au.Settings
        $disabled = PolicyValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
        if ($disabled -eq '!') { throw 'Unreadable automatic update policy' }
        if ($disabled -notin @('', '0', '1')) { throw 'Invalid automatic update policy' }
        $paused = $false
        $now = [DateTime]::UtcNow
        $expiry = PolicyValue 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime'
        if ($expiry -eq '!') { throw 'Unreadable update pause' }
        foreach ($kind in @('Feature', 'Quality')) {
            $status = PolicyValue 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings' ('Paused' + $kind + 'Status')
            if ($status -notin @('', '0', '1', '2')) { throw 'Unreadable effective update pause' }
            $policyPaused = $false
            $undatedPause = $false
            foreach ($root in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update', 'HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Update')) {
                $flagName = 'Pause' + $kind + 'Updates'
                $startName = $flagName + 'StartTime'
                if ($root.EndsWith('default\Update')) {
                    $flag = PolicyValue ($root + '\' + $flagName) 'value'
                    $start = PolicyValue ($root + '\' + $startName) 'value'
                } else {
                    $flag = PolicyValue $root $flagName
                    $start = PolicyValue $root $startName
                }
                if ($flag -notin @('', '0', '1') -or $start -eq '!') { throw 'Unreadable update pause policy' }
                if ($start -ne '') {
                    $date = [DateTimeOffset]::Parse($start, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
                    if ($date -le $now -and $date.AddDays(35) -gt $now) { $policyPaused = $true }
                } elseif ($flag -eq '1') { $undatedPause = $true }
            }
            $end = PolicyValue 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' ('Pause' + $kind + 'UpdatesEndTime')
            if ($end -eq '!') { throw 'Unreadable update pause' }
            if ($status -eq '1') { $paused = $true }
            elseif ($status -eq '') {
                if ($undatedPause) { throw 'Unknown update pause age' }
                if ($policyPaused) { $paused = $true }
                foreach ($until in @($expiry, $end)) {
                    if ($until -ne '' -and [DateTimeOffset]::Parse($until, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime -gt $now) { $paused = $true }
                }
            }
        }
        if ($disabled -eq '1' -or $paused -or $settings.NotificationLevel -eq 1) { Emit 'os_auto_updates' 'off' }
        elseif ($settings.NotificationLevel -in @(2,3,4)) { Emit 'os_auto_updates' 'on' }
        else { Emit 'os_auto_updates' 'unknown' }
    } catch { Emit 'os_auto_updates' 'unknown' }
}
RunSection {
    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        if ($status.AMRunningMode -ne 'Normal' -or $null -eq $status.RealTimeProtectionEnabled) { throw 'Defender unavailable' }
        if ($status.RealTimeProtectionEnabled) { Emit 'antimalware_realtime' 'on' }
        else { Emit 'antimalware_realtime' 'off' }
    } catch { Emit 'antimalware_realtime' 'unknown' }
    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        if ($status.AMRunningMode -ne 'Normal' -or -not $status.AMServiceEnabled) { throw 'Defender unavailable' }
        $threats = @(Get-MpThreat -ErrorAction Stop)
        foreach ($threat in $threats) { if ($null -eq $threat.IsActive) { throw 'Missing threat state' } }
        Emit 'antimalware_active_threats' ([string]@($threats | Where-Object { $_.IsActive }).Count)
    } catch { Emit 'antimalware_active_threats' 'unknown' }
}
RunSection {
    try {
        $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
        Emit 'uptime_days' (Age $boot 'days')
    } catch { Emit 'uptime_days' 'unknown' }
}
RunSection {
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PactModals {
    [DllImport("netapi32.dll")] static extern int NetUserModalsGet(string server, int level, out IntPtr buffer);
    [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr buffer);
    public static int MinPasswordLength() {
        IntPtr buffer;
        int status = NetUserModalsGet(null, 0, out buffer);
        if (status != 0) { throw new System.ComponentModel.Win32Exception(status); }
        try { return Marshal.ReadInt32(buffer, 0); }
        finally { NetApiBufferFree(buffer); }
    }
}
'@ -ErrorAction Stop
        $raw = [PactModals]::MinPasswordLength()
        if ($raw -lt 0) { throw 'Unreadable minimum length' }
        Emit 'password_min_length' ($raw.ToString([Globalization.CultureInfo]::InvariantCulture))
    } catch { [Console]::Error.WriteLine('password_min_length: ' + $_.Exception.Message); Emit 'password_min_length' 'unknown' }
}
RunSection {
    try {
        $account = $identity
        if ($identity.IsSystem) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PactConsoleToken {
    [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSQueryUserToken(uint session, out IntPtr token);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr token);
}
'@ -ErrorAction Stop
            $token = [IntPtr]::Zero
            if (-not [PactConsoleToken]::WTSQueryUserToken([PactConsoleToken]::WTSGetActiveConsoleSessionId(), [ref]$token)) { throw 'No console user token' }
            try { $account = [Security.Principal.WindowsIdentity]::new($token) }
            finally { [PactConsoleToken]::CloseHandle($token) | Out-Null }
        }
        try {
            if ($null -eq $account.Groups) { throw 'No token groups' }
            if (@($account.Groups | Where-Object { $_.Value -eq 'S-1-5-32-544' }).Count -gt 0) { Emit 'work_account' 'admin' }
            else { Emit 'work_account' 'standard' }
        } finally { if ($identity.IsSystem) { $account.Dispose() } }
    } catch { Emit 'work_account' 'unknown' }
}

# Reads a user file. A SYSTEM run reads it only when the open handle names the path it was given and the file has one link.
function ReadUserText($path) {
    if ($identity.IsSystem -and -not ('PactUserFile' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class PactUserFile {
    [StructLayout(LayoutKind.Sequential)]
    public struct ByHandleInfo {
        public uint Attributes;
        public uint CreatedLow; public uint CreatedHigh;
        public uint AccessedLow; public uint AccessedHigh;
        public uint WrittenLow; public uint WrittenHigh;
        public uint Volume;
        public uint SizeHigh; public uint SizeLow;
        public uint Links;
        public uint IndexHigh; public uint IndexLow;
    }
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern uint GetLongPathNameW(string path, StringBuilder longPath, uint size);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleInfo info);
    public static string FinalPath(SafeFileHandle file) {
        StringBuilder path = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandleW(file, path, (uint)path.Capacity, 0);
        if (length == 0 || length >= path.Capacity) { throw new System.ComponentModel.Win32Exception(); }
        return path.ToString();
    }
    public static string Normal(string path) {
        return System.IO.Path.GetFullPath(path.Replace('/', '\\')).TrimEnd('\\');
    }
    public static string LongPath(string path) {
        StringBuilder longPath = new StringBuilder(32768);
        uint length = GetLongPathNameW(Normal(path), longPath, (uint)longPath.Capacity);
        if (length == 0 || length >= longPath.Capacity) { throw new System.ComponentModel.Win32Exception(); }
        return longPath.ToString();
    }
    public static uint Links(SafeFileHandle file) {
        ByHandleInfo info;
        if (!GetFileInformationByHandle(file, out info)) { throw new System.ComponentModel.Win32Exception(); }
        return info.Links;
    }
    public static string WithoutPrefix(string path) {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) { return @"\\" + path.Substring(8); }
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) { return path.Substring(4); }
        return path;
    }
}
'@ -ErrorAction Stop
    }
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        if ($identity.IsSystem) {
            $handle = $stream.SafeFileHandle
            $opened = [PactUserFile]::Normal([PactUserFile]::WithoutPrefix([PactUserFile]::FinalPath($handle)))
            if (-not [string]::Equals($opened, [PactUserFile]::LongPath($path), [StringComparison]::OrdinalIgnoreCase)) { throw 'Linked user file' }
            if ([PactUserFile]::Links($handle) -ne 1) { throw 'Linked user file' }
        }
        return ([IO.StreamReader]::new($stream)).ReadToEnd()
    } finally { $stream.Dispose() }
}
function ReadJson($path) {
    if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return [pscustomobject]@{} }
    $json = (ReadUserText $path) | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $json -or $json -isnot [pscustomobject]) { throw 'Invalid JSON object' }
    return $json
}
function BrowserPolicy($machinePath, $userPath, $names) {
    $result = @{}
    foreach ($name in @($names | Sort-Object { if ($_ -eq 'SafeBrowsingProtectionLevel') { 0 } else { 1 } })) {
        $machine = PolicyValue $machinePath $name
        if ($machine -eq '!') { throw 'Unreadable policy' }
        $value = $machine
        if ($value -eq '') { $value = PolicyValue $userPath $name }
        if ($value -eq '!') { throw 'Unreadable policy' }
        if ($value -ne '') {
            if ($name -eq 'SafeBrowsingProtectionLevel') {
                if ($value -notmatch '^[012]$') { throw 'Invalid protection level' }
                $result[$name] = [int]$value
                return $result
            } else {
                if ($value -notmatch '^[01]$') { throw 'Invalid policy flag' }
                $result[$name] = ($value -eq '1')
            }
        }
    }
    return $result
}
function ChromiumPrefs($path, $edge) {
    $prefs = ReadJson $path
    $projected = @{}
    if ($edge) {
        if ($null -ne $prefs.PSObject.Properties['edge']) {
            if ($prefs.edge -isnot [pscustomobject]) { throw 'Invalid Edge preferences' }
            if ($null -ne $prefs.edge.PSObject.Properties['smartscreen']) {
                if ($prefs.edge.smartscreen -isnot [pscustomobject]) { throw 'Invalid SmartScreen preferences' }
                if ($null -ne $prefs.edge.smartscreen.PSObject.Properties['enabled']) { $projected.edge = @{smartscreen=@{enabled=$prefs.edge.smartscreen.enabled}} }
            }
        }
    } elseif ($null -ne $prefs.PSObject.Properties['safebrowsing']) {
        if ($prefs.safebrowsing -isnot [pscustomobject]) { throw 'Invalid Safe Browsing preferences' }
        if ($null -ne $prefs.safebrowsing.PSObject.Properties['enabled']) { $projected.safebrowsing = @{enabled=$prefs.safebrowsing.enabled} }
    }
    return $projected
}
function BrowserDirs($root, $firefox) {
    if (-not (Test-Path -LiteralPath $root -ErrorAction Stop)) { return }
    if (((Get-Item -LiteralPath $root -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'External profile root' }
    foreach ($dir in Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop) {
        $isProfile = $firefox -or $dir.Name -eq 'Default' -or $dir.Name -like 'Profile *' -or $dir.Name -eq 'Guest Profile'
        $preferences = Test-Path -LiteralPath (Join-Path $dir.FullName 'Preferences') -ErrorAction Stop
        if ($isProfile -or $preferences) {
            if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'External profile' }
            $dir.FullName
        }
    }
}
function FirefoxRegistry($root) {
    $path = $root + '\SOFTWARE\Policies\Mozilla\Firefox'
    $result = @{}
    if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return $result }
    $key = Get-Item -LiteralPath $path -ErrorAction Stop
    $raw = $key.GetValue('Preferences', $null)
    if ($null -ne $raw) {
        $parsed = ($raw -join "`n") | ConvertFrom-Json -ErrorAction Stop
        if ($parsed -isnot [pscustomobject]) { throw 'Invalid Firefox policy' }
        foreach ($name in @('browser.safebrowsing.malware.enabled', 'browser.safebrowsing.phishing.enabled')) {
            if ($null -ne $parsed.PSObject.Properties[$name]) { $result[$name] = $parsed.$name }
        }
    }
    foreach ($name in @('browser.safebrowsing.malware.enabled', 'browser.safebrowsing.phishing.enabled')) {
        $old = PolicyValue ($path + '\Preferences') $name
        if ($old -eq '!') { throw 'Unreadable Firefox policy' }
        if ($old -ne '') {
            if ($result.ContainsKey($name)) { throw 'Conflicting Firefox policy formats' }
            if ($old -notmatch '^[01]$') { throw 'Invalid Firefox policy' }
            $result[$name] = [int]$old
        }
    }
    return $result
}
function FirefoxBrowser($homePath, $app, $userRoot) {
    $policy = @{}
    try {
        $machine = FirefoxRegistry 'HKLM:'
        $policy = @{policies=@{Preferences=$machine}}
        if ($userRoot -like 'Registry::HKEY_USERS*' -and -not (Test-Path -LiteralPath $userRoot -ErrorAction Stop)) { throw 'Unloaded user policy hive' }
        $user = FirefoxRegistry $userRoot
        foreach ($name in $user.Keys) { if (-not $machine.ContainsKey($name)) { $machine[$name] = $user[$name] } }
        if ($machine.Count -eq 0) { $policy = ReadJson (Join-Path (Split-Path $app) 'distribution\policies.json') }
        $root = Join-Path $homePath 'AppData\Roaming\Mozilla\Firefox'
        $ini = Join-Path $root 'profiles.ini'
        if (Test-Path -LiteralPath $ini -ErrorAction Stop) {
            foreach ($line in (ReadUserText $ini) -split "\r?\n") {
                if ($line.Trim() -match '^Path=(.*)$') {
                    $relative = $Matches[1].Replace('\', '/')
                    if (-not $relative.StartsWith('Profiles/') -or $relative.Split('/') -contains '..') { throw 'External Firefox profile' }
                }
                if ($line.Trim() -eq 'IsRelative=0') { throw 'Absolute Firefox profile' }
            }
        }
        $dirs = @(BrowserDirs (Join-Path $root 'Profiles') $true)
        if ($dirs.Count -eq 0) { return @{kind='firefox'; policy=$policy; prefs=''} }
        foreach ($dir in $dirs) {
            $lines = @()
            foreach ($file in @('prefs.js', 'user.js')) {
                $path = Join-Path $dir $file
                if (Test-Path -LiteralPath $path -ErrorAction Stop) {
                    $lines += @((ReadUserText $path) -split "\r?\n" | Where-Object { $_ -match 'browser\.safebrowsing\.(malware|phishing)\.enabled' })
                }
            }
            @{kind='firefox'; policy=$policy; prefs=($lines -join "`n")}
        }
    } catch { @{kind='firefox'; policy=$policy; unreadable=$true} }
}
function ChromiumBrowser($browser, $local, $userRoot) {
    $policy = @{}
    try {
        $suffix = '\SOFTWARE\Policies\' + $browser.Policy
        $names = @('SafeBrowsingProtectionLevel','SafeBrowsingEnabled')
        if ($browser.Kind -eq 'edge') { $names = @('SmartScreenEnabled') }
        $policy = BrowserPolicy ('HKLM:' + $suffix) ($userRoot + $suffix) $names
        if ($userRoot -like 'Registry::HKEY_USERS*' -and -not (Test-Path -LiteralPath $userRoot -ErrorAction Stop)) { throw 'Unloaded user policy hive' }
        $recommended = $null
        try { $recommended = BrowserPolicy ('HKLM:' + $suffix + '\Recommended') ($userRoot + $suffix + '\Recommended') $names } catch {}
        $dataRoot = Join-Path $local $browser.Data
        $override = PolicyValue ('HKLM:' + $suffix) 'UserDataDir'
        if ($override -eq '') { $override = PolicyValue ($userRoot + $suffix) 'UserDataDir' }
        if ($override -eq '!') { throw 'Unreadable user-data policy' }
        if ($override -ne '') {
            $variables = @{'${local_app_data}'=$local; '${roaming_app_data}'=(Join-Path (Split-Path $local) 'Roaming'); '${profile}'=(Split-Path (Split-Path $local)); '${windows}'=$env:windir}
            foreach ($name in $variables.Keys) { if ($variables[$name]) { $override = $override.Replace($name, $variables[$name]) } }
            if (-not [IO.Path]::IsPathRooted($override) -or $override -match '\$\{|%') { throw 'Unsupported user-data policy variable' }
            if (-not (Test-Path -LiteralPath $override -PathType Container -ErrorAction Stop)) { throw 'Missing user-data policy directory' }
            $dataRoot = $override
        }
        $dirs = @(BrowserDirs $dataRoot $false)
        if ($dirs.Count -eq 0) { return @{kind=$browser.Kind; policy=$policy; recommended=$recommended; prefs=@{}} }
        foreach ($dir in $dirs) {
            $prefs = ChromiumPrefs (Join-Path $dir 'Preferences') ($browser.Kind -eq 'edge')
            @{kind=$browser.Kind; policy=$policy; recommended=$recommended; prefs=$prefs}
        }
    } catch { @{kind=$browser.Kind; policy=$policy; unreadable=$true} }
}
RunSection {
    try {
        $screenPolicy = PolicyValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
        $screenLocal = PolicyValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
        Emit 'smartscreen' ($screenPolicy + '|' + $screenLocal)
        $items = @()
        $users = @(@{Home=$env:USERPROFILE; Root='HKCU:'})
        if ($identity.IsSystem) {
            $users = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special } | ForEach-Object {
                @{Home=$_.LocalPath; Root=('Registry::HKEY_USERS\' + $_.SID)}
            })
            if ($users.Count -eq 0) { throw 'No user profiles' }
        }
        foreach ($userInfo in $users) {
            $homePath = $userInfo.Home
            $userRoot = $userInfo.Root
            $local = Join-Path $homePath 'AppData\Local'
            foreach ($browser in @(
                @{Kind='chrome'; Exe='Google\Chrome\Application\chrome.exe'; Data='Google\Chrome\User Data'; Policy='Google\Chrome'},
                @{Kind='edge'; Exe='Microsoft\Edge\Application\msedge.exe'; Data='Microsoft\Edge\User Data'; Policy='Microsoft\Edge'},
                @{Kind='brave'; Exe='BraveSoftware\Brave-Browser\Application\brave.exe'; Data='BraveSoftware\Brave-Browser\User Data'; Policy='BraveSoftware\Brave'},
                @{Kind='firefox'; Exe='Mozilla Firefox\firefox.exe'; Data=''; Policy='Mozilla\Firefox'}
            )) {
                try {
                    $apps = @(foreach ($installRoot in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $local)) {
                        if ($installRoot) {
                            $candidate = Join-Path $installRoot $browser.Exe
                            if (Test-Path -LiteralPath $candidate -ErrorAction Stop) { $candidate }
                        }
                    })
                    if ($apps.Count -eq 0) { continue }
                    if ($browser.Kind -eq 'firefox') {
                        foreach ($app in $apps) { $items += @(FirefoxBrowser $homePath $app $userRoot) }
                    } else {
                        $items += @(ChromiumBrowser $browser $local $userRoot)
                    }
                } catch { $items += @{kind=$browser.Kind; unreadable=$true} }
            }
        }
        Emit 'browsers' (ConvertTo-Json -InputObject @($items) -Depth 15 -Compress)
    } catch { Emit 'browsers' 'unknown' }
}
