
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
