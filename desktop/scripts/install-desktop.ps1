# Install or update the open-pact desktop apps on Windows without scoop.
#
#   irm https://raw.githubusercontent.com/gaboe/open-pact/vX.Y.Z/desktop/scripts/install-desktop.ps1 | iex
#
# vX.Y.Z is the tag of the release to install. The script of a tag installs the latest release, or
# the release named in $env:OPEN_PACT_DESKTOP_VERSION.
#
# The apps are unsigned unless the release was built with Azure Artifact Signing, so Windows SmartScreen may warn the first time. The zip is checked
# against its line in the SHA256SUMS file of the same release before anything is replaced. The
# release signs SHA256SUMS with Cosign (see docs/client.md, "Verify a release").
#
# Run the same line again to update. Set $env:OPEN_PACT_DESKTOP_VERSION = '0.8.0' to install one
# version, $env:OPEN_PACT_INSTALL_DIR to change the folder (default
# %LOCALAPPDATA%\open-pact-desktop), and $env:OPEN_PACT_NO_OPEN = '1' to skip opening the client.
# With scoop, use 'scoop install open-pact-desktop' and 'scoop update open-pact-desktop' instead.
#
# The app that calls this script says what it is in $env:OPEN_PACT_INSTALL_KIND:
#   msi          the app was installed from the release MSI. Windows Installer owns its files, so this
#                script copies nothing. It downloads the release MSI, checks it against SHA256SUMS like
#                the zip, and runs it with msiexec in an elevated process (one UAC prompt). Windows
#                Installer closes the running app and opens it again.
#   msi-machine  the app runs from a zip or from Scoop, and the computer gets the release MSI for the
#                whole computer. The same download, check and prompt; the running app stays as it is.
#   zip          the files of the install folder are replaced, and no administrator is needed.
# Without the variable it is zip, with one exception: an app of a release before the variable (v0.10.2
# and older) sets only $env:OPEN_PACT_INSTALL_DIR. When the registry of Windows Installer registers the
# open-pact MSI for exactly that folder (HKLM\SOFTWARE\open-pact\open-pact-client InstallLocation, or the
# default folder of an MSI that recorded none), the kind is msi. The one-line command of this file, with
# no variables, is zip: a folder name alone decides nothing.
#
# When $env:OPEN_PACT_UPDATE_OUTCOME names a file, the script writes how it ended there as JSON
# ({"outcome": "updated" | "failed", "version": "...", "error": "...", "kind": "msi" | "msi-machine" |
# "zip", "cause": "" | "uac-cancelled"}). The name holds the process id of the app that started the
# script, so the result belongs to that app alone: it reads the file when the script ends, and any
# window of the app takes it after that process is gone.
# When msiexec ends with 3010 (Windows has to restart), the script writes the file that
# $env:OPEN_PACT_RESTART_PENDING names ({"version": "...", "time": "...", "boot": N}); an app of v0.10.2 or older
# (it names only its folder) gets the same file for both apps in %LOCALAPPDATA%\open-pact and the exit
# code too, so its restart is not lost. That file is a state: the
# app counts it until Windows has started again, and no reader removes it before. "boot" is the boot
# counter of Windows (BootId, see Get-BootId): the app compares it for equality, so no change of the
# clock hides a restart that is due or keeps one that Windows has done. The script also
# ends with the exit code 3010, so the app knows the restart is due even when that file could not be
# written.
# Every file is written whole to a temp file in the same folder and then put in place: [IO.File]::Replace
# onto a file that is there (its backup argument is [NullString]::Value: in Windows PowerShell 5.1 a
# plain $null becomes an empty string, which .NET rejects as a path), [IO.File]::Move onto none, never a delete first. A busy file is tried up to
# 5 times, 200 ms apart. When the outcome file still could not be written, the script ends with the exit
# code 4002 and the app says that the result could not be recorded.
# The app also sets $env:OPEN_PACT_FROM_APP = '1' on every call, whether or not it has a place for the outcome
# file (no %LOCALAPPDATA%): the script then ends with its real exit code (3010 for a restart, 4002 for a
# result that could not be recorded) in every case, so a restart reaches the app that has no file. A script
# that is run by hand sets none of the variables: it writes no file and never calls exit, so it never closes
# the window of its user.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Fail($message) { throw "open-pact: $message" }

$repo = if ($env:OPEN_PACT_REPOSITORY) { $env:OPEN_PACT_REPOSITORY } else { 'gaboe/open-pact' }
$apps = @('open-pact', 'open-pact-admin')
$msiName = 'open-pact-client-x86_64-pc-windows-msvc.msi'

# The one quoting function for every text that goes into a PowerShell command of an administrator
# process: it doubles each character that PowerShell reads as a single quote (U+0027 and the
# typographic U+2018, U+2019, U+201A and U+201B), so a path, a hash or a name stays data. The pattern
# holds the characters as escapes, because Windows PowerShell reads a script without a byte order
# mark in the code page of the computer.
function ConvertTo-PsLiteral([string]$text) {
  return "'" + [regex]::Replace($text, "['\u2018\u2019\u201A\u201B]", '$0$0') + "'"
}

# Downloads `$asset` to `$path` and checks it against its line in the SHA256SUMS file of the same release.
function Get-VerifiedAsset($asset, $path) {
  Write-Host "Downloading $($asset.name)"
  Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $path -UseBasicParsing
  try { $sums = (Invoke-WebRequest -Uri ($asset.browser_download_url -replace '/[^/]+$', '/SHA256SUMS') -UseBasicParsing).Content }
  catch { Fail 'the release has no SHA256SUMS file.' }
  $sumsText = if ($sums -is [byte[]]) { [Text.Encoding]::UTF8.GetString($sums) } else { [string]$sums }
  $want = $null
  foreach ($line in ($sumsText -split '\r?\n')) {
    $parts = $line.Trim() -split '\s+'
    if ($parts.Count -ge 2 -and $parts[1].TrimStart('*') -eq $asset.name) { $want = $parts[0].ToLowerInvariant() }
  }
  $got = (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
  if (-not $want -or $want -ne $got) { Fail 'the download does not match its checksum. Nothing was installed.' }
  Write-Host 'Checksum matches.'
  return $got
}

# The UpgradeCode of the release MSI (packaging/windows/open-pact-client.wxs) as Windows Installer keeps
# it under HKLM\SOFTWARE\Classes\Installer\UpgradeCodes. The key has a value while a product with this
# UpgradeCode is installed.
$msiPackedUpgradeCode = '275C7B1E3D318264FA3F54C37860306F'
# True when `$folder` is the folder of the registered open-pact MSI: the InstallLocation that the MSI
# records in HKLM\SOFTWARE\open-pact\open-pact-client, or the default folder
# %ProgramW6432%\open-pact-client of an MSI that recorded none (the packages before the record). Case
# and a trailing backslash do not matter. A computer without the registration, or an unreadable
# registry, says no.
function Test-RegisteredMsiFolder([string]$folder) {
  if (-not $folder) { return $false }
  $want = $folder.TrimEnd('\')
  try {
    $installed = $false
    $candidates = New-Object Collections.Generic.List[string]
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
      $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
      try {
        $record = $machine.OpenSubKey('SOFTWARE\open-pact\open-pact-client')
        if ($record) {
          try { $location = $record.GetValue('InstallLocation') } finally { $record.Dispose() }
          if ($location -is [string] -and $location.Trim()) { $candidates.Add($location) }
        }
        if ($view -eq [Microsoft.Win32.RegistryView]::Registry64) {
          $codes = $machine.OpenSubKey('SOFTWARE\Classes\Installer\UpgradeCodes\' + $msiPackedUpgradeCode)
          if ($codes) { try { $installed = $codes.GetValueNames().Count -gt 0 } finally { $codes.Dispose() } }
        }
      } finally { $machine.Dispose() }
    }
    if ($installed -and $env:ProgramW6432) { $candidates.Add((Join-Path $env:ProgramW6432 'open-pact-client')) }
    foreach ($candidate in $candidates) {
      if ($candidate.TrimEnd('\') -ieq $want) { return $true }
    }
  } catch { }
  return $false
}

# What the app is: it says so, and a call without the variable falls back to the registered MSI folder.
$kind = $env:OPEN_PACT_INSTALL_KIND
if ($kind) {
  if (@('msi', 'msi-machine', 'zip') -notcontains $kind) { Fail "unknown install kind '$kind'." }
} else {
  # An app of a release before OPEN_PACT_INSTALL_KIND (v0.10.2 and older) names only the folder that
  # it runs from. The folder is the MSI's when Windows Installer has registered the MSI for that very
  # folder: the folder name alone decides nothing.
  $kind = if (Test-RegisteredMsiFolder $env:OPEN_PACT_INSTALL_DIR) { 'msi' } else { 'zip' }
}
$viaMsi = $kind -ne 'zip'
$forComputer = $kind -eq 'msi-machine'
# An app of v0.10.2 or older: it names only its folder, so it passes no outcome file and no restart
# file, and it reads no marker of ours. It still starts the script and waits for it, so a restart that
# the MSI asks for reaches the next start of the new version by a marker in the default place (the
# folder that the new app reads). The script ends with 0 for such an app: it reads every other code as
# an error, and it would show the error beside a successful install.
$legacyMsiApp = $viaMsi -and -not $env:OPEN_PACT_INSTALL_KIND

# What happened, for the app that opens next. A write that fails changes nothing else.
$outcomeVersion = if ($env:OPEN_PACT_DESKTOP_VERSION) { $env:OPEN_PACT_DESKTOP_VERSION.TrimStart('v') } else { $null }
# Set to a code when the cause has one that the app words itself, so the app shows no English
# sentence inside a text of another language ('uac-cancelled').
$cause = ''
# Writes $json to $path whole: a temp file in the same folder, then Replace onto a file that is there
# and Move onto none (never a delete of the target first), up to 5 times with 200 ms between them.
# Returns $true when the file is in place; a final failure is logged and returns $false.
function Write-Atomic($path, $json) {
  try {
    [void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path))
    $temp = "$path.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
      [IO.File]::WriteAllText($temp, $json, (New-Object Text.UTF8Encoding($false)))
      for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
          if (Test-Path -LiteralPath $path) { [IO.File]::Replace($temp, $path, [NullString]::Value) } else { [IO.File]::Move($temp, $path) }
          return $true
        } catch {
          if ($attempt -eq 5) { Write-Host "open-pact: could not write $($path): $($_.Exception.Message)" } else { Start-Sleep -Milliseconds 200 }
        }
      }
      return $false
    } finally { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
  } catch {
    Write-Host "open-pact: could not write $($path): $($_.Exception.Message)"
    return $false
  }
}
# The result of this run, for the app that started it. $true when nothing had to be written or it is
# in place.
function Write-Outcome($outcome, $text) {
  if (-not $env:OPEN_PACT_UPDATE_OUTCOME -or -not $outcomeVersion) { return $true }
  $json = ConvertTo-Json -Compress @{ outcome = $outcome; version = $outcomeVersion; error = [string]$text; kind = $kind; cause = $cause }
  return (Write-Atomic $env:OPEN_PACT_UPDATE_OUTCOME $json)
}
# The boot counter of Windows: BootId of the prefetcher, a number that rises by one at each boot. The
# app reads the same value. $null when Windows does not give it (the app then compares times).
function Get-BootId {
  try {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    $value = (Get-ItemProperty -LiteralPath $key -Name BootId -ErrorAction Stop).BootId
    if ($null -ne $value) { return ([int64]$value -band 4294967295) }
  } catch {}
  return $null
}
# A restart of Windows is due: the state that the app counts until Windows has started again.
# The app names the file in $env:OPEN_PACT_RESTART_PENDING. An app that is older than the variable names
# none: its restart goes to the files that the new app reads for each of the two apps.
function Write-RestartPending {
  if (-not $outcomeVersion) { return $true }
  $paths = @()
  if ($env:OPEN_PACT_RESTART_PENDING) { $paths = @($env:OPEN_PACT_RESTART_PENDING) }
  elseif ($legacyMsiApp -and $env:LOCALAPPDATA) {
    $data = Join-Path $env:LOCALAPPDATA 'open-pact'
    $paths = @((Join-Path $data 'restart-pending-client.json'), (Join-Path $data 'restart-pending-admin.json'))
  }
  if (-not $paths) { return $true }
  $record = @{ version = $outcomeVersion; time = [DateTime]::UtcNow.ToString('o') }
  $boot = Get-BootId
  if ($null -ne $boot) { $record['boot'] = $boot }
  $json = ConvertTo-Json -Compress $record
  $written = $true
  foreach ($path in $paths) { if (-not (Write-Atomic $path $json)) { $written = $false } }
  return $written
}
# The exit code of the script for the app: 3010 when Windows has to restart, 4002 when the result
# could not be recorded. Only a script that an app started exits; the one-line command never closes
# the window of its user.
$exitCode = 0

$work = Join-Path ([IO.Path]::GetTempPath()) ("open-pact-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  if ($env:OPEN_PACT_DESKTOP_VERSION) {
    $api = "https://api.github.com/repos/$repo/releases/tags/v$($env:OPEN_PACT_DESKTOP_VERSION)"
  } else {
    $api = "https://api.github.com/repos/$repo/releases/latest"
  }
  try { $release = Invoke-RestMethod -Uri $api -Headers @{ 'User-Agent' = 'open-pact-installer' } }
  catch { Fail "no such release on GitHub: $(if ($env:OPEN_PACT_DESKTOP_VERSION) { $env:OPEN_PACT_DESKTOP_VERSION } else { 'latest' })." }
  if (-not $outcomeVersion -and $release.tag_name) { $outcomeVersion = ([string]$release.tag_name).TrimStart('v') }
  if ($viaMsi) {
    $asset = $release.assets | Where-Object { $_.name -eq $msiName } | Select-Object -First 1
    if (-not $asset) { Fail 'the release has no installer package (MSI) for Windows.' }
  } else {
    $asset = $release.assets | Where-Object { $_.name -match '^open-pact-desktop-[^/]+-windows-x64\.zip$' } | Select-Object -First 1
    if (-not $asset) { Fail 'the release has no desktop apps for Windows.' }
  }

  $zip = Join-Path $work $asset.name
  $hash = Get-VerifiedAsset $asset $zip

  if ($viaMsi) {
    # Windows Installer owns Program Files. The package is copied into a folder that only
    # administrators can write, and checked again there: the first copy sits where any process of
    # this user can write, and the confirmation of the prompt can take a long time. Windows Installer
    # keeps that folder as the source for repairs. Only the newest folder stays: the folders of older
    # updates and of failed attempts go. Every text that goes into the administrator script goes
    # through ConvertTo-PsLiteral, and the script goes to PowerShell with -EncodedCommand.
    $inner = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$source = @SOURCE@
$want = @HASH@
$name = @NAME@
$attempt = @ATTEMPT@
if ($attempt -notmatch '^[0-9a-f]{32}$') { exit 1 }
$data = [Environment]::GetFolderPath('CommonApplicationData')
$prefix = 'open-pact-install-'
$folder = Join-Path $data ($prefix + $attempt)
$failedLog = Join-Path $data ($prefix + 'failed-' + $attempt + '.log')
$stateFile = Join-Path $data 'open-pact-install-state.json'
$admin = @('S-1-5-18', 'S-1-5-32-544')
# When the install in $path ended: the last write of its log (msiexec writes it until it ends), or
# the creation of the folder when there is no log.
function Get-InstallTime($path) {
  $log = Join-Path $path 'install.log'
  $item = if (Test-Path -LiteralPath $log) { Get-Item -LiteralPath $log -Force } else { Get-Item -LiteralPath $path -Force }
  return $item.LastWriteTimeUtc
}
# True when an administrator owns the item and it is no link: only such an item is ours to read or delete.
function Test-AdminItem($path) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
  if (-not $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
  $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
  return ($admin -contains $owner)
}
# True when `$path` is a real folder that an administrator owns, and no other account can write to
# it, delete from it or change its rights. CreateDirectory gives its rights to a folder that it
# makes, and returns a folder that is already there with the rights it had: another account may
# have made it first, so the check reads the folder that CreateDirectory returned.
function Test-ProtectedFolder($path) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
  if (-not $item -or -not $item.PSIsContainer -or -not (Test-AdminItem $path)) { return $false }
  $unsafe = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
  foreach ($rule in (Get-Acl -LiteralPath $path).Access) {
    if ($rule.AccessControlType -ne 'Allow' -or -not ($rule.FileSystemRights -band $unsafe)) { continue }
    try { $who = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { return $false }
    if ($admin -notcontains $who) { return $false }
  }
  return $true
}
$code = 1
$keep = $false
$trusted = $false
$log = $null
try {
  $security = New-Object Security.AccessControl.DirectorySecurity
  $security.SetAccessRuleProtection($true, $false)
  $security.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  foreach ($sid in $admin) {
    $account = New-Object Security.Principal.SecurityIdentifier($sid)
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($account, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
  }
  $made = [IO.Directory]::CreateDirectory($folder, $security)
  # Nothing is written, copied or run before the folder is known to be ours.
  if (-not (Test-ProtectedFolder $made.FullName)) { $code = 4001 }
  else {
    $trusted = $true
    $msi = Join-Path $folder $name
    Copy-Item -LiteralPath $source -Destination $msi
    if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant() -ne $want) { $code = 4000 }
    else {
      $log = Join-Path $folder 'install.log'
      $msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
      # Only msiexec is waited for: an app that Windows opens again must not hold the result back.
      $run = Start-Process -FilePath $msiexec -ArgumentList ('/i "' + $msi + '" /qn /norestart /l*v "' + $log + '"') -PassThru
      $null = $run.Handle
      $run.WaitForExit()
      $code = $run.ExitCode
      if ($code -eq 0 -or $code -eq 3010) { $keep = $true }
    }
  }
} catch { $code = 1 }
finally {
  if ($keep) {
    # The newest folder is the source of the repair. A folder that an earlier finished install left
    # goes, and only one that the state file of an administrator lists: a folder that merely has such
    # a name is not ours. Each name must be of the form of an attempt, and its folder must belong to
    # an administrator and be no link. Two attempts that finish together take turns on the state
    # file: the read, the delete and the write run under one named mutex, and the second attempt waits.
    $note = Join-Path $folder 'state-note.log'
    $mutex = $null
    $held = $false
    try {
      $mutex = New-Object Threading.Mutex($false, 'Global\open-pact-msi-state')
      try { $held = $mutex.WaitOne() } catch [Threading.AbandonedMutexException] { $held = $true }
      # The folder of the install that ended last stays: it is the source of the repair of the product
      # that is installed. The order of the state file is the order of these writes, which can differ
      # from the order of the installs, so the time of each install decides: a later install that is
      # listed already stays, and this folder goes in its place.
      $newest = $prefix + $attempt
      $newestTime = Get-InstallTime $folder
      $older = New-Object Collections.Generic.List[string]
      if (Test-AdminItem $stateFile) {
        $old = @((Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json).finished)
        foreach ($listed in $old) {
          if ($listed -isnot [string] -or $listed -notmatch '^open-pact-install-[0-9a-f]{32}$' -or $listed -eq ($prefix + $attempt)) { continue }
          $path = Join-Path $data $listed
          if (-not (Test-AdminItem $path)) { continue }
          $time = Get-InstallTime $path
          if ($time -gt $newestTime) { $older.Add($newest); $newest = $listed; $newestTime = $time } else { $older.Add($listed) }
        }
      }
      foreach ($goes in $older) {
        $path = Join-Path $data $goes
        if (Test-AdminItem $path) { Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue }
      }
      # The write is guarded like the read. A path that an administrator does not own, or a link, is
      # never written through: it is removed (the removal drops the entry and not what a link points
      # to), and only a plain file or a link goes. The new file is created with CreateNew, which
      # fails when anything is in the way. When the path cannot be cleared, no write happens and the
      # note names why.
      $existing = Get-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
      $clear = $true
      if ($existing -and -not (Test-AdminItem $stateFile)) {
        if ($existing.PSIsContainer -and -not ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
          $clear = $false
          Add-Content -LiteralPath $note -Value 'The state file was skipped: its path is a folder, or it belongs to no administrator and is no plain file.'
        } else {
          try { Remove-Item -LiteralPath $stateFile -Force -ErrorAction Stop }
          catch { $clear = $false; Add-Content -LiteralPath $note -Value ('The state file was skipped: it could not be removed (' + $_.Exception.Message + ').') }
        }
      } elseif ($existing) {
        Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
      }
      if ($clear) {
        $state = ConvertTo-Json -Compress @{ finished = @($newest) }
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($state)
        try {
          $stream = [IO.File]::Open($stateFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
          try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        } catch { Add-Content -LiteralPath $note -Value ('The state file was not written: ' + $_.Exception.Message) }
      }
    } catch { }
    finally { if ($mutex) { if ($held) { try { $mutex.ReleaseMutex() } catch { } }; $mutex.Dispose() } }
  } else {
    # A failed attempt leaves its own log and no folder. A folder that failed the check is not ours:
    # it is left alone, and nothing of it is deleted.
    if ($trusted) {
      if ($log -and (Test-Path -LiteralPath $log)) { Copy-Item -LiteralPath $log -Destination $failedLog -Force -ErrorAction SilentlyContinue }
      if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
    }
  }
}
exit $code
'@
    $attempt = [Guid]::NewGuid().ToString('N')
    # One pass over the template: a value that holds a marker (a temp path with @HASH@ in it) is
    # inserted as text and never read again.
    $values = @{ SOURCE = (ConvertTo-PsLiteral $zip); HASH = (ConvertTo-PsLiteral $hash); NAME = (ConvertTo-PsLiteral $asset.name); ATTEMPT = (ConvertTo-PsLiteral $attempt) }
    $inner = [regex]::Replace($inner, '@(SOURCE|HASH|NAME|ATTEMPT)@', [Text.RegularExpressions.MatchEvaluator]{ param($found) $values[$found.Groups[1].Value] })
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($forComputer) {
      Write-Host 'Windows asks for confirmation once. open-pact is installed for the whole computer.'
    } elseif ($elevated) {
      Write-Host 'The update closes open-pact. Windows does not open an app that runs as administrator again: open it again yourself.'
    } else {
      Write-Host 'Windows asks for confirmation once. The update closes open-pact and opens it again.'
    }
    # Start-Process wraps the Win32Exception of a cancelled prompt in an InvalidOperationException in
    # Windows PowerShell 5.1, so the error code is lost. Process.Start keeps it: Win32 error 1223
    # (ERROR_CANCELLED) is the owner's "No" on the prompt.
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $powershell
    $startInfo.Arguments = '-NoProfile -EncodedCommand ' + $encoded
    $startInfo.Verb = 'runas'
    $startInfo.UseShellExecute = $true
    try {
      $install = [Diagnostics.Process]::Start($startInfo)
      $null = $install.Handle
      $install.WaitForExit()
    }
    catch {
      $reason = $_.Exception
      while ($reason -and $reason -isnot [ComponentModel.Win32Exception]) { $reason = $reason.InnerException }
      if ($reason -and $reason.NativeErrorCode -eq 1223) { $cause = 'uac-cancelled'; Fail 'the update was cancelled: the administrator confirmation did not go through.' }
      Fail "the administrator process did not start: $($_.Exception.Message)"
    }
    # The log of this attempt exists only when the installer ran and failed.
    $failedLog = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('open-pact-install-failed-' + $attempt + '.log')
    switch ($install.ExitCode) {
      0 {
        if ($forComputer) { Write-Host 'Installed for the whole computer.' }
        elseif ($elevated) { Write-Host 'Updated. Open open-pact again.' }
        else { Write-Host 'Updated. Windows opens open-pact again.' }
        if (-not (Write-Outcome 'updated' '')) { $exitCode = 4002 }
      }
      3010 {
        Write-Host 'Installed. Restart Windows to finish it.'
        # The restart is a state in its own file, and the exit code of this script says it too.
        [void](Write-RestartPending)
        $exitCode = 3010
      }
      1602 { Fail 'the update was cancelled.' }
      4000 { Fail 'the copy of the installer does not match its checksum. Nothing was installed.' }
      4001 { Fail 'the work folder of the installer is not protected: an account other than an administrator can change it. Nothing was installed.' }
      default {
        $where = if (Test-Path -LiteralPath $failedLog) { " Its log is $failedLog." } else { '' }
        Fail "the installer stopped with code $($install.ExitCode).$where"
      }
    }
    return
  }

  $staged = Join-Path $work 'app'
  Expand-Archive -Path $zip -DestinationPath $staged
  # open-pact-client-job.exe is in every archive since the job program exists. An older release
  # has none, and its install needs none: the job then runs open-pact-client.exe.
  foreach ($file in @('open-pact.exe', 'open-pact-admin.exe', 'open-pact-client.exe')) {
    if (-not (Test-Path (Join-Path $staged $file))) { Fail "the archive has no $file." }
  }

  # Only the ZIP install has a folder of its own to fill: the MSI installs where Windows Installer says,
  # so a call of the MSI kinds never reads %LOCALAPPDATA% (the computer-wide install runs without it).
  $dir = if ($env:OPEN_PACT_INSTALL_DIR) { $env:OPEN_PACT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'open-pact-desktop' }
  $target = [IO.Path]::GetFullPath($dir).TrimEnd('\')
  # One lock for every replacement of client files: the desktop app takes the same mutex when it
  # updates the client, so two installs never swap files of one folder at the same time. A Local name
  # is the same for every process of this session and has no Global security that another session
  # could not open.
  $lock = New-Object Threading.Mutex($false, 'Local\open-pact-install')
  $locked = $false
  # The old copies that this run moved aside. Only these are deleted at the end.
  $asides = New-Object Collections.Generic.List[string]
  try {
    try { $locked = $lock.WaitOne(60000) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { Fail 'another install of open-pact is still running. Try again in a minute. Nothing was installed.' }

    foreach ($app in $apps) {
      $running = Get-Process -Name $app -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ([IO.Path]::GetDirectoryName($_.Path).TrimEnd('\') -ieq $target) }
      if ($running) {
        Write-Host "Closing the running $app"
        $running | Stop-Process -Force
        $running | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
      }
    }

    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    # The Task Scheduler job runs open-pact-client-job.exe from this folder every minute, and Windows
    # refuses to overwrite or delete an exe that runs (os error 5). It renames one. So each file in the
    # way moves aside to a name of its own, the new file goes in, and the old file is deleted at the
    # end. A file that still runs stays as *.old. Only the *.old files of this run are deleted: another
    # run may still need its own.
    Get-ChildItem -Path $staged -File | ForEach-Object {
      $destination = Join-Path $dir $_.Name
      $aside = $null
      if (Test-Path -LiteralPath $destination) {
        $aside = "$destination.$([Guid]::NewGuid().ToString('N')).old"
        Move-Item -LiteralPath $destination -Destination $aside -Force
      }
      try { Copy-Item -LiteralPath $_.FullName -Destination $destination -Force }
      catch {
        if ($aside) { Move-Item -LiteralPath $aside -Destination $destination -Force }
        throw
      }
      if ($aside) { $asides.Add($aside) }
    }
  } finally {
    foreach ($old in $asides) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
    if ($locked) { $lock.ReleaseMutex() }
    $lock.Dispose()
  }

  $menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'open-pact'
  New-Item -ItemType Directory -Path $menu -Force | Out-Null
  $shell = New-Object -ComObject WScript.Shell
  foreach ($pair in @(@('open-pact', 'open-pact.exe'), @('open-pact admin', 'open-pact-admin.exe'))) {
    $link = $shell.CreateShortcut((Join-Path $menu "$($pair[0]).lnk"))
    $link.TargetPath = Join-Path $dir $pair[1]
    $link.WorkingDirectory = $dir
    $link.Save()
  }
  Write-Host "Installed in $dir. Start menu: open-pact, open-pact admin."
  if (-not (Write-Outcome 'updated' '')) { $exitCode = 4002 }
  if (-not $env:OPEN_PACT_NO_OPEN) { Start-Process -FilePath (Join-Path $dir 'open-pact.exe') }
} catch {
  if (-not (Write-Outcome 'failed' $_.Exception.Message)) { $exitCode = 4002 }
  throw
} finally {
  Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
  if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME)) { exit $exitCode }
}
