#Requires -Version 7
# Runs the machine package on a real Windows install, as an administrator. It
# builds the fixtures from five client versions, then runs the install sequence
# and checks the installed state after each step. Any mismatch throws. The
# package holds the client and the desktop app. The app of each fixture is a
# small WinForms program of its own version (Build-App), so the upgrade steps
# see a running GUI app with a top level window, as they see the real app, and
# the test needs no GPUI build. The stand-in registers for Restart Manager at
# start, as the real app does. The sequence also proves, with a SYSTEM job and
# a SYSTEM msiexec (how Intune and Group Policy install), that an upgrade keeps
# the SYSTEM job on the new client and that the job rewrites its own task.
param(
    [Parameter(Mandatory)][string]$Work
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..' '..' '..')).Path
. (Join-Path $root 'scripts' 'packaging' 'msi-tools.ps1')

$buildMsi = Join-Path $root 'scripts' 'packaging' 'build-msi.ps1'
# Each version has its own copy of the job program, made by the same cargo build as its console
# client copy (see Build-Client): the package and the SHA-256 checks of a version use only that copy.
$clientOnlyWxs = Join-Path $PSScriptRoot 'client-only.wxs'
$buildFailLate = Join-Path $PSScriptRoot 'build-fail-late.ps1'
$xtaskManifest = Join-Path $root 'Cargo.toml'
$cargoToml = Join-Path $root 'Cargo.toml'
$wxs = Join-Path $root 'packaging' 'windows' 'open-pact-client.wxs'
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
$installDir = Join-Path $env:ProgramFiles 'open-pact-client'
$client = Join-Path $installDir 'open-pact-client.exe'
$app = Join-Path $installDir 'open-pact.exe'
$jobProgram = Join-Path $installDir 'open-pact-client-job.exe'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'open-pact.lnk'
$jobTaskId = $null
$fixtures = Join-Path $Work 'fixtures'
$logs = Join-Path $Work 'logs'
$exes = Join-Path $Work 'exes'
foreach ($dir in $fixtures, $logs, $exes) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$upgradeCode = Get-UpgradeCode -Wxs $wxs
$manifest = Get-Content -Raw -LiteralPath $cargoToml
# The fixture builds move the workspace version, so cargo rewrites the lock file too. The next `cargo xtask`
# (it runs with --locked) needs the lock file that belongs to the restored Cargo.toml.
$cargoLock = Join-Path $root 'Cargo.lock'
$lockText = Get-Content -Raw -LiteralPath $cargoLock
$homes = Join-Path $env:PUBLIC ('open-pact-fictional-' + [guid]::NewGuid().ToString('N'))
# Helper tasks are named for this run, so a second run on the same machine never touches them.
$runId = [guid]::NewGuid().ToString('N').Substring(0, 12)
$systemTask = "open-pact-fixture-msiexec-$runId"
$goneTask = "open-pact-fixture-update-gone-$runId"
$script:StandInIntegrity = 'none'
$script:StandInFallback = $null
$script:ReopenAsserted = $false
# What still runs after a timeout: the cleanup uninstall must not start next to it.
$script:StuckHelpers = [System.Collections.Generic.List[string]]::new()

function Set-WorkspaceVersion {
    param([Parameter(Mandatory)][string]$Version)
    $text = Get-Content -Raw -LiteralPath $cargoToml
    $regex = [regex]::new('(?ms)(^\[workspace\.package\]\r?\n(?:(?!^\[).*?\r?\n)*?version = )"[^"]*"')
    if (-not $regex.IsMatch($text)) { throw 'Cargo.toml has no [workspace.package] version.' }
    $updated = $regex.Replace($text, { param($match) $match.Groups[1].Value + '"' + $Version + '"' }, 1)
    # The workspace pins open-pact-core and open-pact-client to the workspace
    # version, so the fixture build must move both requirements with it.
    foreach ($crate in 'open-pact-core', 'open-pact-client') {
        $pin = [regex]::new('(?m)(^' + [regex]::Escape($crate) + ' = \{[^}\r\n]*version = )"[^"]*"')
        if (-not $pin.IsMatch($updated)) { throw "Cargo.toml has no $crate version requirement." }
        $updated = $pin.Replace($updated, { param($match) $match.Groups[1].Value + '"' + $Version + '"' }, 1)
    }
    Set-Content -LiteralPath $cargoToml -Value $updated -NoNewline
}

function Build-Client {
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Name)
    Set-WorkspaceVersion -Version $Version
    & cargo build --package open-pact-client --target x86_64-pc-windows-msvc | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "cargo build for $Name exits with $LASTEXITCODE." }
    $built = Join-Path $root 'target' 'x86_64-pc-windows-msvc' 'debug'
    $copy = Join-Path $exes "$Name.exe"
    # The job program carries the version too, so it is copied per version, next to the console copy.
    $jobCopy = Join-Path $exes "job-$Version.exe"
    Copy-Item -LiteralPath (Join-Path $built 'open-pact-client.exe') -Destination $copy -Force
    Copy-Item -LiteralPath (Join-Path $built 'open-pact-client-job.exe') -Destination $jobCopy -Force
    return [pscustomobject]@{ Exe = $copy; Job = $jobCopy }
}

function Build-App {
    # A WinForms program of this version. Its bytes change with the version, and it
    # registers for Restart Manager at start, as the real app does. Windows
    # PowerShell 5.1 compiles it: Add-Type of PowerShell 7 cannot write an exe.
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Name)
    $source = Join-Path $exes "$Name-app.cs"
    $out = Join-Path $exes "$Name-app.exe"
    $code = @'
using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;
[assembly: AssemblyInformationalVersion("@VERSION@")]
static class StandIn {
    [DllImport("kernel32.dll")] static extern int RegisterApplicationRestart(IntPtr commandLine, int flags);
    [STAThread] static void Main() {
        RegisterApplicationRestart(IntPtr.Zero, 0);
        Application.Run(new Form { Text = "open-pact stand-in @VERSION@" });
    }
}
'@
    Set-Content -LiteralPath $source -Value $code.Replace('@VERSION@', $Version) -Encoding utf8
    $compile = "Add-Type -TypeDefinition (Get-Content -Raw -LiteralPath '$source') -ReferencedAssemblies System.Windows.Forms -OutputAssembly '$out' -OutputType WindowsApplication"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $compile
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $out)) { throw "The stand-in app for $Name was not built (exit $LASTEXITCODE)." }
    return $out
}

function Invoke-Msiexec {
    param([Parameter(Mandatory)][string[]]$Arguments, [Parameter(Mandatory)][string]$LogName)
    $log = Join-Path $logs "$LogName.log"
    $before = @(Get-MachinePathSegments)
    # msiexec is a GUI program, so the call operator does not wait for it. Start-Process -Wait
    # would also wait for every process that msiexec starts, such as the app that Restart
    # Manager opens again, so wait for msiexec alone.
    $quoted = @($Arguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } })
    $run = Start-Process -FilePath $msiexec -ArgumentList ($quoted + @('/qn', '/norestart', '/l*v', "`"$log`"")) -PassThru
    $null = $run.Handle
    Wait-ProcessEnd -Process $run -What "msiexec for $LogName"
    Expect-OtherPathKept -Before $before
    return $run.ExitCode
}

function Read-MsiLog {
    # The text of an msiexec log. It is UTF-16 or ANSI, so read both.
    param([Parameter(Mandatory)][string]$Path)
    return [IO.File]::ReadAllText($Path) + [IO.File]::ReadAllText($Path, [Text.Encoding]::Unicode)
}

function Invoke-MsiexecAsSystem {
    # Runs msiexec as SYSTEM through a one-time task, as Intune and Group Policy install
    # a package. Returns the exit code of msiexec.
    param([Parameter(Mandatory)][string[]]$Arguments, [Parameter(Mandatory)][string]$LogName)
    $log = Join-Path $logs "$LogName.log"
    $before = @(Get-MachinePathSegments)
    $quoted = @($Arguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } })
    $line = ($quoted + @('/qn', '/norestart', '/l*v', "`"$log`"")) -join ' '
    $action = New-ScheduledTaskAction -Execute $msiexec -Argument $line
    $principal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    Unregister-ScheduledTask -TaskName $systemTask -Confirm:$false -ErrorAction SilentlyContinue
    Register-ScheduledTask -TaskName $systemTask -Action $action -Principal $principal -Settings $settings | Out-Null
    try {
        $started = Get-Date
        Start-ScheduledTask -TaskName $systemTask
        $deadline = (Get-Date).AddMinutes(3)
        while ($true) {
            Start-Sleep -Seconds 1
            $state = (Get-ScheduledTask -TaskName $systemTask).State
            $info = Get-ScheduledTaskInfo -TaskName $systemTask
            if ($state -notin @('Running', 'Queued') -and $info.LastRunTime -ge $started.AddSeconds(-2) -and $info.LastTaskResult -ne 267009) { break }
            if ((Get-Date) -gt $deadline) { throw "The SYSTEM msiexec of $LogName did not end within 3 minutes." }
        }
        $code = [int]$info.LastTaskResult
    }
    finally {
        # Stop the test task and wait for its end before the task is removed, so no msiexec is left behind.
        Stop-ScheduledTask -TaskName $systemTask -ErrorAction SilentlyContinue
        $ended = Wait-Until -Seconds 60 -Condition { (Get-ScheduledTask -TaskName $systemTask -ErrorAction SilentlyContinue).State -notin @('Running', 'Queued') }
        Unregister-ScheduledTask -TaskName $systemTask -Confirm:$false -ErrorAction SilentlyContinue
        if (-not $ended) {
            $script:StuckHelpers.Add("the SYSTEM test task $systemTask of $LogName")
            throw "The SYSTEM test task of $LogName still runs or waits one minute after it was stopped."
        }
    }
    Expect-OtherPathKept -Before $before
    return $code
}

function State-Path {
    # The SYSTEM state folder of a home: the SHA-256 of the extended-length path.
    param([Parameter(Mandatory)][string]$HomePath)
    $bytes = [Text.Encoding]::UTF8.GetBytes('\\?\' + $HomePath)
    $hash = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    return Join-Path $env:ProgramData "open-pact/system/$hash"
}

function Task-Name {
    param([Parameter(Mandatory)][string]$HomePath)
    return 'org.open-pact.report.' + (Split-Path (State-Path $HomePath) -Leaf).Substring(0, 16)
}

function Get-StandIn {
    return @(Get-Process -Name 'open-pact' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $app })
}

function Add-IntegrityType {
    # Win32 helpers for the stand-in: the integrity level of a process token, and a process that
    # starts in this session with a copy of this token at medium integrity.
    if ('OpenPactFixture.Integrity' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace OpenPactFixture {
    public static class Integrity {
        [StructLayout(LayoutKind.Sequential)] struct SidAndAttributes { public IntPtr Sid; public uint Attributes; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct StartupInfo {
            public int cb; public string reserved; public string desktop; public string title;
            public int x, y, xSize, ySize, xChars, yChars, fillAttribute, flags;
            public short showWindow, reserved2; public IntPtr reserved3, stdInput, stdOutput, stdError;
        }
        [StructLayout(LayoutKind.Sequential)] struct ProcessInformation { public IntPtr Process; public IntPtr Thread; public int ProcessId; public int ThreadId; }
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int length, out int needed);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr token, int kind, ref SidAndAttributes label, int length);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int kind, out IntPtr copy);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertStringSidToSid(string sid, out IntPtr result);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUser(IntPtr token, string application, string command, IntPtr processAttributes, IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref StartupInfo info, out ProcessInformation created);
        [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
        [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);

        public static int Rid(int pid) {
            IntPtr process = OpenProcess(0x1000, false, pid);
            if (process == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr token = IntPtr.Zero;
            IntPtr buffer = IntPtr.Zero;
            try {
                if (!OpenProcessToken(process, 8, out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
                int needed;
                GetTokenInformation(token, 25, IntPtr.Zero, 0, out needed);
                buffer = Marshal.AllocHGlobal(needed);
                if (!GetTokenInformation(token, 25, buffer, needed, out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
                IntPtr sid = Marshal.ReadIntPtr(buffer);
                int count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
                return Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(count - 1)));
            } finally {
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
                if (token != IntPtr.Zero) CloseHandle(token);
                CloseHandle(process);
            }
        }

        // Starts the program in the session of this process with a copy of this token whose
        // integrity level is medium. The copy is made from the token of the caller, so this needs
        // no privilege. Returns the process id.
        public static int StartMedium(string program, string directory) {
            IntPtr own = IntPtr.Zero, copy = IntPtr.Zero, medium = IntPtr.Zero;
            try {
                if (!OpenProcessToken(GetCurrentProcess(), 0x1 | 0x2 | 0x8 | 0x80, out own)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!DuplicateTokenEx(own, 0x2000000, IntPtr.Zero, 2, 1, out copy)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!ConvertStringSidToSid("S-1-16-8192", out medium)) throw new Win32Exception(Marshal.GetLastWin32Error());
                SidAndAttributes label = new SidAndAttributes { Sid = medium, Attributes = 0x20 };
                if (!SetTokenInformation(copy, 25, ref label, Marshal.SizeOf(typeof(SidAndAttributes)))) throw new Win32Exception(Marshal.GetLastWin32Error());
                StartupInfo info = new StartupInfo();
                info.cb = Marshal.SizeOf(typeof(StartupInfo));
                ProcessInformation created;
                if (!CreateProcessAsUser(copy, program, "\"" + program + "\"", IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, directory, ref info, out created)) throw new Win32Exception(Marshal.GetLastWin32Error());
                CloseHandle(created.Thread);
                CloseHandle(created.Process);
                return created.ProcessId;
            } finally {
                if (medium != IntPtr.Zero) LocalFree(medium);
                if (copy != IntPtr.Zero) CloseHandle(copy);
                if (own != IntPtr.Zero) CloseHandle(own);
            }
        }
    }
}
'@
}

function Get-ProcessIntegrity {
    # The integrity level of a process, read from its token: low, medium, high or system.
    param([Parameter(Mandatory)][int]$ProcessId)
    Add-IntegrityType
    $rid = [OpenPactFixture.Integrity]::Rid($ProcessId)
    $name = if ($rid -lt 0x2000) { 'low' } elseif ($rid -lt 0x3000) { 'medium' } elseif ($rid -lt 0x4000) { 'high' } else { 'system' }
    return [pscustomobject]@{ Name = $name; Rid = $rid }
}

function Start-StandIn {
    # Opens the app of the package, so it holds open-pact.exe and shows a window. Restart
    # Manager does not reopen an elevated app, so the stand-in starts at medium integrity, in
    # the session of this script, because Restart Manager reaches only the applications of the
    # session of the installer. It starts with a copy of this token at medium integrity. When
    # that fails, it starts elevated. The integrity level comes from the token of the started
    # process, never from the way it was started, and the logs say whether the reopen is asserted.
    $process = $null
    $script:StandInFallback = $null
    try {
        Add-IntegrityType
        $process = Get-Process -Id ([OpenPactFixture.Integrity]::StartMedium($app, $installDir))
    }
    catch {
        $script:StandInFallback = $_.Exception.Message
        Write-Host "The medium-integrity stand-in did not start, so the fallback starts it as this script runs: $($script:StandInFallback)"
    }
    if ($null -eq $process) {
        $process = Start-Process -FilePath $app -PassThru
    }
    Start-Sleep -Seconds 3
    if ($process.HasExited) { throw "The stand-in app exited with $($process.ExitCode) at start." }
    $level = Get-ProcessIntegrity -ProcessId $process.Id
    $script:StandInIntegrity = $level.Name
    # The reopen is proven only for a stand-in that started at medium integrity as intended. A
    # fallback start proves nothing about a real non-elevated app, whatever level it ends at.
    $script:ReopenAsserted = ($level.Name -eq 'medium' -and $null -eq $script:StandInFallback)
    $rule = if ($script:ReopenAsserted) { 'asserted' } elseif ($null -ne $script:StandInFallback) { 'NOT PROVEN, because the medium-integrity start failed' } else { 'recorded, not asserted' }
    $rid = '0x{0:x4}' -f $level.Rid
    Write-Host "The stand-in app (process $($process.Id), session $($process.SessionId)) runs at $($level.Name) integrity (token level $rid); the reopen after an install is $rule."
    return $process
}

function Stop-StandIn {
    # Stops only the two files of the test install, by their exact paths: a path such as
    # open-pact-client-old beside them does not match.
    Get-Process -Name 'open-pact', 'open-pact-client' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and ($_.Path -ieq $app -or $_.Path -ieq $client) } |
        Stop-Process -Force -ErrorAction SilentlyContinue
}

function Wait-ProcessEnd {
    # Waits for a process for at most $Seconds. A process that is still there is stopped, and the test fails.
    param([Parameter(Mandatory)]$Process, [Parameter(Mandatory)][string]$What, [int]$Seconds = 300)
    $null = $Process.Handle
    if (-not $Process.WaitForExit($Seconds * 1000)) {
        $killError = $null
        try { $Process.Kill() } catch { $killError = $_.Exception.Message }
        # Kill returns before the process is gone, so confirm the end before anything else runs.
        if (-not $Process.WaitForExit(30000)) {
            # The cleanup at the end of the script reads this list and runs no uninstall while one is still there.
            $script:StuckHelpers.Add("$What (process $($Process.Id))")
            throw "$What did not end within $Seconds seconds and is still running 30 seconds after it was stopped (stop error: $killError)."
        }
        throw "$What did not end within $Seconds seconds, so it was stopped."
    }
}

function Wait-Until {
    param([Parameter(Mandatory)][scriptblock]$Condition, [Parameter(Mandatory)][int]$Seconds)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        if (& $Condition) { return $true }
        if ((Get-Date) -gt $deadline) { return $false }
        Start-Sleep -Milliseconds 500
    }
}

function Wait-JobLog {
    # A line of the SYSTEM job log that ends with $Line, within two minutes.
    param([Parameter(Mandatory)][string]$Line)
    $log = Join-Path (State-Path $jobHome) 'schedule.log'
    $found = Wait-Until -Seconds 120 -Condition {
        (Test-Path -LiteralPath $log) -and @(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | Where-Object { $_.EndsWith($Line) }).Count -gt 0
    }
    if (-not $found) {
        $text = if (Test-Path -LiteralPath $log) { (Get-Content -LiteralPath $log -Tail 20) -join "`n" } else { 'no job log' }
        throw "The SYSTEM job log has no line that ends with '$Line': $text"
    }
}

function Wait-TaskIdle {
    param([Parameter(Mandatory)][string]$TaskName)
    if (-not (Wait-Until -Seconds 120 -Condition { (Get-ScheduledTask -TaskName $TaskName).State -notin @('Running', 'Queued') })) {
        throw "$TaskName still runs or waits after two minutes."
    }
}

function Record-AppAfterInstall {
    # Writes what an install did to the open app: the exit code, whether the app
    # closed, whether Restart Manager opened it again, and the Restart Manager
    # lines of the log. The file is part of the uploaded logs.
    param([Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][int]$Code, [Parameter(Mandatory)]$OldApp, [Parameter(Mandatory)][string]$Log, [switch]$NoReopenCheck)
    $closed = Wait-Until -Seconds 30 -Condition { $OldApp.HasExited }
    $reopened = Wait-Until -Seconds 20 -Condition { @(Get-StandIn | Where-Object { $_.Id -ne $OldApp.Id }).Count -gt 0 }
    $rm = @((Read-MsiLog -Path $Log) -split '\r?\n' | Where-Object { $_ -match 'RESTART MANAGER' } | Select-Object -First 12)
    $proof = if ($NoReopenCheck) { 'this step does not check the reopen' } elseif ($script:ReopenAsserted) { 'the reopen is asserted' } elseif ($null -ne $script:StandInFallback) { "the reopen is NOT PROVEN: the medium-integrity start failed ($($script:StandInFallback))" } else { 'the reopen is recorded, not asserted' }
    $text = "${Step}: msiexec exit code $Code, app closed $closed, app opened again $reopened (stand-in at $script:StandInIntegrity integrity; $proof).`n" + ($rm -join "`n")
    Add-Content -LiteralPath (Join-Path $logs 'restart-manager.txt') -Value $text
    Write-Host $text
    return [pscustomobject]@{ Closed = $closed; Reopened = $reopened }
}

function Expect-Exit {
    param([int]$Actual, [int]$Expected, [string]$Step)
    if ($Actual -ne $Expected) { throw "$Step exits with $Actual, expected $Expected." }
}

function Get-MachinePathSegments {
    return @(([Environment]::GetEnvironmentVariable('Path', 'Machine')) -split ';' | Where-Object { $_ -ne '' })
}

function Expect-OtherPathKept {
    # Each installer operation leaves the other machine PATH entries as they
    # were, in the same order. Only the client folder entry may change.
    param([Parameter(Mandatory)][string[]]$Before)
    $others = @(Get-MachinePathSegments | Where-Object { $_.TrimEnd('\') -ine $installDir })
    $was = @($Before | Where-Object { $_.TrimEnd('\') -ine $installDir })
    if (($others -join ';') -ine ($was -join ';')) {
        throw "The machine PATH entries other than $installDir changed: [$($was -join ';')] became [$($others -join ';')]."
    }
}

function Get-RelatedProducts {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $codes = @()
    foreach ($code in $installer.RelatedProducts($upgradeCode)) { $codes += [string]$code }
    return $codes
}

function Expect-UserCannotWrite {
    param([Parameter(Mandatory)][bool]$HasApp)
    # Users, Authenticated Users and Everyone may read and run the client, but
    # no allowed rule gives them a write, append, delete or permission right on
    # the folder or on the client file. Read and execute rights pass.
    $denied = [int]([System.Security.AccessControl.FileSystemRights]::WriteData -bor
        [System.Security.AccessControl.FileSystemRights]::CreateFiles -bor
        [System.Security.AccessControl.FileSystemRights]::AppendData -bor
        [System.Security.AccessControl.FileSystemRights]::CreateDirectories -bor
        [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership)
    $inheritOnly = [int][System.Security.AccessControl.PropagationFlags]::InheritOnly
    $broad = @('S-1-5-32-545', 'S-1-5-11', 'S-1-1-0')
    # The app file is in the package only when the package holds the app.
    $paths = @($installDir, $client)
    if ($HasApp) { $paths += $app }
    foreach ($path in $paths) {
        # Read the rules as SIDs: some built-in principals, such as app package
        # capabilities, have no account name to translate.
        foreach ($rule in (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            if (([int]$rule.PropagationFlags -band $inheritOnly) -ne 0) { continue }
            $sid = $rule.IdentityReference.Value
            if ($broad -notcontains $sid) { continue }
            if (([int]$rule.FileSystemRights -band $denied) -ne 0) {
                throw "$path grants $($rule.IdentityReference) a write right: $($rule.FileSystemRights)."
            }
        }
    }
}

function Get-MachineLinkCommand {
    # The command of the open-pact:// link in the machine registry, or $null when the link key is absent.
    $path = 'HKLM:\SOFTWARE\Classes\open-pact\shell\open\command'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    return [string](Get-Item -LiteralPath $path).GetValue('')
}

function Build-MainClientMsi {
    # The client-only package of main (tests/client-only.wxs): the upgrade from it must add the app, the shortcut and the link.
    param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Out)
    $source = $clientOnlyWxs
    $codes = Get-MsiVersionCodes -Version $Version -UpgradeCode $upgradeCode -Manifest $xtaskManifest
    & wix build -arch x64 -d "Exe=$Exe" -d "ProductVersion=$($codes.ProductVersion)" -d "ProductCode=$($codes.ProductCode)" -o $Out $source
    if ($LASTEXITCODE -ne 0) { throw "wix build of the main client package exits with $LASTEXITCODE." }
}

function Expect-Installed {
    param([Parameter(Mandatory)]$Package)
    $printed = & $client --version
    if ($LASTEXITCODE -ne 0) { throw "$client --version exits with $LASTEXITCODE." }
    $version = (($printed -join ' ') -split '\s+')[-1]
    if ($version -ne $Package.Client) { throw "$client prints $version, expected $($Package.Client)." }
    $held = (Get-FileHash -LiteralPath $client -Algorithm SHA256).Hash
    $wanted = (Get-FileHash -LiteralPath $Package.Exe -Algorithm SHA256).Hash
    if ($held -ne $wanted) { throw "$client does not hold the $($Package.Name) bytes." }
    # The package of main (HasApp false) has no job program; every later package installs it.
    if ($Package.HasApp) {
        if (-not (Test-Path -LiteralPath $jobProgram -PathType Leaf)) { throw "$jobProgram is missing." }
        if ((Get-Item -LiteralPath $jobProgram).Length -le 0) { throw "$jobProgram is empty." }
        # After an upgrade and after a repair the installed job program is the packaged file, not any file.
        if ((Get-FileHash -LiteralPath $jobProgram -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $Package.Job -Algorithm SHA256).Hash) { throw "$jobProgram does not hold the packaged job program bytes." }
    } elseif (Test-Path -LiteralPath $jobProgram) {
        throw "$jobProgram is there before the job program is in the package."
    }
    if ($Package.HasApp) {
        if ((Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $Package.AppExe -Algorithm SHA256).Hash) { throw "$app does not hold the $($Package.Name) app bytes." }
        if (-not (Test-Path -LiteralPath $shortcut)) { throw "$shortcut is missing." }
        $target = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath
        if ($target -ine $app) { throw "$shortcut targets $target, expected $app." }
        $link = Get-MachineLinkCommand
        if ($link -cne ('"' + $app + '" "%1"')) { throw "The machine open-pact:// command is [$link], expected $app." }
    } else {
        if (Test-Path -LiteralPath $app) { throw "$app is there before the app is in the package." }
        if (Test-Path -LiteralPath $shortcut) { throw "$shortcut is there before the app is in the package." }
        if ($null -ne (Get-MachineLinkCommand)) { throw 'The machine open-pact:// link is there before the app is in the package.' }
    }
    $related = @(Get-RelatedProducts)
    if ($related.Count -ne 1 -or $related[0] -ne $Package.ProductCode) {
        throw "RelatedProducts is [$($related -join ', ')], expected $($Package.ProductCode)."
    }
    $entries = @(Get-MachinePathSegments | Where-Object { $_.TrimEnd('\') -ieq $installDir })
    if ($entries.Count -ne 1) { throw "The machine PATH names $installDir $($entries.Count) times, expected once." }
    $key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($Package.ProductCode)"
    $display = (Get-ItemProperty -LiteralPath $key -Name DisplayVersion).DisplayVersion
    if ($display -ne $Package.Product) { throw "The uninstall key shows $display, expected $($Package.Product)." }
    Expect-UserCannotWrite -HasApp $Package.HasApp
}

$specs = @(
    @{ Name = 'a1'; Client = '0.0.1'; Product = '0.0.1' },
    @{ Name = 'rc'; Client = '0.0.2-rc.1'; Product = '0.0.2' },
    @{ Name = 'rc2'; Client = '0.0.2-rc.2'; Product = '0.0.2' },
    @{ Name = 'b2'; Client = '0.0.2'; Product = '0.0.2' },
    @{ Name = 'fixture-fail-late'; Client = '0.0.3'; Product = '0.0.3' }
)
$packages = @{}

try {
    # The fictional homes of the SYSTEM job, prepared at the version of the checkout.
    $env:OPEN_PACT_SCHEDULE_FIXTURE = $homes
    & cargo test -p open-pact-client prepare_windows_schedule_homes -- --ignored
    if ($LASTEXITCODE -ne 0) { throw "The fixture homes were not prepared (exit $LASTEXITCODE)." }
    $jobHome = $null

    foreach ($spec in $specs) {
        $built = Build-Client -Version $spec.Client -Name $spec.Name
        $exe = $built.Exe
        $appExe = Build-App -Version $spec.Client -Name $spec.Name
        $msi = Join-Path $fixtures "$($spec.Name).msi"
        if ($spec.Name -eq 'fixture-fail-late') {
            & $buildFailLate -Exe $exe -Job $built.Job -App $appExe -Version $spec.Client -OutDir $fixtures
        } elseif ($spec.Name -eq 'a1') {
            Build-MainClientMsi -Exe $exe -Version $spec.Client -Out $msi
        } else {
            & $buildMsi -Exe $exe -Job $built.Job -App $appExe -Version $spec.Client -Out $msi
        }
        if ((Get-MsiProperty -Path $msi -Name 'ProductVersion') -ne $spec.Product) {
            throw "$msi has the wrong ProductVersion for $($spec.Client)."
        }
        $packages[$spec.Name] = [pscustomobject]@{
            Name = $spec.Name
            Client = $spec.Client
            Product = $spec.Product
            Exe = $exe
            Job = $built.Job
            AppExe = $appExe
            HasApp = ($spec.Name -ne 'a1')
            Msi = $msi
            ProductCode = Get-MsiProperty -Path $msi -Name 'ProductCode'
        }
    }

    # The same b2 client in a second package: same ProductCode, new PackageCode.
    $b2 = $packages['b2']
    $rebuilt = Join-Path $Work 'b2-rebuilt.msi'
    & $buildMsi -Exe $b2.Exe -Job $b2.Job -App $b2.AppExe -Version $b2.Client -Out $rebuilt
    if ((Get-MsiPackageCode -Path $rebuilt) -eq (Get-MsiPackageCode -Path $b2.Msi)) {
        throw 'The rebuilt b2 has the same PackageCode, so step 6 cannot show 1638.'
    }
    if ((Get-MsiProperty -Path $rebuilt -Name 'ProductCode') -ne $b2.ProductCode) {
        throw 'The rebuilt b2 has another ProductCode.'
    }

    $sums = Get-ChildItem -LiteralPath $fixtures -Filter '*.msi' | Sort-Object Name | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
    }
    Set-Content -LiteralPath (Join-Path $fixtures 'SHA256SUMS') -Value $sums -Encoding ascii

    $baseline = Get-MachinePathSegments

    # Step 1: a1 installs fresh.
    Expect-Exit (Invoke-Msiexec -Arguments @('/i', $packages['a1'].Msi) -LogName 'step1-a1-install') 0 'step 1: a1 install'
    Expect-Installed $packages['a1']

    # Step 2: rc, rc2 and b2 upgrade in place. 2b and 2d run with the app open, as
    # an elevated user and as SYSTEM.
    Expect-Exit (Invoke-Msiexec -Arguments @('/i', $packages['rc'].Msi) -LogName 'step2-rc-over-a1') 0 'step 2: rc over a1'
    Expect-Installed $packages['rc']

    # Step 2b: an elevated user upgrades while the app is open. Silent installs
    # shut applications down through Restart Manager, and Windows Installer then
    # restarts the ones that registered for it.
    $rc2 = $packages['rc2']
    $oldApp = Start-StandIn
    $code = Invoke-Msiexec -Arguments @('/i', $rc2.Msi) -LogName 'step2-rc2-over-rc-app-open'
    $result = Record-AppAfterInstall -Step 'step 2b: elevated user, rc2 over rc' -Code $code -OldApp $oldApp -Log (Join-Path $logs 'step2-rc2-over-rc-app-open.log')
    Expect-Exit $code 0 'step 2b: rc2 over rc with the app open'
    # Measured on Windows 11: Restart Manager closes the app and Windows Installer opens it
    # again, because the app registered for the restart. An elevated stand-in is not reopened,
    # so the reopen is asserted only for the medium-integrity stand-in.
    if (-not $result.Closed) { throw 'step 2b: the open app was not closed for the upgrade.' }
    if ($script:ReopenAsserted -and -not $result.Reopened) { throw 'step 2b: the app was not opened again after the upgrade.' }
    Expect-Installed $rc2
    Stop-StandIn

    # Step 2c: the SYSTEM job runs the machine client of rc2. A one-time trigger
    # makes its definition older than what the next client writes, and it stops the
    # minute wakes, so no wake holds the client file during the upgrade.
    $jobHome = (Resolve-Path (Join-Path $homes 'limited')).Path
    & $client --home $jobHome schedule on --system
    Expect-Exit $LASTEXITCODE 0 'step 2c: schedule on --system'
    $jobTaskId = Task-Name $jobHome
    $task = Get-ScheduledTask -TaskName $jobTaskId
    if (@($task.Actions).Count -ne 1) { throw "The SYSTEM task has $(@($task.Actions).Count) actions, expected 1." }
    if ($task.Actions[0].Execute.Trim('"') -ine $client) { throw "The SYSTEM task runs $($task.Actions[0].Execute), expected $client." }
    if ($task.Principal.UserId -ne 'SYSTEM') { throw "The task runs as $($task.Principal.UserId), expected SYSTEM." }
    $savedArguments = $task.Actions[0].Arguments
    Start-ScheduledTask -TaskName $jobTaskId
    Wait-JobLog "This job now runs client $($rc2.Client)."
    Wait-TaskIdle $jobTaskId
    Set-ScheduledTask -TaskName $jobTaskId -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)) | Out-Null
    $stale = Get-ScheduledTask -TaskName $jobTaskId
    if ($stale.Principal.UserId -ne 'SYSTEM' -or $stale.Actions[0].Arguments -cne $savedArguments) {
        throw 'Making the task stale changed its principal or its action.'
    }
    if (@($stale.Triggers).Count -ne 1 -or [string]$stale.Triggers[0].Repetition.Interval -ne '') {
        throw 'The stale task still repeats every minute.'
    }

    # Step 2d: SYSTEM upgrades while the app is open, as Intune and Group Policy install.
    $oldApp = Start-StandIn
    $code = Invoke-MsiexecAsSystem -Arguments @('/i', $b2.Msi) -LogName 'step2-b2-over-rc2-system-app-open'
    $null = Record-AppAfterInstall -Step 'step 2d: SYSTEM, b2 over rc2' -NoReopenCheck -Code $code -OldApp $oldApp -Log (Join-Path $logs 'step2-b2-over-rc2-system-app-open.log')
    # An open app does not block the upgrade. A SYSTEM install does not close the app of
    # the user (measured on Windows 11), so the result file records whether it ran on.
    Expect-Exit $code 0 'step 2d: SYSTEM b2 over rc2 with the app open'
    Expect-Installed $b2
    Stop-StandIn

    # Step 2e: the SYSTEM job runs the new client at its next wake, and that wake
    # rewrites the task once, in place, with the same program, home and profile.
    Start-ScheduledTask -TaskName $jobTaskId
    Wait-JobLog "This job now runs client $($b2.Client)."
    $current = Wait-Until -Seconds 120 -Condition {
        $now = Get-ScheduledTask -TaskName $jobTaskId -ErrorAction SilentlyContinue
        $null -ne $now -and @($now.Triggers).Count -eq 1 -and [string]$now.Triggers[0].Repetition.Interval -eq 'PT1M'
    }
    if (-not $current) { throw 'The SYSTEM wake of the new client did not give the task its minute trigger.' }
    $rewritten = Get-ScheduledTask -TaskName $jobTaskId
    if (@($rewritten.Actions).Count -ne 1) { throw "The rewritten task has $(@($rewritten.Actions).Count) actions, expected 1." }
    if ($rewritten.Actions[0].Execute.Trim('"') -ine $client) { throw "The rewritten task runs $($rewritten.Actions[0].Execute), expected $client." }
    if ($rewritten.Actions[0].Arguments -cne $savedArguments) { throw "The rewritten task has the arguments [$($rewritten.Actions[0].Arguments)], expected [$savedArguments]." }
    # The refresh passes the verified user and the service-account logon type to the write, so a
    # task rewritten while it runs as SYSTEM keeps both.
    if ($rewritten.Principal.UserId -ne 'SYSTEM' -or [string]$rewritten.Principal.RunLevel -ne 'Highest' -or [string]$rewritten.Principal.LogonType -ne 'ServiceAccount') {
        throw "The rewritten task runs as $($rewritten.Principal.UserId) with logon type $($rewritten.Principal.LogonType) at $($rewritten.Principal.RunLevel), expected SYSTEM with ServiceAccount at Highest."
    }
    if ($rewritten.State -eq 'Disabled' -or -not $rewritten.Settings.Enabled) { throw 'The rewritten task is disabled.' }
    Wait-JobLog 'The SYSTEM job ran an older definition. This client rewrote it.'
    Wait-TaskIdle $jobTaskId
    # The check runs once for each client version. Make the task outdated again, so that a second
    # check of the same version would rewrite it: the version marker must stop that.
    Set-ScheduledTask -TaskName $jobTaskId -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)) | Out-Null
    $jobLog = Join-Path (State-Path $jobHome) 'schedule.log'
    $logLinesBefore = @(Get-Content -LiteralPath $jobLog).Count
    $before = (Get-ScheduledTaskInfo -TaskName $jobTaskId).LastRunTime
    Start-ScheduledTask -TaskName $jobTaskId
    # Start-ScheduledTask returns before the run starts, and a Queued run is not Running, so wait
    # for a run that began after $before and has ended.
    $ended = Wait-Until -Seconds 120 -Condition {
        $info = Get-ScheduledTaskInfo -TaskName $jobTaskId
        $state = (Get-ScheduledTask -TaskName $jobTaskId).State
        $info.LastRunTime -gt $before -and $state -notin @('Running', 'Queued')
    }
    if (-not $ended) { throw 'The second wake of the same client version did not end within two minutes.' }
    # A second run that ended with an error before it reached the version check would pass the
    # checks below for the wrong reason.
    $secondResult = [int](Get-ScheduledTaskInfo -TaskName $jobTaskId).LastTaskResult
    if ($secondResult -ne 0) { throw "The second wake of the same client version ended with task result $secondResult, expected 0." }
    # A refresh that the Task Scheduler refused does not change the task result: the client writes
    # the error to its log and the run still ends with 0, so read the lines this run added.
    $secondLines = @(Get-Content -LiteralPath $jobLog | Select-Object -Skip $logLinesBefore)
    $refreshErrors = @($secondLines | Where-Object { $_ -like '*error: SYSTEM job refresh:*' })
    if ($refreshErrors.Count -gt 0) { throw "The second wake of the same client version logged a SYSTEM job refresh error: $($refreshErrors -join ' | ')" }
    $again = Get-ScheduledTask -TaskName $jobTaskId
    if (@($again.Triggers).Count -ne 1 -or [string]$again.Triggers[0].Repetition.Interval -ne '') {
        throw 'A second wake of the same client version rewrote the outdated task: the version marker did not stop it.'
    }
    $rewrites = @(Get-Content -LiteralPath (Join-Path (State-Path $jobHome) 'schedule.log') | Where-Object { $_.EndsWith('This client rewrote it.') }).Count
    if ($rewrites -ne 1) { throw "The job log shows $rewrites task rewrites, expected 1." }

    # Step 2f: the refresh writes with RegisterTaskDefinition and TASK_UPDATE (4), which fails for a
    # task that is gone, so a task that vanishes between the check and the write is not created
    # again. The same call, on a throwaway SYSTEM task that is deleted after its definition was read.
    try {
        $goneAction = New-ScheduledTaskAction -Execute $client -Argument '--version'
        $gonePrincipal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $goneTask -Action $goneAction -Principal $gonePrincipal -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)) | Out-Null
        $goneService = New-Object -ComObject 'Schedule.Service'
        $goneService.Connect()
        $goneFolder = $goneService.GetFolder('\')
        $goneDefinition = $goneFolder.GetTask($goneTask).Definition
        $goneFolder.DeleteTask($goneTask, 0)
        $goneRefused = $null
        $goneCode = $null
        try { $goneFolder.RegisterTaskDefinition($goneTask, $goneDefinition, 4, 'SYSTEM', $null, 5) | Out-Null } catch {
            $goneRefused = $_.Exception.Message
            $failure = $_.Exception
            while ($null -ne $failure.InnerException) { $failure = $failure.InnerException }
            $goneCode = [int64]$failure.HResult -band 0xFFFFFFFFL
        }
        if ($null -eq $goneRefused) { throw 'step 2f: RegisterTaskDefinition with TASK_UPDATE wrote a task that is gone.' }
        # The exact code of a missing task (ERROR_FILE_NOT_FOUND), not any failure.
        if ($goneCode -ne 0x80070002L) { throw ('step 2f: the update of a task that is gone failed with 0x{0:x8}, expected 0x80070002: {1}' -f $goneCode, $goneRefused) }
        if ($null -ne (Get-ScheduledTask -TaskName $goneTask -ErrorAction SilentlyContinue)) { throw 'step 2f: a task that was gone exists after the update.' }
        Write-Host "step 2f: the update of a task that is gone was refused and wrote nothing: $goneRefused"
    }
    finally {
        Unregister-ScheduledTask -TaskName $goneTask -Confirm:$false -ErrorAction SilentlyContinue
    }
    Copy-Item -LiteralPath (Join-Path (State-Path $jobHome) 'schedule.log') -Destination (Join-Path $logs 'step2-system-job-schedule.log') -Force
    & $client --home $jobHome schedule off
    Expect-Exit $LASTEXITCODE 0 'step 2e: schedule off'
    if ($null -ne (Get-ScheduledTask -TaskName $jobTaskId -ErrorAction SilentlyContinue)) { throw 'The SYSTEM task is still there after schedule off.' }
    if (Test-Path -LiteralPath (State-Path $jobHome)) { throw 'The SYSTEM state folder is still there after schedule off.' }
    $jobTaskId = $null

    # Step 3: the fixture fails after its file copy, so the old b2 stays. The app
    # is open, so Restart Manager closes it before the copy and opens it again after
    # the rollback.
    $failed = 'step3-fixture-fail-late'
    $oldApp = Start-StandIn
    $code = Invoke-Msiexec -Arguments @('/i', $packages['fixture-fail-late'].Msi) -LogName $failed
    $result = Record-AppAfterInstall -Step 'step 3: elevated user, failing upgrade of b2' -Code $code -OldApp $oldApp -Log (Join-Path $logs "$failed.log")
    Expect-Exit $code 1603 'step 3: failing upgrade'
    # Measured on Windows 11: the rollback leaves the old files, and Windows Installer opens
    # the app that it closed again.
    if (-not $result.Closed) { throw 'step 3: the open app was not closed for the upgrade.' }
    if ($script:ReopenAsserted -and -not $result.Reopened) { throw 'step 3: the app was not opened again after the rollback.' }
    $failLog = Join-Path $logs "$failed.log"
    $text = Read-MsiLog -Path $failLog
    $lines = @($text -split '\r?\n')
    # FailLate is deferred: the script copies the file, the action fails, and
    # InstallFinalize then ends with 3 and rolls back.
    $copied = -1
    $lateFailed = -1
    $finalized = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($copied -lt 0 -and $lines[$i] -cmatch 'Executing op: FileCopy\(.*Name=open-pact-client\.exe') { $copied = $i }
        if ($lateFailed -lt 0 -and $lines[$i] -cmatch 'CustomAction FailLate returned actual error code') { $lateFailed = $i }
        if ($finalized -lt 0 -and $lines[$i] -cmatch 'Action ended .*: InstallFinalize\. Return value 3\.') { $finalized = $i }
    }
    if ($copied -lt 0) { throw 'The step 3 log lacks the file copy of the client.' }
    if ($lateFailed -lt 0) { throw 'The step 3 log lacks the failure of FailLate.' }
    if ($finalized -lt 0) { throw 'The step 3 log lacks InstallFinalize ending with return value 3.' }
    if (-not ($copied -lt $lateFailed -and $lateFailed -lt $finalized)) {
        throw 'The step 3 log does not show the copy, then the FailLate failure, then the failed InstallFinalize.'
    }
    Expect-Installed $b2
    Stop-StandIn

    # Step 4: repair from the installed source keeps b2, and brings back a job program that is gone.
    Remove-Item -LiteralPath $jobProgram -Force
    Expect-Exit (Invoke-Msiexec -Arguments @('/fa', $b2.Msi) -LogName 'step4-b2-repair') 0 'step 4: b2 repair'
    Expect-Installed $b2

    # Step 5: downgrades fail with 1603 and leave b2 in place. a1 has a lower ProductVersion, which
    # MajorUpgrade refuses. rc and rc2 share the ProductVersion of b2, which the ReleaseOrder
    # launch condition refuses.
    foreach ($name in 'a1', 'rc', 'rc2') {
        $code = Invoke-Msiexec -Arguments @('/i', $packages[$name].Msi) -LogName "step5-$name-over-b2"
        Expect-Exit $code 1603 "step 5: $name over b2"
        Expect-Installed $b2
    }

    # Step 6: a rebuilt package with the same ProductCode is refused.
    Expect-Exit (Invoke-Msiexec -Arguments @('/i', $rebuilt) -LogName 'step6-b2-rebuilt') 1638 'step 6: rebuilt b2'
    Expect-Installed $b2

    # Step 7: uninstall removes the client, its folder and its PATH segment.
    Expect-Exit (Invoke-Msiexec -Arguments @('/x', $b2.Msi) -LogName 'step7-b2-uninstall') 0 'step 7: b2 uninstall'
    if (Test-Path -LiteralPath $client) { throw "$client is still there after uninstall." }
    if (Test-Path -LiteralPath $app) { throw "$app is still there after uninstall." }
    if (Test-Path -LiteralPath $shortcut) { throw "$shortcut is still there after uninstall." }
    if (Test-Path -LiteralPath $installDir) { throw "$installDir is still there after uninstall." }
    if (@(Get-RelatedProducts).Count -ne 0) { throw 'A product still registers the upgrade code after uninstall.' }
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($b2.ProductCode)") {
        throw 'The uninstall key is still there after uninstall.'
    }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Classes\open-pact') { throw 'The open-pact:// link key is still there after uninstall.' }
    if ((@(Get-MachinePathSegments) -join ';') -ine ($baseline -join ';')) {
        throw 'The machine PATH differs in order or content from its baseline after uninstall.'
    }
    Write-Host 'The machine package install sequence passed all steps.'
}
finally {
    Set-Content -LiteralPath $cargoToml -Value $manifest -NoNewline
    Set-Content -LiteralPath $cargoLock -Value $lockText -NoNewline
    Stop-StandIn
    # Stop each helper task and confirm that it ended before it is removed: removing a task does not
    # stop the process of a run. A run that is still there blocks the cleanup uninstall below.
    foreach ($helper in $systemTask, $goneTask) {
        if ($null -eq (Get-ScheduledTask -TaskName $helper -ErrorAction SilentlyContinue)) { continue }
        Stop-ScheduledTask -TaskName $helper -ErrorAction SilentlyContinue
        if (-not (Wait-Until -Seconds 60 -Condition { (Get-ScheduledTask -TaskName $helper -ErrorAction SilentlyContinue).State -notin @('Running', 'Queued') })) {
            $script:StuckHelpers.Add("the helper task $helper")
        }
        Unregister-ScheduledTask -TaskName $helper -Confirm:$false -ErrorAction SilentlyContinue
    }
    # A step that stopped before 'schedule off' leaves its task and state folder behind.
    if ($jobHome -and (Test-Path -LiteralPath (Join-Path (State-Path $jobHome) 'schedule.log'))) {
        Copy-Item -LiteralPath (Join-Path (State-Path $jobHome) 'schedule.log') -Destination (Join-Path $logs 'system-job-schedule.log') -Force -ErrorAction SilentlyContinue
    }
    # Only the task of this run: $jobTaskId is set when 'schedule on' starts and cleared after 'schedule off'.
    if ($jobTaskId) {
        Stop-ScheduledTask -TaskName $jobTaskId -ErrorAction SilentlyContinue
        # Confirm that the run ended, and that none waits in the queue, before the uninstall below.
        if (-not (Wait-Until -Seconds 60 -Condition { (Get-ScheduledTask -TaskName $jobTaskId -ErrorAction SilentlyContinue).State -notin @('Running', 'Queued') })) {
            $script:StuckHelpers.Add("the SYSTEM job task $jobTaskId")
        }
        Unregister-ScheduledTask -TaskName $jobTaskId -Confirm:$false -ErrorAction SilentlyContinue
    }
    if ($jobHome) { Remove-Item -LiteralPath (State-Path $jobHome) -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $homes -Recurse -Force -ErrorAction SilentlyContinue
    # The uninstall runs only when the install process has ended and no helper task runs or waits.
    # Otherwise it would remove files under a running install, so skip it and keep the step failed.
    $stillRunning = @($script:StuckHelpers)
    if ($stillRunning.Count -gt 0) {
        $message = "The cleanup uninstall was skipped because this still runs or waits: $($stillRunning -join '; '). Stop it, then remove the fixture product by hand."
        Write-Host $message
        throw $message
    }
    # Remove whichever fixture product is installed, a1, rc or b2, and check the result.
    foreach ($code in @(Get-RelatedProducts)) {
        $run = Start-Process -FilePath $msiexec -ArgumentList @('/x', $code, '/qn', '/norestart') -PassThru
        $null = $run.Handle
        Wait-ProcessEnd -Process $run -What "Cleanup uninstall of $code"
        if ($run.ExitCode -ne 0) { throw "Cleanup uninstall of $code exits with $($run.ExitCode)." }
    }
}
