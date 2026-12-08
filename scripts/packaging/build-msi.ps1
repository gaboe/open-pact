#Requires -Version 7
# Builds the per-machine MSI from open-pact-client.wxs. The package holds the
# client, the job program of the per-user job and the desktop app in one folder. Then it checks the package tables,
# the properties, and the client and the app that an administrative image
# extracts. The client must print -Version, or the build stops. The app is a
# window program, so the build does not run it.
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Job,
    [Parameter(Mandatory)][string]$App,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$Out
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'msi-tools.ps1')

$Exe = (Resolve-Path -LiteralPath $Exe).Path
$Job = (Resolve-Path -LiteralPath $Job).Path
$App = (Resolve-Path -LiteralPath $App).Path
$Out = [IO.Path]::GetFullPath($Out)
$wxs = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..' '..' 'packaging' 'windows' 'open-pact-client.wxs')).Path
$icon = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..' '..' 'desktop' 'assets' 'open-pact.ico')).Path
$versionScript = Join-Path $PSScriptRoot 'check-release-version.py'
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'

$printed = (& $Exe --version) -join ' '
if ($LASTEXITCODE -ne 0) { throw "$Exe --version exits with $LASTEXITCODE." }
if ((($printed -split '\s+')[-1]) -ne $Version) { throw "$Exe prints '$printed', expected $Version." }

$upgradeCode = Get-UpgradeCode -Wxs $wxs
$codes = Get-MsiVersionCodes -Version $Version -UpgradeCode $upgradeCode -Script $versionScript

& wix build -arch x64 -ext WixToolset.Util.wixext/5.0.2 -d "Exe=$Exe" -d "Job=$Job" -d "App=$App" -d "Icon=$icon" -d "ProductVersion=$($codes.ProductVersion)" -d "ProductCode=$($codes.ProductCode)" -d "ReleaseOrder=$($codes.ReleaseOrder)" -o $Out $wxs
if ($LASTEXITCODE -ne 0) { throw "wix build exits with $LASTEXITCODE." }

$database = Get-MsiDatabase -Path $Out
# The one custom action is the unelevated launch of the app; its binary comes from the Util extension.
$actions = Get-MsiRows -Database $database -Table 'CustomAction' -Columns 'Action'
if ($actions.Count -ne 1 -or ([string]$actions[0][0]) -cne 'LaunchApp') { throw "$Out has $($actions.Count) CustomAction rows, expected only LaunchApp." }
$binaries = Get-MsiRows -Database $database -Table 'Binary' -Columns 'Name'
if ($binaries.Count -ne 1 -or ([string]$binaries[0][0]) -cne 'Wix4UtilCA_X64') { throw "$Out has $($binaries.Count) Binary rows, expected only Wix4UtilCA_X64." }
foreach ($table in 'MsiPatchCertificate', 'LockPermissions', 'MsiLockPermissionsEx') {
    $rows = Get-MsiRows -Database $database -Table $table -Columns '*'
    if ($rows.Count -ne 0) { throw "$Out has $($rows.Count) $table rows; the machine package has none." }
}
# Get-MsiRows returns one array per row. Do not wrap the call in @(): that wraps the rows once more.
$files = Get-MsiRows -Database $database -Table 'File' -Columns 'FileName'
$names = @($files | ForEach-Object { ([string]$_[0] -split '\|')[-1] } | Sort-Object)
if (($names -join ',') -ne 'open-pact-client-job.exe,open-pact-client.exe,open-pact.exe') {
    throw "$Out has the files [$($names -join ', ')], expected open-pact-client-job.exe, open-pact-client.exe and open-pact.exe."
}
$shortcuts = Get-MsiRows -Database $database -Table 'Shortcut' -Columns 'Directory_,Name,Target'
if ($shortcuts.Count -ne 1) { throw "$Out has $($shortcuts.Count) Shortcut rows, expected 1." }
$shortcutName = (([string]$shortcuts[0][1]) -split '\|')[-1]
if (([string]$shortcuts[0][0]) -cne 'ProgramMenuFolder' -or $shortcutName -cne 'open-pact' -or ([string]$shortcuts[0][2]) -cne '[#AppExe]') {
    throw "$Out has the shortcut $($shortcuts[0][1]) in $($shortcuts[0][0]) to $($shortcuts[0][2]), expected open-pact in ProgramMenuFolder to [#AppExe]."
}
# The open-pact:// link and the release record: values in HKLM, written by the package.
$registry = Get-MsiRows -Database $database -Table 'Registry' -Columns 'Root,Key,Name,Value'
$expectedRegistry = @(
    @('2', 'Software\Classes\open-pact', '', 'URL:open-pact'),
    @('2', 'Software\Classes\open-pact', 'URL Protocol', ''),
    @('2', 'Software\Classes\open-pact\shell\open\command', '', '"[#AppExe]" "%1"'),
    @('2', 'SOFTWARE\open-pact\open-pact-client', 'ReleaseOrder', [string]$codes.ReleaseOrder),
    @('2', 'SOFTWARE\open-pact\open-pact-client', 'ProductVersion', $codes.ProductVersion)
)
foreach ($want in $expectedRegistry) {
    $found = @($registry | Where-Object { ([string]$_[0]) -eq $want[0] -and ([string]$_[1]) -ieq $want[1] -and ([string]$_[2]) -ceq $want[2] -and ([string]$_[3]) -ceq $want[3] })
    if ($found.Count -ne 1) { throw "$Out has $($found.Count) registry rows for $($want[1]) '$($want[2])' = '$($want[3])', expected 1." }
}
$secure = Get-MsiRows -Database $database -Table 'Property' -Columns 'Value' -Where " WHERE Property = 'SecureCustomProperties'"
foreach ($row in $secure) {
    foreach ($name in ([string]$row[0]) -split ';') {
        if ($name -ieq 'InstallFolder') { throw "$Out lists InstallFolder in SecureCustomProperties." }
    }
}
$expected = @{ ProductCode = $codes.ProductCode; ProductVersion = $codes.ProductVersion; UpgradeCode = $upgradeCode }
foreach ($name in $expected.Keys) {
    $actual = Get-MsiProperty -Path $Out -Name $name
    if ($actual -ne $expected[$name]) { throw "$Out has $name $actual, expected $($expected[$name])." }
}

$admin = Join-Path ([IO.Path]::GetTempPath()) ('open-pact-admin-' + [guid]::NewGuid().ToString('N'))
# msiexec is a GUI program, so the call operator does not wait for it.
$adminRun = Start-Process -FilePath $msiexec -ArgumentList @('/a', "`"$Out`"", "TARGETDIR=`"$admin`"", '/qn') -Wait -PassThru
if ($adminRun.ExitCode -ne 0) { throw "msiexec /a exits with $($adminRun.ExitCode)." }
$extracted = @(Get-ChildItem -LiteralPath $admin -Recurse -File -Filter 'open-pact-client.exe')
if ($extracted.Count -ne 1) { throw "The administrative image has $($extracted.Count) client executables, expected 1." }
if ((Get-FileHash -LiteralPath $extracted[0].FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash) {
    throw "The administrative image holds a different client than $Exe."
}
$extractedJob = @(Get-ChildItem -LiteralPath $admin -Recurse -File -Filter 'open-pact-client-job.exe')
if ($extractedJob.Count -ne 1) { throw "The administrative image has $($extractedJob.Count) job programs, expected 1." }
if ((Get-FileHash -LiteralPath $extractedJob[0].FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $Job -Algorithm SHA256).Hash) {
    throw "The administrative image holds a different job program than $Job."
}
$extractedApp = @(Get-ChildItem -LiteralPath $admin -Recurse -File -Filter 'open-pact.exe')
if ($extractedApp.Count -ne 1) { throw "The administrative image has $($extractedApp.Count) app executables, expected 1." }
if ((Get-FileHash -LiteralPath $extractedApp[0].FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $App -Algorithm SHA256).Hash) {
    throw "The administrative image holds a different app than $App."
}
Remove-Item -LiteralPath $admin -Recurse -Force
Write-Host "Built ${Out}: ProductVersion $($codes.ProductVersion), ProductCode $($codes.ProductCode)."
