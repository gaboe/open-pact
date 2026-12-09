#Requires -Version 7
# Builds the failing fixture, fixture-fail-late.msi, from fail-late.wxs. It skips
# the table checks of build-msi.ps1 on purpose: the fixture has one deferred
# custom action that fails the install after the file copy.
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Job,
    [Parameter(Mandatory)][string]$App,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$OutDir
)

$ErrorActionPreference = 'Stop'
$scripts = Join-Path $PSScriptRoot '..' '..' '..' 'scripts' 'packaging'
. (Join-Path $scripts 'msi-tools.ps1')

$Exe = (Resolve-Path -LiteralPath $Exe).Path
$Job = (Resolve-Path -LiteralPath $Job).Path
$App = (Resolve-Path -LiteralPath $App).Path
$wxs = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'fail-late.wxs')).Path
$icon = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..' '..' '..' 'desktop' 'assets' 'open-pact.ico')).Path
$xtaskManifest = Join-Path $PSScriptRoot '..' '..' '..' 'Cargo.toml'

$printed = (& $Exe --version) -join ' '
if ($LASTEXITCODE -ne 0) { throw "$Exe --version exits with $LASTEXITCODE." }
if ((($printed -split '\s+')[-1]) -ne $Version) { throw "$Exe prints '$printed', expected $Version." }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = Join-Path (Resolve-Path -LiteralPath $OutDir).Path 'fixture-fail-late.msi'
$upgradeCode = Get-UpgradeCode -Wxs $wxs
$codes = Get-MsiVersionCodes -Version $Version -UpgradeCode $upgradeCode -Manifest $xtaskManifest

& wix build -arch x64 -ext WixToolset.Util.wixext/5.0.2 -d "Exe=$Exe" -d "Job=$Job" -d "App=$App" -d "Icon=$icon" -d "ProductVersion=$($codes.ProductVersion)" -d "ProductCode=$($codes.ProductCode)" -d "ReleaseOrder=$($codes.ReleaseOrder)" -o $out $wxs
if ($LASTEXITCODE -ne 0) { throw "wix build exits with $LASTEXITCODE." }
Write-Host "Built $out for the failing install."
