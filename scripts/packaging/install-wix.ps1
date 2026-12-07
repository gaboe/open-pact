#Requires -Version 7
# Installs WiX Toolset 5.0.2 (MS-RL) as a dotnet tool, and its Util extension
# (WixToolset.Util.wixext 5.0.2) for the unelevated launch of the app. Each
# package comes from nuget.org and is checked against a pinned SHA-256 before it
# is used. The tool install reads only its own package, from a feed that holds
# nothing else.
$ErrorActionPreference = 'Stop'

$version = '5.0.2'
$sha256 = 'f30ef0c74e2a986126539c5780be93ac24e8136eaf723b1937b26272703ae173'

$work = Join-Path ([IO.Path]::GetTempPath()) ('wix-' + [guid]::NewGuid().ToString('N'))
$feed = Join-Path $work 'feed'
New-Item -ItemType Directory -Force -Path $feed | Out-Null
$package = Join-Path $feed "wix.$version.nupkg"
Invoke-WebRequest -Uri "https://www.nuget.org/api/v2/package/wix/$version" -OutFile $package -UseBasicParsing

$actual = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $sha256) { throw "The WiX $version package hashes to $actual, expected $sha256." }

$config = Join-Path $work 'nuget.config'
@"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$feed" />
  </packageSources>
</configuration>
"@ | Set-Content -LiteralPath $config -Encoding ascii

$env:NUGET_PACKAGES = Join-Path $work 'packages'
& dotnet tool install --global wix --version $version --configfile $config
if ($LASTEXITCODE -ne 0) { throw "dotnet tool install wix exits with $LASTEXITCODE." }

$reported = (& wix --version) -join ' '
if ($LASTEXITCODE -ne 0 -or -not $reported.StartsWith($version)) { throw "wix --version prints '$reported', expected $version." }
$utilSha256 = 'dda1cc1b4d3b2305b1246f167c6af6fcded5000be84b3bbff3dda4f442bf4740'
$utilPackage = Join-Path $work 'WixToolset.Util.wixext.nupkg'
Invoke-WebRequest -Uri "https://www.nuget.org/api/v2/package/WixToolset.Util.wixext/$version" -OutFile $utilPackage -UseBasicParsing
$utilActual = (Get-FileHash -LiteralPath $utilPackage -Algorithm SHA256).Hash.ToLowerInvariant()
if ($utilActual -ne $utilSha256) { throw "The WixToolset.Util.wixext $version package hashes to $utilActual, expected $utilSha256." }
# WiX 5 reads an extension from its global store, which mirrors the package folders.
$utilZip = Join-Path $work 'WixToolset.Util.wixext.zip'
Copy-Item -LiteralPath $utilPackage -Destination $utilZip
$utilDir = Join-Path $HOME '.wix' 'extensions' 'WixToolset.Util.wixext' $version
Remove-Item -LiteralPath $utilDir -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -LiteralPath $utilZip -DestinationPath $utilDir -Force
Write-Host "Installed WiX $version and WixToolset.Util.wixext $version."
