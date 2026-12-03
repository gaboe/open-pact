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
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Fail($message) { throw "open-pact: $message" }

$repo = if ($env:OPEN_PACT_REPOSITORY) { $env:OPEN_PACT_REPOSITORY } else { 'gaboe/open-pact' }
$dir = if ($env:OPEN_PACT_INSTALL_DIR) { $env:OPEN_PACT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'open-pact-desktop' }
$apps = @('open-pact', 'open-pact-admin')

if ($env:OPEN_PACT_DESKTOP_VERSION) {
  $api = "https://api.github.com/repos/$repo/releases/tags/v$($env:OPEN_PACT_DESKTOP_VERSION)"
} else {
  $api = "https://api.github.com/repos/$repo/releases/latest"
}
try { $release = Invoke-RestMethod -Uri $api -Headers @{ 'User-Agent' = 'open-pact-installer' } }
catch { Fail "no such release on GitHub: $(if ($env:OPEN_PACT_DESKTOP_VERSION) { $env:OPEN_PACT_DESKTOP_VERSION } else { 'latest' })." }
$asset = $release.assets | Where-Object { $_.name -match '^open-pact-desktop-[^/]+-windows-x64\.zip$' } | Select-Object -First 1
if (-not $asset) { Fail 'the release has no desktop apps for Windows.' }

$work = Join-Path ([IO.Path]::GetTempPath()) ("open-pact-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  $zip = Join-Path $work $asset.name
  Write-Host "Downloading $($asset.name)"
  Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -UseBasicParsing
  try { $sums = (Invoke-WebRequest -Uri ($asset.browser_download_url -replace '/[^/]+$', '/SHA256SUMS') -UseBasicParsing).Content }
  catch { Fail 'the release has no SHA256SUMS file.' }
  $sumsText = if ($sums -is [byte[]]) { [Text.Encoding]::UTF8.GetString($sums) } else { [string]$sums }
  $want = $null
  foreach ($line in ($sumsText -split '\r?\n')) {
    $parts = $line.Trim() -split '\s+'
    if ($parts.Count -ge 2 -and $parts[1].TrimStart('*') -eq $asset.name) { $want = $parts[0].ToLowerInvariant() }
  }
  $got = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLowerInvariant()
  if (-not $want -or $want -ne $got) { Fail 'the download does not match its checksum. Nothing was installed.' }
  Write-Host 'Checksum matches.'

  $staged = Join-Path $work 'app'
  Expand-Archive -Path $zip -DestinationPath $staged
  # open-pact-client-job.exe is in every archive since the job program exists. An older release
  # has none, and its install needs none: the job then runs open-pact-client.exe.
  foreach ($file in @('open-pact.exe', 'open-pact-admin.exe', 'open-pact-client.exe')) {
    if (-not (Test-Path (Join-Path $staged $file))) { Fail "the archive has no $file." }
  }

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

    # An existing Task Scheduler task still runs the old console program at its next wake. This step
    # changes only the action of each task that runs open-pact-client.exe from this folder to
    # open-pact-client-job.exe, which has no console. The arguments of the task, its triggers and its
    # enabled state stay. It runs hidden and to its end: it makes no check and sends no report, and
    # a failure is logged and does not stop the install.
    if (Test-Path -LiteralPath (Join-Path $dir 'open-pact-client-job.exe')) {
      try {
        $fix = Start-Process -FilePath (Join-Path $dir 'open-pact-client.exe') -ArgumentList @('schedule', 'fix-actions', '--dir', "`"$target`"") -WindowStyle Hidden -PassThru
        $null = $fix.Handle
        $fix.WaitForExit()
        if ($fix.ExitCode -ne 0) { Write-Warning "open-pact: 'schedule fix-actions' ended with code $($fix.ExitCode). A scheduled task keeps its old action until the next update." }
      } catch { Write-Warning "open-pact: 'schedule fix-actions' did not run: $($_.Exception.Message)" }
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
  if (-not $env:OPEN_PACT_NO_OPEN) { Start-Process -FilePath (Join-Path $dir 'open-pact.exe') }
} finally {
  Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}
