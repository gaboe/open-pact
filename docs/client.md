# Install and use the client

The client sends results only for controls and outputs that the signed manifest permits. On Windows, a selected check can run the cached batch of native reads that also reads other controls, browser profiles, and event sources. The client sends only permitted results in its claim. It sends a signed claim when you run `check` and, while the device is on the company VPN, from the scheduled job.

## Install with a package manager

Install the client with the package manager for your platform:

```sh
brew install gaboe/tap/open-pact
```

On Windows, install the release MSI (`open-pact-client-x86_64-pc-windows-msvc.msi`). It installs the desktop app and the client for all users in Program Files, lists them in Windows Settings, and holds the machine client that the computer-wide task needs. See [Install the machine client](#install-the-machine-client-for-the-system-job). The zip and Scoop installs stay supported for a computer where nobody can approve an administrator prompt, and the app treats them as described in [Windows installs and updates](#windows-installs-and-updates). To install the client alone, add the Scoop bucket and install it:

```powershell
scoop bucket add gaboe https://github.com/gaboe/scoop-bucket
scoop install gaboe/open-pact
```

For Debian or Ubuntu, download the `.deb` from the [client releases](https://github.com/gaboe/open-pact/releases), then run:

```sh
sudo apt install ./open-pact-client_0.8.5_amd64.deb
```

For Fedora, download the `.rpm` from the [client releases](https://github.com/gaboe/open-pact/releases), then run:

```sh
sudo dnf install ./open-pact-client-0.8.5-1.x86_64.rpm
```

Homebrew and Scoop check the SHA-256 value recorded in their formula or manifest. They do not verify the Cosign signature. The Linux commands install local files, so verify them with the release steps below before you install them. Run `brew upgrade` or `scoop update open-pact` to update an installed client. For APT or DNF, download and install each new release when you choose to update.

## Windows installs and updates

The desktop app finds out how it was installed: it is the MSI only when its exe is inside the install folder of an open-pact MSI product that Windows Installer has registered (the MSI records it under `HKLM\SOFTWARE\open-pact\open-pact-client` as `InstallLocation`), under `apps\open-pact-desktop` it is Scoop, and anywhere else it is the zip. A zip under Program Files is a zip. The guide to a subcontractor recommends the MSI.

| Install | Update button | Computer-wide task |
| --- | --- | --- |
| MSI | Downloads the release MSI, checks it against `SHA256SUMS`, copies it into a folder that only administrators write, checks it again there and runs `msiexec /i <msi> /qn /norestart`. One UAC prompt. Windows Installer closes the app and opens it again. | The MSI holds the machine client. |
| Scoop | `scoop update open-pact-desktop`. | Like the zip. |
| Zip | Replaces its files in its own folder. No prompt. | Needs the machine client in `%ProgramFiles%\open-pact-client`: see below. |

The script `desktop/scripts/install-desktop.ps1` of the release tag reads `OPEN_PACT_INSTALL_KIND` (`msi`, `msi-machine` or `zip`) from the app. Without it the script treats the app as a zip, with one exception: an app of v0.10.2 or older names only its folder, and when the registry of Windows Installer registers the MSI for exactly that folder, the script takes the MSI path (it also writes the restart file for both apps and ends with 3010 for such an app); a folder under Program Files alone decides nothing. A Scoop app updates through a hidden PowerShell that waits for the app to close, stops the other app of the package that still runs from the package folder, and runs `scoop update open-pact-desktop`; both ways write `%LOCALAPPDATA%\open-pact\update-outcome-client.<pid>-<start>.json` (the admin app: `update-outcome-admin.<pid>-<start>.json`), named after the process id and the start time of the app that started the script; the operation reads its own file, and the next start of the app, or the poll of another window, takes the files of processes that are gone. The Scoop script finds the app through the `current` folder of the package. An app that runs as administrator does not update itself. msiexec exit code 3010 means that Windows has to restart: the script writes `restart-pending-client.json` (`restart-pending-admin.json`) and ends with the exit code 3010, and the app says so at each start until Windows has restarted. The file records the boot counter of Windows (`BootId`), and a different counter at a later start means that Windows has restarted; no clock is compared. The SYSTEM task step waits for that restart. An app under the global Scoop root is not updated from the app: it shows `scoop update open-pact-desktop --global` for an administrator.

A zip or Scoop install has no machine client. The app never copies its own tool into Program Files. The one button **Install for the whole computer (needs administrator)** downloads the release MSI of the app's own version, checks it against the `SHA256SUMS` of the release, checks the hash again in a folder that only administrators write, and runs it with one UAC prompt. Then the computer-wide task follows through its own prompt, and an administrator who joins from that app needs no script. A device on the per-user task gets the same button: the install of the SYSTEM task prints the old task as XML, deletes it, creates the SYSTEM task, and registers the old XML again when that fails. After a zip or Scoop update, a machine client older than the app shows as outdated with the same button. A user who is no administrator keeps the per-user task. The checks that only an administrator can read stay `unknown` and say so, with the button that fixes it. An MSI app updates through the MSI; the status says so.

## Install the macOS packages

A release has two macOS packages, one for each desktop app. Both are for Macs with Apple Silicon only, and need macOS 11 or later. An Intel Mac cannot install them.

| File | Installs | Receipt |
| --- | --- | --- |
| `open-pact-desktop-<version>-macos.pkg` | `/Applications/open-pact.app` with the command line tool in `Contents/Helpers`, and `/etc/paths.d/open-pact` | `org.open-pact.pkg.open-pact` |
| `open-pact-desktop-admin-<version>-macos.pkg` | `/Applications/open-pact-admin.app` | `org.open-pact.pkg.open-pact-admin` |

For one device, double-click the package. For a script or an MDM tool, run the system installer as root:

```sh
sudo installer -pkg open-pact-desktop-0.8.5-macos.pkg -target /
```

What the client package does:

- It installs the command line tool inside the app. The tool is on `PATH` in every new login shell, because `/etc/paths.d/open-pact` names the folder of the tool. A package install makes no copy in `~/.local/bin` and adds no line to `~/.zprofile`.
- It installs no scheduled job. The job needs an invitation and the owner's approval, so the client app sets it up when the person joins. The job runs the tool inside the app, and a new package updates that tool.
- After a double-click install it opens the client app for the person at the keyboard. It does not open the app for an install by `installer` or by an MDM tool: it reads the `COMMAND_LINE_INSTALL` variable that the system installer sets. Check what your MDM tool does before you rely on this.
- The **Update** button of an app that a package installed downloads the package of the version on the button, checks it against its line in `SHA256SUMS`, and asks once for the macOS administrator password. Then a shell that runs as root, started with an empty environment, copies the package into a folder that only root can enter, checks the SHA-256 of that copy again, and installs the copy. The folder goes away when the shell ends, also after an interrupt. So a change of the downloaded file during the prompt cannot reach the installer. The package must pass `pkgutil --check-signature` and carry a "Developer ID Installer" signature of the team that signed the installed app. The root shell also reads the package and requires the identifier of that app's package and the version of the release, so a package of the other app, or of another version, is never installed. An app with an ad hoc signature or none (a build made here) has no team to compare: the update stops before the password prompt and says to install the new `.pkg` of the release by hand. A signature that cannot be read stops the update too. A person who cancels the prompt gets a message that ends "Ask IT to update open-pact", and nothing changes. When the installer fails, the message shows what the installer printed.
- An app counts as installed by a package only when the receipt exists, the app is the one in `/Applications`, it is no link, and root owns it. A zip copy that a person dragged into `/Applications` is owned by that person, so it is a zip install whatever receipt an earlier package left, and the zip update replaces it.
- The **Update** button of a zip install does not touch an app in `/Applications` that a package installed. Only the package of that app replaces it.

**Move from the zip to the packages.** The zip puts the apps in `~/Applications`, and the package puts them in `/Applications`. The package does not remove the zip copies. Quit the old apps, then list the separate zip copies. The loop prints a path only when it is a folder of its own: when `~/Applications` is a link to `/Applications`, or the path is the package app by another name, it prints nothing for it:

```sh
osascript -e 'tell application "open-pact" to quit' -e 'tell application "open-pact-admin" to quit'
for app in open-pact open-pact-admin; do
  copy="$HOME/Applications/$app.app"
  [ -d "$copy" ] && ! [ "$copy" -ef "/Applications/$app.app" ] && ls -d "$copy"
done
```

Check each path it printed. Then remove the copies that you checked, each with its own command (leave out the one that was not printed):

```sh
rm -rf "$HOME/Applications/open-pact.app"
rm -rf "$HOME/Applications/open-pact-admin.app"
```

An old client app that stays opens again and moves the scheduled job back to the tool in `~/.local/bin`, which package updates do not renew. When the client app that a package installed finds a separate old copy in `~/Applications`, it shows a note with the path of that copy. It compares the two folders by device and inode, so it shows no note when that path leads to the package app itself, and none when either folder cannot be read.

A package that this repository builds is not signed. A browser marks a downloaded file, and Gatekeeper then blocks a double-click install of an unsigned package. Open **System Settings**, **Privacy & Security**, and select **Open Anyway**, or install with `sudo installer`. A fork that sets the Apple values of [Sign and notarize the macOS packages](#sign-and-notarize-the-macos-packages) ships signed and notarized packages, and a double click installs them with no block. Homebrew stays the way to get the command line tool alone: `brew install gaboe/tap/open-pact`.

macOS 13 and later lists the scheduled job under **Login Items** and lets the person turn it off. An MDM server keeps it on with a configuration profile that has a `com.apple.servicemanagement` payload and a rule of type `LabelPrefix` with the value `org.open-pact.report.`. The rule types are in Apple's [ServiceManagementManagedLoginItems](https://developer.apple.com/documentation/devicemanagement/servicemanagementmanagedloginitems) reference.

To remove the client package, first run `open-pact-client schedule off` as in [Stop the scheduled claims and remove the client](#stop-the-scheduled-claims-and-remove-the-client). Then run this as an administrator:

```sh
sudo rm -rf /Applications/open-pact.app /private/etc/paths.d/open-pact
sudo pkgutil --forget org.open-pact.pkg.open-pact
```

To remove the admin package, run this as an administrator. It needs no `schedule off`:

```sh
sudo rm -rf /Applications/open-pact-admin.app
sudo pkgutil --forget org.open-pact.pkg.open-pact-admin
```

## Verify a release

Run the verification script with a release tag:

```sh
scripts/verify-client-release.sh v0.8.5
```

The script checks every checksum and Sigstore bundle. For a release that has them, it also checks the desktop app zips (`open-pact-desktop-<version>-macos.zip` and `open-pact-desktop-<version>-windows-x64.zip`) and the macOS packages (`open-pact-desktop-<version>-macos.pkg` and `open-pact-desktop-admin-<version>-macos.pkg`).

The desktop installers, `desktop/scripts/install-desktop.sh` and `install-desktop.ps1`, check the zip or the package against its line in `SHA256SUMS`. They do not verify the Cosign signature. The macOS script verifies the signature of each app only on the zip path. On the package path the privileged shell checks the hash a second time. It also compares the team of the package signature with the team of the installed app, and the identifier and the version of the package with the app and the release. Just before it installs, it checks the installed app again. For a signed fork release, `pkgutil --check-signature <package>` shows `Developer ID Installer` and a trusted timestamp, and `spctl -a -vv -t install <package>` shows `source=Notarized Developer ID`.

The script keeps the verified files in a private temporary directory when verification succeeds. It removes the directory if verification fails. It prints the directory path on the last line. Copy that path for the install command.

A release can also include the Windows package `open-pact-client-x86_64-pc-windows-msvc.msi`. It holds the client and the desktop app `open-pact.exe`. Install it with the block in [Install the machine client](#install-the-machine-client-for-the-system-job).

Set `verified_dir` to the printed path:

```sh
verified_dir="/path/printed/by/script"
```

For macOS on Apple Silicon, run:

```sh
mkdir -p "$HOME/.local/bin"
install -m 0755 "$verified_dir/open-pact-client-aarch64-apple-darwin" "$HOME/.local/bin/open-pact-client"
```

For Linux x86-64, install this binary:

```sh
install -m 0755 "$verified_dir/open-pact-client-x86_64-unknown-linux-musl" "$HOME/.local/bin/open-pact-client"
```

Set `$verifiedDir` to the printed path in PowerShell:

```powershell
$verifiedDir = 'C:\path\printed\by\script'
```

For Windows x86-64, run this copy for your own user. The SYSTEM job does not use it:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\bin" | Out-Null
Copy-Item "$verifiedDir\open-pact-client-x86_64-pc-windows-msvc.exe" "$env:USERPROFILE\bin\open-pact-client.exe"
if (Test-Path "$verifiedDir\open-pact-client-job-x86_64-pc-windows-msvc.exe") {
  Copy-Item "$verifiedDir\open-pact-client-job-x86_64-pc-windows-msvc.exe" "$env:USERPROFILE\bin\open-pact-client-job.exe"
}
```

The second file is the job program. `schedule on` makes the per-user task run it, so the task opens no console window. It must sit beside `open-pact-client.exe` under the name `open-pact-client-job.exe`. A release before the job program has no such file, and its task runs `open-pact-client.exe`.

The script needs GitHub CLI, Cosign, and `sha256sum` or `shasum`. Set `GH_REPO` when you verify a release from a fork.

The verified directory includes the `.deb` and `.rpm` packages. Install them with the matching package manager:

```sh
sudo apt install "$verified_dir/open-pact-client_0.8.5_amd64.deb"
sudo dnf install "$verified_dir/open-pact-client-0.8.5-1.x86_64.rpm"
```

## Run the Windows client under app control

The Windows binaries in a release of this repository are not Authenticode-signed, unless the repository sets the Artifact Signing variables. A release that an organization builds with its own signing, as in the next section, is signed. Windows checks a Windows binary in three ways:

- **SmartScreen.** A downloaded file can show "Windows protected your PC". Select **More info**, then **Run anyway**.
- **Smart App Control.** When it is on, Windows blocks an unsigned file and gives no way to run it. It runs a file that is signed with a certificate from a certificate authority in the Microsoft Trusted Root Program.
- **App Control for Business.** A managed device runs only what the organization's policy allows.

### Sign releases with Azure Artifact Signing

An organization can run the release workflow in its own fork and get Authenticode-signed Windows files. The workflow signs the four executables (`open-pact.exe`, `open-pact-admin.exe`, `open-pact-client.exe` and `open-pact-client-job.exe`) and the machine package `.msi` with [Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/overview). The executables inside the desktop zip are signed; the zip itself is not. Signing is off until the repository sets the variables below. Without them, the release stays unsigned, with the same assets as before.

You need:

- An Artifact Signing account with a Public Trust certificate profile. Public Trust needs identity validation of the organization.
- An app registration in Microsoft Entra ID for the workflow. Give it the role "Artifact Signing Certificate Profile Signer" on the certificate profile.
- A federated credential on the app registration. The issuer is `https://token.actions.githubusercontent.com` and the audience is `api://AzureADTokenExchange`. The subject of a release run must match the subject format that the repository sends for a tag. The name-only format is `repo:<owner>/<repo>:ref:refs/tags/vX.Y.Z`. The immutable format is `repo:<owner>@<owner id>/<repo>@<repository id>:ref:refs/tags/vX.Y.Z`, and GitHub sends it by default for repositories created after 15 July 2026. Check which format your repository sends, then use the matching subject. See the [GitHub immutable subject claims](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims) and the [Microsoft Entra guide](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-github-immutable-subjects). A plain federated credential matches the subject exactly and allows no wildcard, so add one credential for each tag. To cover every tag with one credential, use a flexible federated credential (preview). For the name-only format, use the expression `claims['sub'] matches 'repo:<owner>/<repo>:ref:refs/tags/v*' and claims['repository_id'] eq '<repository id>'`. For the immutable format, use `claims['sub'] matches 'repo:<owner>@<owner id>/<repo>@<repository id>:ref:refs/tags/v*' and claims['repository_id'] eq '<repository id>'`.

Set these repository variables (Settings, Secrets and variables, Actions, Variables). They are identifiers, not secrets, and the login needs no secret:

| Variable | Value |
| --- | --- |
| `AZURE_CLIENT_ID` | Application (client) ID of the app registration |
| `AZURE_TENANT_ID` | Directory (tenant) ID |
| `AZURE_SUBSCRIPTION_ID` | Subscription ID of the signing account |
| `ARTIFACT_SIGNING_ENDPOINT` | Endpoint of the account, for example `https://eus.codesigning.azure.net` |
| `ARTIFACT_SIGNING_ACCOUNT` | Name of the signing account. The workflow signs only when this is set. |
| `ARTIFACT_SIGNING_PROFILE` | Name of the certificate profile |

Then push a version tag, as in the release steps of `CLAUDE.md`. The workflow signs in this order: it signs the four executables, builds the MSI from the signed client and app and the desktop zip from the signed executables, and then signs the MSI. It checks that every signed file has a valid signature and a timestamp, and stops the release when one does not. It then makes `SHA256SUMS` and the Cosign signature over the signed files. The Cosign signature is still made by the `sign` job of `client-release.yml` only. The signing job is a separate workflow, `authenticode.yml`, so its identity token cannot stand in for the release signature.

Verify a fork's release with the repository name of the fork:

```sh
GH_REPO=<owner>/<repo> scripts/verify-client-release.sh vX.Y.Z
```

The release workflow builds the client and the desktop apps with `OPEN_PACT_REPOSITORY` set to its own repository. The update check, the machine install block, and the desktop updater of that build then read releases of the fork. A build without this variable reads `gaboe/open-pact`. The package manager files that the release generates name the fork too.

A new certificate gets SmartScreen reputation only over time. A signed file can still show the SmartScreen prompt for a while.

### Sign a downloaded release yourself

An organization that uses Smart App Control or App Control for Business and does not run the release workflow signs the release itself:

1. Verify the release with `scripts/verify-client-release.sh`, as in [Verify a release](#verify-a-release).
2. Sign each Windows executable with the organization's code-signing certificate. Use the timestamp URL of the certificate authority:

   ```powershell
   signtool sign /fd sha256 /td sha256 /tr <timestamp-url> /a open-pact-client-x86_64-pc-windows-msvc.exe
   ```

   Sign the executables in the desktop app zip in the same way.
3. Give the signed files to users through the organization's own channel, such as Intune, a file share, or its own Scoop bucket.
4. For App Control for Business, allow the organization's signing certificate as a publisher, or allow each file by its hash.

The signature changes each file, so its SHA-256 value no longer matches `SHA256SUMS`. Verify the release before you sign it, and publish the new hashes in your own channel. The desktop installer checks the release zip against `SHA256SUMS`, so install signed desktop apps through your own channel. A new certificate gets SmartScreen reputation only over time; until then, users can still see the SmartScreen prompt.

## Sign and notarize the macOS packages

An organization can run the release workflow in its own fork and get Developer ID-signed, notarized macOS packages. Signing is off until the repository sets `APPLE_TEAM_ID`. Without it, the packages are built unsigned, the apps keep the ad hoc signature, and the other assets stay as before. An app with an ad hoc signature cannot update itself from a package (the **Update** button stops and says to install the new `.pkg` by hand).

You need:

- An Apple Developer Program membership of the organization.
- A "Developer ID Application" certificate and a "Developer ID Installer" certificate of that team, exported together as one `.p12` file with a password.
- An App Store Connect API key with the Developer role, as a `.p8` file, with its key ID and its issuer ID. Create it under **Users and Access**, **Integrations**, **Team Keys**. A key in the **Individual Keys** tab has no issuer ID, and the notary service call needs one.

Set these in the repository (Settings, Secrets and variables, Actions). The first three are identifiers, so they are variables. A job-level condition cannot read a secret, which is why the switch is a variable:

| Name | Kind | Value |
| --- | --- | --- |
| `APPLE_TEAM_ID` | variable | The ten-character Team ID, for example `ABCDE12345`. The workflow signs only when this is set. |
| `APPLE_NOTARY_KEY_ID` | variable | Key ID of the App Store Connect API key |
| `APPLE_NOTARY_ISSUER` | variable | Issuer ID of the App Store Connect account |
| `APPLE_DEVELOPER_ID_P12` | secret | The `.p12` file as base64 text |
| `APPLE_DEVELOPER_ID_P12_PASSWORD` | secret | The password of the `.p12` file |
| `APPLE_NOTARY_KEY` | secret | The text of the `.p8` file |

When `APPLE_TEAM_ID` is set and any other value is missing, the job fails. It never publishes an unsigned package by mistake.

Then push a version tag, as in the release steps of `CLAUDE.md`. The `macos-package` job runs `desktop/scripts/sign-macos.sh` in this order:

1. It signs the command line tool inside each app and then each app, with the "Developer ID Application" identity, the hardened runtime and a secure timestamp.
2. It builds the two packages and signs each with the "Developer ID Installer" identity.
3. It sends each package to the Apple notary service and waits. It stops the release when a package is not accepted, and prints the notary log.
4. It staples the notarization ticket to each package and to the app inside it. Apple makes a ticket for every file inside a submitted package. A zip cannot be stapled, so the zip carries the stapled apps.
5. It checks with `spctl` that Gatekeeper accepts each file as `Notarized Developer ID`, and zips the apps.

The apps need no entitlements: the Secure Enclave key is not stored in the keychain. The `macos-package` job builds nothing, holds no identity token, and is the only job that sees the Apple values. The Cosign signature over `SHA256SUMS`, which now lists both packages, is still made by the `sign` job of `client-release.yml` only.

## Join and check the gateway

On Windows, set `HOME` before you run the client. The client does not use `USERPROFILE` or `APPDATA` as a fallback. In PowerShell, set an absolute path with `$env:HOME = Join-Path $env:USERPROFILE 'pact'`.

Get a one-time `opi1:` invitation from the gateway operator. Confirm the gateway key fingerprint with the operator over a second channel. Join with the invitation:

```sh
open-pact-client join 'opi1:replace-with-your-invitation'
```

The client checks the gateway keys and transparency checkpoint before it displays the manifest. Read the manifest before you approve the signature prompt. The owner key signs the manifest hash and the device enrolment statement. The gateway leaves the device pending until an operator approves its device code. After it prints the code, `join` checks for approval every 10 seconds. It reports approval only after it verifies the device's `device_approved` entry in the signed log. Press Ctrl+C to stop waiting. The enrolment stays on disk, so run `join` again or run `check` later. Pass `--no-wait` to print the code and exit without polling. The command that finishes the join later is `join` again: it does the rest of the list you approved, with the same choices (automatic sending and the job account). It asks nothing again. `check` and `schedule on` alone do not do that list, so use `join`. A device that holds no saved list (an older client enrolled it, or the process ended between the two writes) shows the remaining steps once and waits for your approval; the desktop app has a screen for it, and `join --json` ends with the code `approval_needed` until you pass the answers with the flags.

Before you sign, step 2 of `join` prints the manifest summary and the absolute path of a file that holds the whole text. Open that file and read all of it. The company wrote it; it is the one file that says what is checked, what is sent and when. `join` then prints one list, "Joining does all of this", and asks one question: "Sign the manifest and do all of this?" The list names every step: the manifest signature with your owner key, the device key and where it lives, the enrolment at the gateway, automatic sending and the job that carries it (on by default, only when the manifest defines automatic sending), and the first claim. On Windows the list also says whether the job runs as you or as SYSTEM. One yes approves the whole list, and nothing outside the list happens. Pass `--auto-send off` to leave the job out. This works in an interactive `join` too. You edit no file. If you stop, run `join` again to resume: the resumed `join` does the list you approved and asks nothing again. A device that stopped under an older client, with no saved approval, gets the list once more.

On macOS, `join` reuses an existing device key. It creates a Secure Enclave key only when no key exists and creation succeeds. If creation fails, the client warns and uses a software key. Pass `--software-key` to select a software key for a new device. On Windows, a new join needs an elevated administrator process and tries a TPM key. A non-elevated join stops before it sends anything, unless the home already holds a device key or `--software-key` is set; open PowerShell with Run as administrator and run the same command again. An unavailable provider uses a software key. Marker write and key ACL failures stop join. Linux uses software keys. The owner key and the VPN certificate key are software keys on every platform.

To run a later check after device approval, use:

```sh
open-pact-client check
```

The client runs the checks in the signed manifest and sends one signed claim. It verifies the response and log checkpoint. It installs the VPN certificate and CA when the gateway accepts the claim. On Windows, read the consistent pair through `vpn\current`. The README section on the client home describes this pointer. A denied check returns the gateway's reason. A log verification failure raises an alarm and exits with status 2.

Log entries are private. The public `/v1/log/entries` and `/v1/log/proof/inclusion` routes return 404. An approved device uses `POST /v1/log/mine` to get its signed manifest and its own device entries with inclusion proofs. The log key, signed checkpoint and consistency proofs remain public. Witnesses receive checkpoints and consistency proofs by push; they do not download entries.

Public consistency proofs expose leaf hashes for log changes. An outsider who polls checkpoints can count and time changes. The outsider can recognize manifest and retention-purge entries, then identify the remaining changes as device events. Salted commitments stop the outsider from linking a device event to a device. Entry contents remain private. Witnesses verify checkpoint consistency, and each approved device verifies its own entries.

The first sync verifies the gateway signature with the pinned log key and enforces the signed manifest’s witness quorum and cosignature age. It does not download the full log. Later syncs also verify consistency from the stored checkpoint. A manifest that explicitly permits split views with no witnesses accepts a gateway-signed checkpoint alone and prints a warning. `log prove [index]` can show only the manifest and device entries returned for this device.

If private log access is denied, `check` asks for this device's status. A pending device gets an IT approval message. A revoked device gets a revocation message. Both return exit code 1 without sending a claim.

Run `open-pact-client log head` to show the last verified checkpoint. Run `open-pact-client log prove` to verify the inclusion proof for this device's enrolment. Run `open-pact-client log show` to print claims and gateway responses. Run `open-pact-client log show --json [--limit N]` (the newest N sends; the log is read one line at a time, so the memory does not grow with it) to print one document, `{"sends": [...], "damaged": bool}`, newest send first: each send has `id` (its line number in `claims.jsonl`, counted from 0 over every line; the number stays the same because the log is only appended, so use it, not `sent_sha256`, to tell two sends apart), `time`, `sent_sha256`, `destination` (the gateway this send went to, as `scheme://host[:port]` with no path and no credentials, recorded in `claims.jsonl` when the send is written; `null` for a send from before the log kept it or one whose recorded address does not read), `result` (`accepted`, `denied`, or `null` when the answer is lost or unusable), `checks`, `claim` (the verified claim; `null` when it does not verify, when it names another pseudonym than the one recorded for the send, or when this home has no enrolment), `claim_origin` (how the claim matches the local record: `this_device` when the claim names the pseudonym that `claims.jsonl` recorded for the send when it was written, or, for a record from before that field, the pseudonym this home is enrolled with now; this means a match with the local record, not a proof of origin, because a local user could edit `claims.jsonl`; `earlier_identity` for such an older record whose claim names another pseudonym, shown with the note that it was signed with a different device key than the one registered now; `mismatch` when the claim names another pseudonym than the recorded one; `no_enrolment` when this home has no enrolment, so nothing is matched; `null` when no claim verifies), `raw` (the sent text) and `response` (the gateway's answer, as JSON when it is JSON). `damaged` is true when some lines of the log could not be read; the sends that could be read are still printed. The desktop app shows the same document on its Sent data page. The sends go only to the company gateway: witnesses get nothing from the device.

## Check a manifest draft

IT can test a draft before it publishes it. The command reads the draft from stdin and applies the rules that clients and the gateway apply to a new manifest: the core manifest rules, then the check that this client implements every builtin. It needs no home, no enrolment and no network.

```sh
open-pact-client manifest check < manifest.toml
open-pact-client manifest check --json < manifest.toml
```

It prints `Manifest is valid.` and exits 0, or prints one line per error and exits 1. Wrong arguments exit 2. With `--json`, stdout holds one document: `{"ok":true,"errors":[]}`, or `{"ok":false,"errors":[{"message":"...","line":12,"key":"log.witness_quorum"}]}`. `line` is the 1-based line of a TOML error, and `key` is the manifest key a rule error names. Each is `null` when the error has none. A draft that passes can still need a newer client if it uses a builtin that the client in your hand does not have.

`open-pact-client manifest builtins` lists each built-in check that this client runs, with its default text: one line per check, the check name such as `builtin:firewall@1`, two spaces, then the text. With `--json` it prints one array of objects with `check`, `id` and `about`. The default text lives only in the client. A control's `description` in the manifest replaces it in the manifest summary, and the apps read the default from this command.

### Accept a changed manifest

When the company changes the manifest, `check` prints a line that names the new hash and asks you to run `accept`. The device keeps its approval and VPN access meanwhile. Controls that the new manifest adds or tightens fail now. The gateway accepts claims for the length of each control's grace and warns you. When the grace runs out, access ends.

```sh
open-pact-client accept
```

The client fetches the new manifest and checks its company signature, the pinned keys and the log checkpoint under the new manifest's log policy. It shows the manifest and what changed against the one you signed: added, removed, and changed controls, `disclosed_metadata`, `claim_retention`, `claim_recipients`, `data_controller`, the minimum trust level, the minimum client version, `unknown_grace`, `claim_max_age`, the issuer, the validity date and the log policy. A changed control shows its requirement for each operating system that differs. If you confirm, the owner key and the device key sign the new hash. The gateway moves the device to the new manifest without a new invitation or approval. The client then stores the new manifest, and the next `check` runs its checks. Pass `--yes` to sign without the prompt.

A change to `[schedule]` is part of the manifest you sign. Signing it is the agreement to the new schedule, and the job follows it from the next wake. One rule decides automatic sending, after the manifest is stored: when the new manifest has a `[schedule]` and sending is off, `accept` turns it on, also after `schedule off`: the company sets the schedule, and signing is the agreement to it. The apps have no switch for it; the Details for IT show the schedule and whether it is on. Sending that is on stays on. `schedule off` stays for IT and for removal, and the status then lists an item to fix until the next `accept` or `schedule on`. A `join --auto-send off` that waits for its step 5 keeps its no until the join finishes. A device whose sending is off for another reason, such as a job that failed to install or an accept that stopped after it stored the manifest, gets the turn-on from the next `accept`, also when it says that the manifest is already signed. A `schedule off` does not stop that retry: the client stores one flag for the owner's off and cannot tell the owner's command from IT's, so signing the rules is the consent. The review (the CLI summary and the app) shows the schedule whenever signing turns sending on, also when the schedule did not change. While a join is unfinished (step 5 has not run, also for a profile that an older client left with a stored approval), `accept` leaves the job to the join and prints `Finish joining first: run <command> join.` If the job cannot be installed, `accept` still stores the new manifest and prints the failure and the command to run again; the apps show that line as a warning.

`accept --hash <sha256:…>` signs only the manifest with that hash, the `published_hash` that `accept --preview` printed. When the gateway enforces another manifest by then, it prints `The manifest changed since you read it. Nothing was signed or sent. Read it again.`, signs nothing, sends no signature and no `POST`, and exits with an error. It still reads the manifest from the gateway. Before the comparison it can create the profile lock (`.open-pact-home-<id>.lock`) next to the profile folder and the claim lock (`claim.lock`) inside it, and on Windows it can restore the VPN files; it changes no other file and signs and sends nothing. The apps pass the hash of the preview they showed. After you accept, the app runs the check and sends the claim at once.

Before you sign, `accept` prints the absolute path of a copy of the whole new manifest, so you can read all of it. The copy is removed when the command ends. A change to `[schedule]` appears in the list of changes in plain words, such as the consent line above. When automatic sending stays on, `accept` also prints the new consent line and when the next check and the next claim fall due. Until you accept, the job keeps the policy of the manifest you signed.

Run `open-pact-client manifest show` to review the signed manifest stored on this device. It checks that `manifest.toml` still matches the hash in `enrolment.json`, then prints the manifest summary, signed hash, and the absolute path of the full text. It also prints the automatic-claims line. It also prints the manifest's transparency log entry index when the client has it. If the index is not stored, use `open-pact-client log prove` to verify the entries available to this device. This command reads local files and does not contact the gateway.

### See the company rules and their history

In the app, a rule opens on a click, or with Enter or Space, and shows the company's explanation and its source. A rule that does not apply to this computer's system (n/a) is not listed.

The Company rules screen of the app, and `open-pact-client manifest history`, show the manifest this device signed and each earlier version that the company's gateway stored. The client checks each version itself. It reads the text, compares its hash with the hash the gateway names, and looks for the hash in the transparency log. Each version gets one label:

| Label | Meaning |
| --- | --- |
| You signed this | The text is the `manifest.toml` this device signed. |
| Your agreement is in the log | The log holds this device's acceptance of the text. |
| Published by the company; this device's agreement is not shown in the log | The log holds the company's publication of the text. It shows no acceptance of this text by this device. That is not proof that you did not agree. The log entry of a join names no manifest, so a version that you agreed to by joining shows this label. This includes the manifest in the join link when the device later agreed to a newer one. |
| The gateway's answer carries no log proof for this version | The text matches its hash, but the answer holds no log entry for it. The label describes the answer. It does not say that the log lacks the entry. |
| Not shown by the gateway | This device or the log knows the hash, but the gateway's answer does not show the version. The label says what the client saw. It does not say that the company never had the version. |
| Check failed | The text cannot be read, or it does not match its hash. |

Dates, version numbers and the version in force come from the company's server. The log confirms the text, not these. The screen and the command say so.

Each version shows its changes against the next older version whose text matched its hash, and it names that version. A version that failed its check is never compared and never the base of a comparison. "First version" appears only when no older version is listed and the gateway holds no more. Otherwise a version without an older verified one says "No earlier verified version shown".

Several rows can hold one hash, because a save always adds a row. The card names a version number only from `enforced_version`. A gateway that sends none gives a number only when the history is complete (`more` is false) and exactly one verified row holds the enforced hash. A version is "in force" when its hash is the manifest that this gateway instance enforces now. The gateway sends that hash from its memory in the `enforced` field of its answer. The log does not prove it. A new version is stored as active at once, but the gateway loads it up to about 10 seconds later. In that time the database flag (`stored_active` in the JSON) already names the new version, and `enforced` still names the old one. The header of the screen says "In force" only when the last status confirmed the agreement with the company's server for the same version that this device has signed now; the status result carries the hash of the version it checked. Otherwise it says that the state is unknown, and why.

When the signed manifest sets `allow_split_views = true`, no witness has to cosign the log. The screen and the command then add a fixed note: the proofs cannot show that other devices see the same history.

The command writes no file and changes no setting. A gateway without the history route answers that the history is unavailable; the screen still shows the rules you signed. The client asks for the route after it has verified the checkpoint. An older gateway that cannot give a checkpoint (503) therefore ends as "could not be checked", with that reason, before the client sees its 404. In the text form a failed log check shows no version and exits with code 2, and a history that could not be checked exits with code 1. With `--json` the command prints the document and exits with code 0 when it could write it, whatever `history.state` is. Automation reads `history.state`.

## See what a claim sends

Inspect the claim that `check` would send now:

```sh
open-pact-client check --dry-run
```

The command runs the same local checks as `check` and prints the claim as JSON. It adds `manifest_toml` when the gateway enforces a different manifest. It makes GET requests for the manifest, log key, checkpoint, and any needed consistency proof. It sends no nonce request or signed POST. It writes no file. The dry run never suppresses the claim. When the saved device status is pending or revoked, it prints one `Last known status` line after the claim, because `check` asks the gateway again. It cannot verify private log entries or current device status because those checks need a signed request. When the dry run prints a claim, it also prints this line: `check also asks the gateway whether this device may send; the dry run skips that signed request.` The nonce, time, and VPN certificate request appear as placeholders. The scheduled job sends the same claim.

Add `--timings` to measure what one run costs:

```sh
open-pact-client check --dry-run --timings
```

It prints, on the error stream and after the claim, the wall time of the whole run and the CPU time (user and system) of the client process and of its child processes: `Timings: wall time of the whole run 0.62 s`, then one line for each. Unix reads both from `getrusage`. On Windows it reads the client process; the checks start no command, so the child time is 0. Run it about twenty times on each kind of device and read the median before you set a short `check` period. `--timings` works only with `--dry-run`, and it writes and sends nothing more than the dry run does.

## Send claims automatically

The company decides whether the job may check and send, and how, in the `[schedule]` table of the signed manifest. The table is part of the signed text and its hash. You decide only whether to turn it on. The job runs the claim pipeline of `check` and sends the same claim. The gateway is the only server.

```toml
[schedule.vpn]                    # while the company VPN answers
probes = [                        # addresses that answer only on the company VPN; one answer is enough
  { address = "10.0.0.1:443", name = "vpn.example.org" },  # name: optional TLS name that this address must present
  { address = "10.0.0.1:53" },
]
interval = "1h"                   # the longest time between claims on the VPN: 5m to 24h
check = "5m"                      # optional: how often the device checks itself on the VPN, 1m to 24h; default 5m

[schedule.always]                 # optional: on any network
interval = "24h"
```

- `[schedule.vpn]` works while one of its `probes` answers. It needs `probes` and `interval`. Each entry needs an `address`; its `name` and the `check` are optional.
- The job tries every entry at once. The device counts as on the VPN when any one answers, so each entry must connect only on the company VPN.
- `[schedule.always]` works on any network and needs no probe. The manifest needs at least one of the two tables.
- `interval` is a time from `5m` to `24h`, written as whole minutes or hours such as `55m` or `2h`, without a sign or a leading zero. `check` uses the same text. The client prints times in words: `5 minutes`, `1 hour`, `90 minutes`.
- The consent line says all of it in plain words, for example: `Automatic claims: on the company VPN (vpn.example.org at 10.0.0.1:443) checks every 5 minutes, sends at once on connect or when a result gets worse or a failing control passes again, and at least every hour; on any network every 24 hours, and at once when a result gets worse or a failing control passes again.` `schedule on`, `schedule status`, `accept`, and `manifest show` print this line. It is the text you agree to. `join` shows it before you sign, and signing a manifest that defines `[schedule]` turns automatic sending on: you send nothing by hand and run no `schedule on`. Pass `--auto-send off` to `join` to keep it off.
- The older flat table (`mode = "vpn"` or `"always"`, `vpn_probe`, `vpn_probe_name`, `interval`) still works and keeps its old meaning, with one exception that the next paragraphs name. A manifest without `[schedule]` means the company did not define automatic sending. `schedule on` refuses, and you send claims by hand with `check`. The keys `probe` and `probe_name` of `[schedule.vpn]` still read, as one entry of `probes`, with the same consent line.

Turn the job on, look at it, or turn it off:

```sh
open-pact-client schedule on --dry-run
open-pact-client schedule on
open-pact-client schedule status
open-pact-client schedule off
```

`schedule on` prints the policy line, then `schedule: install`, then `Your choice: automatic sending is on.` A second run prints `no changes` and the same choice line, and a changed executable path prints `schedule: update`. A job that client 0.7 installed wakes every five minutes: `schedule on` prints `schedule: update` and rewrites it to wake every minute on macOS, Linux and Windows. After a client update, a job that you run as your own user rewrites itself to the new definition on its first wake, once for each client version, and only while automatic sending is on and the signed manifest defines `[schedule]`; on macOS a short helper job reloads the LaunchAgent after the run ends. Dry run prints the planned change and writes nothing. `schedule status` shows the consent line, your choice, the state of the job, the last claim that the gateway answered, the last check, and when the next check and the next claim fall due. For a SYSTEM job on Windows it reads that job's protected state: run it from an elevated prompt. When the state cannot be read, `schedule status` and `accept` say that the times are unknown and why. It derives the due times from the same rules as the job, and it assumes that the device stays where the last run found it (on the VPN or not). Keep the client binary at its installed path. Use the same absolute `--home` for each command. If the entire client home is already missing, `schedule off` removes the remaining job without recreating that home. The job reads the policy from the manifest you signed. A manifest change of the schedule, wider or narrower, needs no new `schedule on`: you review it in the list of `accept`, and signing it keeps automatic sending on with the new schedule. A `schedule off` or `join --auto-send off` keeps sending off until the next `accept` that finds a `[schedule]` in the manifest: signing the rules is the consent and turns it on again, with the schedule shown first.

A SYSTEM job on Windows runs the machine client in Program Files. To upgrade it, run the install block in [Install the machine client](#install-the-machine-client-for-the-system-job). When the machine client is older than the client you run, `status`, `schedule status` and `check` say so. A newer machine client counts as current. So does one of the same version in another file.

### What one wake does

The OS wakes the job every minute. A wake costs one process start and, with a VPN table, one probe for each entry of `probes`, all at once. It decides first, from the saved state and the clock, whether anything is due. When nothing is due, it exits at once: no check, no gateway request. `check --dry-run --timings` measures what a run costs on your machine.

- **On the VPN** the job checks every `check` period, counted from the start of its last check, and on the first wake after the VPN connects. The period is shortened by 30 seconds, but not for `check = "1m"`, which has no margin, because a wake comes only once a minute. On Windows the period is at least five minutes. A check runs at the first wake after the shortened period has passed, so with the default period and one-minute wakes that is the first wake 4.5 to 5.5 minutes after the start of the previous check. A result that changes at any second is therefore checked at that wake, and a claim for a worse result or a pass goes out in the same run, about five minutes after the last check started, plus the time that the check and the send take. It sends at once on a connect, at once when a required control changes from compliant to non-compliant or passes again after it failed in the last claim the gateway answered to the job, and at least every `interval`. A connect claim goes at most once every five minutes: when the gateway answered a claim less than five minutes ago, a VPN that comes and goes does not send again, and the periodic claim and any change still do.
- **Off the VPN** (no entry of `probes` answers) the job only probes. It runs no check and sends nothing. With `[schedule.always]` it checks every five minutes, sends at once when a result gets worse or a failing control passes again, and sends every `interval` of that table.
- A claim that is due runs checks first. The scheduled job may reuse the XProtect answer described below.
- The flat 0.7 form keeps its interval gating for regular claims and claims on connection: with `mode = "vpn"` it sends when the last answered attempt is older than `interval`, also at a connect, and with `mode = "always"` it sends every `interval`. A claim on a pass or fail change follows the same rule as in the new format: it goes at once, within the check period, and an attempt that the gateway answered without a verdict (waiting for approval, revoked, `accept` pending) waits for the interval. The faster wake changes only how often it checks: every five minutes while the VPN answers (and every five minutes with `mode = "always"`), and on the first wake after a connect. It no longer runs checks off the VPN.

**Browser protection on macOS.** App data protection of macOS blocks a background job that reads the data folders of other apps, and shows "open-pact tried to access your data from other apps and was blocked". The `web_protection` check reads the Safe Browsing setting from the profile files of Chrome, Edge, Brave and Firefox, so the job does not read them. The job reads only the company policy of each browser, and a policy that decides the value is used as it is. Where no policy decides, the job reports the `web_protection` value that the app or a command of yours measured last, while that value is younger than `claim_max_age` of the manifest, and `unknown` when it is older or when none was measured. The client keeps that value in `web-protection.json` in the client home, readable only by you. `check`, a join and Check now in the app write it after the gateway accepted the claim, and a preview, a denied claim and a send that failed do not. The time in the file is the time of the checks. A policy value that is invalid makes the result `unknown`, and a remembered on never covers an invalid mandatory policy value. A policy that turns protection off wins over an invalid value, and the result is `off`. You refresh the value with Check now in the app or with `check`. Opening the app only reads the status. A run that you start reads the profiles as before.

**XProtect updates on macOS.** With `antimalware_signature_age_days@2`, each question to Apple (`softwareupdate --list --include-config-data`) makes macOS do a full update scan. So the job reuses a clear answer for the same XProtect version for up to 6 hours, and it can notice a new XProtect update up to 6 hours later. The client keeps the answer in `xprotect-update.json` in the client home, readable only by you. `check`, a join, Check now in the app and the job write it. A preview and an unclear or failed query do not. A run that you start always asks Apple. The install age is computed at every check.

### Access ends when the device stops being compliant

The VPN accepts only a certificate that the gateway issued after a compliant claim, and the gateway never issues one that outlives the nearest grace deadline. The client adds a second step on the device. When a check finds a required control non-compliant and that control's grace has ended on this device, the job deletes the installed VPN certificate (`vpn/current`, every generation, and the files `ca.pem` and `vpn-cert.pem`), writes one line to `schedule.log` (`Removed the VPN certificate: firewall failed and its grace ended. A claim goes out at once.`), and sends a claim at once. Grace counts from the first check on this device that saw the failure, as the gateway counts from the first claim it saw. A grace of `0d` ends at once. A result that cannot be read counts against `unknown_grace`, also on a control with no grace, unless the control showed a known failing value since its first failure: then it keeps the control's own grace from that first failure. A control that passes starts its grace again. The client first saves the pending claim in its state file, so a crash after the deletion still sends the claim on the next run. Then it writes a `vpn-removal-pending` file in the client home and syncs it to disk, so an interruption (a crash, a power loss) cannot leave a usable certificate behind: the next claim, and on Windows the next start of a command that recovers the VPN files, finishes the deletion and never restores the certificate. If the deletion fails, for example because another program holds the file, the job logs the error once and still sends the claim at once. The claim does not wait for the deletion: a blocked recovery step before the send is logged and the claim goes out. A later claim that the gateway accepts installs a new certificate as always and removes that file. A denied claim installs none, so the device stays off the VPN until the control passes.

Choose each entry of `probes` so that it connects only on the company VPN. The job tries a TCP connection to every entry at once, with a two-second timeout, and one answer is enough. Use brackets around IPv6 addresses. An address that also answers off the VPN makes the job send off the VPN.

A private address such as `10.0.0.1:443` can also exist on other networks, such as hotel or home routers, so a TCP connection alone can match the wrong network. With `name`, the probe connects to its `address` without a DNS lookup of the name, and it needs a TLS certificate that is valid for that name. The certificate must chain to a root that the client trusts for its HTTPS requests. The probe has five seconds in total, and any HTTP status counts as an answer. The probe does not use a proxy. An empty value or an IP address for `name` is an error in the manifest. (The flat form names them `vpn_probe` and `vpn_probe_name`. The keys `probe` and `probe_name` of `[schedule.vpn]` read as one entry of `probes`.)

Where the schedule has a VPN table, the job probes on every wake, before it prepares the claim, again at the start of the send before any gateway request (the manifest, the log, a nonce), and once more before the POST of the claim. It sends nothing more when no probe answers. An accepted claim and a denied claim both count as answered. So does an answer without a verdict: the device waits for approval, IT revoked it, the manifest awaits `accept`, or the log did not verify. The job then asks again only after the interval, and writes each piece of news to `schedule.log` once. A send that gets no answer (a network error) retries on the next run. So does a refusal of the claim's nonce: the gateway looked at no result, so it is no verdict, and the job keeps what it owes and asks again at its next wake with a new nonce. The job takes the same lock as `check` and `accept` only for the gateway part, and it skips a run while one of them holds it. A command you start waits up to 60 seconds for the lock and prints one line that it waits for the scheduled job. A required control that changes from compliant to non-compliant triggers an extra claim at once, inside the interval, when the next check finds it. A required control that passes again after the last claim showed it failing triggers one the same way. A pass or a fail that stays the same triggers nothing. An attempt without a verdict does not count as a claim: the pass it carried waits for the interval, until `accept` signs a new manifest, and then goes out at the next check.

A manual `check` shares the claim lock with the job, but it no longer hands the result of its claim to the job. The job detects a worse result by comparing with the result of its own last local check, and it detects a recovery by comparing with the last claim the gateway answered to the job with a verdict. After a manual `check`, the job may therefore send one more claim at its next check, for example the pass that `check` already sent. That is expected. After an update from a client that also stored the result of an attempt without a verdict, the job keeps no last answered result until the gateway answers its next claim, so no recovery claim goes out before then. Missing results and `unknown` count as non-compliant without grace. Controls with no requirement do not trigger.

When the company changes the manifest and you have not yet run `accept`, the job keeps the policy of the manifest you signed. It writes the accept notice to `schedule.log`. The job also does nothing while automatic sending is off.

On Windows, a new Security event 1102 or Defender detection also triggers an extra claim. A limited task needs Event Log Readers access to read Security events. SYSTEM can read that log. The first successful read sets each event baseline. The job keeps pending events while offline. It sends at most one claim per run. Only an answer from the gateway clears pending events.

The job cannot ask you anything. When only you can fix a problem, it writes a dated line to `schedule.log` in the client home (a Windows SYSTEM job writes it to its protected state directory below `C:\ProgramData\open-pact\system`, which an elevated prompt can read, and `status` reads there too: from a prompt that is not elevated it prints one line with the log path and says that reading it needs an elevated prompt, and `--json` gives that line as `last_job_log_note`): a changed manifest (run `accept`), a gateway denial and its reasons, a device that waits for approval or that IT revoked, a transparency log alarm, or an error. The log keeps one old copy: the job moves `schedule.log` to `schedule.log.1` at the start of a run when the file has reached 256 KiB. The OS appends the job's output to the same file. Run `check` to see the full result. `claims.jsonl` keeps every claim and response, as for `check`.

macOS uses a launchd LaunchAgent. Linux uses a systemd user timer and needs a running user manager. Windows uses a limited Task Scheduler task when the job runs as you. The action of that task is `open-pact-client-job.exe --home <home> schedule run`, not `open-pact-client.exe`. The job program is the same `schedule run` built for the Windows GUI subsystem, so the task opens no console window every minute. It sits beside `open-pact-client.exe` in the release zip, the MSI, the Scoop package and the copy that the desktop app installs in `%LOCALAPPDATA%\open-pact`. A client that finds no job program beside it keeps `open-pact-client.exe` as the action. The first wake after an update rewrites an older task to the job program, and it changes only the action: the arguments, the triggers and a disabled state stay. The desktop app does the same at its start, right after it puts the client pair in `%LOCALAPPDATA%\open-pact` (also after a zip or Scoop update, which both end in an app start): only for an enabled user task that runs the console client while the job program sits beside it, with arguments built from the home, never copied from the old task. It creates and enables no task. The SYSTEM task still runs the machine client `open-pact-client.exe`, in session 0, which has no desktop. When the desktop app or a package replaces a program that a job is running, it moves the old file aside to a `*.old` name first and deletes that copy when its own install ends, so the replace does not fail with "os error 5". Both hold the mutex `Local\open-pact-install` for the whole replacement.

A `[report]` table in an old `open-pact.toml` has no effect. The client sends no separate report to a collector.

### Install the machine client for the SYSTEM job

The SYSTEM job runs the machine client, which the package installs in the 64-bit Program Files folder. By default this is `C:\Program Files\open-pact-client\open-pact-client.exe`. Install the package before you run `schedule on --system`. Run this block in an elevated Windows PowerShell 5.1 prompt (`powershell.exe`, not `pwsh`). The block installs exactly version 0.9.0. It upgrades an older package. It does not change a newer package:

```powershell
& {
if ($PSVersionTable.PSEdition -eq 'Core') { throw 'Run this block in Windows PowerShell 5.1: start powershell.exe as administrator, not pwsh.' }
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ErrorActionPreference = 'Stop'
function AssertProtected($path) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Protected path is a reparse point' }
    $acl = if ($item.PSIsContainer) { [IO.Directory]::GetAccessControl($path) } else { [IO.File]::GetAccessControl($path) }
    $allowed = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($allowed -notcontains $owner) { throw 'Protected path has a non-admin owner' }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($rule.FileSystemRights -band 0xD0156) -and $allowed -notcontains $rule.IdentityReference.Value) {
            throw 'Protected path ACL grants write or modify to a non-admin principal'
        }
    }
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this block from an elevated Windows PowerShell 5.1 prompt (powershell.exe).' }
$base = 'https://github.com/gaboe/open-pact/releases/download/v0.9.0'
$msiName = 'open-pact-client-x86_64-pc-windows-msvc.msi'
$folder = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('open-pact-install-' + [guid]::NewGuid())
if (Test-Path -LiteralPath $folder) { throw 'The install folder exists. Run this block again.' }
$security = New-Object Security.AccessControl.DirectorySecurity
$security.SetAccessRuleProtection($true, $false)
$security.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    $account = New-Object Security.Principal.SecurityIdentifier($sid)
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($account, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
[void][IO.Directory]::CreateDirectory($folder, $security)
AssertProtected $folder
foreach ($name in @($msiName, 'SHA256SUMS', 'SHA256SUMS.sigstore.json')) {
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile (Join-Path $folder $name)
}
$cosign = Join-Path $folder 'cosign.exe'
Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/sigstore/cosign/releases/download/v3.0.6/cosign-windows-amd64.exe' -OutFile $cosign
if ((Get-FileHash -LiteralPath $cosign -Algorithm SHA256).Hash -ne '9b85a88ebff2d9dd30ff4984a6f61f2cedc232dd87d81fa7f2ff3c0ed96c241c') { throw 'cosign.exe does not match its pinned hash.' }
$sums = Join-Path $folder 'SHA256SUMS'
& $cosign verify-blob --bundle (Join-Path $folder 'SHA256SUMS.sigstore.json') --certificate-identity 'https://github.com/gaboe/open-pact/.github/workflows/client-release.yml@refs/tags/v0.9.0' --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' $sums
if ($LASTEXITCODE -ne 0) { throw 'Cosign could not verify SHA256SUMS.' }
$lines = @(Get-Content -LiteralPath $sums | Where-Object { $_ -match '\S' -and (($_ -split '\s+', 2)[1].TrimStart('*') -eq $msiName) })
if ($lines.Count -ne 1) { throw 'SHA256SUMS must list the package once.' }
$msi = Join-Path $folder $msiName
if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne ($lines[0] -split '\s+')[0]) { throw 'The package does not match SHA256SUMS.' }
$log = Join-Path $folder 'install.log'
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
$install = Start-Process -FilePath $msiexec -ArgumentList ('/i "' + $msi + '" /qn /norestart /l*v "' + $log + '"') -Wait -PassThru
Write-Output ('msiexec exit code: ' + $install.ExitCode)
if ($install.ExitCode -eq 3010) { Write-Output 'Restart Windows to finish the install.' }
elseif ($install.ExitCode -ne 0) { throw ('The install failed. See ' + $log) }
}
```

Exit code 3010 means that Windows needs a restart to finish the install.

To repair a package of the same version, run the next commands in the same prompt. Write the full path of the verified MSI between `@'` and `'@`. The install block leaves that MSI in its folder under `%ProgramData%`. The commands wait for `msiexec`. They stop when it fails.

```powershell
$msi = @'
<the full path of the verified MSI>
'@
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
$repair = Start-Process -FilePath $msiexec -ArgumentList ('/fa "' + $msi + '" /qn /norestart') -Wait -PassThru
if ($repair.ExitCode -eq 3010) { Write-Output 'Restart Windows to finish the repair.' }
elseif ($repair.ExitCode -ne 0) { throw ('The repair failed. Exit code: ' + $repair.ExitCode) }
```

For a deployment with Intune or Group Policy, see [Windows machine install](windows-machine-install.md).

### Use Windows SYSTEM checks

The `join` list says whether the job runs as SYSTEM. Later, choose SYSTEM with `schedule on --system`. Run it from an elevated Windows PowerShell 5.1 prompt. Call the machine client by its full path, so that an older client on PATH never runs. Pass the profile of the user. The commands stop when the client file is missing or when the command fails.

To go back to a job that runs as you, do two steps for this one home. Do not uninstall the package.

- In an elevated prompt, remove the SYSTEM task of this home. Use the `--home` value of the task.
  - For a task of the machine client, use the command in [Stop the scheduled claims and remove the client](#stop-the-scheduled-claims-and-remove-the-client).
  - For a task of the old copy, use the removal block in the same section.
- In your own prompt, not an elevated one, run the command below with the same absolute client home that you used above.

```powershell
$clientHome = @'
<the absolute client home>
'@
open-pact-client --home $clientHome schedule on --user
```

1. Replace the line `<the absolute client home>` with the absolute client home of the user.
2. Replace the line `<the profile folder of the user>` with the profile folder of the user.
3. Keep each value on its own line, between `@'` and `'@`. Do not add quotes. A path with an apostrophe then needs no escape.

```powershell
$q = Join-Path $env:ProgramW6432 'open-pact-client\open-pact-client.exe'
$clientHome = @'
<the absolute client home>
'@
$userHome = @'
<the profile folder of the user>
'@
if (-not (Test-Path -LiteralPath $q -PathType Leaf)) { throw 'The machine client is missing. Install the package, then run this command again.' }
$global:LASTEXITCODE = $null
& $q --home $clientHome schedule on --system --user-home $userHome
if ($LASTEXITCODE -ne 0) { throw 'schedule on failed. Fix the error, then run this command again.' }
```

Without elevation, `schedule on --system` prints the exact elevated command and changes nothing. When the package is missing, a client that can run prints the install block before it checks for elevation. The start commands above stop with a short message in that case. Other operating systems reject `--system`. The package installs the machine client at `%ProgramFiles%\open-pact-client\open-pact-client.exe`, in a folder that non-administrators cannot write. The SYSTEM job runs only that file, and nothing is copied.

The SYSTEM job runs with `--system --user-home <profile>`. It reads the selected absolute client home. It keeps its state under protected `%ProgramData%`. Choose a home path without `%`. `--user-home` must be the profile folder of a user account that Windows lists in its profile registry, and not a link. The client ignores `USERPROFILE` and the arguments of a task that a user can write. The install block that the client prints runs in an elevated Windows PowerShell 5.1 prompt (`powershell.exe`), not in `pwsh`. The task reads Windows settings and does not change them. See [platform support](platform-support.md) for checks that need SYSTEM access.

To run the job as you instead, follow the two steps above, and remove the SYSTEM task first.

### Remove open-pact

`uninstall` removes this device from open-pact in one approved step. It prints the whole list first, then asks one question, then does everything on the list:

```sh
open-pact-client uninstall --dry-run
open-pact-client uninstall
```

`--dry-run` prints the list and changes nothing. Without `--yes` the command asks "Remove all of this?". `--yes` removes without asking, so read the list with `--dry-run` first. `--dry-run --json` prints the list as JSON (see the table below). `uninstall` removes only what this user's own client owns, in this user's client home, and it never asks for administrator rights. The list names only what exists on this computer: the scheduled job that runs as you, the device key that this home created, the client files in the client home (only files with the names that open-pact writes: a file you put there stays and is listed as kept) and the empty client home. A home that is a symbolic link or a junction is refused. Run `uninstall` again and it finds nothing to do. When the job or the key changes between the list and the removal, the command refuses and you read a new list.

`uninstall` does not tell the company. The gateway keeps the device enrolled until IT revokes it, and the list says so. Ask IT to revoke the device. It does not delete the program: the package, the app, the command line tool copy and its PATH line stay. The list names how to remove each one by hand: `brew uninstall open-pact` for a Homebrew copy, `scoop uninstall open-pact-desktop` for the Scoop desktop apps, Windows Settings, Apps for the Windows MSI (it holds the machine client and the desktop app `open-pact.exe`, so its uninstall removes both), the Trash for a macOS app. The command prints a package-manager command and does not run it. It keeps files it does not know, and it lists them. The `open-pact admin` app is a separate app and stays.

Every command that writes the client home takes one lock first, the home lock: `join`, `check`, `accept`, `log prove`, `delete-device-key`, `schedule on`, `schedule off`, the tick of the user job and `uninstall`, and each writing call of an app. It is taken once at the entry, before the lock of one operation and before the VPN recovery of Windows, so two writers never overlap and `uninstall` never runs beside one. A writer that finds the lock held says "Waiting for the scheduled job" (an app shows it as a step), waits up to 60 seconds and then stops with an error before it changes anything; the tick of the job skips its run, and `uninstall` stops at once. `join` holds the lock only while it writes: it takes it for the enrolment, and gives it back while it waits for IT to approve and during every call to the gateway (hours can pass, and every other writer, `uninstall` too, gets the lock at once). It takes the lock again for each write it makes while it waits (the device status, the log checkpoint) and before step 5, and before each of them it checks that the device on disk is still the one that waited, for the manifest that it waited for. When an `uninstall` or a new join removed the device, or an `accept` signed another manifest, the join writes nothing, drops what it read, and ends with a message that says so; the next `join` starts from what is on disk. The approval of the owner stays until the first send is done. When `accept` signed another manifest after a first send failed, the next `join` asks again before it sends (an app gets the one line to show, as `approval_needed`). The VPN recovery of Windows runs only in a command that holds the lock; a read-only command and every `--dry-run` never run it. On Windows, a process with administrator rights refuses a client home that is a link before it opens the lock file. `--dry-run`, `--preview`, `status` and the listing commands take no lock and create no lock file. The lock file sits next to the client home, in the folder that holds it (for the default home, `~/.config`), named by the hash of the canonical path of the home, so the CLI, the app and the job reach the same file whatever way each spells the path (a relative path, a link, the `\\?\` form on Windows). It is private to the user (mode 0600, never followed through a link), and a lock file that another user owns is refused. `uninstall` leaves it in place, names it in its notes and says that it stays.

A SYSTEM job on Windows is not part of this removal. It belongs to an administrator: `uninstall` names it in a note ("stays") and does not touch it, its state or the machine client. IT removes it, as the steps below describe, before the MSI is uninstalled: the MSI uninstall does not remove it.

### Stop the scheduled claims and remove the client

The steps below are the manual path, and the only path for a SYSTEM job. For a job that you run as your user, run `open-pact-client schedule off` with the same absolute `--home` before deleting the binary or client home. For a SYSTEM job on Windows, follow the steps below instead.

`schedule off` removes the job, the applied-settings receipt, and the job state. It saves automatic sending as off in an existing client home.

Run `uninstall --dry-run` to print the list of what removal does. `stop` is an older name for it. A SYSTEM job on Windows needs an elevated PowerShell prompt, and `uninstall` does not remove it.

On Windows, remove each SYSTEM task before you uninstall the package. Uninstalling the package does not remove SYSTEM tasks. Run every command in an elevated Windows PowerShell 5.1 prompt.

First, list the SYSTEM tasks. The command selects tasks by their principal and by the program that they run, never by the name prefix alone. A task of a limited user is not listed. Write down the task name, the number of actions, the program and the `--home` value of each task:

```powershell
& {
  $legacy = Join-Path $env:ProgramW6432 'open-pact\open-pact-client.exe'
  $machine = Join-Path $env:ProgramW6432 'open-pact-client\open-pact-client.exe'
  $system = @('SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18')
  $programs = @($legacy, $machine)
  Get-ScheduledTask -TaskPath '\' | Where-Object {
    $_.TaskName -like 'org.open-pact.report.*' -and
    ($system -contains $_.Principal.UserId) -and
    @($_.Actions | Where-Object { $_.Execute -and ($programs -contains ($_.Execute.Trim('"') -replace '^\\\\\?\\', '')) }).Count -gt 0
  } | ForEach-Object {
    'Task: ' + $_.TaskName
    'Actions: ' + @($_.Actions).Count
    'Program: ' + (($_.Actions | ForEach-Object { $_.Execute }) -join ' ')
    'Arguments: ' + (($_.Actions | ForEach-Object { $_.Arguments }) -join ' ')
  }
}
```

A task whose program is the machine client needs one command. It removes the task, the job state, and the applied-settings receipt. It saves automatic sending as off in an existing client home. It clears a pending SYSTEM choice. The command stops when the client file is missing or when `schedule off` fails.

1. Replace the line `<the absolute client home>` with the `--home` value of the task.
2. Keep the value on its own line, between `@'` and `'@`. Do not add quotes.

```powershell
$q = Join-Path $env:ProgramW6432 'open-pact-client\open-pact-client.exe'
$clientHome = @'
<the absolute client home>
'@
if (-not (Test-Path -LiteralPath $q -PathType Leaf)) { throw 'The machine client is missing. Install the package, then run this command again.' }
$global:LASTEXITCODE = $null
& $q --home $clientHome schedule off
if ($LASTEXITCODE -ne 0) { throw 'schedule off failed. Do not uninstall the package. Fix the error, then run this command again.' }
```

A task whose Actions line is not 1 is not a task of the client. `schedule off` refuses such a task. Open it in Task Scheduler and read every action. When you know each action, remove the task in Task Scheduler.

A task whose program is the old copy, `open-pact\open-pact-client.exe`, and whose Actions line is 1, needs the removal block. The list can show the program with a `\\?\` prefix. It is the same file. The block shows two samples.

1. Replace the task name `org.open-pact.report.0123456789abcdef` in every place where it appears.
2. Replace the home line `C:\Users\example\pact`, between `@'` and `'@`, with the `--home` value of the task. Do not add quotes.

 The client prints this block with the values of your device when it refuses to change an old task.

```powershell
& {
  $schtasks = Join-Path ([Environment]::SystemDirectory) 'schtasks.exe'
  function Test-TaskRegistered {
    # The Task Scheduler COM API reports a missing task as HRESULT 0x80070002, in every display language.
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    try {
      [void]$service.GetFolder('\').GetTask('\org.open-pact.report.0123456789abcdef')
      return $true
    } catch {
      $e = $_.Exception
      while ($e.InnerException) { $e = $e.InnerException }
      if ($e.HResult -eq -2147024894) { return $false }
      throw ('Could not query the task. ' + $_)
    }
  }
  function End-TaskQuietly {
    # /End fails for a task that is not running. That does not matter here: /Delete decides.
    $ErrorActionPreference = 'Continue'
    & $schtasks /End /TN 'org.open-pact.report.0123456789abcdef' 2>$null | Out-Null
  }
  if (Test-TaskRegistered) {
    End-TaskQuietly
    & $schtasks /Delete /TN 'org.open-pact.report.0123456789abcdef' /F
    if ($LASTEXITCODE -ne 0) { throw 'The task was not removed. Run this block again from an elevated prompt.' }
  }
  if (Test-TaskRegistered) { throw 'The task is still registered. Run this block again.' }
  $q = Join-Path $env:ProgramW6432 'open-pact-client\open-pact-client.exe'
  if (-not (Test-Path -LiteralPath $q -PathType Leaf)) { throw 'The machine client is missing. Install the package, then run this block again.' }
  $clientHome = @'
C:\Users\example\pact
'@
  $global:LASTEXITCODE = $null
  & $q --home $clientHome schedule off
  if ($LASTEXITCODE -ne 0) { throw 'schedule off failed. Do not uninstall the package. Fix the error, then run this block again.' }
}
```

The block deletes the task. It then checks that the machine client exists and runs `schedule off` with it. `schedule off` waits for the state lock, then removes the job state. When the file is missing or `schedule off` fails, for example because a tick holds the lock, the block throws. Do not uninstall the package then. Fix the error and run the block again.

Run the first command again. It must print nothing. Then uninstall the package. A SYSTEM task that runs another program can come from an older open-pact client. The client does not change it. To remove it without the package, follow [Remove a task without the package](windows-machine-install.md#remove-a-task-without-the-package). That block uses Windows tools only. It deletes the task name that you give it and does not check the program.

## Show the status in the macOS menu bar

The macOS app shows the background state as a small icon in the menu bar: green when the checks work, grey when they are off or not set up, amber when the background task has not answered for too long, red when the company blocked the device. Its menu shows the state and the last check, and it has Check now, Open open-pact and Hide. The icon makes no network call of its own. Only Check now sends, through the same `check` that you run in the app.

- The app turns the icon on at its start and after a join, for a device that has joined. An app that carries no icon program, and every other system, shows nothing.
- To hide the icon, choose Hide in its menu, or turn off "Show in menu bar" on the status screen of the app. Both save the choice in `settings.json` of the app and remove the LaunchAgent `org.open-pact.tray.<hash>`. To show it again, turn the switch on.
- A message under the switch says why the icon could not be turned on or off. An app that runs from a temporary copy (a disk image that was not moved to Applications) refuses: move it to the Applications folder and open it there.
- `open-pact-client uninstall` lists the icon first and removes it before the job.
- When you drag the app to the Trash, the icon program is gone, so launchd stops restarting it. The LaunchAgent file and its entry in System Settings > General > Login Items stay, as the job's file does. Turn the switch off before you remove the app, or run `uninstall`.

## Read the output as JSON

A desktop app can drive the client through these flags. Each prints JSON on stdout and nothing else; warnings stay on stderr. A failure prints `{"error": "<text>"}` on stdout and exits non-zero. This includes a command line that does not parse, which exits 2, and a panic. A command that cannot write its JSON, because stdout is closed or full, exits non-zero instead of reporting success. `status --json` follows the same rule. Without the flag the output is the text you read in the other sections.

| Command | Prints |
| --- | --- |
| `join --preview 'opi1:…'` | One document, then exit 0. It does what `join` does up to the manifest: it checks the invitation, the gateway, the company key against the invitation, and the manifest and its signature. It signs nothing, writes no file and sends no POST. It accepts `--software-key`, `--no-wait` and `--auto-send`, so the list it shows is the list that a `join` with the same flags does. |
| `join --yes --json ['opi1:…']` | One line per wizard step event, then a last line. Nothing is asked. |
| `check --json` | One document after the claim was sent. |
| `accept --preview` | One document. It signs nothing, writes no file and sends only GET requests. |
| `uninstall --dry-run --json` | One document: `steps` (each with an `action`), `kept` (paths it leaves), `gateway` (the gateway that still lists the device, or null), `system_job` (a note that a SYSTEM job stays, or null), `key_note` (a note that a TPM key stays because this account cannot delete it, or null) and `package` (the command that removes a package-manager copy, or null). It changes nothing, exit 0. |
| `uninstall --yes --json` | One document after the removal, with the same keys for an empty and a full removal: `removed` (the steps it did, with the files and folders it really removed; empty when nothing was left), `remaining` (the steps that a new read of the home after the run still finds), `verified` (false when that new read failed: `kept` is then the list from before the run and the result is not confirmed), `kept` (what is in the home now, and the folders the run left because they were swapped), `gateway` (from the list before the run: the run deletes the enrolment, so only that list names the device that IT removes), `system_job`, `key_note` (a TPM key that this account cannot delete, and the account that may), `lock_file` (the lock file that stays next to the home, or null) and `package`. It never elevates and has no `--expect`. It holds the home lock, which every command that writes the home also takes (see below), so none of them runs during the removal; it refuses when one of them is running. When the job, the key or the home changed after the list was read (another registration of the job, another key file, another folder at the path of the home), it refuses or skips that item and removes nothing outside the list. The list records who the home and each folder it deletes are (volume and number). Before its first change the run reads them again: another home refuses the run, and another folder stays with everything in it and is reported as kept. On Unix a process of the same user can still swap a name between the check of a file and its `unlinkat`, because `unlinkat` takes a name; Windows deletes through the handle it checked. |

### `join --preview`

```json
{
  "company": {"name": "company.example", "key_fingerprint": "sha256:…", "matches_invitation": true},
  "gateway": "https://pact.example.com",
  "manifest_hash": "sha256:…",
  "controls": [
    {"id": "password_min_length", "title": "Password min length", "requirement": ">= 10", "rationale": "…"}
  ],
  "disclosed_metadata": ["os", "client_version"],
  "schedule": {"mode": "vpn", "vpn_probe": "10.0.0.1:443", "interval": "55m"},
  "plan": [
    {"action": "sign_manifest", "owner_key": "/home/example/.config/open-pact/owner.key", "manifest_hash": "sha256:…"},
    {"action": "enrol", "gateway": "https://pact.example.com", "waits": true}
  ]
}
```

- `company.name` is the manifest issuer. `matches_invitation` is false when the gateway's company key or log key differs from the invitation. The command still prints the document, then exits 1. Do not sign.
- `title` is the control id in words. `requirement` is the rule for this operating system, `n/a`, or `report only`. `rationale` appears only when the manifest has one.
- `schedule` is the manifest's `[schedule]` table, or null when the manifest defines no automatic sending.
- `plan` is everything joining does, in order. Signing approves all of it. `join --preview` takes the same `--auto-send`, `--software-key` and `--no-wait` flags as `join` and shows the plan for them. The list above is an example; the actions depend on the manifest and on your choices.

### `join --json`

`--json` needs `--yes`: `--yes` approves the list that an interactive `join` prints. Give the choices as flags:

- `--auto-send on|off`: send claims automatically. The default is `on`. The client turns it on only when the manifest defines automatic sending. Pass `off` to leave the job out.
- `--confirm-first-send <manifest hash>`: confirm the first send (step 6) for the manifest you signed now. Use it only after `approval_needed` named that hash. See below.

Every step prints `{"step": 1-6, "title": "...", "state": "started"|"done"|"waiting"|"skipped", "detail": {...}}`. `detail` is optional. Step 4 prints `waiting` with `{"device_code": "..."}` while it waits for IT; give the code to IT. Steps that do not run, for example because the device is enrolled already, print `skipped`. The last line is `{"result": "enrolled"|"approved"|"done", "device": "pseudonym:…", "manifest_hash": "sha256:…"}`:

- `enrolled`: the device is enrolled and waits for approval. `--no-wait` stops here.
- `approved`: IT approved the device, but setup did not finish or the first claim was denied. A denied first claim exits 1; its reasons are in the `detail` of step 6.
- `done`: setup is complete and the first claim was accepted.

On a failure the last line is `{"error": "..."}`. A failure that an app can act on adds a fixed `"code"`: `"needs_elevation"` means a new Windows join ran without administrator rights and sent nothing. `"manifest_changed"` means the company published another manifest after the owner read one: nothing was signed. `"approval_needed"` means the join resumes a device that holds no saved approval: nothing was done, and the text lists the steps that wait for it. `--auto-send on|off` is the explicit answer that approves them: `join --yes --json` without it never approves a device that has no saved list. `"plan_changed"` means the list that an app showed is no longer what the device would do (a folder or the job changed since), or that `--auto-send` asks for something else than a saved approval that is out of date: nothing was done, and the text lists the new steps. The first send (step 6) has its own consent. It is asked again when `accept` signed another manifest after the owner approved the first send, and when an older client left no saved approval. `join --json` then ends with `approval_needed` and the line `Send the first check under the manifest sha256:…`, and sends nothing. Run `join --yes --json --confirm-first-send sha256:…` with the hash from that line to send the first claim for that manifest. A hash that is not the manifest you signed now confirms nothing, and `join` ends with `approval_needed` again. `--auto-send` does not confirm the first send. A saved approval holds for the manifest the owner signed and for the job it names, by how the OS registers it. After `accept` moved the device to another manifest, or when the job is registered another way, the approval does not run: `join --json` ends with `approval_needed` and the steps for the manifest and the job of now. With an explicit `--auto-send` it drops that approval and ends with `plan_changed`, and the same flags on the next call approve the new list. The step that stops a job comes from the registration the OS has (the plist, the unit or the task), not from the saved flag, and a job that is loaded without a file is refused as one that cannot be told apart. `"setup_failed"` means step 5 could not install or remove the job: the choices that you approved stay, and `join` does them again. When the command has no error of its own, the text is the last message it would have printed. Ctrl+C prints `{"error": "interrupted"}` and exits 130. Run `join --json` without the invitation to resume an enrolled device.

### `check --json`

```json
{
  "sent_at": "2026-11-02T10:00:00Z",
  "accepted": true,
  "warnings": [],
  "reasons": [],
  "controls": [{"id": "os_supported", "value": "yes", "ok": true}]
}
```

A control that fails can also carry `causes`: an array of `{"kind": "..."}` objects. Windows gives these kinds: `needs_admin`, `lock_policy`, `lock_policy_after_restart` (the limit `secs` is written, but Windows reads it at its start, so the result leaves it out until the next restart), `screen_off_lock` (the screen turns off after `off` seconds, and Windows asks for sign-in `delay` seconds later), `sleep_lock` (the computer sleeps after `secs`), `power_never_locks` (neither the screen turning off nor the sleep locks the computer; `source` is `mains` or `battery` when only that power source does not lock, and `some_accounts` is true when only some accounts do not lock; `screen_off_lock` and `sleep_lock` carry the same `source` when the two power sources differ), `password_minimum` (the minimum password length of local accounts, `chars`; 0 means none), `saver_none`, `saver_off`, `saver_not_secure`, `saver_never_starts`, `saver_wait`, `saver_file_missing`, `saver_by_policy` (a policy sets the setting that decides, so the user's own screen saver dialog does not change it), `log_days`, `log_cleared`, `audit_process_creation_off`, `audit_command_line_off`, `script_block_logging_not_set`, `script_block_logging_off`, `cumulative_update`, `no_cumulative_update`, `updates_paused`, `updates_off_by_policy`, `update_agent_off`, `release_ended`, `release_not_listed`, `bit_locker_off`, `bit_locker_suspended`, `bit_locker_converting`, `tpm_only_protector`, `firewall_domain_off`, `firewall_private_off`, `firewall_public_off`, `realtime_off`, `defender_not_primary`, `antivirus_off`, `active_threats`, `signatures_from`, `full_scan_at`, `no_full_scan`, `smart_screen_off`, `browser_off`, `browser_unreadable`, `auto_admin_logon`, `secure_boot_off`, `legacy_boot`, `admin_account`, `booted_at`. macOS gives `admin_account` and `booted_at` too, and these kinds: `file_vault_off`, `firewall_off`, `sip_off`, `sip_partly_off`, `gatekeeper_off`, `mac_update_check_off`, `mac_update_system_files_off`, `mac_version`, `auto_login_user`, `x_protect_missing`, `x_protect_disabled`, `x_protect_unhealthy`, `x_protect_from`, `x_protect_pending`, `activation_lock_off`, `log_oldest`, `mac_update_at`, `no_mac_update_entry`, `scan_at`, `no_scan_in_log`, `mac_browser_off`, `browser_policy_off`, `browser_unreadable`, `needs_foreground_check`. Linux gives `admin_account`, `booted_at`, `firewall_off`, `secure_boot_off`, `browser_off` and `browser_unreadable` too, and these kinds: `lock_off`, `lock_after`, `screen_never_idle`, `desktop_not_checked`, `desktop_not_named`, `unencrypted_devices`, `firewall_not_read`, `clamav_inactive`, `auto_login_on`, `distro_ended`, `distro_not_checked`, `no_luks`, `hardware_key_only`, `luks_in_kernel_cmdline`, `try_empty_password`, `update_timer_off`, `updates_download_only`, `clamav_no_database`, `clamav_database_from`, `sandboxed_browser`, `no_browser`, `journal_oldest`, `security_updates_pending`, `last_upgrade_at`. A kind can carry the facts that it names, such as `secs`, the screen-off time and the sign-in delay (`off` and `delay`), the minimum password length (`chars`), the days of each log (`security` and `system`) and, for an administrator read, the file of each log (`files`: the span from the oldest to the newest record in seconds `span_secs`, the size of the file `used` and the maximum size in force `max` in bytes, `policy`, the maximum in bytes that a policy sets, which Windows reads only when the Event Log service starts so it can differ from `max` and is missing without a policy, and `retain`, true when the log keeps its old events instead of overwriting them), a day written `YYYY-MM-DD`, the name of a browser and the folder of its profile (`profile`), the name of a Linux desktop (`desktop`), a timer unit (`unit`), whether the computer runs Windows Home (`home`, for the BitLocker kinds), or whether Windows offers the owner a startup PIN (`startup_pin`, for `tpm_only_protector`: `home`, `no_recovery_key` when the system drive has no numerical recovery password, `blocked` when a policy that somebody set does not allow the PIN, `not_set` when nobody set the policy "Require additional authentication at startup", `allowed` when Windows offers the PIN, or `unknown`; a record of an older client has none and reads as `unknown`). A Windows read that needs an administrator gives `needs_admin`. They are the facts that the client read behind the value, for the owner of the device. The key is missing when the control has no cause, or when the manifest accepts the value. They are never signed and never sent: the claim, the gateway and `claims.jsonl` do not hold them. The job keeps the causes of its last check in its state (`last_causes`), and `status --json` shows those of a SYSTEM job as `schedule.system_job_causes`. A reader skips a `kind` that it does not know, and it drops a cause that it cannot parse and keeps the rest of the state.

`accepted` is false when the gateway denied the claim; `reasons` then says why and the exit code is 1. `warnings` appear on an accepted claim. `value` is what the device reported. `ok` tells whether the manifest requires the control on this system and accepts the value; it is null for a control the manifest does not require. A claim that was not sent, such as for a pending device or after a log alarm, prints `{"error": "..."}` instead (exit code 1, or 2 for a log alarm).

### `accept --preview`

```json
{
  "signed_hash": "sha256:…",
  "published_hash": "sha256:…",
  "changes": [
    {"id": "password_min_length", "before": null, "after": ">= 10 on linux …; check builtin:password_min_length@1"}
  ],
  "schedule_widened": false
}
```

`changes` has one entry per change that the text list of `accept` shows. `id` is the control id, or one of `disclosed_metadata`, `claim_retention`, `claim_recipients`, `data_controller`, `issuer`, `valid_from`, `claim_max_age`, `unknown_grace`, `min_trust_level`, `min_client`, `schedule`, `log_witnesses`, `log_witness_quorum`, `log_allows_split_views`, `log_checkpoint_max_age`. `before` is null for an added control and `after` is null for a removed one. `schedule_widened` is true when the new schedule adds automatic sending, adds an address to `probes`, changes an address or a name, or checks more often. The change stays in `changes`, so you see it before you sign; `accept` turns sending on when the new manifest has a schedule and sending is off, also after `schedule off`. When the device signed the manifest the gateway enforces, `changes` is empty.

### `manifest history --json`

```json
{
  "signed_hash": "sha256:…",
  "current": [
    {"id": "password_min_length", "title": "…", "requirement": "…"}
  ],
  "terms": {
    "issuer": "Example Corp",
    "gateway": "https://pact.example.com",
    "recipients": ["pact.example.com"],
    "disclosed_metadata": ["manifest_hash", "nonce", "time"],
    "retention": "180d",
    "schedule": null,
    "systems": [
      {
        "os": "macos",
        "here": true,
        "controls": [
          {"id": "password_min_length", "title": "…", "requirement": "…", "grace": "7d", "description": "…", "reference": "…"},
          {"id": "antimalware_active_threats", "title": "…", "requirement": "n/a", "grace": "7d", "description": "…", "not_applicable": true}
        ]
      }
    ]
  },
  "history": {
    "state": "checked",
    "versions": [
      {
        "version": 3,
        "manifest_hash": "sha256:…",
        "created_at": "2026-11-20T09:00:00Z",
        "stored_active": true,
        "in_force": true,
        "check": {"result": "signed_here"},
        "comparison": {
          "state": "against",
          "version": 2,
          "changes": [{"id": "claim_max_age", "before": "24h", "after": "12h"}]
        }
      },
      {
        "version": 2,
        "manifest_hash": "sha256:…",
        "created_at": "2026-10-02T09:00:00Z",
        "stored_active": false,
        "in_force": false,
        "check": {"result": "accepted_in_log", "log_index": 41},
        "comparison": {"state": "first"}
      },
      {
        "version": null,
        "manifest_hash": "sha256:…",
        "created_at": null,
        "stored_active": false,
        "in_force": false,
        "check": {"result": "not_stored"},
        "comparison": {"state": "not_compared"}
      }
    ],
    "more": false,
    "enforced": "sha256:…",
    "enforced_version": 3
  },
  "split_views_allowed": false
}
```

`terms` is the signed manifest as a page: the issuer, the gateway address, who receives claims, the metadata each claim carries, how long the company keeps a claim, the schedule, and the controls of every system with the time to fix. `systems` lists the system of this computer first, and `here` marks it. A control has a `description` (the text that the manifest gives it, left out when it gives none: the desktop apps then say the built-in check in the language of the app, and `manifest builtins` lists its English default) and a `reference` (left out when the manifest names none), and `not_applicable` is true when the manifest says `n/a` for that system. Every system lists all of its controls here; the Company rules screen of the desktop client leaves out the `not_applicable` ones of the system that it runs on. `history.state` is `checked`, `unavailable`, `alarm` or `not_checked`. Only `checked` has `versions`, and `more` is true when the gateway holds older versions than it shows. `check.result` is `signed_here`, `accepted_in_log` (with `log_index`), `published` (with `log_index`), `not_in_log`, `not_stored`, or `failed` (with `reason`: `unreadable` or `hash_mismatch`). `enforced` is the hash of the manifest the gateway says it enforces now, `enforced_version` is the version number of the stored row that the gateway loaded for it (left out when the gateway does not send it), and `in_force` marks the rows with that hash, except a row whose text failed its check. `stored_active` is the database flag of the gateway; right after a new version it names that version before `enforced` does. `comparison.state` is `against` (with the `version` that the `changes` were computed from; the list is empty when nothing changed), `no_earlier_verified` (no older row matched its hash, and older versions may exist), `first` (no older version exists) or `not_compared` (a row that failed its check, and a `not_stored` row). `split_views_allowed` is true when the signed manifest allows split views. The exit code of the JSON form is 0 for every `history.state`.

## Show the device status

Run `status` to see where the device stands. It reads the client home and prints a summary. It never runs the checks, never sends a claim, never accepts a manifest, and writes no file.

```sh
open-pact-client status
open-pact-client status --online
open-pact-client status --json
```

The summary shows:

- a headline: no known problem, action needed, log alarm, or some status unknown
- one numbered item for each problem, with the fix, the command to run, and the deadline
- whether IT approved, left pending, or revoked this device
- your choice for automatic sending, the state of the job, the signed schedule, and the VPN probe
- the send time and the response time of the last claim, and whether the gateway accepted or denied it
- the time of the last claim that the scheduled job sent, when it differs from the last claim
- whether the manifest you signed is the manifest the gateway enforces
- the state of the transparency log

The local view is the default. It reads only the files in the client home and makes no network or OS query. It marks approval and manifest agreement as saved or unknown, and it prints the `status --online` command to refresh them. `--online` asks the gateway for the current approval, manifest, and log checkpoint, probes the VPN address from the signed schedule, and asks the OS about the job. It authenticates to the gateway only after the pinned keys and the checkpoint verify, and it stops with an alarm when they do not. It does not store the checkpoint.

`status` cannot tell you that the device is compliant now. Only `check` runs the checks and gets a new answer. The gateway words its grace warning as a time left, for example `access ends in 23h`. The summary adds the absolute time, which is the time the claim was sent plus that span. When the stored claim cannot be verified, the end counts from the time the gateway answered. It also names when the gateway answered. The gateway rounds the span down, so the time is approximate. Without such a span in the warning, the deadline is unknown.

The exit code tells a script what to do:

| Code | Meaning |
| --- | --- |
| 0 | No known problem. Only an online report can return it: approved, same manifest, accepted last claim, sending on when the signed manifest has a schedule, and a job that matches it. |
| 1 | Action needed. At least one item has a fix. |
| 2 | Alarm. A log or key verification failed. Keep the checkpoint and tell IT. |
| 3 | Unknown. Some status is unconfirmed, or enrolment is missing or damaged. Local mode cannot return 0. It returns 1 or 2 when a recorded issue takes precedence, and otherwise returns 3. |

`--json` prints the same evidence, items, and exit code as one JSON document. `schedule status` stays the detailed view of the schedule and the job.

`status --online` also asks GitHub for the latest release of the client. The request is one GET to `github.com/gaboe/open-pact/releases/latest` with the User-Agent `open-pact-client/<version>` and a 3 second limit. The client reads the version from the redirect. When a newer release exists, the report ends with a line that names it, and it gives the update command for a Homebrew or Scoop install. Set `OPEN_PACT_NO_UPDATE_CHECK=1` to send no request. A failed check adds nothing to the report and does not change the exit code.

### The job tells you when the company requires a newer client

When the gateway answers a claim of the job with the reason `client_version = <yours>, <minimum> or newer required`, the job tells you, even when the app window is closed. While access lasts, the text says "the company requires version X or newer, or access to the company network ends in 5 days. Open open-pact to update." It gives the time left as the gateway gave it, and shows no date. After the deadline it says that access to the company network has ended. The text is in Czech when your language is Czech.

The job tells you once in 24 hours, and at once when the warning becomes a denial. A claim without that reason clears the memory. The job keeps the time of the last notice in its state file, and writes one line "Told the user: ..." to the job log.

- macOS: a notification through `/usr/bin/osascript`, from the LaunchAgent in your session.
- Windows, per-user task: a toast through `powershell.exe`, which uses the PowerShell app identity. Every Windows has it, so an MSI install and a Scoop install show the same toast.
- Windows, SYSTEM task: a message box in the session of the signed-in console user. With nobody signed in, nothing is shown and the next claim tries again.
- Linux: the job shows nothing. `status` shows the reason.

## Understand what leaves the device

`join` sends the invitation, signed manifest, owner and device public keys, and signatures that bind the owner, device, invitation, and manifest. It sends no private keys.

`accept` sends the new manifest hash, the owner public key, and signatures by the owner and device keys over both manifest hashes and a gateway nonce.

`check` and the scheduled job send the signed claim fields that the manifest permits. When the gateway enforces another manifest, they also send the manifest text that you signed, so the gateway can apply its terms. These include control results and permitted device metadata. The VPN certificate request travels beside the claim. Its private key stays on the device. The client stores claims and responses in `claims.jsonl`. `check --dry-run` makes GET requests only, prints the claim that `check` would send, and sends no claim.

## Troubleshoot common failures

| Symptom | Action |
| --- | --- |
| Release verification fails | Get `scripts/verify-client-release.sh` from the matching repository tag or its source archive. Check that GitHub CLI and Cosign are installed. Run the script with a release tag. Install the matching binary from the printed directory after the script succeeds. |
| `join` refuses the gateway | Confirm the invitation URL, company key fingerprint, HTTPS certificate, and pinned log key with the gateway operator. |
| `check` reports that the manifest changed | Run `open-pact-client accept`. Review the changes and sign the new manifest. You need no new invitation or approval. |
| `check` says the device is pending | Give the device code to the gateway operator. Wait for approval. |
| A check returns `unknown` on Windows | Run the task as an elevated administrator when the control needs machine-wide access. For a SYSTEM job, follow [Use Windows SYSTEM checks](#use-windows-system-checks). Run its full-path commands in an elevated PowerShell 5.1 prompt. |
| Windows event claims do not trigger | Check Event Log Readers access for the limited task user. Check that Defender history can be read. |
| Linux `schedule on` cannot reach systemd | Start the user systemd manager. Run `schedule on` again. |
| `schedule on` says the company did not define automatic sending | The signed manifest has no `[schedule]`. Send claims by hand with `check`, or ask the company to add the table. |
| Schedule does not send | Run `schedule status`. Read `schedule.log` in the client home. Check that one address of `probes` (flat form `vpn_probe`) connects while the VPN is up and that the binary remains at its installed path. With `name`, check that the probe presents a certificate for that name from a trusted root. A wake that finds nothing due writes nothing: `schedule status` shows when the next check and claim fall due. |
| `schedule off` cannot find the job | Use the same absolute `--home` path that you used for `schedule on`. |
| The client says `open-pact.toml` is ignored | The file belongs to an earlier client. Use `schedule on` instead, then delete the file. |

## Remove the device key

To rotate or remove the device key, remove the schedule first. For a job that runs as you, run `open-pact-client schedule off`. For a Windows SYSTEM job, remove the task of this home only, as [Stop the scheduled claims and remove the client](#stop-the-scheduled-claims-and-remove-the-client) describes. Do not uninstall the package. Then run `open-pact-client --home <home> delete-device-key` before you delete the home or binary. Schedule removal alone keeps the key. `uninstall` deletes the key as one step of its list.

On Windows, use the account that created the CNG key or SYSTEM. A different administrator has no explicit access to the key. Windows CI tests deletion with the software CNG provider. Hosted runners do not verify deletion from a real TPM.

## Linux checks and detection reports

Run the client as the account that uses the device. `work_account` reports `admin` for membership in `sudo`, `wheel`, or `root`. The systemd user timer needs a running user manager. A container without that manager cannot install or exercise the user timer.

To use the Linux ClamAV detection trigger, route `clamonacc` or `clamd` detection output to the system journal. Give the client account read access to that journal. The client reads trusted process names and `FOUND` records. The scheduled job reads it on each check: every `check` period (five minutes unless the manifest says otherwise) while the VPN is connected. File-only logs do not supply this trigger. A denied journal read preserves the saved detection baseline.

The boot authentication check reads root and active swap mappings from `lsblk` and `/etc/crypttab`. An unspecified crypttab key reports `unknown` because automatic keys cannot be excluded. Explicit hardware PIN options report `user_secret`. A configured TPM2, FIDO2, or Clevis unlock reports `hardware_only`. A keyfile on a verified unencrypted filesystem reports `none`. Missing evidence reports `unknown`.

The check returns `unknown` if it cannot read `/proc/cmdline` or if its raw bytes contain `luks` anywhere. This conservative check avoids guessing how a LUKS unlock parameter combines with crypttab. A match inside an unrelated word also returns `unknown`. A command line without `luks` does not change the `lsblk` and `/etc/crypttab` result. See [Linux source limits](platform-support.md#linux-sources-and-limits) for policy locations and controls that remain unknown.

To run the Linux container scenarios, use `cargo xtask linux-docker`. Set `DISTROS=ubuntu` to run Ubuntu only. Set `PLATFORM=linux/amd64` or `PLATFORM=linux/arm64` to choose the target. The Docker build runs format verification, Clippy, and workspace tests before the scenarios. It builds the client and its check printer inside Linux. The test containers are removed after each run.
