# open-pact desktop apps

Optional desktop apps for [open-pact](https://github.com/gaboe/open-pact). `open-pact` joins a company, reviews manifests, and sends device checks. `open-pact-admin` edits deployment manifests and manages devices.

The client app `open-pact` calls the client library (`open_pact_client::Session`, in `crates/open-pact-client`) in its own process. It does not run the command line tool for status, check, join, accept or the job. The admin app `open-pact-admin` runs `kubectl`, the bundled `open-pact-client` (to check a manifest draft) and the OS folder opener (`open` or `explorer`, for the admin backup folder). Neither app calls the Kubernetes API directly.

The Terminal strip at the bottom of the admin window opens to show each command, its input, output, and exit code. The strip of the client app shows the operation log instead: each call of the library with its time and result, such as a status, a check or a move of the scheduled job. It lists the few processes the client app still starts (the update check, the removal of another copy) below the operations.

## The client app owns the device

The OS job (launchd, systemd or Task Scheduler) runs `open-pact-client`. The client app installs its bundled copy to a fixed place, `~/.local/bin/open-pact-client` on macOS and Linux and `%LOCALAPPDATA%\open-pact\open-pact-client.exe` on Windows, and passes that path to the library as the job executable. On Windows the client app installs `open-pact-client-job.exe` beside it, when its bundle has one. The per-user Task Scheduler task runs that file, which is the same `schedule run` without a console window. A running copy is moved aside to a `*.old` name before the replace, because Windows refuses to delete a running exe. The install deletes only the old copies it made, under the mutex `Local\open-pact-install`, which the zip installer holds too. A copy on PATH never wins, however new it is, so a job that runs as the user and the library are always the same release. A SYSTEM job runs the machine client of the package. Its version can differ from the version of the library.

- **Start.** When the installed copy has another version than the bundled one, the app replaces it. When no copy is installed, the first screen asks before it installs one. After a macOS package install (the receipt `org.open-pact.pkg.open-pact` exists, and `/Applications/open-pact.app` is the same folder as the running app, not a link, and root owns it), the installed copy is the one inside the app: `Contents/Helpers/open-pact-client`. The package upgrades it, so the app keeps no copy in `~/.local/bin` and offers no PATH line; `/etc/paths.d/open-pact` already puts the folder on PATH. `runner::client::install_kind` decides this, and a zip copy that a user moved to `/Applications` stays a direct install, and a copy that the user owns is updated from the zip even when an old package receipt remains.
- **The scheduled job.** When a job that the owner runs as the user exists and names another executable, and automatic sending is on, the app rewrites the job to the installed copy (`Session::schedule(true)`) and writes the move to the operation log. The job changes only its executable; the owner agreed to it before. The app never rewrites a SYSTEM job and never changes a pending SYSTEM choice. A SYSTEM job on Windows runs the machine client that the package installs in `%ProgramFiles%\open-pact-client`. The app never installs that package. When the owner presses **Install job (administrator)**, the app starts that client with `runas` (`schedule on --system`) and passes the profile of the user with `--user-home`.
- **Other copies.** Other copies of the tool are removed with the **Remove** button below, or by the package command that the screen shows. The app looks on PATH for an `open-pact-client` that is not the installed copy. For the copy of a package manager or a loose file, it shows one notice with the exact command that removes it, and a **Remove** button that runs the command and shows what it printed. The machine client in `%ProgramFiles%\open-pact-client` gets no command and no **Remove** button, because a SYSTEM job can run it. The commands are: `brew uninstall open-pact` for a Homebrew copy (a path in the Cellar of `open-pact`, or under `brew --prefix open-pact`), `scoop uninstall open-pact` for a Scoop copy (a path under `scoop/apps/open-pact`, or the Scoop shims), and `rm <file>` (`Remove-Item` on Windows) for any other file. The app never deletes package manager files by itself; it runs the command only when you click **Remove**.
- **Runtime.** The app calls the library in one tokio runtime that it creates at start, with an 8 MiB stack for each thread, because the debug futures of the library overflow the 1 MiB main stack of Windows. One call runs at a time. A call never runs on the GPUI thread, so the claim lock that a check holds never blocks the window. When a check waits for the scheduled job, the window says "Waiting for the scheduled job".

## Join links

The company sign-in page of the gateway (`https://<gateway>/join`, see [docs/entra.md](../docs/entra.md)) has a button that opens `open-pact://join?invitation=<opi1>`. The client app registers the scheme and, on a link, fills in the invitation and starts the review. The review shows the gateway host, and the owner still presses **Sign and join**: a link never joins by itself. A link that is not a join link, has no valid invitation or is longer than 4096 bytes shows a short error and changes nothing. A device that already joined ignores the link and says so.

- **macOS.** `scripts/build-macos.sh` writes `CFBundleURLTypes` for `open-pact` into the Info.plist of `open-pact.app` (not the admin app). LaunchServices hands the link to the running app, or starts the app with it. The app takes it through `Application::on_open_urls`. A link that arrives while the app still opens, or while it waits for the command line tool to be installed, waits until the screen can take it.
- **Windows.** The app writes `HKCU\Software\Classes\open-pact` at each start, with the command `"<this exe>" "%1"`, when the values differ, unless the MSI install already names this exe in `HKLM`. With the MSI install, the installer owns the `HKLM` entry and the app writes nothing to HKCU; it only deletes an HKCU entry that names this exe, because that entry would shadow the machine one. HKCU needs no administrator, and it covers the zip, scoop and a development build. A click starts a new process that gets the link as its first argument. When the app already runs, that second process opens its own window and handles the link; it does not hand it to the first. A join needs administrator rights, so the new window offers **Restart as administrator**, and the elevated process gets the same link as its argument.
- **Linux.** Not supported.

## Remove open-pact

The **Remove open-pact** button of the client app opens one screen with the whole list of what removal does, numbered, and asks once. The button is on the status screen, on the first screen of a computer with no command line tool, and on the invitation screen when a job, a key or client data is left. The list names only what exists on this computer, and nothing outside the list happens. It is the list of `open-pact-client uninstall`, so it removes only what this user's own client owns and never asks for administrator rights:

- the scheduled job that runs as you, and the device key that this home created;
- the files of the client home that open-pact wrote, and the home when nothing else is in it.

The screen also says that the company is not told: the gateway keeps listing the device until IT revokes it. A SYSTEM job is not touched. The screen names it, and says that IT removes it before the MSI is uninstalled, because the MSI uninstall does not remove it. The words around the lists (titles, buttons, the notes about the app) come from the word tables and follow the language choice. The steps, the notes of the client library and its errors stay English, as they are in the command line tool.

The app does not delete itself, the command line tool copy or the PATH line. The screen shows one note for each, by how the app was installed:

- the app that the Windows MSI installed (in Program Files, beside the machine client): uninstall `open-pact client` in Windows Settings, Apps, Installed apps. The MSI holds the machine client and `open-pact.exe`, so its uninstall removes both. `open-pact-admin.exe` is not in the MSI and stays;
- a Scoop copy: `scoop uninstall open-pact-desktop`, which removes both desktop apps (the client app and the admin app);
- the Windows zip: quit the app and delete the files of the package from its folder (`open-pact.exe`, `open-pact-admin.exe`, `open-pact-client.exe` and `open-pact-client-job.exe`), not the whole folder;
- a macOS app that a person copied (the zip): quit the app and move `open-pact.app` to the Trash. `open-pact-admin` is a separate app and stays;
- the macOS package app (`/Applications/open-pact.app`, installed by the package, root owns it): quit the app and run the two commands of [docs/client.md](../docs/client.md#install-the-macos-packages) as an administrator: `sudo rm -rf /Applications/open-pact.app /etc/paths.d/open-pact` and `sudo pkgutil --forget org.open-pact.pkg.open-pact`. The admin package stays. `runner::client::install_kind` tells the two apart;
- the command line tool copy in `~/.local/bin` or `%LOCALAPPDATA%\open-pact`, and the line that ends with `# added by open-pact` in your shell profile (the PATH entry of your user on Windows): delete them when you no longer need them;
- a Homebrew or Scoop copy of the command line tool (a different copy from the one the app installed): this screen does not list it and does not run its command. The notice of that copy on the status screen shows its command, for example `brew uninstall open-pact`, and its **Remove** button runs it.

After the removal the screen shows what was done, then what is still here, read from the computer after the run. A folder that holds a file of yours stays and is not counted as removed. When the removal stops, the app makes a new list from what is left. If it cannot, the screen has no remove button until you ask for a new list. The window stays open until you press **Close**.

## Install

The apps of a release made in this repository are not code signed (Windows) and not notarized by Apple (macOS). A fork that sets the Apple values of [docs/client.md](../docs/client.md#sign-and-notarize-the-macos-packages) ships signed and notarized macOS apps and packages. The installers below avoid the macOS dialog that blocks a browser download: `curl` leaves no quarantine mark, and each installer checks the download against its line in the `SHA256SUMS` file of the release before it replaces anything. The Windows apps may show a SmartScreen warning the first time.

Replace `vX.Y.Z` with the tag of a release on [GitHub](https://github.com/gaboe/open-pact/releases). The script of a tag installs the latest release, or the release in `OPEN_PACT_DESKTOP_VERSION`. The apps and the command line tool are one project: one tag publishes both, and the zips come from the same release run as the command line tool they hold.

**macOS, package.** Double-click `open-pact-desktop-X.Y.Z-macos.pkg` for the client app and its command line tool, and `open-pact-desktop-admin-X.Y.Z-macos.pkg` for the admin app, from the [release](https://github.com/gaboe/open-pact/releases). Both are installed by the system installer after an administrator password. A package from this repository is unsigned: allow it in System Settings, Privacy & Security, or run `sudo installer -pkg <file> -target /`. [docs/client.md](../docs/client.md#install-the-macos-packages) lists what each package installs and how to remove it. The package builds come from `scripts/build-macos-pkg.sh <folder-with-the-apps> <version> <output-folder>`, which needs the bundles of `scripts/build-macos.sh`; `scripts/sign-macos.sh` calls it and adds signing and notarization.

**macOS, script.** Run this line in Terminal. It installs `open-pact.app` and `open-pact-admin.app` to `~/Applications`, verifies their signatures, and opens `open-pact`.

```sh
curl -fsSL https://raw.githubusercontent.com/gaboe/open-pact/vX.Y.Z/desktop/scripts/install-desktop.sh | sh
```

`OPEN_PACT_DESKTOP_VERSION=0.8.0` installs one version. `OPEN_PACT_INSTALL_DIR` changes the folder. `OPEN_PACT_NO_OPEN=1` skips opening the app. The installer quits a running copy first.

**Windows, with scoop (preferred).**

```powershell
scoop bucket add gaboe https://github.com/gaboe/scoop-bucket
scoop install open-pact-desktop
```

Scoop adds Start menu shortcuts for `open-pact` and `open-pact admin`. It adds no `open-pact-client` shim: the app installs and owns its copy, and `scoop install open-pact` gives the terminal command.

**Windows, without scoop.** Run this line in PowerShell. It installs to `%LOCALAPPDATA%\open-pact-desktop` and creates the Start menu shortcuts.

```powershell
irm https://raw.githubusercontent.com/gaboe/open-pact/vX.Y.Z/desktop/scripts/install-desktop.ps1 | iex
```

Both zips bundle the `open-pact-client` built by the same release run, so the apps and the tool always have one version.

## Update

Run the same install line again, or `scoop update open-pact-desktop`. Both apps also tell you: a strip at the top of the window says "open-pact desktop 0.1.1 is available" with an **Update** button. The button runs the installer above (or `scoop update open-pact-desktop` when the app lives in a scoop folder) and shows the command in the Terminal strip. For a direct install and for a macOS package, the app passes the version that the button shows as `OPEN_PACT_DESKTOP_VERSION`, so a release made after the check cannot change what the click installs. `scoop update` takes the latest version that Scoop lists. A direct install goes to the folder that holds the running app, and the app sets `OPEN_PACT_PACKAGE` empty so that an inherited value cannot turn it into a package install. An app that a macOS package installed runs the installer with `OPEN_PACT_PACKAGE=client` (or `admin`): it downloads the new package, checks it against `SHA256SUMS`, and asks once for an administrator password. A shell that runs as root, started with an empty environment, then copies the package into a folder only root can enter, checks the hash of that copy, and installs the copy with the system installer. The package must pass `pkgutil --check-signature` with an installer signature of the team that signed the installed app, and must name the identifier of that app's package and the version of the release. An app with an ad hoc signature has no team, and an unreadable signature gives none: both stop the update before the prompt, with a message to install the new `.pkg` by hand. An app counts as installed by a package only when the receipt exists, the app is the one in `/Applications`, it is no link, and root owns it. The root shell checks that again right before the installer runs, with the device and inode of the app that were read before the prompt, so an app that was replaced during the prompt is not overwritten. It reads the identifier and the version from the attributes of the package's one `PackageInfo`, and requires that the `Distribution` names that one component. A person who cancels the prompt sees a message that ends "Ask IT to update open-pact". An installer failure shows the installer output. A zip update leaves alone an app in `/Applications` that a package owns, and replaces a zip copy that sits there under a receipt that is left over.

**Move from the zip to the packages.** The package installs to `/Applications` and leaves the zip copies in `~/Applications`. Quit the old apps and remove only a separate zip copy: check each path first with `ls -d ~/Applications/open-pact.app`, and do not remove a path that is the same folder as the package app (`[ ~/Applications/open-pact.app -ef /Applications/open-pact.app ]` tells), as when `~/Applications` links to `/Applications`. The loop in [docs/client.md](../docs/client.md) does that. An old client app that stays opens again and moves the scheduled job back to `~/.local/bin`. When the client app of the package finds a separate old copy, it shows a note with its path. Close both apps before `scoop update` on Windows, because Windows keeps a running program locked.

**What the update check sends.** At start, then every 24 hours, each app runs `curl -fsSL -m 5 https://api.github.com/repos/gaboe/open-pact/releases/latest` (`curl.exe` on Windows). That is a plain GET to GitHub. GitHub sees your IP address and the curl user agent. The apps send nothing about you, your company, or your device. A failed check shows nothing and stays in the Terminal strip. Set `OPEN_PACT_NO_UPDATE_CHECK=1` to turn the check off.

When the command line tool reports a newer `open-pact-client` (`update` in the online status report), the `open-pact` status screen shows "Command line tool 0.6.1 is available". The tool's `command` runs from the **Update** button. With no command, the app update brings the new tool.

## Language

The client app shows English or Czech. At every start, the client picks the language in this order:

1. The language saved in the app. It wins at every start.
2. The system language. The client skips languages it does not support and takes the first Czech, Slovak or English tag of the system list. Slovak shows as Czech.
3. English, the default. It is used when neither step above gives a language.

Press **CS** or **EN** at the top right of a screen to switch. The choice is saved at once and stays for the next start. The file is `open-pact-app/settings.json` in the OS config folder: `~/Library/Application Support` on macOS and `%APPDATA%` on Windows.

Only the client app (`open-pact`) is translated. The admin app and the command line tool stay English. Texts that are not translated yet stay English, and so do the operation log in the Terminal strip and the right-click menu of text fields.

## Release

Maintainers: the apps release with the command line tool and the gateway image from one tag. Set the same version in the root `Cargo.toml` and in `desktop/Cargo.toml`, refresh `desktop/Cargo.lock`, and merge. Push an annotated tag `vX.Y.Z` on that commit. `.github/workflows/client-release.yml` stops when the tag and either version differ. It builds universal macOS apps and Windows x64 apps with the command line tool of the same run, signs every asset with Cosign, and adds these files to the GitHub release next to the command line tool assets. `SHA256SUMS` covers them.

- `open-pact-desktop-X.Y.Z-macos.zip`
- `open-pact-desktop-X.Y.Z-macos.pkg` (client app) and `open-pact-desktop-admin-X.Y.Z-macos.pkg` (admin app)
- `open-pact-desktop-X.Y.Z-windows-x64.zip`
- `open-pact-desktop.json`, the scoop manifest (no `bin` entry)

The release is a draft until every asset is uploaded, and then it is published. The workflow holds no secret beyond `GITHUB_TOKEN`, so it cannot write to the scoop bucket. After a release (not a prerelease such as `v0.9.0-rc.1`), commit `open-pact-desktop.json` as `bucket/open-pact-desktop.json` in `gaboe/scoop-bucket`. A prerelease tag publishes assets only, and the update check ignores it.

## Build the apps

Install Rust 1.99 or later. The macOS bundle script also needs `bun`. Windows also needs LLVM with `llvm-rc` on PATH.

```sh
cargo build --workspace
cargo run -p open-pact-app
cargo run -p open-pact-admin
```

For an unbundled client build, put `open-pact-client` next to the app executable. At start, each app reads the login shell PATH once (`$SHELL -lc`, 5 second limit; `/opt/homebrew/bin` and `/usr/local/bin` are always added after it when missing), because an app started from Finder has only the short system PATH. Every child process gets that PATH, and the client app looks for other copies of the command line tool on it. The client app installs the bundled CLI to `~/.local/bin` on macOS or `%LOCALAPPDATA%\open-pact` on Windows.

On macOS, make ad hoc signed bundles with the installed CLI.

```sh
scripts/build-macos.sh "$(command -v open-pact-client)"
```

The bundles appear in `dist`. Both bundles contain the CLI in `Contents/Helpers`. The admin app checks manifests with that copy first. Each bundle carries its icon from `assets` (`CFBundleIconFile`). On Windows, `build.rs` embeds the `.ico` in each executable. The icon sources and their prompts are in `design/brand`.

## Set up the admin app

Install `kubectl` and log in to your cluster. Pick the cluster from the dropdown that the app fills with `kubectl config get-contexts -o name`; it preselects the saved cluster, else `kubectl config current-context`. Pick the namespace from the dropdown that the app fills with `kubectl get namespaces -o name --context <cluster>` and reloads when the cluster changes; it preselects the saved namespace, else `open-pact`, else the first one. When kubectl cannot list namespaces (no right to, cluster unreachable, login needed), the app keeps a text field with `open-pact` and shows the kubectl error. With no contexts, both fields are text fields. Leave the kubectl path empty to search PATH, or enter the full path. These commands use the same PATH, timeout, and Terminal log as every other command.

The app chooses the local backup folder: `open-pact-admin/backups/<cluster>/<namespace>` in the OS app data directory. Settings shows it read-only with an **Open in Finder** button (`open <folder>` on macOS, `explorer <folder>` on Windows). An old `backup_dir` entry in `settings.json` is ignored. The app saves settings in the OS config directory under `open-pact-admin/settings.json`.

Form and TOML edit one text. Review shows the diff and commands before applying. Apply saves the active TOML locally, pipes the new TOML to `manifest set --note=<note> --json` through `kubectl exec -i`, and polls gateway status for up to 60 seconds. The gateway loads the stored manifest within 10 seconds, without a restart. Every kubectl call stops after 60 seconds. If another admin made a different manifest active after your review, the app says so and names its hash. That manifest stays in the server history.

History sync runs on app open and with **Sync now**. It downloads every missing server version and checks its hash. A backup file whose content does not match the hash in its name is skipped with a warning and is never offered for restore. Each server version and local backup has a **Restore** action. Restore shows a diff against the active manifest and asks once. Server versions use `manifest activate`; a local file absent from server history uses `manifest set`. Every write backs up the active manifest first.

A lost write response leaves the outcome unknown. Refresh gateway status before retrying. The app needs the gateway manifest version commands and the client JSON commands.

In the admin app, the Devices screen lists the devices. Select a device to open its detail. The detail shows its standing, last result and Access until. A **Failing controls** row appears only when a control fails, with one line for each failing control, oldest start first: the start in local time with its UTC offset, how long the control has failed, and its deadline, which is the end of its grace as the gateway stored it. The deadline is empty (–) when the grace never ends and when the device is already denied.

## Verify changes

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --features snapshot
```

Tests use fictional reports built as values of the library types (`crates/runner/src/samples.rs`), fictional JSON, and command fixtures. They need no cluster or network. Shell command fixtures run on Unix. Manifest tests also run on Windows. On macOS, set `OPEN_PACT_SHOTS` to an existing directory when running either snapshot binary through the approved GPUI snapshot runner.

Ubuntu CI is not enabled. It needs Linux graphics development packages and a separate successful build receipt.
