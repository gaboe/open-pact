#!/bin/sh
# Install or update the open-pact desktop apps on macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/gaboe/open-pact/vX.Y.Z/desktop/scripts/install-desktop.sh | sh
#
# vX.Y.Z is the tag of the release to install. The script of a tag installs the latest release,
# or the release named in OPEN_PACT_DESKTOP_VERSION.
#
# The apps of a release made in this repository are not notarized by Apple (a fork that sets the Apple
# values of docs/client.md ships notarized ones). A zip downloaded in a browser is marked as coming
# from the internet, and macOS then blocks an app it cannot verify. A download made here with curl carries
# no such mark, so the apps open without that dialog. The zip is checked against its line in the
# SHA256SUMS file of the same release, and each app's signature is verified, before anything is
# replaced. The release signs SHA256SUMS with Cosign (see docs/client.md, "Verify a release").
#
# Run the same line again to update. OPEN_PACT_DESKTOP_VERSION=0.8.0 installs one version;
# OPEN_PACT_INSTALL_DIR changes the folder (default ~/Applications); OPEN_PACT_NO_OPEN=1 skips
# opening the client.
#
# OPEN_PACT_PACKAGE=client or admin installs the macOS package of that app instead of the zip. The
# apps set it when a package installed them. The package is checked against SHA256SUMS like the
# zip. Then one administrator password prompt runs a shell as root, with an empty environment, that copies
# the package into a folder only root can enter, checks the SHA-256 of that copy again, checks that
# the signature is a Developer ID Installer signature of the team that signed the installed app, checks
# that the package is the one of that app (its identifier) and of this release (its version), and
# installs the copy with the system installer. An installed app with no team (an ad hoc or no
# signature, or a signature that cannot be read) stops the update before the prompt: install the new
# package of the release by hand. The installer replaces the app in place, so the folder, the quit
# and the quarantine steps do not apply, and the app is not opened again. An app counts as installed
# by a package when its receipt exists, the app is the one in /Applications, it is no link and root
# owns it. The package path updates only such an app, and the root shell checks it again, with the
# device and inode that were read before the prompt, right before it runs the installer. The zip
# path leaves such an app alone: only its package replaces it. A zip copy that a person put in its
# place, under a receipt that is left over, is a zip copy and updates from the zip.
set -eu
# The apps start this script to update themselves and then quit. A closed output pipe must not
# stop the update halfway.
trap '' PIPE

repo=${OPEN_PACT_REPOSITORY:-gaboe/open-pact}
dir=${OPEN_PACT_INSTALL_DIR:-$HOME/Applications}
apps="open-pact open-pact-admin"
applications=/Applications
# The system tools that tell whether a package owns an app. The full paths keep a copy earlier on
# PATH from deciding.
pkgutil=/usr/sbin/pkgutil
stat=/usr/bin/stat
sysctl=/usr/sbin/sysctl

say() { printf '%s\n' "$*" || true; }
fail() { printf 'open-pact: %s\n' "$*" >&2 || true; exit 1; }

[ "$(uname -s)" = Darwin ] || fail "this installer is for macOS. On Windows use scoop or install-desktop.ps1."
# The hardware decides, not the shell: a shell under Rosetta reports x86_64 for an Apple Silicon Mac.
[ "$($sysctl -n hw.optional.arm64 2> /dev/null)" = 1 ] || fail "open-pact supports only Apple Silicon Macs (arm64). This Mac is $(uname -m)."

if [ -n "${OPEN_PACT_DESKTOP_VERSION:-}" ]; then
  api="https://api.github.com/repos/$repo/releases/tags/v$OPEN_PACT_DESKTOP_VERSION"
else
  api="https://api.github.com/repos/$repo/releases/latest"
fi
release=$(curl -fsSL "$api" 2>/dev/null) || fail "no such release on GitHub: ${OPEN_PACT_DESKTOP_VERSION:-latest}."
package=${OPEN_PACT_PACKAGE:-}
case "$package" in
  "") pattern='open-pact-desktop-[^"/]*-macos\.zip' ;;
  client) pattern='open-pact-desktop-[0-9][^"/]*-macos\.pkg' ;;
  admin) pattern='open-pact-desktop-admin-[^"/]*-macos\.pkg' ;;
  *) fail "OPEN_PACT_PACKAGE must be client or admin." ;;
esac
url=$(printf '%s' "$release" | grep -o "\"browser_download_url\": *\"[^\"]*/$pattern\"" | head -n 1 | sed 's/.*"\(http[^"]*\)"$/\1/')
if [ -n "$package" ]; then
  [ -n "$url" ] || fail "the release has no $package package for Mac."
else
  [ -n "$url" ] || fail "the release has no desktop apps for Mac."
fi
name=$(basename "$url")

# Whether the package with receipt $1 owns the app at $2: the receipt exists, the app is a folder
# and no link, and root owns it. The system installer makes the app root's, while a copy that a
# person made with the Finder or unzip is that person's, whatever receipt an earlier package left.
package_owns() {
  "$pkgutil" --pkg-info "$1" > /dev/null 2>&1 &&
    [ -d "$2" ] && [ ! -L "$2" ] &&
    [ "$("$stat" -f %u "$2" 2> /dev/null)" = 0 ]
}
# An app of the zip folder $dir that a package installed and owns. Compare the folders themselves,
# not their text: /Applications/. and a link to /Applications are the same folder.
managed() {
  [ "$dir/$1.app" -ef "$applications/$1.app" ] && package_owns "org.open-pact.pkg.$1" "$applications/$1.app"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say "Downloading $name"
if [ -t 2 ]; then progress=--progress-bar; else progress=-sS; fi
curl -fL $progress -o "$work/$name" "$url" || fail "the download failed."
curl -fsSL -o "$work/SHA256SUMS" "${url%/*}/SHA256SUMS" || fail "the release has no SHA256SUMS file."
want=$(awk -v n="$name" '$2 == n { print $1 }' "$work/SHA256SUMS")
got=$(shasum -a 256 "$work/$name" | awk '{print $1}')
[ -n "$want" ] && [ "$want" = "$got" ] || fail "the download does not match its checksum. Nothing was installed."
say "Checksum matches."

if [ -n "$package" ]; then
  # The app being updated, the identifier of its package, and the version in the file name.
  case "$package" in
    client)
      installed_app=$applications/open-pact.app
      identifier=org.open-pact.pkg.open-pact
      version=${name#open-pact-desktop-}
      ;;
    admin)
      installed_app=$applications/open-pact-admin.app
      identifier=org.open-pact.pkg.open-pact-admin
      version=${name#open-pact-desktop-admin-}
      ;;
  esac
  version=${version%-macos.pkg}
  case "$version" in
    "" | *[!0-9A-Za-z.+-]*) fail "the package name $name holds no version. Nothing was installed." ;;
  esac
  if [ -n "${OPEN_PACT_DESKTOP_VERSION:-}" ] && [ "$version" != "$OPEN_PACT_DESKTOP_VERSION" ]; then
    fail "$name is not version $OPEN_PACT_DESKTOP_VERSION. Nothing was installed."
  fi
  src=$work/$name
  [ "${#want}" -eq 64 ] || fail "the checksum line of $name is not a SHA-256 hash."
  case "$want" in
    *[!0-9a-f]*) fail "the checksum line of $name is not a SHA-256 hash." ;;
  esac
  # The package updates only the app that it installed. The device and the inode of that app are
  # read here, before the prompt, and the root shell compares them again before it installs.
  package_owns "$identifier" "$installed_app" || fail "$installed_app is not an app that the package $identifier owns (no receipt, a link, or not owned by root). Nothing was installed. Install the new .pkg from the release by hand."
  app_id=$("$stat" -f '%d %i' "$installed_app") || fail "could not read $installed_app. Nothing was installed."
  # The package must be signed by the team that signed the installed app. An app with no team (an
  # ad hoc or no signature, such as a build made here) gives nothing to compare, and a signature
  # that cannot be read gives no team: both stop the update before the password prompt, with the
  # advice to install the package by hand. The tools here have full paths, so a copy earlier on
  # PATH cannot change what is read.
  signature=$(/usr/bin/codesign -dv --verbose=2 "$installed_app" 2>&1) || fail "could not read the signature of $installed_app. Nothing was installed. Install the new .pkg from the release by hand."
  team=$(printf '%s\n' "$signature" | /usr/bin/sed -n 's/^TeamIdentifier=//p' | /usr/bin/head -n 1)
  case "$team" in
    [A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]) ;;
    "not set") fail "$installed_app has no Developer ID signature, so the package cannot be matched to its team. Nothing was installed. Install the new .pkg from the release by hand." ;;
    *) fail "could not read the team of $installed_app. Nothing was installed. Install the new .pkg from the release by hand." ;;
  esac
  # The user could change the file between the check above and the installer run, which starts
  # only after the password prompt. So the privileged shell copies the package into a folder that
  # only root can enter, checks the hash of that copy, and installs the copy. Every tool there has
  # its absolute path. The shell text, the path, the hash, the team, the identifier, the version, the
  # app and its device and inode reach osascript as separate arguments, and AppleScript quotes each
  # one for the shell, so no value is ever part of a command.
  # The privileged shell runs from env -i, so it inherits nothing from the user's environment.
  # $1 is the package, $2 its SHA-256, $3 the team, $4 the package identifier, $5 the version, $6
  # the installed app and $7 its device and inode from before the prompt.
  # The folder goes on any exit, and HUP, INT and TERM leave through that exit. The trap comes before
  # the folder, and it does nothing while $d is empty. mktemp runs with HUP, INT and TERM ignored, so
  # a signal cannot end it after it made the folder and before the name reaches $d. The shell starts
  # with its own PATH and in /.
  # The package must be one file, and no link: the copy does not wait on a pipe. The identifier and
  # the version come from the attributes of the root element of the one PackageInfo, and the one
  # location in the Distribution must name that one component, so no comment, no second component
  # and no URL location can stand in for them. Just before it installs, the shell checks the app
  # again: the receipt, no link, root as the owner, and the device and inode of the prompt.
  # shellcheck disable=SC2016 # the shell text is for the privileged shell, not for this one
  cmd='PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd / || exit 5
d=
trap "[ -z \"\$d\" ] || /bin/rm -rf \"\$d\"" EXIT
trap "exit 1" HUP INT TERM
d=$( (trap "" HUP INT TERM; exec /usr/bin/mktemp -d /var/tmp/open-pact-pkg.XXXXXX) ) || exit 5
[ -f "$1" ] && [ ! -h "$1" ] || { echo "the package is not a regular file" >&2; exit 3; }
/bin/cp "$1" "$d/p.pkg" || { echo "could not copy the package" >&2; exit 5; }
got=$(/usr/bin/shasum -a 256 "$d/p.pkg") || exit 3
[ "${got%% *}" = "$2" ] || { echo "the package changed after the download check" >&2; exit 3; }
/usr/sbin/pkgutil --check-signature "$d/p.pkg" > "$d/sig" 2>&1 \
  && /usr/bin/grep -qx "   Status: signed by a developer certificate issued by Apple for distribution" "$d/sig" \
  && /usr/bin/grep -q "^    1\. Developer ID Installer: .* ($3)\$" "$d/sig" \
  || { echo "the package is not signed by the team that signed the installed app" >&2; exit 4; }
/usr/sbin/pkgutil --expand "$d/p.pkg" "$d/x" > /dev/null 2>&1 || { echo "could not read the package" >&2; exit 6; }
info=$(/usr/bin/find "$d/x" -name PackageInfo)
case "$info" in "" | *"
"*) echo "the package is not $4 $5" >&2; exit 6 ;; esac
part=${info#"$d/x/"}
part=${part%/PackageInfo}
case "$part" in */*) echo "the package is not $4 $5" >&2; exit 6 ;; *.pkg) ;; *) echo "the package is not $4 $5" >&2; exit 6 ;; esac
refs=$(/usr/bin/xmllint --nonet --xpath "count(//pkg-ref[string-length(normalize-space(.))>0])" "$d/x/Distribution" 2>/dev/null) || { echo "could not read the package" >&2; exit 6; }
where=$(/usr/bin/xmllint --nonet --xpath "normalize-space(//pkg-ref[string-length(normalize-space(.))>0])" "$d/x/Distribution" 2>/dev/null) || { echo "could not read the package" >&2; exit 6; }
id=$(/usr/bin/xmllint --nonet --xpath "string(/pkg-info/@identifier)" "$info" 2>/dev/null) || { echo "could not read the package" >&2; exit 6; }
ver=$(/usr/bin/xmllint --nonet --xpath "string(/pkg-info/@version)" "$info" 2>/dev/null) || { echo "could not read the package" >&2; exit 6; }
[ "$refs" = 1 ] && [ "$where" = "#$part" ] && [ "$id" = "$4" ] && [ "$ver" = "$5" ] || { echo "the package is not $4 $5" >&2; exit 6; }
/usr/sbin/pkgutil --pkg-info "$4" > /dev/null 2>&1 || { echo "the receipt of $4 is gone" >&2; exit 7; }
[ -d "$6" ] && [ ! -L "$6" ] && [ "$(/usr/bin/stat -f %u "$6")" = 0 ] && [ "$(/usr/bin/stat -f "%d %i" "$6")" = "$7" ] \
  || { echo "$6 changed while the password prompt was open" >&2; exit 7; }
/usr/sbin/installer -pkg "$d/p.pkg" -target / 2>&1
exit $?'
  say "Installing $name. macOS asks for an administrator password."
  if ! result=$(/usr/bin/env -i /usr/bin/osascript \
    -e 'on run argv' \
    -e 'do shell script "/bin/sh -c " & quoted form of (item 1 of argv) & " sh " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv) & " " & quoted form of (item 4 of argv) & " " & quoted form of (item 5 of argv) & " " & quoted form of (item 6 of argv) & " " & quoted form of (item 7 of argv) & " " & quoted form of (item 8 of argv) with administrator privileges' \
    -e 'end run' \
    "$cmd" "$src" "$want" "$team" "$identifier" "$version" "$installed_app" "$app_id" 2>&1); then
    # osascript ends its error text with the AppleScript error number, and -128 is a cancel. Read
    # only that last number: the installer output before it may hold any text.
    number=$(printf '%s\n' "$result" | sed -n 's/.*(\(-\{0,1\}[0-9][0-9]*\))$/\1/p' | tail -n 1)
    if [ "$number" = -128 ]; then
      fail "the update was cancelled. Nothing was installed. Ask IT to update open-pact."
    fi
    fail "the installer failed: $result"
  fi
  say "Installed $name"
  exit 0
fi

dir=${dir%/}
# An app that a package owns belongs to that package: replacing it here would leave its receipt
# describing files that are gone. Only a package update replaces it.
todo=
for app in $apps; do
  if managed "$app"; then
    say "Skipping $app: a macOS package installed it. Update it from the app, or ask IT."
  else
    todo="$todo $app"
  fi
done
[ -n "$todo" ] || fail "both apps come from macOS packages. Nothing was installed. Update them from the apps, or ask IT."

ditto -x -k "$work/$name" "$work/app"
for app in $todo; do
  [ -d "$work/app/$app.app" ] || fail "the archive has no $app.app."
  codesign --verify --deep --strict "$work/app/$app.app" 2>/dev/null || fail "the signature of $app.app is broken. Nothing was installed."
done

running() {
  ps -axww -o command= | OPEN_PACT_EXE="$dir/$1.app/Contents/MacOS/$1" awk '
    BEGIN { exe = ENVIRON["OPEN_PACT_EXE"] }
    index($0, exe) == 1 && (length($0) == length(exe) || substr($0, length(exe) + 1, 1) == " ") { found = 1 }
    END { exit !found }'
}
for app in $todo; do
  if running "$app"; then
    say "Closing the running $app"
    osascript -e "tell application \"$dir/$app.app\" to quit" >/dev/null 2>&1 || true
  fi
done
for app in $todo; do
  i=0
  while running "$app"; do
    i=$((i + 1))
    [ "$i" -le 20 ] || fail "$app is still running. Quit it and run this line again."
    sleep 0.5
  done
done

mkdir -p "$dir"
for app in $todo; do
  if [ -e "$dir/$app.app" ]; then
    mv "$dir/$app.app" "$work/$app.previous.app"
  fi
  if ! mv "$work/app/$app.app" "$dir/$app.app"; then
    [ -e "$work/$app.previous.app" ] && mv "$work/$app.previous.app" "$dir/$app.app"
    fail "could not move $app.app into $dir. The previous version is back in place."
  fi
  xattr -dr com.apple.quarantine "$dir/$app.app" 2>/dev/null || true
  say "Installed $dir/$app.app"
done

case " $todo " in
  *" open-pact "*) opens=1 ;;
  *) opens= ;;
esac
if [ -n "$opens" ] && [ -z "${OPEN_PACT_NO_OPEN:-}" ]; then
  open "$dir/open-pact.app" || true
  say "open-pact is opening."
fi
