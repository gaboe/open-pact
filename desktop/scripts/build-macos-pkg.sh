#!/bin/sh
# Builds the two macOS packages from the app bundles that build-macos.sh makes:
#
#   sh scripts/build-macos-pkg.sh <folder-with-the-two-apps> <version> <output-folder>
#
# open-pact-desktop-<version>-macos.pkg installs open-pact.app and the PATH entry of its command line tool.
# open-pact-desktop-admin-<version>-macos.pkg installs open-pact-admin.app and nothing else.
# Each has its own receipt, so removing one never forgets the other.
#
# The packages are unsigned unless OPEN_PACT_PKG_SIGN names a "Developer ID Installer" identity
# (its SHA-1) and OPEN_PACT_PKG_KEYCHAIN the keychain that holds it. sign-macos.sh sets both.
# crates/open-pact-client/src/mac_package.rs names the same paths and receipts, and
# crates/runner/tests/macos_pkg.rs checks that both agree.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
apps=${1:?Usage: build-macos-pkg.sh <folder-with-the-two-apps> <version> <output-folder>}
version=${2:?Usage: build-macos-pkg.sh <folder-with-the-two-apps> <version> <output-folder>}
out=${3:?Usage: build-macos-pkg.sh <folder-with-the-two-apps> <version> <output-folder>}
mkdir -p "$out"
apps=$(cd "$apps" && pwd)
out=$(cd "$out" && pwd)
test -x "$apps/open-pact.app/Contents/Helpers/open-pact-client"
test -x "$apps/open-pact.app/Contents/Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray"
test -d "$apps/open-pact-admin.app"
case "$version" in
  [0-9]*) ;;
  *) echo "build-macos-pkg: the version must start with a digit: $version" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# One component package inside one product archive. Arguments: app name, asset name, title.
# The client component also gets the PATH entry and the postinstall script.
build() {
  app=$1
  asset=$2
  title=$3
  id="org.open-pact.pkg.$app"
  root="$tmp/root-$app"
  mkdir -p "$root/Applications"
  # ditto keeps the signature and the symbolic links of the bundle. It drops extended attributes,
  # which pkgbuild would otherwise store as ._ files inside the signed bundle.
  ditto --norsrc --noextattr --noqtn "$apps/$app.app" "$root/Applications/$app.app"
  scripts=
  if [ "$app" = open-pact ]; then
    # /etc is a symbolic link, so the payload uses private/etc. path_helper adds each line of each
    # file in /etc/paths.d to PATH in login shells.
    mkdir -p "$root/private/etc/paths.d"
    printf '%s\n' /Applications/open-pact.app/Contents/Helpers > "$root/private/etc/paths.d/open-pact"
    chmod 644 "$root/private/etc/paths.d/open-pact"
    mkdir -p "$tmp/scripts-$app"
    cp "$here/macos-pkg-postinstall" "$tmp/scripts-$app/postinstall"
    chmod 755 "$tmp/scripts-$app/postinstall"
    scripts="$tmp/scripts-$app"
  fi
  # pkgbuild makes a bundle relocatable by default before macOS 27: the installer would then
  # update any copy of the app that it finds elsewhere. Pin the bundle to its path.
  pkgbuild --analyze --root "$root" "$tmp/components-$app.plist" > /dev/null
  plutil -replace 0.BundleIsRelocatable -bool NO "$tmp/components-$app.plist"
  if [ -n "$scripts" ]; then
    pkgbuild --root "$root" --component-plist "$tmp/components-$app.plist" --scripts "$scripts" \
      --identifier "$id" --version "$version" --install-location / --ownership recommended "$tmp/$app.pkg" > /dev/null
  else
    pkgbuild --root "$root" --component-plist "$tmp/components-$app.plist" \
      --identifier "$id" --version "$version" --install-location / --ownership recommended "$tmp/$app.pkg" > /dev/null
  fi
  cat > "$tmp/Distribution-$app.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>$title</title>
  <options customize="never" hostArchitectures="arm64"/>
  <domains enable_localSystem="true"/>
  <volume-check><allowed-os-versions><os-version min="11.0"/></allowed-os-versions></volume-check>
  <choices-outline><line choice="default"><line choice="$id"/></line></choices-outline>
  <choice id="default"/>
  <choice id="$id" visible="false"><pkg-ref id="$id"/></choice>
  <pkg-ref id="$id" version="$version" onConclusion="none">$app.pkg</pkg-ref>
</installer-gui-script>
EOF
  if [ -n "${OPEN_PACT_PKG_SIGN:-}" ]; then
    productbuild --distribution "$tmp/Distribution-$app.xml" --package-path "$tmp" --version "$version" \
      --sign "$OPEN_PACT_PKG_SIGN" --keychain "${OPEN_PACT_PKG_KEYCHAIN:?OPEN_PACT_PKG_SIGN needs OPEN_PACT_PKG_KEYCHAIN}" --timestamp \
      "$out/$asset" > /dev/null
  else
    productbuild --distribution "$tmp/Distribution-$app.xml" --package-path "$tmp" --version "$version" "$out/$asset" > /dev/null
  fi
  echo "Built $out/$asset"
}

build open-pact "open-pact-desktop-$version-macos.pkg" "open-pact"
build open-pact-admin "open-pact-desktop-admin-$version-macos.pkg" "open-pact admin"
