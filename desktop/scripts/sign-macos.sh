#!/bin/sh
# Packages the macOS desktop apps for a release, and signs and notarizes them when the repository
# sets the Apple values. The release workflow runs it in the macos-package job:
#
#   sh scripts/sign-macos.sh <folder-with-the-two-apps> <version> <output-folder>
#
# The output folder gets open-pact-desktop-<version>-macos.zip (both apps),
# open-pact-desktop-<version>-macos.pkg (open-pact.app and its PATH entry) and
# open-pact-desktop-admin-<version>-macos.pkg (open-pact-admin.app).
#
# Without APPLE_TEAM_ID the packages are unsigned and the apps keep the ad hoc signature of
# build-macos.sh. With it, the script signs the apps and the command line tool inside them with the
# "Developer ID Application" identity and the hardened runtime, signs both packages with the
# "Developer ID Installer" identity, submits each package to the Apple notary service, and staples
# the tickets to the packages and the apps. It fails on any missing value, so a half-configured
# repository never publishes an unsigned package by mistake. docs/client.md, "Sign and notarize
# the macOS packages", lists the values:
#
#   APPLE_TEAM_ID                     the ten-character Team ID (the switch)
#   APPLE_NOTARY_KEY_ID               App Store Connect API key ID
#   APPLE_NOTARY_ISSUER               App Store Connect issuer ID
#   APPLE_DEVELOPER_ID_P12            base64 of one .p12 with both Developer ID identities
#   APPLE_DEVELOPER_ID_P12_PASSWORD   its password
#   APPLE_NOTARY_KEY                  the text of the .p8 API key file
set -eu
here=$(cd "$(dirname "$0")" && pwd)
usage='Usage: sign-macos.sh <folder-with-the-two-apps> <version> <output-folder>'
apps=${1:?$usage}
version=${2:?$usage}
out=${3:?$usage}
mkdir -p "$out"
apps=$(cd "$apps" && pwd)
out=$(cd "$out" && pwd)

say() { printf '%s\n' "$*"; }
fail() { printf 'sign-macos: %s\n' "$*" >&2; exit 1; }
zip_apps() { ditto -c -k --norsrc "$apps" "$out/open-pact-desktop-$version-macos.zip"; }

if [ -z "${APPLE_TEAM_ID:-}" ]; then
  sh "$here/build-macos-pkg.sh" "$apps" "$version" "$out"
  zip_apps
  say "APPLE_TEAM_ID is not set: the packages are unsigned and not notarized."
  exit 0
fi

missing=
for name in APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER APPLE_DEVELOPER_ID_P12 APPLE_DEVELOPER_ID_P12_PASSWORD APPLE_NOTARY_KEY; do
  eval "value=\"\${$name:-}\""
  [ -n "$value" ] || missing="$missing $name"
done
[ -z "$missing" ] || fail "APPLE_TEAM_ID is set, so these values must be set too:$missing"
case "$APPLE_TEAM_ID" in
  [A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]) ;;
  *) fail "APPLE_TEAM_ID is not a ten-character Team ID." ;;
esac

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/open-pact-sign.XXXXXX")
keychain="$work/signing.keychain-db"
saved="$work/keychains.txt"
security list-keychains -d user | sed 's/^ *"//; s/"$//' > "$saved"
cleanup() {
  # xargs -0 passes each path as one argument, whatever it holds.
  tr '\n' '\0' < "$saved" | xargs -0 security list-keychains -d user -s 2> /dev/null || true
  security delete-keychain "$keychain" 2> /dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# A temporary keychain holds the identities. Nothing is written to the login keychain.
password=$(uuidgen)
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
printf '%s' "$APPLE_DEVELOPER_ID_P12" | base64 -D > "$work/identities.p12"
security import "$work/identities.p12" -k "$keychain" -P "$APPLE_DEVELOPER_ID_P12_PASSWORD" \
  -T /usr/bin/codesign -T /usr/bin/productbuild > /dev/null
rm -f "$work/identities.p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" > /dev/null
{ printf '%s\n' "$keychain"; cat "$saved"; } | tr '\n' '\0' | xargs -0 security list-keychains -d user -s

# Pick the identities of this team by its Team ID, so a .p12 with other teams' identities is safe.
app_identity=$(security find-identity -v -p codesigning "$keychain" \
  | sed -n "s/^ *[0-9][0-9]*) \\([0-9A-F]\\{40\\}\\) \"Developer ID Application: .*($APPLE_TEAM_ID)\"\$/\\1/p" | head -n 1)
installer_identity=$(security find-identity -v -p basic "$keychain" \
  | sed -n "s/^ *[0-9][0-9]*) \\([0-9A-F]\\{40\\}\\) \"Developer ID Installer: .*($APPLE_TEAM_ID)\"\$/\\1/p" | head -n 1)
[ -n "$app_identity" ] || fail "the .p12 has no Developer ID Application identity of team $APPLE_TEAM_ID."
[ -n "$installer_identity" ] || fail "the .p12 has no Developer ID Installer identity of team $APPLE_TEAM_ID."

# Sign inside out, never with --deep: the command line tool first, then the bundle that holds it.
for app in open-pact open-pact-admin; do
  bundle="$apps/$app.app"
  if [ "$app" = open-pact ]; then
    codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$app_identity" \
      "$bundle/Contents/Helpers/open-pact-tray.app"
  fi
  codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$app_identity" \
    "$bundle/Contents/Helpers/open-pact-client"
  codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$app_identity" "$bundle"
  codesign --verify --deep --strict --verbose=2 "$bundle"
  details=$(codesign -dv --verbose=4 "$bundle" 2>&1)
  printf '%s\n' "$details" | grep -q "^TeamIdentifier=$APPLE_TEAM_ID\$" || fail "$app.app is not signed by team $APPLE_TEAM_ID."
  printf '%s\n' "$details" | grep -q 'flags=0x10000(runtime)' || fail "$app.app has no hardened runtime."
done

OPEN_PACT_PKG_SIGN="$installer_identity" OPEN_PACT_PKG_KEYCHAIN="$keychain" \
  sh "$here/build-macos-pkg.sh" "$apps" "$version" "$out"
for pkg in "$out/open-pact-desktop-$version-macos.pkg" "$out/open-pact-desktop-admin-$version-macos.pkg"; do
  check=$(pkgutil --check-signature "$pkg")
  printf '%s\n' "$check" | grep -q 'Developer ID Installer' || fail "$pkg is not signed with a Developer ID Installer identity."
  printf '%s\n' "$check" | grep -q 'trusted timestamp' || fail "$pkg has no trusted timestamp."
done

printf '%s' "$APPLE_NOTARY_KEY" > "$work/notary.p8"
chmod 600 "$work/notary.p8"

# One submission per package. Apple makes a ticket for the package and for each file inside it,
# so the app of that package can be stapled after its package is accepted.
notarize() {
  say "Notarizing $1"
  json=$(xcrun notarytool submit "$1" --key "$work/notary.p8" --key-id "$APPLE_NOTARY_KEY_ID" \
    --issuer "$APPLE_NOTARY_ISSUER" --wait --timeout 30m --output-format json) || true
  status=$(printf '%s' "$json" | plutil -extract status raw -o - - 2> /dev/null) || status=
  if [ "$status" != Accepted ]; then
    id=$(printf '%s' "$json" | plutil -extract id raw -o - - 2> /dev/null) || id=
    printf '%s\n' "$json" >&2
    if [ -n "$id" ]; then
      xcrun notarytool log "$id" --key "$work/notary.p8" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER" >&2 || true
    fi
    fail "the notary service did not accept $1 (status: ${status:-none})."
  fi
}
staple() {
  xcrun stapler staple "$1"
  xcrun stapler validate "$1"
}

notarize "$out/open-pact-desktop-$version-macos.pkg"
staple "$out/open-pact-desktop-$version-macos.pkg"
staple "$apps/open-pact.app"
notarize "$out/open-pact-desktop-admin-$version-macos.pkg"
staple "$out/open-pact-desktop-admin-$version-macos.pkg"
staple "$apps/open-pact-admin.app"

# Gatekeeper must now accept each file as a notarized Developer ID file.
for pkg in "$out/open-pact-desktop-$version-macos.pkg" "$out/open-pact-desktop-admin-$version-macos.pkg"; do
  spctl -a -vv -t install "$pkg" 2>&1 | grep -q 'source=Notarized Developer ID' || fail "Gatekeeper does not accept $pkg."
done
for app in open-pact open-pact-admin; do
  spctl -a -vv -t exec "$apps/$app.app" 2>&1 | grep -q 'source=Notarized Developer ID' || fail "Gatekeeper does not accept $app.app."
done

# The zip carries the stapled apps. A zip cannot be stapled itself.
zip_apps
say "Signed, notarized and stapled: the zip and both packages are in $out."
