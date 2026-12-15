#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# OPEN_PACT_APP_DIR names a folder that already holds the built open-pact, open-pact-admin and
# open-pact-tray executables (the release workflow puts the Apple Silicon ones there). Without it, this builds them.
cli=${1:?Usage: scripts/build-macos.sh /path/to/open-pact-client}
case "$cli" in /*) ;; *) cli="$(pwd)/$cli" ;; esac
test -x "$cli"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
test -n "$version"
if [ -n "${OPEN_PACT_APP_DIR:-}" ]; then
  built="$OPEN_PACT_APP_DIR"
else
  cargo build --release --workspace
  built="$(cargo metadata --format-version 1 --no-deps | bun -e 'console.log((await Bun.stdin.json()).target_directory)')/release"
fi
mkdir -p dist
for binary in open-pact open-pact-admin; do
  bundle="dist/$binary.app"
  rm -rf "$bundle"
  mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Helpers" "$bundle/Contents/Resources"
  cp "$built/$binary" "$bundle/Contents/MacOS/$binary"
  cp "assets/$binary.icns" "$bundle/Contents/Resources/$binary.icns"
  # Only the client opens open-pact:// links, which the company sign-in page at /join uses.
  url_types=
  if [ "$binary" = open-pact ]; then
    url_types='<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLName</key><string>org.open-pact.join</string><key>CFBundleURLSchemes</key><array><string>open-pact</string></array></dict></array>'
  fi
  cat > "$bundle/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$binary</string>
<key>CFBundleIconFile</key><string>$binary</string>
<key>CFBundleIdentifier</key><string>org.open-pact.$binary</string>
<key>CFBundleName</key><string>$binary</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>NSHighResolutionCapable</key><true/>
$url_types
</dict></plist>
EOF
  plutil -lint "$bundle/Contents/Info.plist" > /dev/null
  cp -f "$cli" "$bundle/Contents/Helpers/open-pact-client"
  codesign --force --sign - "$bundle/Contents/Helpers/open-pact-client"
  if [ "$binary" = open-pact ]; then
    # The menu bar item is a helper app of the client app, next to the command line tool. It is a
    # bundle with its own identifier and LSUIElement, because macOS 27 drops the item of a bare
    # executable when a menu bar manager hides items.
    tray="$bundle/Contents/Helpers/open-pact-tray.app"
    mkdir -p "$tray/Contents/MacOS"
    cp "$built/open-pact-tray" "$tray/Contents/MacOS/open-pact-tray"
    # assets/open-pact-tray.Info.plist is the Info.plist of the helper app; a test reads the same file.
    sed "s/@VERSION@/$version/" assets/open-pact-tray.Info.plist > "$tray/Contents/Info.plist"
    plutil -lint "$tray/Contents/Info.plist" > /dev/null
    codesign --force --sign - "$tray"
  fi
  codesign --force --sign - "$bundle"
  codesign --verify --deep --strict "$bundle"
done
