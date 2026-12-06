#!/usr/bin/env bash
# Copy the canonical AuroraDE source tree into the StormOS airootfs at the same
# paths the stormui package installs to. Run from anywhere before `./build.sh`.
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROFILE_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
ROOT="$PROFILE_DIR/airootfs"
LIB="$ROOT/usr/lib/stormui"

for directory in \
  "$ROOT/usr/bin" \
  "$LIB" \
  "$ROOT/usr/lib/systemd/user" \
  "$ROOT/usr/share/xsessions" \
  "$ROOT/usr/share/applications" \
  "$ROOT/etc/skel/.config/storm" \
  "$ROOT/usr/share/doc/stormui"
do
  mkdir -p "$directory"
done

cp -a "$SCRIPT_DIR/main.js" "$LIB/main.js"
cp -a "$SCRIPT_DIR/package.json" "$LIB/package.json"
cp -a "$SCRIPT_DIR/frontend" "$LIB/frontend"
cp -a "$SCRIPT_DIR/apps" "$LIB/apps"
cp -a "$SCRIPT_DIR/backend" "$LIB/backend"
cp -a "$SCRIPT_DIR/vendor" "$LIB/vendor"

cp -a "$SCRIPT_DIR/bin/stormui" "$ROOT/usr/bin/stormui"
cp -a "$SCRIPT_DIR/bin/storm-session" "$ROOT/usr/bin/storm-session"
cp -a "$SCRIPT_DIR/bin/storm-key" "$ROOT/usr/bin/storm-key"
cp -a "$SCRIPT_DIR/bin/storm-browser" "$ROOT/usr/bin/storm-browser"
cp -a "$SCRIPT_DIR/share/xsessions/aurora-de.desktop" "$ROOT/usr/share/xsessions/aurora-de.desktop"
cp -a "$SCRIPT_DIR/share/applications/stormui.desktop" "$ROOT/usr/share/applications/stormui.desktop"
cp -a "$SCRIPT_DIR/etc/skel/.config/storm/settings.json" "$ROOT/etc/skel/.config/storm/settings.json"
cp -a "$SCRIPT_DIR/systemd/stormd.service" "$ROOT/usr/lib/systemd/user/stormd.service"
cp -a "$SCRIPT_DIR/README.md" "$ROOT/usr/share/doc/stormui/README.md"

find "$LIB" -type d -exec chmod 755 {} +
find "$LIB" -type f -exec chmod 644 {} +
chmod 755 "$ROOT/usr/bin/stormui" "$ROOT/usr/bin/storm-session" "$ROOT/usr/bin/storm-key" "$ROOT/usr/bin/storm-browser"
chmod 755 "$LIB/backend/stormd.py" "$LIB/main.js"

printf 'AuroraDE synced into %s\n' "$ROOT"
printf 'Next: sudo rm -rf "%s/work" && sudo ./build.sh -v\n' "$PROFILE_DIR"
