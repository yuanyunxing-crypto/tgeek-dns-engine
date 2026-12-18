#!/usr/bin/env bash
# Run as root on isolated CI runner to use real uid/gid instead of LD_PRELOAD.
set -euo pipefail
test "$(id -u)" = 0 || { echo "Run inside isolated CI as root (sudo); no fakeroot." >&2; exit 1; }
cd "$(dirname "$0")/.."
apk_tool="${APK_TOOL:?official OpenWrt SDK host apk required}"
out="${1:-dist}"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/root"
cp -a root/. "$t/root/"
find "$t/root" -type d -exec chmod 755 {} +
find "$t/root" -type f -exec chmod 644 {} +
chmod 755 "$t/root/usr/bin/tgeek-dns" "$t/root/usr/libexec/tgeek-dns-v21/"*.py "$t/root/usr/libexec/rpcd/tgeek-dns" "$t/root/etc/init.d/tgeek-dns-engine"
chown -R 0:0 "$t/root"
pkg="$out/tgeek-dns-engine-3.0.0-r3-unsigned.apk"
"$apk_tool" mkpkg --info 'name:tgeek-dns-engine' --info 'version:3.0.0-r3'  --info 'arch:noarch' --info 'description:TGEEK DNS Engine V3 development native configuration coordinator'  --info 'maintainer:TGEEK' --info 'depends:python3 bind-dig luci-base rpcd'  --files "$t/root" --output "$pkg"
chmod 644 "$pkg"
"$apk_tool" --allow-untrusted verify "$pkg"
"$apk_tool" adbdump "$pkg" > "$out/APK-METADATA.txt"
grep -F 'engine.py' "$out/APK-METADATA.txt"
grep -F 'migration.py' "$out/APK-METADATA.txt"
grep -F 'overview.js' "$out/APK-METADATA.txt"
grep -F 'tgeek-dns' "$out/APK-METADATA.txt"
