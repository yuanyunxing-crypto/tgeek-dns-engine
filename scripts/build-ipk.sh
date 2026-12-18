#!/bin/sh
# OpenWrt 24.10 native ipkg-build format: gzip-compressed tar of three members.
set -eu
cd "$(dirname "$0")/.."
out="${1:-dist}"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/control" "$t/data"
cp -a root/. "$t/data/"
find "$t/data" -type d -exec chmod 755 {} +
find "$t/data" -type f -exec chmod 644 {} +
chmod 755 "$t/data/usr/bin/tgeek-dns" "$t/data/usr/libexec/tgeek-dns-v21/"*.py "$t/data/usr/libexec/rpcd/tgeek-dns" "$t/data/etc/init.d/tgeek-dns-engine"
tar --format=gnu --owner=0 --group=0 --numeric-owner -C "$t/data" -cf "$t/data.tar" .
size="$(wc -c < "$t/data.tar")"
gzip -n -c "$t/data.tar" > "$t/data.tar.gz"
cat > "$t/control/control" <<EOF
Package: tgeek-dns-engine
Version: 2.1.0-r4
Architecture: all
Maintainer: TGEEK
Section: net
Priority: optional
Depends: python3, bind-dig, luci-base, rpcd
Installed-Size: $size
Description: TGEEK DNS Engine V2.1 isolation preview, no production activation
EOF
tar --format=gnu --owner=0 --group=0 --numeric-owner -C "$t/control" -cf "$t/control.tar" .
gzip -n -c "$t/control.tar" > "$t/control.tar.gz"
printf '2.0\n' > "$t/debian-binary"
pkg="$out/tgeek-dns-engine_2.1.0-r4_all.ipk"
tar --format=gnu --owner=0 --group=0 --numeric-owner -C "$t" -cf "$t/package.tar" ./debian-binary ./data.tar.gz ./control.tar.gz
gzip -n -c "$t/package.tar" > "$pkg"
tar -tzf "$pkg"
tar -xOzf "$pkg" ./control.tar.gz | tar -xzO ./control | grep -Fx 'Version: 2.1.0-r4'
tar -xOzf "$pkg" ./data.tar.gz | tar -tz | grep -Fx './usr/bin/tgeek-dns'
tar -xOzf "$pkg" ./data.tar.gz | tar -tz | grep -Fx './usr/libexec/rpcd/tgeek-dns'
tar -xOzf "$pkg" ./data.tar.gz | tar -tz | grep -Fx './www/luci-static/resources/view/tgeek-dns/overview.js'
echo "$pkg"
