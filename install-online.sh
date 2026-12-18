#!/bin/sh
# TGEEK DNS Engine Preview 2.1 / r3 - raw distribution, same verified Release bytes.
(
set -eu
umask 077

[ "$(id -u)" = 0 ] || { echo "请使用 OpenWrt root SSH"; exit 1; }
. /etc/openwrt_release
case "$DISTRIB_RELEASE" in
 24.10.*)
  PM=opkg; FORMAT=ipk
  PKG=tgeek-dns-engine_2.1.0-r3_all.ipk
  EXPECTED=3a9c8b41cf2b2bca52c97832ba5486e8b0712aeac78e47b9c93547a839f94a09;;
 25.12.*)
  PM=apk; FORMAT=apk
  PKG=tgeek-dns-engine-2.1.0-r3-unsigned.apk
  EXPECTED=2dee70be8c3fed1b5456e3498ec1cb7f2fc86c27f125fb21e1aa3ba77dc35d65;;
 *) echo "不支持的系统版本：$DISTRIB_RELEASE"; exit 1;;
esac
command -v "$PM" >/dev/null
BASE="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.1.0-preview.2.1/release/v2.1.0-preview.2.1/$FORMAT"
WORK="$(mktemp -d /tmp/tgeek-dns-r3.XXXXXX)"
cd "$WORK"
fetch() {
 if command -v curl >/dev/null 2>&1; then
  curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 -o "$1" "$BASE/$1"
 else
  wget -T 180 -O "$1" "$BASE/$1"
 fi
}
fetch "$PKG"
fetch SHA256SUMS
# Cross-check the downloaded checksum manifest against the known release digest,
# then verify the exact package bytes. Do not execute downloaded manifests.
printf '%s  %s\n' "$EXPECTED" "$PKG" > EXPECTED-SHA256SUMS
cmp -s SHA256SUMS EXPECTED-SHA256SUMS || { echo "发布摘要不匹配，停止安装"; exit 1; }
sha256sum -c EXPECTED-SHA256SUMS

BACKUP="$(mktemp -d /root/tgeek-dns-r3-install.XXXXXX)"
sysupgrade -b "$BACKUP/system-config.tar.gz"
test -s "$BACKUP/system-config.tar.gz"
echo "配置备份：$BACKUP"
if [ "$PM" = apk ]; then
 # Unsigned preview: per-install trust exception; no permanent key changes.
 apk add --no-network --allow-untrusted "./$PKG"
else
 opkg install "./$PKG"
fi
tgeek-dns version
/etc/init.d/rpcd restart
echo "安装完成。下载目录：$WORK"
echo "请先运行：tgeek-dns migrate --dry-run"
)
