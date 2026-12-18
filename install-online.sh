#!/bin/sh
# TGEEK DNS Engine Preview 1 / r1 - raw distribution, same verified Release bytes.
(
set -eu
umask 077

[ "$(id -u)" = 0 ] || { echo "请使用 OpenWrt root SSH"; exit 1; }
. /etc/openwrt_release
case "$DISTRIB_RELEASE" in
 24.10.*)
  PM=opkg; FORMAT=ipk
  PKG=tgeek-dns-engine_2.2.0-r1_all.ipk
  EXPECTED=ddbf3955dfc6730a01b765493963bdd74de2a33193645d06df0191c665a605df;;
 25.12.*)
  PM=apk; FORMAT=apk
  PKG=tgeek-dns-engine-2.2.0-r1-unsigned.apk
  EXPECTED=78acded54df23e38e9e6274443cfc384d62483422f1faa477409420293224ab0;;
 *) echo "不支持的系统版本：$DISTRIB_RELEASE"; exit 1;;
esac
command -v "$PM" >/dev/null
# Do not upgrade a potentially active or interrupted production transaction.
if [ -f /root/tgeek-dns-production/latest.json ]; then
 command -v tgeek-dns >/dev/null 2>&1 || { echo "存在生产事务，先现场恢复"; exit 1; }
 STATUS="$(tgeek-dns production-status)" || { echo "无法确认生产事务状态，停止安装"; exit 1; }
 case "$(printf '%s\n' "$STATUS" | jsonfilter -e '@.state')" in
  inactive|rolled_back|prepared) :;;
  *) echo "先停止生产接管并确认原 DNS 恢复"; exit 1;;
 esac
fi
# Refuse upgrade of an active native V2.2 transaction.
if [ -f /etc/tgeek-dns-engine/v22/journal.json ]; then
 command -v tgeek-dns >/dev/null 2>&1 || { echo "存在 V2.2 事务，先现场恢复"; exit 1; }
 STATUS="$(tgeek-dns integration-status)" || { echo "无法确认联合配置状态"; exit 1; }
 case "$(printf '%s\n' "$STATUS" | jsonfilter -e '@.state')" in
  inactive|rolled_back) :;;
  *) echo "请先安全恢复 V2.2 联合配置"; exit 1;;
 esac
fi
BASE="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.2.0-preview.1/release/v2.2.0-preview.1/$FORMAT"
WORK="$(mktemp -d /tmp/tgeek-dns-v22-r1.XXXXXX)"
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

BACKUP="$(mktemp -d /root/tgeek-dns-v22-r1-install.XXXXXX)"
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
echo "请先运行：tgeek-dns integration-check"
)
