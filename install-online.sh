#!/bin/sh
# TGEEK DNS Engine V3.0.0-alpha.3 - raw distribution, same verified Release bytes.
(
set -eu
umask 077
[ "${1:-}" = "--preview" ] || { echo "V3 alpha.3 仅供测试。确认已安全恢复旧版后，使用 sh install-online.sh --preview。"; exit 1; }

[ "$(id -u)" = 0 ] || { echo "请使用 OpenWrt root SSH"; exit 1; }
. /etc/openwrt_release
case "$DISTRIB_RELEASE" in
 24.10.*)
  PM=opkg; FORMAT=ipk
  PKG=tgeek-dns-engine_3.0.0-r3_all.ipk
  EXPECTED=eac194d733b11b23ea8ba0975092d2690579c4036b528f68d447201c4764701c;;
 25.12.*)
  PM=apk; FORMAT=apk
  PKG=tgeek-dns-engine-3.0.0-r3-unsigned.apk
  EXPECTED=f941eca0127962b829660b0082f68ac0f2b4a06e0c8adffa0f57fb8bf21f6118;;
 *) echo "不支持的系统版本：$DISTRIB_RELEASE"; exit 1;;
esac
command -v "$PM" >/dev/null
# Installation only; never apply/restore native DNS automatically.
# Read the saved transaction directly so an already-uninstalled r2 with a
# verified rolled_back journal does not require the deleted tgeek-dns binary.
command -v jsonfilter >/dev/null
state_of() {
 [ -f "$1" ] && [ ! -L "$1" ] || return 1
 jsonfilter -i "$1" -e '@.state'
}
if [ -e /root/tgeek-dns-production/latest.json ] || [ -L /root/tgeek-dns-production/latest.json ]; then
 P=/root/tgeek-dns-production/latest.json
 [ -f "$P" ] && [ ! -L "$P" ] || { echo "历史事务索引无效"; exit 1; }
 D="$(jsonfilter -i "$P" -e '@.backup')"
 [ "$(dirname "$D")" = /root/tgeek-dns-production ] && [ "$D" != /root/tgeek-dns-production ] &&
 [ "$(basename "$D")" != .. ] && [ "$(basename "$D")" != . ] &&
 [ -d "$D" ] && [ ! -L "$D" ] || { echo "历史备份路径异常，停止安装"; exit 1; }
 case "$(state_of "$D/journal.json")" in
  inactive|rolled_back|prepared) :;;
  *) echo "请先恢复 V2.1 生产事务"; exit 1;;
 esac
fi
J=/etc/tgeek-dns-engine/v22/journal.json
if [ -e "$J" ] || [ -L "$J" ]; then
 case "$(state_of "$J")" in
  inactive|rolled_back) :;;
  *) echo "请先安全恢复 V2.2 联合配置"; exit 1;;
 esac
fi
# Fail closed if a previous native takeover remains, even with no journal.
# This is not a general migration check: the separate migration UI handles older patches.
if [ -e /etc/nftables.d/55-tgeek-dns-v22.nft ] || [ -L /etc/nftables.d/55-tgeek-dns-v22.nft ]; then
 echo "仍存在 V2.2 持久化分类配置，停止安装"; exit 1
fi
FW="$(nft list table inet fw4)" || { echo "无法核验 fw4 规则"; exit 1; }
if printf '%s\n' "$FW" | grep -Eq 'tdge22_(dns_classify|dns_input|dns_guard|dns_output|v4|v6|scope|ready)'; then
 echo "仍存在 V2.2 防火墙残留，请先安全清理"; exit 1
fi
if [ -e /etc/config/nikki ] || [ -L /etc/config/nikki ]; then
NIK="$(uci show nikki)" || { echo "无法核验 Nikki 原生配置"; exit 1; }
if printf '%s\n' "$NIK" | grep -Eq '^nikki\.tgeek_dns_v(22|3)_'; then
 echo "仍存在历史 DNS 联合节点，先安全恢复"; exit 1
fi
fi
if :; then
 [ "$(uci -q get mosdns.config.configfile)" = /var/etc/mosdns.json ] &&
 [ "$(uci -q get mosdns.config.listen_port)" = 53 ] &&
 [ "$(uci -q get dhcp.@dnsmasq[0].port)" = 0 ] &&
 [ "$(/etc/init.d/mosdns status)" = running ] ||
 { echo "原版 MosDNS 53 布局未确认"; exit 1; }
fi
BASE="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v3.0.0-alpha.3/release/v3.0.0-alpha.3/$FORMAT"
WORK="$(mktemp -d /tmp/tgeek-dns-v3-alpha3.XXXXXX)"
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

BACKUP="$(mktemp -d /root/tgeek-dns-v3-alpha3-install.XXXXXX)"
sysupgrade -b "$BACKUP/system-config.tar.gz"
test -s "$BACKUP/system-config.tar.gz"
echo "配置备份：$BACKUP"
if [ "$PM" = apk ]; then
 # Restore missing dependencies using the configured trusted repositories only.
 # The untrusted override is confined to the checksum-verified local preview.
 set --
 for dep in python3 bind-dig luci-base rpcd; do
  if ! apk info -e "$dep" >/dev/null 2>&1; then set -- "$@" "$dep"; fi
 done
 if [ "$#" -gt 0 ]; then
  echo "安装缺失的原生依赖：$*"
  apk update
  apk add "$@"
 fi
 apk add --no-network --allow-untrusted "./$PKG"
else
 opkg install "./$PKG"
fi
tgeek-dns version
/etc/init.d/rpcd restart
echo "安装完成。下载目录：$WORK"
echo "请先运行：tgeek-dns integration-diagnose（只读路径自检，不会接管）"
echo "选择独立或联合运行前，再执行：tgeek-dns integration-check"
)
