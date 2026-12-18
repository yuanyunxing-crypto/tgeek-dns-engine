# TGEEK DNS Engine V2.1 Preview 2.1 在线安装（2.1.0-r3）

本次仅新增在线分发，包与 GitHub Release 的 CI 发布件完全相同。采用和 TGEEK UI 一致的 raw.githubusercontent.com 直链、系统自动识别、临时目录下载、固定 SHA256 校验、安装前配置备份。不需要通过 Release 附件跳转下载。

## 在线安装 / 升级（24.10 / 25.12）

通过可信局域网连接 OpenWrt root SSH。依赖：python3、bind-dig、luci-base、rpcd，要求提前安装好；APK 仅本次允许未签名的预览包，使用 --no-network，缺依赖则停止，勿强行忽略。IPK 按原版 opkg 依赖机制安装。下载失败时不会进入安装步骤。

复制整段执行：

```sh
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
```

安装后重新登录 LuCI：服务 → TGEEK DNS Engine。

公司/生产环境第一次只扫描，不自动执行清理：

```sh
tgeek-dns migrate --dry-run
```

如遇阻断，请提供脱敏扫描结果。不要发送完整系统备份。迁移必须另行确认，安装不启用新版生产 DNS。RPC 重启可能使 LuCI 登录会话失效。

## 分发文件

- [OpenWrt 25.12 APK 与 SHA256SUMS](release/v2.1.0-preview.2.1/apk/)
- [OpenWrt 24.10 IPK 与 SHA256SUMS](release/v2.1.0-preview.2.1/ipk/)
- [原始 Release](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/tag/v2.1.0-preview.2.1)

如果 raw.githubusercontent.com 也不可达，请在可访问 GitHub 的电脑下载对应目录文件，传入路由器 /tmp 后校验并按 README 离线安装；不关闭 HTTPS 证书校验、不引入不可信加速站。
