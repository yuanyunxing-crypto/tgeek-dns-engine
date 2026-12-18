# V2.2 Preview 2 · 2.2.0-r2 在线安装

从 GitHub raw 下载 CI 构建的同一批 APK/IPK，校验摘要。仅预览 APK 此次安装允许未签名；不改变信任策略。**旧版 V2.1 已回退且原版 MosDNS 运行，才可以升级。** V2.2 活动事务也须先恢复。请在现场 LAN 登录 root。

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.2.0-preview.2"
cd "$(mktemp -d /tmp/tgeek-dns-v22-r2.XXXXXX)"
fetch() {
 if command -v curl >/dev/null 2>&1; then
  curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 -o "$1" "$URL/$1"
 else
  wget -T 180 -O "$1" "$URL/$1"
 fi
}
fetch install-online.sh
fetch install-online.sh.sha256
sha256sum -c install-online.sh.sha256
sh install-online.sh
)
```

安装没有自动应用联合配置。r1 未配置可直接升级。r2 预检支持原生 TUN 标准继承劫持的安全清空计划，并兼容 r15 的广告与统计插件。在 LuCI 服务 → TGEEK DNS Engine 或 SSH 执行 `tgeek-dns integration-check`，先核对阻断和风险。原版 MosDNS 53 / Dnsmasq 0、Nikki Fake-IP 1053、MAC 白名单后跟默认绕过是本预览支持的布局。启用订阅前需要确认原版广告规则，保存设置并执行立即更新。详见 [README](README.md)。

- [APK](release/v2.2.0-preview.2/apk/)
- [IPK](release/v2.2.0-preview.2/ipk/)
