# V2.2 Preview 5 · 2.2.0-r5 在线安装

从 GitHub raw 下载 CI 构建的同一批 APK/IPK，校验摘要。仅预览 APK 此次安装允许未签名；不改变信任策略。**旧版 V2.1 已回退且原版 MosDNS 运行，才可以升级。** V2.2 活动事务也须先恢复。请在现场 LAN 登录 root。

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.2.0-preview.5"
cd "$(mktemp -d /tmp/tgeek-dns-v22-r5.XXXXXX)"
fetch() {
 if command -v curl >/dev/null 2>&1; then
  curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 -o "$1" "$URL/$1"
 else
  wget -T 180 -O "$1" "$URL/$1"
 fi
}
fetch install-online.sh
echo "b0cf636b6eaf17bbd9e03f288938f2d92be5747f4e1d24919c62df70f02ae213  install-online.sh" | sha256sum -c -
sh install-online.sh
)
```

安装不自动应用联合配置，也不自动修改 Nikki/DHCP/MosDNS 或重启 DNS 服务。r5 修复自定义配置启动时缺失 geosite_apple.txt 和 GeoSite 广告文件：预检会验证原生导出机制及规则文件，部署后检查重新生成，再执行原有健康检查。

1. 已安全恢复 r2/r3/r4 且旧事务为 `rolled_back`，并已清理已有防火墙残留对象，可以安装 r5；无需删除备份、事务日志。活动或未完成的事务会阻断安装。
2. OpenWrt 25 若卸载时移除了 dig/Python 等依赖，安装器仅在缺失时通过已配置信任的软件源补齐；未签名的本地 APK 仅在摘要校验后单次允许安装。软件源访问失败则停止。
3. LuCI 服务 → TGEEK DNS Engine → **DNS 路径自检**，先运行 `tgeek-dns integration-diagnose`。不启用联合配置也可检查原版 DNS 和残留。
4. 如需应用，再执行 `tgeek-dns integration-check`，预检必须通过。不要强行关闭 Nikki 原有 DNS 劫持；当前预览有严格兼容限制。
5. 实际 DIRECT 回流、真实 WAN 出口和两类终端 DNS 泄露需现场核验。严格保护启用后分类租约过期将阻断已核验接口的 DNS（包括绕过设备）；请关闭浏览器自带安全 DNS、终端私人 DNS，并确保 DHCP/RDNSS 只发放路由器 DNS。任意 DoH、VPN、未覆盖接口仍可能绕过。不要把本机 Fake-IP 答复当成出口证明。正式试运行前务必确认有现场或备用管理入口。
6. 卸载或升级之前先安全恢复，确认 `integration-status` 已恢复、`integration-diagnose` 无防火墙残留；当前不保证直接强制卸载可以自动恢复。

- [APK](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.2.0-preview.5/release/v2.2.0-preview.5/apk)
- [IPK](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.2.0-preview.5/release/v2.2.0-preview.5/ipk)
- [README](README.md)
