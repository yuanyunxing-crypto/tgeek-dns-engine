# V2.2 Preview 6 · 2.2.0-r6 在线安装

从 GitHub raw 下载 CI 构建的同一批 APK/IPK，校验摘要。仅预览 APK 此次安装允许未签名；不改变信任策略。**旧版 V2.1 已回退且原版 MosDNS 运行，才可以升级。** V2.2 活动事务也须先恢复。请在现场 LAN 登录 root。

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.2.0-preview.6"
cd "$(mktemp -d /tmp/tgeek-dns-v22-r6.XXXXXX)"
fetch() {
 if command -v curl >/dev/null 2>&1; then
  curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 -o "$1" "$URL/$1"
 else
  wget -T 180 -O "$1" "$URL/$1"
 fi
}
fetch install-online.sh
echo "56e0188183e7324d57ff8f72987629698211650ebab176925893b863ed43888a  install-online.sh" | sha256sum -c -
sh install-online.sh
)
```

安装不自动应用联合配置，也不自动修改 Nikki/DHCP/MosDNS 或重启 DNS 服务。r6 保留 r5 架构及 GeoSite 修复，新增固定 IP 加密引导、DNS 参数、路径统计、WAN 观察、IPv6 检查与恢复预检。

1. 已安全恢复 r2/r3/r4/r5 且旧事务为 `rolled_back`，并已清理已有防火墙残留对象，可以安装 r6；无需删除备份、事务日志。活动或未完成的事务会阻断安装。
2. OpenWrt 25 若卸载时移除了 dig/Python 等依赖，安装器仅在缺失时通过已配置信任的软件源补齐；未签名的本地 APK 仅在摘要校验后单次允许安装。软件源访问失败则停止。
3. LuCI 服务 → TGEEK DNS Engine → **DNS 路径自检**，先运行 `tgeek-dns integration-diagnose`。不启用联合配置也可检查原版 DNS 和残留。
4. 如需应用，再执行 `tgeek-dns integration-check`，预检必须通过。不要强行关闭 Nikki 原有 DNS 劫持；当前预览有严格兼容限制。
5. 实际 DIRECT 回流、真实 WAN 出口和两类终端 DNS 泄露需现场核验。严格保护启用后分类租约过期将阻断已核验接口的 DNS（包括绕过设备）；请关闭浏览器自带安全 DNS、终端私人 DNS，并确保 DHCP/RDNSS 只发放路由器 DNS。任意 DoH、VPN、未覆盖接口仍可能绕过。不要把本机 Fake-IP 答复当成出口证明。正式试运行前务必确认有现场或备用管理入口。
6. 卸载或升级之前先安全恢复，确认 `integration-status` 已恢复、`integration-diagnose` 无防火墙残留；当前不保证直接强制卸载可以自动恢复。

- [APK](release/v2.2.0-preview.6/apk/)
- [IPK](release/v2.2.0-preview.6/ipk/)
- [README](README.md)

## 从公司 r5 升级

1. TGEEK DNS Engine 点击安全恢复，确认原版 MosDNS 运行、事务为 rolled_back、无 TGEEK 分类链残留。禁止强制卸载活动事务。
2. 安装 Preview 6（上方脚本）；先保存 DNS 参数再预检，验证两处固定 IP 加密引导。任意验证失败停止，不降低 TLS 或改成明文。
3. 现场应用五分钟试运行，分别从代理和绕过设备测试国内/国外网站、广告、内网域名；执行 IPv6 自检。确认后才正式联合运行。
4. WAN 观察需要 tcpdump，可通过软件包管理器安装（如 OpenWrt 25 使用 apk add tcpdump；如缺少软件源，不强制安装）。观察 25 秒期间真实设备发起测试。仅记录指定 DNS 包计数，不能证明零泄露；DNS 泄露检测站本身命中 DIRECT 时出现国内 DNS 符合分流预期。
5. 常规参数改变先安全恢复再配置，广告和特殊规则继续按原有流程管理。恢复前可执行 integration-restore-check；如果报告冲突，不手工删除事务或强制覆盖。
