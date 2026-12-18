# TGEEK DNS Engine V3.0.0-alpha.3 安装与验收

开发预览，非稳定版。支持 OpenWrt 24.10（IPK）、25.12（APK）。原版 MosDNS 53 接管前提，安装本身不会自动应用新 DNS 配置。

## 旧版恢复

若 V3 alpha.2 或 V2 联合配置仍处于 active 状态，先通过旧版 LuCI 恢复与审计的安全检查和恢复功能，或者运行 `tgeek-dns integration-restore-check` 检查。确认可恢复后再由旧版执行恢复；核对 `tgeek-dns integration-status` 的 active=false、state=rolled_back，以及原版 MosDNS 运行、53 监听。不要手工删除活动事务和防火墙文件。若已完整恢复并卸载，可跳过。安装器仍会检查历史状态、原生端口布局及 nftables 残留；检查失败时停止，不要绕过。

## 在线安装

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v3.0.0-alpha.3"
cd "$(mktemp -d /tmp/tgeek-dns-alpha3.XXXXXX)"
if command -v curl >/dev/null 2>&1; then
  curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 -o install-online.sh "$URL/install-online.sh"
else
  wget -T 180 -O install-online.sh "$URL/install-online.sh"
fi
echo "b360551495c77e4bcf8244d28d4055f095adc55c756dedcb83cd988bd212741b  install-online.sh" | sha256sum -c -
sh install-online.sh --preview
)
```

安装器核验包 SHA256，备份系统配置，再安装。APK 为未签名的开发测试包；仅对已校验的本地测试包使用 allow-untrusted。

## 配置

LuCI → 服务 → TGEEK DNS Engine。先选择运行模式、保存并预检，再按页面提示部署与确认。模式切换须先恢复。

- 联合模式：MosDNS 53 → 国内真实 DNS / 本地域名 dnsmasq / 国外 Nikki 1053；DIRECT 回流 5335。分类或代理故障期间新 DNS 查询进入受限 5533，国内、本地、CDN 可用，国外不回退国内；旧连接可能需重试。
- 独立模式：不写 Nikki UCI、不重启 Nikki。国外/未知默认返回 SERVFAIL，只有用户明确允许才直接使用国外 DoH，出口取决于网络可达性、不隐藏真实 IP。Nikki 若另行使用，DNS 劫持需由用户关闭；此模式不自动识别设备代理分类。
- DIRECT CDN 模式：未知 DIRECT 域名优先国内解析。显式国外及灰名单通过真实记录安全通道；隐私模式则未知 DIRECT 也走该通道。通道使用 Nikki mixed/SOCKS5 7890，实际代理链由 Nikki 规则决定，须现场测试。
- Apple 优化仅用阿里 DoH，CDN 域名仅收录经用户确认的域名，不自动扩大整个服务品牌范围。

## 验收

```sh
tgeek-dns version
tgeek-dns integration-status
tgeek-dns integration-diagnose
tgeek-dns integration-check
```

从代理、绕过终端分别测试国内、国外、CDN、本地域名和 IPv4/IPv6。对比 Nikki 停止及恢复时的新请求；检查应用实际 DNS 和出口，不能仅凭 Fake-IP 或泄露站域名判定。DIRECT 网站会看到真实 Web 出口 IP；这并非 DNS 本身能隐藏。独立模式启用国外直接 DoH 后，其查询不保证经代理出口。

[构建记录](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/actions/runs/50302702721)：packages、runtime-smoke 均通过；实体路由器验收尚未执行。详见 README。
