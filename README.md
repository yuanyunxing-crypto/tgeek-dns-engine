# TGEEK DNS Engine

**当前预发行版：V2.1 Preview 3.1（2.1.0-r5）**

面向 OpenWrt 25.12（APK）和 24.10（IPK）的独立 DNS 管理插件。采用 MosDNS 内核和 Nikki 原生设备访问控制，实现代理设备与绕过设备的双路径解析、国内共享缓存、DIRECT 国内重新解析、可配置国外 DNS 代理组及有确认步骤的生产接管。

> 此版本是生产接管候选预览版，不是正式稳定版。安装不会自动接管 DNS、不自动清除旧补丁；接管与真实客户端、IPv6、DNS 出口需现场验收。

## Preview 3.1 修复内容

修复订阅提供者节点在普通代理列表里缺失时导致的预检误判；支持 Selector → Fallback → URLTest 等嵌套选择链，并在 LuCI 显示节点类型、来源及具体失败原因。DIRECT、REJECT、未知节点、循环、同名类型冲突和控制器/订阅 API 异常仍阻断接管。未接管的 r4 设备可以直接升级，不重复迁移。CI 通过 52 项单元测试及真实 MosDNS 本地运行测试；实际 Nikki 与 WAN 出口仍待现场验证。

## 下载与安装

| 入口 | 当前版本 |
|---|---|
| [GitHub Release](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/tag/v2.1.0-preview.3.1) | Preview 3.1 / 2.1.0-r5 |
| [完整在线安装文档](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/blob/release/v2.1.0-preview.3.1/TGEEK-DNS-Engine-2.1.0-r5-Install.md) | OpenWrt 24/25 自动识别 |
| [APK 下载目录](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.1.0-preview.3.1/release/v2.1.0-preview.3.1/apk) | APK 与 SHA256SUMS |
| [IPK 下载目录](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.1.0-preview.3.1/release/v2.1.0-preview.3.1/ipk) | IPK 与 SHA256SUMS |
| [完整可审阅源码与说明](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.1.0-preview.3.1) | 独立发布分支 |
| [CI 构建与测试记录](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/actions/runs/50211164336) | 单元测试、运行时测试、双格式构建、发布 |

### 一键在线安装

在现场通过可信 LAN IP 登录 OpenWrt root SSH。已接管生产 DNS 的设备须先停止接管，再升级。以下脚本从 raw.githubusercontent.com 下载，检验固定 SHA256，不使用 Release 附件下载跳转。

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.1.0-preview.3.1/install-online.sh"
cd "$(mktemp -d /tmp/tgeek-dns-r5.XXXXXX)"
if command -v curl >/dev/null 2>&1; then
    curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 \
        -o install-online.sh "$URL"
else
    wget -T 180 -O install-online.sh "$URL"
fi
echo "55dafd5365472e59a226c33e039a02eecc6d2ddbbccc9d3ceda8e0c7b7d0ea6d  install-online.sh" | sha256sum -c -
sh install-online.sh
)
```

安装完成后进入 **服务 → TGEEK DNS Engine**，先执行只读预检：

```sh
tgeek-dns production-check
```

旧补丁已迁移的设备不必再次迁移。第一次安装且有旧补丁时，请先使用 `tgeek-dns migrate --dry-run` 检查，再明确确认迁移。生产预检成功也须现场实测代理和绕过终端；五分钟试运行未确认会自动尝试回退。未确认前不得宣称正式接管成功。

APK 未签名，仅对本次安装使用 `--allow-untrusted`，不关闭全局签名。依赖及完整功能、阻断条件与恢复流程参见[发布分支 README](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/blob/release/v2.1.0-preview.3.1/README.md)。

## 双路径 DNS

- 不代理设备：53 → MosDNS → 国内 DoH，真实 IP。
- 代理设备：Nikki 原生 DNS ACL → 1053；国内及 DIRECT 解析转入 5335，未知/代理域名通过所选代理组使用国外 DoH。默认「🚀 默认代理」，修改组须先停止接管。
- 53/5335 共用 16000 条国内缓存；5354 为 dnsmasq 本地 DNS，保留 DHCP 及局域网名称解析。
- 不重新维护设备 IP/MAC 名单、不安装旧 DNS Guard；不覆盖原版 MosDNS 初始化脚本。原版定制规则不自动导入，配置留作恢复。

## 版本历史

- [V2.1 Preview 3.1 · 2.1.0-r5](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/tag/v2.1.0-preview.3.1) — 当前生产接管候选，订阅节点核验修复。
- [V2.1 Preview 3 · 2.1.0-r4](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/tag/v2.1.0-preview.3) — 首次双路径生产接管候选。
- [V2.1 Preview 2.1 · 2.1.0-r3](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/tag/v2.1.0-preview.2.1) — 旧补丁迁移和隔离测试。
- [历史 Releases](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases) — 旧包仅作历史参考。

主分支已同步 Preview 3.1 完整源码、构建脚本及已校验的在线安装文件。发布工作流以对应版本的 release 分支为准；早期 2.0.0-r2 源码分片和历史工作流保留于 [archive/v2.0.0-r2-main](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/archive/v2.0.0-r2-main)，所有旧 Release 保留。
