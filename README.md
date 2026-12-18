# TGEEK DNS Engine V2.2 Preview 6 · 2.2.0-r6

**现场预览版，保留 r5 双路径与防泄露机制。升级/卸载前先安全恢复；安装不自动应用联合配置。**

[在线安装文档](TGEEK-DNS-Engine-2.2.0-r6-Install.md) · [GitHub Release](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/tag/v2.2.0-preview.6)

## 下载与在线安装

| 入口 | 用途 |
|---|---|
| [GitHub Release](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/tag/v2.2.0-preview.6) | 2.2.0-r6 预览版 |
| [在线安装文档](TGEEK-DNS-Engine-2.2.0-r6-Install.md) | OpenWrt 24/25 |
| [APK](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/download/v2.2.0-preview.6/tgeek-dns-engine-2.2.0-r6-unsigned.apk) | OpenWrt 25 |
| [IPK](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/releases/download/v2.2.0-preview.6/tgeek-dns-engine_2.2.0-r6_all.ipk) | OpenWrt 24 |
| [完整构建验证](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/actions/runs/50237325184) | 89 项单测、原生 MosDNS / r15 真实运行、双栈防泄露与发布均通过 |

升级前务必先从 r5 安全恢复，确认原版 DNS 正常且无残留。现场 LAN root SSH：

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.2.0-preview.6/install-online.sh"
cd "$(mktemp -d /tmp/tgeek-dns-v22-r6.XXXXXX)"
if command -v curl >/dev/null 2>&1; then
  curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 -o install-online.sh "$URL"
else
  wget -T 180 -O install-online.sh "$URL"
fi
echo "56e0188183e7324d57ff8f72987629698211650ebab176925893b863ed43888a  install-online.sh" | sha256sum -c -
sh install-online.sh
)
```

## r6 定向增强

- 原版 MosDNS 单进程、Nikki MAC 与网站规则保持不变。原版 MosDNS 使用自己的自定义配置模式；原版 LuCI 源码不修改，但部分预设选项会隐藏。TGEEK 独立提供上游、代理组、并发、国内缓存容量/持久化、TTL 限制、国内 IPv4 优先及日志级别设置。配置需安全恢复后保存并重新部署；默认保持 r5 行为，IPv4 优先关闭，TTL 不限制。
- Nikki 默认引导和节点域名解析使用阿里固定 IP HTTPS 223.5.5.5 / 223.6.6.6，节点解析指定 DIRECT；不配置明文回退。预检及应用前验证两端 TLS 证书和真实 DoH 应答，失败阻断；应用健康检查必须获得真实外国 TXT 记录，不只检查 Fake-IP。预检不能证明 WAN 实际出口。
- 原生 MosDNS Prometheus 路径计数：国内缓存/解析（包括 DDNS）、国外转发、DIRECT 回流入口。进程重启清零，DIRECT 与国内计数可重叠、包括诊断请求，不等同上游请求或网络包数。
- 可选 25 秒真实 WAN 出站观察：检测主路由表默认接口的明文 53、853、已知国内/国外固定 DoH IP:443，IPv4/IPv6 单独显示。需本机 tcpdump，缺失不自动安装。仅返回计数，不保留查询名/原始包；无流量/采样受限不能判断。已知国外 DoH 直出或 53/853 被观察到时提示核查；其他应用 DoH/VPN、策略路由、多 WAN 和真实代理隧道内部 DNS 仍需验证。
- IPv6 DNS 入口探测、默认路由及国内 AAAA 对应 TCP 443 握手；实际终端 IPv6 代理出口和泄露仍需现场测试。
- 新增只读恢复预检，检查备份摘要、管理文件/字段、Nikki DNS 节点及未提交修改；保护原版规则源设置不被静默变更。拒绝强制覆盖冲突，保留备份和原始规则；分类丢失时沿用 r5 fail-closed。原生广告拦截、自定义名单、广告订阅与更新保留。

SSH：`tgeek-dns integration-audit`（25 秒），`tgeek-dns integration-restore-check`（只读恢复预检），`tgeek-dns integration-diagnose`（DNS/IPv6 自检）。

## r5 原版 GeoSite 规则生命周期修复

现场 r3/r4 在切换原生自定义配置时发生 `geosite_apple.txt: no such file or directory`。原版 `mosdns.uc v2dat_dump` 删除临时 geo*.txt 后，自定义模式只默认生成 cn 等基础类别，其他类别必须通过原生 geosite_tags 列表指定。

- 未启用 Apple 优化时不加载未使用的 Apple 集合；启用时要求其原始规则存在。
- 从保留的原生规则文件实际路径推导必要的自定义 GeoSite 标签，例如 apple、category-ads-all。保留已有标签，使用原版导出机制在每次启动重新生成，回退恢复原选项及标量/列表类型。不会复制旧规则或写入空占位文件。
- 预检验证原版规则文件、受支持的原生导出脚本和数据库，启动后重新验证依赖。识别不支持的临时文件时阻断部署。
- 保留回退前的关键 MosDNS 启动日志，健康检查报告实际 DNS 响应状态和服务状态。r4 防泄露规则保持不变。
- 真实 MosDNS 测试模拟自定义模式删除/再生成临时文件，检查 Apple 与原版广告规则仍然生效。实际 OpenWrt 设备仍需试运行验收。

## 严格 DNS 防泄露（现场预览）

- 原版 MosDNS 保持运行：绕过设备 DNS 53 全部真实国内解析；代理设备 DNS 53 由已核验 Nikki MAC 分类重定向到同一原生 MosDNS 5533，广告/自定义规则先执行，已知国内域名共享国内缓存，国外进入 Nikki 1053；Nikki DIRECT 使用 5335 国内终止入口。
- 受保护接口的外部 TCP/UDP 53、853 和直访内部 DNS 端口全部阻断，不强制将外部 DNS 重定向。Google/Cloudflare 标准固定解析 IP 的 IPv4/IPv6 443 同样阻断；应用必须使用路由器 DNS。路由器直接连接配置中的两处外国 DoH 地址 443 会被阻断，指定国外代理组必须能够实际转发。
- 12 秒接口就绪租约短于 20 秒 MAC 租约，两个地址族及就绪集合原子刷新。分类未知/超时、原版服务重启、fw4 重新加载后，已核验接口 DNS 暂停，直到协调器再次核验；不再把代理设备外国请求回落国内。安全选择意味着绕过设备也可能短暂无法解析。
- 部署后核验运行中的保护规则和静态接口范围指纹；LuCI 显示保护及租约状态。枚举的接口之外、MAC 欺骗、旁路网关、应用自带任意 HTTPS DoH/VPN、ACL 更新同步窗口及真实 WAN 出口仍不保证。变更入站接口先恢复再部署；要求 Nikki IPv4/IPv6 同时启用。禁止直接覆盖活动 r3 事务。
- 本版不会修改 Nikki MAC、流量规则或网站代理组选择。原版国内 DNS 和节点引导 DNS 是允许的国内解析，不等同 DNS 泄露。Mihomo DIRECT 重解析作用于实际连接，初次 A/AAAA 查询可能仍返回 Fake-IP，不能据此推断真实出口。

## DNS 路径自检与恢复核验

新增 LuCI「DNS 路径自检」与 SSH `tgeek-dns integration-diagnose`，即使未接管也可检测原版 53、显式 DNS 环路及 V2.2 防火墙残留。联合运行时检查生效配置、Nikki ACL、分类同步状态、国内阿里/腾讯上游、国外 1053 与指定 DNS 代理组、DIRECT 5335 回流配置；独立执行 53/5533/5335/1053 本地 DNS 实测。不会锁住协调器或重启服务。结果分别显示通过、异常、待验证；真实 DIRECT 连接、WAN 出口和两类终端 DNS 泄露必须现场核验，不把 Fake-IP 或端口答复当作出口证据。

修复回退：检查八个自有 nftables 对象（兼容旧四个对象）；仅当确认无持久化规则、原始事务不含自有文件、残余链为空、集合结构匹配、nft 校验通过时原子删除，最后再次核查。无法读取、非空或被引用时报告恢复不完整。保留上一轮失败原因。直接卸载仍要求先运行 integration-stop 并验收；不保证包管理器强制卸载可安全恢复。

r4 在防护规则完整的受保护接口内，租约到期时阻断 DNS；不声称零泄露。

**原版 MosDNS + Nikki 联合配置管理器**。预览版适用于 OpenWrt 25.12/24.10、MosDNS v5 与 Nikki 原生 UCI 混入。与 V2.1 不同：不运行独立 MosDNS，不停用原版 MosDNS，不管理流量代理决定，不修改原始 init/LuCI 源码；应用时原生服务短暂重启。未在真实 OpenWrt/Nikki 设备验收，必须现场试运行。

## Preview 2 修复

- 兼容 MosDNS v5.3.4-r15 原生 `adblock_set`（blocklist/adlist）与 `stats_api`（stats_collector），保留原插件及参数；不会将广告格式强制转换为 domain_set。
- Nikki `tun_dns_hijack=0` 表示不覆盖订阅。若实际 TUN 为原生手动路由、仅继承标准 TCP/UDP 53 劫持，且核验原生 init 覆盖机制，应用时使用 `tun_dns_hijack=1` 与删除 `tun_dns_hijacks` 列表来覆盖旧劫持，再经原生 `/etc/nikki/mixin.yaml` 明确生成 `tun.dns-hijack: []`（Mihomo 1.19.35 缺省为 0.0.0.0:53，不能只删除字段）。仅允许当前未启用且无实际内容的 Mixin；备份原文件及相关 UCI 字段，安全恢复时还原。TUN 保持启用，不修改转发模式或 ACL。应用后必须验证生效配置为显式空列表、TUN 非 DNS 参数及流量规则未变，否则回滚。自定义劫持、额外 TUN listener 或自动路由暂阻断。
- 未启用联合配置时显示明确状态；过期（跨版本）预检不能用于应用。

## DNS 架构

- 客户端仍使用主 DNS 53。原版 MosDNS 单进程通过原生 `/etc/mosdns/config_custom.yaml` 提供 53（绕过及路由器）、5533（仅 Nikki 代理设备）、5335（loopback DIRECT）。5354 是 dnsmasq，1053 是原版 Nikki。
- 广告/本地记录先处理，再分流。53/5335 只查询国内阿里和腾讯 DoH；5533 对国内域名查询同一国内缓存，对其它域名或强制国外 DNS 规则转发到 Nikki。绕过设备的国外域名仍走国内 DNS，不返回 Nikki Fake-IP。国外请求不进入国内缓存；保留 Nikki 自己的 Fake-IP/cache。
- Nikki 独立节点 bootstrap，DIRECT 通过 5335，国外 DoH 用所选代理组（默认 🚀 默认代理）。没有反向转发到 53/5533。规则匹配发生在 Nikki 连接阶段，初次 Fake-IP 查询不等于已判定实际出口；自定义 DNS 规则不修改 Nikki 流量规则。
- **MAC 白名单是 Nikki 唯一权威。** 本候选只支持启用的 MAC 代理白名单后跟一条默认绕过 ACL；拒绝其它结构或生效规则无法核验。读取 Nikki 生效 LAN 接口、地址族、透明代理链，比较 UCI 和生效 MAC，再填充 fw4 自有 DNS-only timeout set。仅分类路由器本地目的地址的 TCP/UDP 53，不写代理 mark、不修改 Nikki ACL、节点、代理组、规则或用户 MAC。现有 DNS NAT 冲突需人工核对。
- 就绪集合 12 秒到期，持续核验或同步失败时两类设备 DNS 暂停。变更名单有同步窗口，已有客户端 Fake-IP DNS 缓存/conntrack 不自动清除。不能保证任意应用 DoH/VPN、非直连二层客户端或复杂 IPv6 拓扑。
- dnsmasq 负责本地名称/PTR；原版 MosDNS 53 必须已启用，dnsmasq 原 DNS 端口为 0，原版统计 API 9091，旧劫持/自定义上游未启用。本预览不自动改动复杂自定义配置。
- 原版 MosDNS 初始化脚本保持原样并启用。新 procd 服务仅协调 DNS 配置、同步分类/试运行回退/更新计时，**没有 DNS 监听**；不改变原版 UCI 设备与流量策略。V2.1 独立接管和隔离 CLI 已停用，历史回退命令保留。

## 原版规则与特殊规则

继续读取生效内置预设中的 geosite_cn、启用的 Apple 国内规则、whitelist、blocklist、greylist、ddnslist、原生 hosts/redirect 和广告规则数据；原版数据库及广告文件保留。继承原版统计插件（如果存在）和日志设置。自定义模式会隐藏一部分原版 LuCI 预设参数，**由 TGEEK 设置管理参数，原版服务及规则文件不被替换**。原版个别 TTL/ECS、IPv4 优先、流媒体 DNS、Cloudflare IP 改写、旧缓存文件等高级策略未逐一继承；不得声称全部原版选项自动生效。

规则编辑：每行一个 domain/full 域名（裸域名视为 domain）。分别支持广告放行、手工黑名单、强制国内、指定国外（只对代理设备生效）。明确黑名单先于广告放行，同名互斥规则拒绝保存；默认加入三个精确连通性检测域名的广告例外，此类例外不改变 DNS 分类。原生白名单同时是国内解析/广告例外，灰名单走 Nikki（仅代理设备），DDNS 不缓存。Apple 优化使用原版现有 Apple 国内集合，不将整个 Apple/Microsoft/Steam 强制国内。其它站点应根据真实问题在特殊规则中添加。DNS 解析纠错不改实际代理组或 DIRECT 规则。

国内缓存默认 16000，支持 1000–100000 及可选独立持久缓存。国外 Fake-IP 不进入该缓存。原版 API 9091 指标若可用则显示命中累计/命中率；无累计查询指标时显示暂无；不承诺固定提升或独立的广告命中统计。

## 广告订阅

原生广告开关/源与文件继续保留；独立补充支持 [AWAvenue Only.Ads](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)（默认未启用，建议用户明确启用避免误杀），最多五个 HTTPS 自定义 MosDNS 订阅。允许 domain/full 及受限 keyword；拒绝正则、AdGuard 完整语法、异常内容或过大文件。下载使用 curl、校验 TLS、限制公网目标、禁止重定向；不能下载时保留原有效规则，不改变网络设置。保存订阅设置后点击立即更新（也用于停用源后重新合并）；保留最近三份历史文件，可切换上一份，更新后短暂重启原版 MosDNS 并验证。已确认联合运行时可启用每天 04:30 后自动更新；首次更新与启用 AWAvenue 需要用户实际网络可达。更新期间分类可能短暂到期并走国内 DNS。DNS 层过滤不能保证阻止与正常视频/网页共用域名的所有广告。

## 安装与安全流程

[在线安装文档](TGEEK-DNS-Engine-2.2.0-r5-Install.md)；安装不会自动迁移、应用或启用，APK 未签名仅本次允许。旧 V2.1 必须已经回退，禁止直接升级活动事务；通过在线安装入口检查。

1. 现场 LAN 管理入口：先 `tgeek-dns integration-check`。有旧补丁先 `tgeek-dns migrate --dry-run` 明确确认迁移。原生联合配置启用后不执行旧补丁迁移。严格预检会阻断未支持布局、IP ACL、原生 DNS 端口冲突、不能验证的 Nikki 出口或 ACL。
2. LuCI 服务 → TGEEK DNS Engine，保存配置（默认缓存、国外组也可不修改），再进行预检；确认应用五分钟试运行。CLI `tgeek-dns integration-apply`。
3. 事务保存完整系统配置、原生 DNS 配置及精确管理的 UCI 字段到 `/root/tgeek-dns-integration/`，只管理 DNS 字段。使用原版 MosDNS 自定义配置，应用时 dnsmasq、MosDNS、Nikki 和 fw4 会短暂重载。不会停用原版 MosDNS；不会生成新的流量代理 ACL。
4. 用两类真实设备分别检测广告拦截、国内外访问、内网名称、IPv6、Nikki 实际出口；检查 LuCI 分类状态及真实连接日志。预检和本机探测不能证明实际客户端/WAN 出口。试运行五分钟内确认 `tgeek-dns integration-confirm`，超时或应用失败尝试安全恢复。后续用户改变 Nikki MAC 时，重新核验当前生效 ACL 后同步。
5. `tgeek-dns integration-stop` 恢复精确 DNS 字段及原版配置文件，不覆盖后续修改的 Nikki MAC/流量规则。如果管理的 DNS 字段或文件另有修改/未提交 UCI，会暂停分类并阻止强制覆盖，提示现场核对备份。回退后保留上一轮失败原因并核验防火墙残留。不得在活动事务直接卸载或升级；只有恢复验收后才升级。

CLI: `tgeek-dns integration-diagnose`、`tgeek-dns integration-status`、`integration-check`、`integration-apply`、`integration-confirm`、`integration-stop`、`integration-settings --settings-file /path/to/settings.json`、`integration-update`、`integration-ads-rollback`。旧版活动事务恢复使用 `production-stop`，未接管旧版无需重复迁移。所有设置保存需要明确操作，非活动配置文件编辑不影响原生 DNS。

## 构建和验证

GitHub Actions：单元测试、上游 MosDNS v5.3.4 及 sbwml 原生补丁版本本地 fixture（三入口、广告、缓存隔离、特殊解析、局域网、IPv6）、隔离网络命名空间 nftables 语法及超时、OpenWrt 25 官方 SDK APKv3 和 24 IPK、SHA256 校验。**未真实运行 OpenWrt 的 procd/Nikki 模板/实际设备分流事务**；当前为有限范围生产试运行候选，不是稳定版。
