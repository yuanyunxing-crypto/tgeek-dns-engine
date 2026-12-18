# TGEEK DNS Engine V2.1 Preview 3.1 · 2.1.0-r5

OpenWrt 25.12 APK / 24.10 IPK。**生产接管候选预览版，不是正式稳定版。** 公司机 V2.1-r3 已验证旧补丁迁移和隔离测试；r4 首次实现确认式双路径生产试运行；r5 修复代理组核验遗漏订阅节点的问题。安装不自动启用、不自动迁移、不重启 MosDNS/Nikki；实际 OpenWrt/Nikki 事务未在 CI 真机验收。

## Preview 3.1 修复

- 支持 Mihomo 普通代理列表与订阅提供者（proxy-providers）两类 API，递归核验 Selector → Fallback → URLTest 等嵌套代理组。负载均衡的所有候选都必须可核验。
- 找不到节点、同名类型冲突、DIRECT/REJECT、未知协议、循环或控制器/订阅接口异常仍阻断接管。LuCI 与 CLI 显示选择链及原因，控制器密钥不输出。
- 自动选优切换到其他可核验的代理节点不会仅因选择链变化使预检计划失效；开始接管时重新核验。节点类型核验不等于实际出口或连通性验证。
- 可从尚未接管的 r4 直接升级，不需要重新迁移或卸载 Nikki/MosDNS，不修改既有设备分流。

## 双路径架构

- 不经 Nikki 的设备：原 DNS 53 → 独立 MosDNS → 真实 IP，国内 DoH 阿里/腾讯；国外域名也使用国内 DNS，不替它们走代理。
- 经 Nikki 的设备：利用 **Nikki 原生 LAN DNS ACL**，让已启用代理规则的 DNS 请求走 1053，绕过规则不劫持；没有新建独立 MAC/IP 名单或第三方防火墙 Guard。路由器自身 DNS 不劫持。仍须现场验证真实终端、IPv6、外部强制 DNS、接口和 nft 生效顺序；并非 DoH/DoT 阻断器。
- Nikki geosite:cn 与局域网区域 DNS policy → 5335，CN fake-ip-filter 返回真实 IP。DIRECT 出口重新解析 → 5335；国内 DoH 固定 IP 拨号、TLS 校验，53 与 5335 共用 16000 条缓存。未知/代理域名使用 Cloudflare/Google DoH 指定代理组，默认 🚀 默认代理；检查实际控制器选中的出口，拒绝 DIRECT、REJECT 或无法验证的选中代理。节点引导使用独立的国内 IP DNS。
- 5354 为原 dnsmasq 的本地 DNS；LAN 后缀、单标签主机名和 PTR 转发到本地服务，不对外泄露。保留 DHCP 记录；本版公共 PTR 也转向本地服务。需要实测本机 hosts/局域网主机名。
- 用独立 procd 服务运行 MosDNS 内核，不修改原版 MosDNS 初始化脚本或 LuCI；备份并停用 原版 MosDNS 服务，修改原生 Nikki/DHCP 必要 UCI 参数。未启用时，旧版本 5533/5535 隔离测试、旧补丁迁移仍可使用。
- 不自动继承旧 MosDNS 自定义白/灰/黑名单、广告拦截、特殊 TTL、原版缓存或其他 upstream，原配置保留供回退。缓存统计当前为累计命中，不是长期命中率；持久缓存未实现。
- 本版以 Nikki 原生 UCI 混入为前提，暂不支持自定义 mixin、非 blacklist fake-ip-filter、已有节点 nameserver-policy、自定义 dnsmasq 上游、多个 dnsmasq 实例、未能校验原版脚本或复杂 ACL 顺序。ACL 支持显式代理/绕过规则后跟一个默认绕过规则；无法核验则阻断。路由器启用代理时要求 Nikki 大陆 IP 绕过开启。自动验证不能证明 WAN 实际出口，必须在接管确认前用终端及 Nikki 连接日志验收。

## 安装

[在线安装文档](TGEEK-DNS-Engine-2.1.0-r5-Install.md)；与 TGEEK UI 相同，GitHub raw 分支分发。依赖 python3、bind-dig、luci-base、rpcd，以及现有 MosDNS/Nikki、yq、nft、ip。APK 是未签名预览包，仅本次安装使用 allow-untrusted，不改变系统签名策略。安装后重启 rpcd 以刷新 LuCI RPC，可能需要重新登录。升级时如果上次生产事务处于试运行或已接管状态，请先停止接管，禁止热替换。

## 安全接管流程

1. 在现场 LAN IP 或控制台登录。旧补丁已迁移的设备不需要重做迁移；首次使用的设备先 `tgeek-dns migrate --dry-run`，确认已知补丁清理后再隔离测试。
2. 服务 → TGEEK DNS Engine → **正式接管预检**。读取有效代理组、原生 ACL、实际端口和 UCI。若所选组不通过，选择当前真实代理组并保存，然后重新预检。CLI：`tgeek-dns production-check`；修改组：`tgeek-dns production-group --group '🚀 默认代理'`。代理组只能在未接管时修改。
3. 预检通过后点击 **正式接管（五分钟试运行）**。CLI：`tgeek-dns production-start`。开始独立事务备份至 `/root/tgeek-dns-production/`，再修改 DHCP 和 Nikki UCI。原版 MosDNS 53 停止并禁用自启动，独立 MosDNS 53/5335 启用；dnsmasq 本地 DNS 5354，Nikki 原生 ACL 重新加载。在实际生效配置、保留原代理组/规则/节点、53/5335/1053 查询和局域网 DNS 转发检查通过后开始五分钟倒计时。
4. 分别用真实代理设备和绕过设备试验国内、国外、内网名称、IPv6；在 Nikki 连接日志核对真实代理和 DIRECT 出口。公司默认绕过设备访问国外不一定可用，这是明确不代理的结果。确认通过后点击 **确认试运行通过**，CLI `tgeek-dns production-confirm`。未确认超时、初始接管失败会自动尝试回退；未确认时重启会尝试启动恢复流程。只有用户确认后保持长期接管。
5. 停止接管：`tgeek-dns production-stop`，恢复保存的 DHCP/Nikki 配置及原版 MosDNS 自启。接管期间不要修改 Nikki/DHCP/network/firewall 或启动原版 MosDNS。欲调整设备分流或代理组，先停止接管，再编辑并重新预检启动。检测到后续配置修改时拒绝整份覆盖；若自动恢复失败或进程被系统强杀、断电，必须从现场控制台检查备份，不能保证零中断。
6. `tgeek-dns production-status` 显示事务状态、试运行截止时间、备份、配置漂移和共享缓存累计命中。若被阻断，可贴脱敏的 `production-check`、`production-status`，不要公开完整备份（包含订阅凭据）。
7. 停止并确认原版 DNS 恢复之后才卸载软件包；不要在生产运行时直接卸载。完整系统备份供人工应急核对，不自动整机恢复。

## 隔离/迁移命令

`tgeek-dns check`、`tgeek-dns test`：原 r3 的隔离逻辑；本地 5533/5535 查询，私有域/PTR 拒绝，不等于生产配置。生产活动时不执行隔离测试或迁移。`tgeek-dns migrate --dry-run`、`--apply`、`--rollback` 只用于旧补丁的历史迁移，与 production-stop 是两种不同事务。旧补丁迁移的原版文件验证、范围限制和回滚同 r3，详情见 [上一版 README](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.1.0-preview.2.1)。

## 构建

GitHub Actions 执行单元测试、真实上游 MosDNS v5.3.4 内核 loopback fixture 测试（不访问公网 DNS）、OpenWrt 25.12.6 官方 SDK SHA256 验证、原生 APKv3/IPK 构建及摘要；运行成功后发布 Preview。CI 未运行 OpenWrt procd、Nikki、fw4 真实事务及两类物理终端。

参考：[Mihomo DNS 配置](https://wiki.metacubex.one/config/dns/)，[Nikki 原生 ACL 与 UCI 混入](https://github.com/nikkinikki-org/OpenWrt-nikki)。
