# TGEEK DNS Engine V3.0.0-alpha.2

**开发候选 / 禁止生产环境直接覆盖安装。** 以已验证的 r6 原版 MosDNS/Nikki 联合事务为底座，保留原备份和安全恢复机制，未修改 Nikki 设备 ACL、代理规则、节点或原版 init。任何活动 r6 / alpha.1 必须先安全恢复，检查 active=false 和 DNS 正常，再测试开发版。包版本 3.0.0-r2，内部版本 3.0.0-alpha.2。

本次实现：
- 原生 MosDNS 53，代理设备内部 5533，Nikki 1053，DIRECT 国内专用 5335，dnsmasq 5354。局域网名称与 PTR 终止于 dnsmasq，noresolv=1；沿用 r6 的全部 PTR 本地处理，公网 PTR 暂不支持。
- Apple GeoSite 专用 Ali DoH（固定 dial IP / TLS），在普通国内选择为腾讯时仍使用阿里，独立内存缓存防串源。移除 114 回退（生成配置不包含）；TGEEK 独立 Apple 开关默认启用；若原版未启用 GeoSite Apple，使用内置有限 Apple 核心域名集，不改原生开关；显式分流规则优先。
- 原版广告规则保留，秋风 MosDNS v5 官方完整源默认开，YouTube 精确域名实验源默认关，常见播放根域不会被 YouTube 源封锁；并非保证不误杀。有限 Hosts / AdGuard / Clash 转换；复杂格式和例外规则拒绝，保留旧版本。自定义源通过公网固定 IP HTTPS，两个固定预设源可在直连失败时经 Nikki 7890 重试。代理下载不保证实际可达。
- 各源独立版本、更新和回退；如从旧聚合规则迁移，所有启用源取得首份有效规则前保留旧聚合。新增源先保存配置再下载；停用或删除后执行更新才重算合并。仍通过原生 MosDNS 重启加载，未实现无中断热更新。
- LuCI 五个模块，实际 RPC 操作；源数量/更新时间/错误、原生统计、DNS 路径、WAN 观察和恢复。严格防护保留，内部 DNS 端口在所有非回环接口的本地目的流量于 NAT 前阻断，保留合法 53 重定向。广告下载使用独立锁，提交时复核设置、运行事务和旧规则并短时加锁；协调器跳过普通锁竞争，自动下载另起进程。原版广告及各额外源按首次命中统计，旧聚合未归属命中独立显示，计数随 MosDNS 重启清零。均衡/兼容模式、最近拦截域名及原生 GeoSite 独立下载控制尚未实现。

CLI:
- tgeek-dns integration-status
- tgeek-dns integration-check
- tgeek-dns integration-update
- tgeek-dns integration-update --source awa
- tgeek-dns integration-update --source youtube
- tgeek-dns integration-ads-rollback --source awa

CI: dev/v3.0.0 独立工作流只产生 Actions artifacts，不发布 release。运行单元测试、真实 MosDNS 两版本 loopback fixtures、nftables 隔离测试和 SDK APK/IPK 构建。没有实体 OpenWrt/Nikki 设备验证前不得标为稳定。
