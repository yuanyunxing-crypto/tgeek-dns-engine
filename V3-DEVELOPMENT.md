# TGEEK DNS Engine V3.0.0-alpha.3

开发预览 / 包版本 3.0.0-r3。任何已接管的旧版必须先用旧版安全恢复；不直接覆盖运行事务。部署需要局域网现场操作，保留备份和五分钟试运行。

## 独立 DNS 与可选联动
- 默认 linked：沿用 alpha.2 Fake-IP 53→5533→Nikki 1053，只核验并同步 MAC 白名单及默认绕过；不改 Nikki 流量规则、节点或设备 ACL。国内/本地按原版 MosDNS 解析。
- linked 分类/代理失效：新 53 请求重定向到受限 5533；国内/本地/CDN 仍运行，Nikki 1053 外部解析由回环出口租约控制，失败不回退国内 DNS。旧 NAT 流需要重试，既有 Fake-IP 缓存需要刷新；真实网络的现有连接无法保证无需中断。恢复健康后自动同步。
- standalone：不读取 Nikki 生效代理规则、不写 Nikki UCI、不重启 Nikki；MosDNS 独立分流。默认禁止未授权的外国直连 DNS（未知/国外返回 SERVFAIL）。可显式授权独立 Google/Cloudflare DoH，真实查询出口不隐藏，取决于网络可达性；不提供通用 DoH 防绕过，仅限制内部端口。切换模式需先恢复，再保存预检和部署。
- 保持 Nikki 自有 DNS 劫持关闭；standalone 不修改 Nikki，发现冲突要求用户自行处理。支持原版 MosDNS 53/dnsmasq 0 起始布局，接管后 dnsmasq 5354 仅本地解析。公共 PTR 暂不支持。

## CDN / DIRECT
- 新增用户已验证的 CDN 域名列表，不按品牌笼统直连。Apple 基础域名或原版 Apple GeoSite 使用独立阿里 DoH，不使用 114。
- CDN 模式（默认）：5335 DIRECT 未知域名走国内 DNS，保留地区 CDN；显式国外规则、原版灰名单走独立真实记录通道。
- 隐私模式：5335 未知域名同样走真实记录保护通道。真实 DoH 通过 Nikki 本机 SOCKS5/mixed 7890；固定国外 DoH IP 直接出站仍被阻断，代理失败不回退。实际代理链依赖 Nikki 自有规则，不能保证与 DNS 代理组相同，需现场验收。绝不转回 1053 Fake-IP；真实记录独立缓存。
- 强制国内/国外、CDN 规则只决定 DNS；DIRECT 网站本身仍显示真实 IP。只读诊断简单终端 MATCH 兜底策略，提醒但不更改规则。
- 代理设备与默认绕过仍隔离；linked 绕过设备沿用国内真实 DNS 兼容行为。故障期间两组均走受限入口，国外查询暂停，非自动改为独立直连。
- 保留原生广告、秋风、YouTube（默认关）、订阅版本/统计及独立下载锁。最近拦截域名、一键白名单、任意应用 DoH 识别尚未实现。

CI: dev/v3.0.0 独立 Actions 产出 APK/IPK 和源码，验证真实 MosDNS 核心/原版补丁 fixture、双栈 nftables、独立模式与 DIRECT 分流。尚未在实体路由器验证，不应作为稳定版。
