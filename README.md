# TGEEK DNS Engine V2.1 · Preview 2.1

独立重构，软件包版本 **2.1.0-r3**，GitHub 预发行版标签 `v2.1.0-preview.2.1`。目标是 OpenWrt 25.12.6 x86/64（APKv3），兼容 OpenWrt 24.10（IPK）。实际路由器验收仍待完成。此版本严格隔离测试，不是生产切换版。

**Preview 2.1 / r3 安全修订：** LuCI 状态读取前强制校验 root 私有状态目录，拒绝符号链接；替代 Preview 2 / r2，请勿安装旧预览包。

## 新架构

```text
隔离测试（仅 loopback）                  正式目标（尚未启用）
5533 main ─┬─ CN -> 共享 cache ─┬─ AliDNS DoH      53   主入口
           │                  └─ 腾讯 DoH        5335 国内独立入口
           └─ 其他 -> Nikki :1053                1053 Nikki Fake-IP
5535 direct ───────> 同一个国内 cache              5354 本地 DHCP DNS（候选）
9092 API（仅 127.0.0.1）
```

- 主入口命中原版 geosite CN 后，跳转至唯一国内 sequence；国内专用入口也走同一个 sequence / cache（16000 条，正常 TTL，无陈旧答案）。
- 未知及国外域名只转发给现有 Nikki TCP 1053。保留其 Fake-IP 或真实 IP 响应，不在 MosDNS 中额外缓存；国外 DNS 的真正网络出口由 Nikki 现有配置决定，预览**不保证**通过代理。
- 国内 DoH 采用固定 IP 拨号与证书校验，避免 DNS 引导自引用；实际透明代理/路由出口仍须抓包或查看连接验证。两上游并发属于预览默认参数。
- 国内专用入口不允许回流至 MosDNS 53 / Nikki 1053；不把国内失败回退到国外 DNS。
- 私有后缀（LAN 域、local、localhost、home.arpa、反向解析域）和 PTR 在预览明确 REFUSED，不向公网转发。生产版需接入独立 dnsmasq 本地解析与 hosts，未支持单标签所有本地域名。
- 仅从原版 `/var/mosdns/geosite_cn.txt` 获取快照，不读取旧补丁白名单，不注入旧广告名单；不安装或更新任何规则。
- 检查公开的本机监听依赖图，识别明确的环路；系统解析器、主机名别名、策略路由、代理节点引导和出口仍需实机核验。
- 安装与隔离测试不修改 MosDNS/Nikki、UCI 或防火墙，不自启、不重启生产服务。明确确认的旧补丁迁移会恢复已验证的原版文件、精确修改旧 DNS 相关 UCI、清理旧链，并在必要时重启相应服务。命令 `enable` 永远拒绝生产切换。

## 本版新增：独立 LuCI + 已知旧补丁自动迁移

入口：**服务 → TGEEK DNS Engine**。无需更改 MosDNS 或 Nikki 原版页面。菜单独立，包含运行状态、扫描旧补丁、确认迁移、安全回退、环境检查、隔离测试。网页执行长任务使用固定命令白名单的后台任务及状态轮询，不开放通用 shell/文件权限。默认不执行任何迁移；只有扫描通过并明确确认才执行。LuCI 尚需在真实 OpenWrt 24/25 上验收显示与 RPC 交互。

- APK：使用已安装包的 manifest 摘要（包括 sha256-160）确认原版 init、rules.js、ACL，尝试从已知旧备份选择精确匹配的文件。IPK：使用安装数据库 md5sums（若存在）或同版本、不可变 ROM 原始文件；没有可验证原始来源则安全停止，而不是盲目覆盖。不会联网安装/重装原版组件。
- 只移除有明确边界的旧托管白名单、已知旧辅助脚本、已知 cron、旧 ad_source 本地文件、旧 tgeek_direct_dns 标记、可识别的 fw4 DNS Guard 链、精确标识的 Nikki YouTube 广告联动两个 UCI section。不会调用旧卸载脚本或恢复历史整份 Nikki/DHCP 配置。
- 同名文件结构不符、软件包归属不明、待提交配置、旧锁、非标准 MosDNS 配置、仍依赖旧 5335 的 Nikki 或无法验证原版摘要均阻断自动迁移。旧独立 DNS Guard 表不自动删除。软件包升级按包管理器处理同名旧 DNS Engine；独立旧包不盲目删除依赖。
- 应用前验证生产 53 的国内/国外 DNS，创建 **/root/tgeek-dns-migration/** 私有系统配置和精确文件备份，记录事务。应用后检查国内外 DNS、其他 Nikki 规则/组/节点/DNS、受保护网络配置；失败恢复本次修改的文件。迁移成功后如任何相关配置变化，安全回退会停止避免覆盖后来修改。断电/SIGKILL 等无法保证自动恢复，保留事务日志并需现场核查。
- 不删除个人规则，三个旧独立规则文件保存到事务备份；保留 TGEEK UI、Nikki 设备分流，以及非本项目的防火墙、DHCP、VLAN、MWAN3、OAF。迁移涉及 DNS/代理短暂重启，使用局域网 IP/现场控制台，执行过程中不要修改路由器配置。

## 在线安装 / 升级

新增 [V2.1 Preview 2.1 在线安装文档](TGEEK-DNS-Engine-2.1.0-r3-Install.md)，与 TGEEK UI 一致，直接从 GitHub raw 分支下载同一批 CI 包，不通过 Release 附件跳转。自动识别 OpenWrt 24.10 / 25.12，固定摘要校验，配置备份，仅安装不自动迁移。

- [APK 下载目录](release/v2.1.0-preview.2.1/apk/)
- [IPK 下载目录](release/v2.1.0-preview.2.1/ipk/)

## 安装与验证

仅下载对应 GitHub 预发行版及 SHA256SUMS，校验后安装。包未签名，仅对本次使用 allow-untrusted，不关闭系统签名校验。此包新增 LuCI 依赖 python3、bind-dig、luci-base、rpcd；需要已运行的原版/已知补丁 MosDNS v5 与 Nikki。

OpenWrt 25.12（apk）：

```sh
cd /tmp
sha256sum tgeek-dns-engine-2.1.0-r3-unsigned.apk
# 对照 Release SHA256SUMS，确认匹配后：
apk add --allow-untrusted ./tgeek-dns-engine-2.1.0-r3-unsigned.apk
tgeek-dns version
/etc/init.d/rpcd restart
```

OpenWrt 24.10（opkg）：

```sh
cd /tmp
sha256sum tgeek-dns-engine_2.1.0-r3_all.ipk
# 对照 Release SHA256SUMS 后：
opkg install /tmp/tgeek-dns-engine_2.1.0-r3_all.ipk
tgeek-dns version
/etc/init.d/rpcd restart
```

重新登录 LuCI，服务 → TGEEK DNS Engine。若菜单暂未显示，重新进入 LuCI，确认 `ubus list tgeek-dns` 有输出。rpcd 重启可能使 LuCI 会话失效，但不重启生产 DNS。

公司/生产设备首次操作只做扫描，先查看阻断项。网页与 CLI 共用同一引擎：

```sh
tgeek-dns migrate --dry-run
# 仅在扫描无 blocker 且在现场维护窗口时执行
tgeek-dns migrate --apply
tgeek-dns check
tgeek-dns test
tgeek-dns status
# 如需安全恢复最近一次成功迁移（配置未变更时）：
# tgeek-dns migrate --rollback
```

如自动迁移遇阻，不要绕过阻断，也不要执行旧 tgeek-mosdns uninstall。先发送脱敏扫描结果，不要分享备份压缩包，里面可能包含账号、订阅与密钥。

## 下一阶段正式切换验收（未实施）

1. 先在公司路由器验证本版自动迁移、备份和隔离测试，保留设备分流。
2. 确认 Mihomo `direct-nameserver` 设置为 `127.0.0.1:5335`，`direct-nameserver-follow-policy: false`；禁止其他 DNS upstream 指向生产 53。命中 DIRECT 的连接域名存在时才有重新解析的前提；Fake-IP、域名规则、IP 规则效果须逐一验证。
3. 用明确的实际代理组配置国外加密 DNS 传输，使用独立 proxy-server-nameserver 为节点引导解析；respect-rules 不等于查询域名分类。避免客户端 DNS 接管绕回代理节点解析。
4. 通过端口隔离和本机流量规则判断国内 DoH 是否真直连；检查 IPv6、LAN RA、局域网主机名、PTR、被 Nikki 绕过的客户端避免收到不可用 Fake-IP。
5. 测试共享 cache 的长期命中率，区分缓存命中与国内分类命中；验收独立的持久化及原子规则更新机制。
6. 正式版本再提供可编辑的 DNS 设置、procd 服务、事务化 53 切换与持久缓存。预览已有独立 LuCI 迁移及隔离测试页，但没有生产接管，不能直接复制预览配置至生产路径。

## 命令

| 命令 | 行为 |
|---|---|
| version | 显示版本 |
| check | 只读检查、明确的环路风险检测 |
| prepare | 私有临时配置快照 |
| migrate --dry-run | 扫描并生成脱敏迁移计划，不改生产配置 |
| migrate --apply | 计划未改变且无阻断项时执行备份和迁移 |
| migrate --rollback | 在相关配置未被修改时回退上次成功迁移 |
| test | 开启临时实例后自动验收、退出停止 |
| status | 上一次测试结果 |
| plan | 输出正式规划，不写生产配置 |
| enable | 拒绝正式启用 |

状态文件为 `/tmp/tgeek-dns-v21`，root 私有；重启后清除。保存测试结果前注意不要共享私有配置或日志正文。测试可重复进行，不需要重启主路由。卸载时使用 `apk del --interactive tgeek-dns-engine` 或 `opkg remove tgeek-dns-engine`；确认不会连带删除其他软件。卸载本包不会自动回滚已确认执行的历史迁移。迁移备份独立保留，先使用明确的安全回退命令（如需要）。

## 构建和验证

本分支为可审阅源码，不包含旧版本二进制分片或用户配置。CI 校验 25.12.6 官方 x86 SDK SHA256；APK 使用 SDK 自带 apk mkpkg，在隔离 runner 上真实 root 文件所有权，不使用 fakeroot 预加载；IPK 按 OpenWrt 24.10 官方 ipkg-build gzip tar 格式。单元测试与上游 MosDNS v5.3.4 的 loopback 模拟运行测试均成功之后才允许发布预发行包，并生成 SHA256SUMS。

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
sh scripts/build-ipk.sh dist
bash scripts/fetch-sdk.sh /tmp/openwrt-sdk
sudo env APK_TOOL=/tmp/openwrt-sdk/staging_dir/host/bin/apk bash scripts/build-apk.sh dist
```

本地 34 项单元测试（含迁移、备份校验、精确清理、回滚、RPC 权限）和 IPK 归档结构检查已通过。APK 和上游 MosDNS 内核 smoke 由 GitHub Actions 实际执行；发布状态以该分支 CI / Release 为准。路由器的生产切换并未验收。

参考：[MosDNS v5](https://github.com/IrineSistiana/mosdns/tree/v5.3.4)、[Mihomo DNS 配置](https://wiki.metacubex.one/en/config/dns/)、[OpenWrt 25.12.6 SDK](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/)、[OpenWrt 24.10 ipkg-build](https://github.com/openwrt/openwrt/blob/openwrt-24.10/scripts/ipkg-build)。
