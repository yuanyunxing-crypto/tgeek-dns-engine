# TGEEK DNS Engine V2.1 · Preview 1

独立重构，软件包版本 **2.1.0-r1**，GitHub 预发行版标签 `v2.1.0-preview.1`。目标是 OpenWrt 25.12.6 x86/64（APKv3），兼容 OpenWrt 24.10（IPK）。实际路由器验收仍待完成。此版本严格隔离测试，不是生产切换版。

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
- 不修改 MosDNS/Nikki 原版初始化脚本、不写 UCI、不加载防火墙、不开机自启、不重启生产服务、不卸载旧软件。命令 `enable` 永远拒绝生产切换。

## 安装

从本项目对应预发行版下载包和 SHA256SUMS，校验文件摘要。不要从其他来源换用旧 V2.0 安装包。当前包未签名，仅对本次安装使用 allow-untrusted，不关闭系统签名校验。

OpenWrt 25.12（apk）：

```sh
cd /tmp
sha256sum tgeek-dns-engine-2.1.0-r1-unsigned.apk
# 与对应 Release 的 SHA256SUMS 中该文件的摘要逐字核验后：
apk add --allow-untrusted ./tgeek-dns-engine-2.1.0-r1-unsigned.apk
tgeek-dns version
tgeek-dns check
tgeek-dns prepare
tgeek-dns test
tgeek-dns status
```

OpenWrt 24.10（opkg）：

```sh
cd /tmp
sha256sum tgeek-dns-engine_2.1.0-r1_all.ipk
# 核验后：
opkg install /tmp/tgeek-dns-engine_2.1.0-r1_all.ipk
tgeek-dns version
tgeek-dns check
tgeek-dns test
tgeek-dns status
```

依赖 Python3 与 bind-dig；要求现有原版 MosDNS v5、Nikki/Mihomo、yq、uci、ip、有效 geosite CN 数据文件。check 输出脱敏（不会输出订阅、规则内容、访问令牌、DNS URL 密钥）。`prepare` 仅生成私有 /tmp 配置快照；`test` 自动创建新快照、启动临时 MosDNS、UDP/TCP/IPv6 测试、共享缓存命中统计、国内外查询与私有域拒绝验证，退出时停止自身进程。它不会停止或更改生产 MosDNS。测试失败先提供 JSON 报告，不要手工切换到临时端口。

## 下一阶段正式切换验收（未实施）

1. 先清理所有旧补丁、历史广告联动，保留设备分流。
2. 确认 Mihomo `direct-nameserver` 设置为 `127.0.0.1:5335`，`direct-nameserver-follow-policy: false`；禁止其他 DNS upstream 指向生产 53。命中 DIRECT 的连接域名存在时才有重新解析的前提；Fake-IP、域名规则、IP 规则效果须逐一验证。
3. 用明确的实际代理组配置国外加密 DNS 传输，使用独立 proxy-server-nameserver 为节点引导解析；respect-rules 不等于查询域名分类。避免客户端 DNS 接管绕回代理节点解析。
4. 通过端口隔离和本机流量规则判断国内 DoH 是否真直连；检查 IPv6、LAN RA、局域网主机名、PTR、被 Nikki 绕过的客户端避免收到不可用 Fake-IP。
5. 测试共享 cache 的长期命中率，区分缓存命中与国内分类命中；验收独立的持久化及原子规则更新机制。
6. 正式版本再提供独立 LuCI 管理页、procd 服务、事务化 53 切换、只恢复自己变更的文件的回滚。预览没有上述生产功能，不能直接复制预览配置至生产路径。

## 命令

| 命令 | 行为 |
|---|---|
| version | 显示版本 |
| check | 只读检查、明确的环路风险检测 |
| prepare | 私有临时配置快照 |
| test | 开启临时实例后自动验收、退出停止 |
| status | 上一次测试结果 |
| plan | 输出正式规划，不写生产配置 |
| enable | 拒绝正式启用 |

状态文件为 `/tmp/tgeek-dns-v21`，root 私有；重启后清除。保存测试结果前注意不要共享私有配置或日志正文。测试可重复进行，不需要重启主路由。卸载时使用 `apk del --interactive tgeek-dns-engine` 或 `opkg remove tgeek-dns-engine`；确认不会连带删除其他软件。没有生产配置需要恢复。

## 构建和验证

本分支为可审阅源码，不包含旧版本二进制分片或用户配置。CI 校验 25.12.6 官方 x86 SDK SHA256；APK 使用 SDK 自带 apk mkpkg，在隔离 runner 上真实 root 文件所有权，不使用 fakeroot 预加载；IPK 按 OpenWrt 24.10 官方 ipkg-build gzip tar 格式。单元测试与上游 MosDNS v5.3.4 的 loopback 模拟运行测试均成功之后才允许发布预发行包，并生成 SHA256SUMS。

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
sh scripts/build-ipk.sh dist
bash scripts/fetch-sdk.sh /tmp/openwrt-sdk
sudo env APK_TOOL=/tmp/openwrt-sdk/staging_dir/host/bin/apk bash scripts/build-apk.sh dist
```

本地 18 项单元测试和 IPK 归档结构检查已通过。APK 和上游 MosDNS 内核 smoke 由 GitHub Actions 实际执行；发布状态以该分支 CI / Release 为准。路由器的生产切换并未验收。

参考：[MosDNS v5](https://github.com/IrineSistiana/mosdns/tree/v5.3.4)、[Mihomo DNS 配置](https://wiki.metacubex.one/en/config/dns/)、[OpenWrt 25.12.6 SDK](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/)、[OpenWrt 24.10 ipkg-build](https://github.com/openwrt/openwrt/blob/openwrt-24.10/scripts/ipkg-build)。
