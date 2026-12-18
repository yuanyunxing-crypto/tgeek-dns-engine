# TGEEK DNS Engine V3.0.0-alpha.1 预览安装

开发测试版，包版本 3.0.0-r1。源代码来自 dev/v3.0.0 的 bb5c9c8ff4c141379a4def2c508c1e04e0e09ead；[构建及测试](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/actions/runs/50278082171) 两个任务均通过。尚未在实体 OpenWrt/Nikki 设备现场验收，不是稳定版本。

支持 OpenWrt 24.10 IPK、25.12 APK。必须先安全恢复旧版到原始 MosDNS 53 / dnsmasq DNS 端口 0 / Nikki 1053；无活动事务、无回退错误。安装仅升级管理工具，不自动应用 DNS 联合配置，不修改 Nikki 代理规则或设备名单。先使用局域网 IP 管理连接；确认有旧版回退包和备份。

## 在线预览安装（须明确 --preview）

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v3.0.0-alpha.1"
cd "$(mktemp -d /tmp/tgeek-dns-v3-preview.XXXXXX)"
curl -fLsS --connect-timeout 15 --max-time 180 -o install-online.sh "$URL/install-online.sh"
echo "f40b1cbc9b30925b62f495c4fac74bba9916654bfd33668267a394448ef06ecd  install-online.sh" | sha256sum -c -
sh install-online.sh --preview
)
```

如果 GitHub TLS 下载失败，不使用 curl -k。可在确认 Nikki HTTP 代理端口后使用明确代理环境变量，或在 Mac 下载脚本与包再上传。脚本内置 APK/IPK SHA256，核验后才备份并安装。APK 为未签名预览包，仅这次校验通过的本地包使用 --allow-untrusted，不修改系统信任配置。

## 安装后的安全验证（不接管）

```sh
tgeek-dns version
tgeek-dns integration-status
tgeek-dns integration-diagnose
tgeek-dns integration-check
```

先核对预检，无阻断后才到 LuCI DNS 入口管理使用五分钟试运行。验证两类真实终端、IPv4/IPv6、防泄露、DIRECT 回流和本地域名，试运行通过后方可确认。没有现场验收或预检阻断时不要强行应用。如果使用中出现问题，应先安全恢复；不要强制卸载活动事务。

## 文件

- [OpenWrt 25 APK](release/v3.0.0-alpha.1/apk/tgeek-dns-engine-3.0.0-r1-unsigned.apk)
- [OpenWrt 24 IPK](release/v3.0.0-alpha.1/ipk/tgeek-dns-engine_3.0.0-r1_all.ipk)
- [源码](release/v3.0.0-alpha.1/TGEEK-DNS-Engine-3.0.0-alpha.1-source.tar.gz)
- [SHA256SUMS](release/v3.0.0-alpha.1/SHA256SUMS)
- [单元测试结果](release/v3.0.0-alpha.1/TEST-RESULT.txt)

限制：沿用严格 DNS 限制；每广告源独立命中统计、原生 GeoSite 独立下载、均衡/兼容防护和无中断规则加载仍待完善。广告下载可能短时暂停 DNS 分类。YouTube DNS 列表默认为关闭，不能保证无误拦截或去除视频内广告。公网 PTR 暂不支持。
