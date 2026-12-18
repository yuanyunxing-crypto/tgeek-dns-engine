# TGEEK DNS Engine V3.0.0-alpha.1（开发预览）

**非稳定版，仅供现场试运行。** 基于独立 V3.0 开发分支通过 CI 的构建产物；保留 MosDNS 主 DNS 与 Nikki 原代理规则，Apple 优化改为阿里云 DoH。

- [V3.0 预览安装文档](TGEEK-DNS-Engine-3.0.0-alpha.1-Install.md)
- [V3.0 功能与限制](V3-DEVELOPMENT.md)
- [OpenWrt 25 APK](release/v3.0.0-alpha.1/apk/tgeek-dns-engine-3.0.0-r1-unsigned.apk)
- [OpenWrt 24 IPK](release/v3.0.0-alpha.1/ipk/tgeek-dns-engine_3.0.0-r1_all.ipk)
- [SHA256SUMS](release/v3.0.0-alpha.1/SHA256SUMS)
- [已通过的 GitHub Actions](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/actions/runs/50278082171)

发布包与已验证 CI 构建一致；安装前必须安全恢复旧版接管状态。仅安装管理插件，不自动接管 DNS。
