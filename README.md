# TGEEK DNS Engine 2.0.0-r2

**Preview / 隔离测试版。此版本不会自动切换生产 DNS。**

本仓库构建 TGEEK DNS Engine 2.0.0-r2，目标为 OpenWrt 25.12.6 APKv3（x86_64 SDK）和 OpenWrt 24.10 opkg IPK。

## 源码

完整源码包按二进制分片存放于 `source/part-01.bin` 至 `source/part-06.bin`。GitHub Actions 会先重组并校验 SHA256，再解包运行测试与构建。

本地还原源码包：`cat source/part-*.bin > TGEEK-DNS-Engine-2.0.0-r2-source.tar.gz`

源码包 SHA256：`8bbb68cbe59a2dfc9139f977fccf1c7b826e5e4a72b77f11478d74e2ee96f5ac`

## GitHub Actions

- 推送到 `main`：自动运行单元测试、校验官方 OpenWrt SDK、构建 APK 与 IPK，并上传 30 天有效的 Actions Artifact。
- 手动构建：打开 [Actions](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/actions/workflows/build-release.yml)，选择 **Build TGEEK DNS Engine**，点击 **Run workflow**。
- `release:` 提交在构建全部成功后创建或重建 `v2.0.0-r2` 预发行版。

## 产物

- OpenWrt 25.12.6：`tgeek-dns-engine-2.0.0-r2-unsigned.apk`
- OpenWrt 24.10：`tgeek-dns-engine_2.0.0-r2_all.ipk`（标准 ar 外层封装，包含 `debian-binary`、`control.tar.gz`、`data.tar.gz`）
- `SHA256SUMS`、单元测试结果、源码压缩包。

下载后先核验对应安装包的 SHA256。APK 未签名，只在本次安装时使用 `apk add --allow-untrusted`，不要关闭系统签名校验。

## 安全边界

r2 仅用于隔离检查和预览测试：不覆盖原版 MosDNS 配置，不停止现有 MosDNS / Nikki，不改 Nikki 节点、策略组、设备分流、访问控制、订阅或自定义规则，不接管 DHCP，不迁移生产 DNS 端口，不重启路由器。`enable` 命令在本版本中安全锁定。

CI 构建成功不代表已完成真实设备验收；生产切换须另行完成 MosDNS 运行时、国内 DoH、Nikki 实际代理出口、IPv4 / IPv6、客户端解析和回滚验证。

详细设计、命令和安装步骤见解包后的 `README.md`。
