# V2.1 Preview 3.1 / 2.1.0-r5 在线安装

与 TGEEK UI 相同，从 raw.githubusercontent.com 下载同一批 CI 发布包。预览 APK 未签名，仅安装时允许，不修改系统信任策略。必须使用局域网管理 IP 或现场控制台。已有活动中的生产接管，请先停止，不要直接升级。

完整脚本及固定包摘要见 [install-online.sh](install-online.sh)。先下载并审阅脚本，对照同分支 install-online.sh.sha256 验证，再执行：

```sh
(
set -eu
URL="https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-dns-engine/release/v2.1.0-preview.3.1"
cd "$(mktemp -d /tmp/tgeek-dns-r5.XXXXXX)"
fetch() {
 if command -v curl >/dev/null 2>&1; then
  curl -fLsS --connect-timeout 15 --max-time 180 --retry 2 -o "$1" "$URL/$1"
 else
  wget -T 180 -O "$1" "$URL/$1"
 fi
}
fetch install-online.sh
fetch install-online.sh.sha256
sha256sum -c install-online.sh.sha256
sh install-online.sh
)
```

安装后进入 LuCI：服务 → TGEEK DNS Engine，先点击 **正式接管预检**，把阻断项和警告发给维护人员。预检成功也须现场确认试运行；具体限制、五分钟回退与测试流程见 [README](README.md)。

- [APK 文件目录](release/v2.1.0-preview.3.1/apk/)
- [IPK 文件目录](release/v2.1.0-preview.3.1/ipk/)

如果 raw 地址不可达，可从电脑下载对应目录、上传 /tmp 并校验 SHA256SUMS 后手动安装。不使用不可信加速地址或禁用 HTTPS 证书校验。
