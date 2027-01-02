# 安装与运行时要求

**简体中文** | [English](../en/install.md) · [文档索引](index.md)

Lingran 以未签名的、自包含便携归档形式发布，支持 Windows x64、Linux x64/arm64 与 macOS x64/arm64。每个归档都包含由同一源码树构建的 CLI 客户端、ServerHost 与桌面应用。没有安装器、MSI/DEB/RPM/PKG、代码签名、自动更新器，这些归档中也没有移动设备包；解压不会注册服务。Android 与 iOS 包单独组装。

## 要求

| 目标 | 要求 |
| :--- | :--- |
| Windows x64 | Windows 10 或更高版本，x64。归档在 `cli/`、`server/`、`desktop/` 旁提供 Wintun 0.14.1、WinDivert 2.2.2（`WinDivert.dll` 与 `WinDivert64.sys`）以及 MsQuic 2.6.5。代理 TUN（Wintun 加 NetTCPIP）与 raw FastTCP（WinDivert）需要提升权限（Administrator）；普通代理使用不需要提升权限。交互式 CLI 与桌面端在需要这些权限时会请求 Windows UAC，非交互 CLI 运行会打印可直接复制的命令。 |
| Linux x64/arm64 | 基于 glibc 且带系统 `libssl3t64` 与 `libnuma1` 的发行版（Ubuntu 24.04 包名）。只有特权端口、TUN 与 Linux `network-tuning` 需要 root。 |
| macOS x64/arm64 | MsQuic dylib 需要 macOS 13 或更高版本。TUN 捕获需要管理员权限来打开 utun 设备并修改路由。 |
| 构建主机 | .NET SDK **11.0.101**（由 `global.json` 固定）、Python **3.10+**、git 以及网络访问或已填充的 `tmp/native-supply-cache`。PowerShell 7 可选。 |

发布流水线支持这些 RID：`win-x64`、`linux-x64`、`linux-arm64`、`osx-x64` 与 `osx-arm64`。只支持固定的 MsQuic 2.6.5 OpenSSL 运行时；不要替换为其他版本或针对特定硬件的构建。自包含应用不要求目标机器安装 .NET 运行时。

## 便携归档布局

每个桌面归档解压后位于一个顶层文件夹：

```text
cli/                      lingran 客户端可执行文件与托管依赖
server/                   Lingran.ServerHost 可执行文件与托管依赖
desktop/                  Lingran.Desktop 应用（与 CLI 相同的客户端运行时）
config/                   server.example.json 与 client.example.json 模板
service/README.md         可选的 ServerHost 服务管理参考
licenses/                 许可、第三方声明、本地运行时来源、NuGet 文本
README.md                 含绝对路径的归档专用快速开始
smoke.py                  校验与本地回环冒烟脚本（Python 3.10+）
manifest.json             版本、源码提交、运行时固定值与载荷哈希
sbom.cdx.json             随包 NuGet 包的 CycloneDX SBOM
SHA256SUMS                所有载荷文件的哈希
```

Windows x64 归档还包含 `smoke.ps1`，它是指向 `smoke.py` 的薄 PowerShell 包装，因此同样需要 Python 3.10+。Linux 与 macOS 归档在应用本地携带固定的 MsQuic 库；Windows 在 `cli/`、`server/` 与 `desktop/` 中携带固定的 `msquic.dll`、`wintun.dll`、`WinDivert.dll` 与 `WinDivert64.sys`，并在 `licenses/` 中携带 `WinDivert-LICENSE.txt`、`WinDivert-NOTICE.txt`、`WinDivert-PROVENANCE.txt` 与 `WinDivert-SHA256SUMS`。`licenses/NuGet/INDEX.md` 与 `licenses/NuGet/<package-id>/<version>/` 保存逐包的许可声明与 SPDX 文本。

### 为什么 Wintun 与 WinDivert 同时存在

Wintun 与 WinDivert 服务于不同的 Windows 数据路径，不能互相替代：

- **Wintun 0.14.1** 创建 Windows 上代理 TUN 捕获使用的 TUN 虚拟网卡（CLI、桌面端与移动端 Windows 运行时）。它承载该适配器上的 IP 包；宿主通过 NetTCPIP/PowerShell 与 TUN 事务日志应用地址、MTU、路由以及限定范围的 ICMP 防火墙允许。
- **WinDivert 2.2.2** 在不创建网卡的情况下于 Windows 网络栈下方捕获并重新注入数据包。它支撑 raw FastTCP 客户端/服务端载体承载 TCP、UDP 与 ICMP echo。代理 TUN 不使用 WinDivert。

因此 Windows x64 归档在每个应用旁同时分发两者的官方未修改文件。加载任一内核驱动都需要提升的 Administrator 令牌；普通代理使用不会加载它们。WinDivert 上游为 `LGPL-3.0-only OR GPL-2.0-only` 双许可，Lingran 选择 `LGPL-3.0-only`，并在 `licenses/` 中包含逐字上游许可文本（LGPLv3、GPLv3 与 GPLv2）、署名声明、来源记录、哈希以及上游源码/书面要约说明。Wintun 0.14.1 仍按 Wintun Prebuilt Binaries License 分发。以上是已落实的许可记录，不代表已完成正式法务审查。

## 校验归档

在解压后的目录中运行，确认每个文件都与 `SHA256SUMS` 和 `manifest.json` 匹配：

```bash
python smoke.py
python smoke.py --skip-loopback   # 仅静态、manifest、SBOM 与配置检查
python smoke.py --skip-run        # 交叉构建归档的静态/归档/格式检查
```

完整冒烟不需要 root 或外部网络；它会用临时合成 PKI/令牌在回环上启动本地 ServerHost，并检查默认 StreamCore 与 TLS-TCP 回退路径（缺少前置条件时 FastTCP raw 被跳过）。`--skip-loopback` 仍会运行帮助与 `check-config` 检查。Windows 用户可从包装脚本运行 `pwsh -NoProfile -File smoke.ps1 -Bundle <解压目录>`；它把相同参数转发给 `smoke.py`。

## 下载或构建

可用时，可以从项目发布的产物获取桌面归档。要从源码构建，请先安装固定版本的 .NET SDK 与 Python，然后运行：

```bash
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/lingran-1.0.0-linux-x64 \
  --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

把 `linux-x64` 替换为其他受支持的 RID。对于相同的暂存输入构建可复现；除非传入 `--allow-dirty`，否则会拒绝有未提交改动的受跟踪文件，并把源码提交记录到 `manifest.json`。默认输出到 `artifacts/release/`，包含解压后的 bundle、归档与 `.sha256` 校验文件。可用 `--native-dir <dir>` 提供预暂存的本地输入；`--offline` 只使用缓存，`--archive` 接受预下载或本地构建的 MsQuic 归档。MsQuic 暂存由 `native/msquic/manifest.json` 固定，并由 `scripts/ci/stage-msquic.py` 完成。

Android 与 iOS 包单独组装：

```bash
python packaging/release/package_mobile.py --kind android --apk <debug-signed-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned-app> --output-dir dist
```

它们需要对应移动工具链已构建好的 APK 或未签名模拟器应用。配置与签名限制见 [Android 客户端](android-client.md)与 [iOS 客户端](ios-client.md)。

## 首次运行配置

- **服务器：** 把 `config/server.example.json` 复制到绝对部署路径，替换示例主机名与允许列表，并签发 bearer 令牌。把 PKI 文件放到对应位置，私钥仅属主可读。Unix 上对 `server.pem` 与 `server-key.pem` 执行 `chmod 600`；Windows 上只允许你的账户、`SYSTEM` 与 `Administrators`。见[快速开始](quick-start.md)与[服务器配置](server.md)。
- **客户端：** 把 `config/client.example.json` 复制为 `client.json`，设置端点主机名，并把令牌放入模板指定的环境变量。要启用 FastTCP raw，需在两端设置相同的 `LINGRAN_FASTTCP_ADMISSION_KEY`；否则 raw 会警告并跳过。传入签署服务器证书的 CA 作为 `--trust-root`。`client.json` 中不要包含原始令牌或私钥。见[客户端配置](client.md)。
- **捕获与可选模式：** `mode` 为 `split` 或 `full` 的 `tun` 配置段会让 CLI 自动启动 TUN 宿主，桌面端提供同样的全局/分流选择；`--tun-state-dir` 在所有平台均可选，而 `--tun-adapter`、`--tun-create` 与 `--tun-wintun-dll` 是 Windows 专用的可选控制项。Android 与 iOS 从同一客户端 JSON 运行全局隧道 VPN。系统代理集成与 Linux 网络调优仍为显式 opt-in。FastTCP raw 与 `lossyWan` 属于默认单节点三级链，缺少共享密钥或 raw 设备/权限时会警告并跳过。见[协议与模式](protocols.md)、[Windows TUN](windows-tun.md) 与 [TUN 与 VPN](tun.md)。

## 可选主机功能

- **服务管理：** `ServerHost service install|uninstall|status` 可把服务器注册到 systemd、launchd 或 Windows 服务控制管理器；这需要提升权限，解压时不会自动执行。见[服务器配置](server.md)。
- **系统代理：** `lingran run` 可用同意参数与日志显式应用系统代理事务；用 [CLI 参考](cli.md) 中的命令恢复或还原。
- **Linux 网络调优：** `lingran network-tuning apply|status|restore` 只修改 `net.ipv4.tcp_wmem` 与 `net.ipv4.tcp_rmem` 上限（最高 32 MiB），需要 root 与 `--consent`。
- **Raw FastTCP：** 单节点链的默认中间层，使用 `lossyWan`，端口默认为 `quicStream.port + 1`（可覆盖），并承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。两端需设置相同的 `LINGRAN_FASTTCP_ADMISSION_KEY`，并具备 Linux TUN 加 CAP_NET_ADMIN/root，或 Windows 上随包的 WinDivert 2.2.2 x64 DLL 与驱动及提升权限（加载时校验，可用显式 `winDivertDllPath` 覆盖位置）。缺少前置条件时会记录清晰警告并自动回退到 StreamCore/TLS-TCP；显式 `fastTcpRaw` 覆盖、opt-out 与遗留 raw-only 模式仍然支持。

## 安全与限制

便携归档未签名，也不是安装器。证书文件、私钥、令牌存储与 TUN 状态目录应仅属主可访问。绝不要关闭证书校验、对 StreamCore/TLS-TCP 启用旧版 `--tls12-compatibility`，或把回环代理监听器暴露到局域网接口。当前范围见[安全与信任](security.md)与[发布说明中的已知限制](release-notes.md)。

## 许可

Lingran 以 AGPL-3.0-only 授权；见 [LICENSE](../../LICENSE) 与[第三方声明](../legal/THIRD-PARTY-NOTICES.md)。本地运行时来源见 [MsQuic 来源记录](../legal/msquic-PROVENANCE.md)与[本地运行时来源记录](../legal/native-PROVENANCE.md)。

---

**简体中文** | [English](../en/install.md)
