# 安装与运行时要求

[English](../en/install.md) | **简体中文** · [文档索引](index.md)

> [!IMPORTANT]
> 目前没有带标签的 v1.0.0 发布、安装器、MSI、软件包或系统服务。当前可以从 **Windows x64 参考包** 运行 Tsubasa-Sharp，或在 Windows、Linux 或 macOS 上从源码构建并发布。本手册的 Windows x64 手工验证使用自包含发布与固定版本 MsQuic DLL；macOS 原生证据来自 CI。

## 你需要什么

| 要求 | 说明 |
| :--- | :--- |
| **.NET SDK 11.0.101** | 由 `global.json` 固定；项目目标框架为 `net11.0`。从源码构建或发布时需要。 |
| **Python 3.10+** | 用于 `scripts/ci/stage-msquic.py`、文档检查与打包辅助脚本。 |
| **PowerShell 7**（`pwsh`） | Windows x64 打包脚本需要。 |
| **MsQuic 2.6.5 OpenSSL 运行时** | Windows 为应用本地 `msquic.dll`，Linux 为 `libmsquic.so.2`，macOS 为 `libmsquic.dylib`。不随仓库提交；用 `scripts/ci/stage-msquic.py` 暂存固定产物，或提供官方 Windows/Linux 包。Linux 还需要 `libssl3t64` 和 `libnuma1`。固定的 macOS dylib 是自构建的发布资产，部署目标为 macOS 13。 |
| **TLS 材料** | 服务端证书和私钥，以及供客户端使用的 PEM 信任根包。见[服务端配置](server.md#证书)。 |
| **Wintun 0.14.1**（可选） | 仅显式 Windows TUN 模式需要；使用与进程架构匹配的 `wintun.dll`。 |

### 平台状态

| 平台 | 当前支持 |
| :--- | :--- |
| **Windows x64** | 可运行的客户端和服务端；存在参考包与原生门控回环测试。本手册的手工验证仅为本地 Windows x64。 |
| **Linux x64** | CI 在 Ubuntu 24.04 x64 上执行源码构建、发布、暂存固定运行时与原生门控测试。不声明已完成 Linux 运维资格验证。 |
| **macOS（arm64 / x64）** | 使用匹配的固定自构建 MsQuic 2.6.5 dylib 从源码构建并发布（`osx-arm64` 或 `osx-x64`；部署目标 macOS 13）。CI 在 macOS 15 arm64 与 Intel 上运行原生门控 QUIC-STREAM/1 测试：完整运行 `QuicStreams.Tests` 与 `CLI.Tests` 项目，以及选中的 ServerHost 原生组 4 项测试，且这些组均无跳过。H3 ServerHost/Cover 原生组只在 Windows/Ubuntu 运行。不提供 macOS 应用包或安装器。 |
| **Windows ARM64 / Linux ARM64** | 仅交叉构建；原生门禁不执行它们。 |
| **Android、iOS、OpenWrt** | Android 有构建已验证的客户端基础（源码构建的 APK/AAB 通过已记录的直接 Release 构建、签名、对齐、清单、托管运行时与原生库固定值检查；head `e7e0beae` 上的 CI run `52746219529` 全部 11 个作业通过，包括 `android-build` 作业 `163251690655`），但尚未在设备或模拟器上做运行时验证。它从应用私有 `files/l3`（`client.json`、`trust-roots.pem`、可选 `secrets/<name>`）加载共享客户端 v1 配置，在固定的 MsQuic 2.6.5 OpenSSL 预检通过后安装真实 `L3QuicTunClient`/`L3QuicClientSession`，应用感知捕获的 TUN 路由与有界运行时故障重连；配置缺失/无效或原生预检失败时失败关闭，已安装客户端在应用进程重启前不会重新加载。iOS 有客户端基础：包含 App Group 的 L3 配置/信任根/凭据加载、生产 `NETunnelProviderManager` 控制器、基于 `NEPacketTunnelFlow` 的 NetworkExtension 数据包隧道 provider，以及 CI 构建的固定静态 MsQuic/OpenSSL 归档；其未签名模拟器应用与内嵌 `.appex` 在 CI 构建，55 个托管测试通过。尚未在设备或模拟器上运行，未签名/未配置 provisioning，操作者仍需把配置文件放入 App Group 容器（配置缺失或无效时失败关闭）。不交付完整的移动 VPN 应用、OpenWrt 应用、原生软件包或路由器移植。见 [Android 客户端基础](android-client.md) 与 [iOS 客户端基础](ios-client.md)。 |

## 方式 A：Windows x64 参考包

仓库包含一个受跟踪的打包切片，用于生成自包含的 CLI 与 ServerHost 目录，将固定版本的 MsQuic 和 Wintun 放在程序旁边，并生成 ZIP、清单、SBOM 和校验和。它是参考交付物，不是安装器或发布门禁。

在干净的受跟踪工作树中，使用 PowerShell 7、Python 3.10+ 和固定 SDK：

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 `
  -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 `
  -Bundle .\artifacts\windows-x64\tsubasa-sharp-<version>-win-x64
```

也可以用 `-MsQuicPath <msquic.dll>` 代替 NuGet 包。解压后是一个顶层目录，包含 `manifest.json`、`sbom.cdx.json`、`SHA256SUMS`、`licenses/`、`cli/` 与 `server/`。`cli/` 中是 `tsubasa.exe`，`server/` 中是 `TsubasaSharp.ServerHost.exe`。每个应用目录还各自带有 `msquic.dll`（固定的 MsQuic 2.6.5 OpenSSL）和 `wintun.dll`（0.14.1，仅暂存，smoke 脚本不会使用），以及自包含的 .NET 运行时文件。两个应用都不需要另行安装 .NET 运行时。构建器用仓库当前版本命名包目录；目前没有 v1.0.0 标签。输入、目录结构与限制见 [packaging README](../../packaging/windows-x64/README.md)。

## 方式 B：从源码构建并发布

### 1. 构建二进制文件

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
```

只构建面向用户的主程序：

```powershell
dotnet build src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj -c Release
dotnet build src/TsubasaSharp.ServerHost/TsubasaSharp.ServerHost.csproj -c Release
```

### 2. 暂存固定版本的 MsQuic 运行时

选择将执行二进制文件的机器的运行时标识符（`win-x64`、`linux-x64`、`win-arm64`、`linux-arm64`、`osx-arm64` 或 `osx-x64`）。辅助脚本会校验固定的哈希，并写入被忽略的目录：

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
# Windows 文件：tmp/native-staged/msquic.dll
```

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
# Linux 文件：tmp/native-staged/libmsquic.so.2
```

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
# macOS 文件：libmsquic.dylib，以及 libmsquic.2.dylib 与 libmsquic.2.6.5.dylib 别名
# Intel Mac 使用 --rid osx-x64。
```

加 `--offline` 可使用之前缓存的包，或用 `--archive` 提供本地归档。原生文件不随仓库提交。

### 3. 发布可运行的主程序

Windows x64 自包含 CLI 与服务端：

```powershell
dotnet publish src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj -c Release -r win-x64 --self-contained true -o out/cli -p:PublishReadyToRun=false -p:ErrorOnDuplicatePublishOutputFiles=false
dotnet publish src/TsubasaSharp.ServerHost/TsubasaSharp.ServerHost.csproj -c Release -r win-x64 --self-contained true -o out/server -p:PublishReadyToRun=false -p:ErrorOnDuplicatePublishOutputFiles=false
Copy-Item tmp/native-staged/msquic.dll out/cli/msquic.dll -Force
Copy-Item tmp/native-staged/msquic.dll out/server/msquic.dll -Force
```

发布后的可执行文件是 `out/cli/tsubasa.exe` 和 `out/server/TsubasaSharp.ServerHost.exe`。在 Windows 上，框架依赖的 `dotnet run` 或 apphost 可能先从 .NET 共享运行时加载较旧的 `msquic.dll`，再考虑应用本地副本。优先使用自包含发布或参考包，以确保使用固定的 2.6.5 运行时。

在 Linux 上使用 `-r linux-x64 --self-contained true` 发布，并把 `tmp/native-staged/libmsquic.so.2` 复制到每个可执行文件旁边。请先安装 `libssl3t64` 和 `libnuma1`。在 macOS 上使用 `-r osx-arm64` 或 `-r osx-x64` 加 `--self-contained true` 发布，暂存同一 RID 的运行时，再把暂存的 `libmsquic*.dylib` 文件复制到每个可执行文件旁边。固定 macOS dylib 的部署目标为 macOS 13。

## TLS 材料与权限

在快速开始之前，准备：

| 文件 | 用途 | 权限 |
| :--- | :--- | :--- |
| `ca.pem` | 信任根包，经 `--trust-root` 传给 QUIC 客户端。加密 DNS 需要单独的 `--dns-trust-root` 信任包来信任 DNS 端点证书（见[客户端配置：DNS](client.md#dns)）；只有该文件确实包含该 DNS 服务器的签发根时才可用于 DNS。UTF-8 PEM，包含 1–64 个 `CERTIFICATE` 块，至多 1 MiB。 | 按环境要求保护。 |
| `server.pem` | 客户端所连接主机名的叶子证书，包含匹配的 SAN 与 `serverAuth` EKU，由客户端信任的 CA 签发。 | 仅所有者可访问。 |
| `server-key.pem` | `server.pem` 的私钥。 | 仅所有者可访问。 |
| 令牌存储目录 | 保存仅含摘要的 `bearer-tokens.json`。 | 仅所有者可访问的目录。 |

在 Unix 上执行 `chmod 600 <tsubasa-dir>/pki/server.pem <tsubasa-dir>/pki/server-key.pem` 和 `chmod 700 <tsubasa-dir>/tokens`（把 `tokens` 换成你的令牌存储路径）。在 Windows 上把证书、私钥和令牌存储目录的 ACL 限制为当前用户、`SYSTEM` 和 `Administrators`；两个 TLS 文件的 `icacls` 复制即用命令见[快速开始：保护 TLS 文件](quick-start.md#保护-tls-文件)。ServerHost 在加载证书和私钥之前都会检查权限，并拒绝过宽的 ACL；即使权限过宽的是证书文件，错误也可能提到私钥。仅限制文件夹不能替代这些文件检查。

本演练使用手动 PEM 文件，请从自己的 CA 或公共 CA 取得证书。schema 也支持 `acme`，ServerHost 会在显式配置后组合宿主自持的 ACME 生命周期；但公共 CA 签发与实时 DNS 验证尚未经过资格验证，也没有专用的 ACME CLI 管理命令。见[服务端配置](server.md#证书)。

## 验证二进制文件

```powershell
.\tsubasa.exe help
.\TsubasaSharp.ServerHost.exe --help
```

`tsubasa` 成功或正常退出时返回 `0`，配置或运行时检查失败返回 `1`，用法错误返回 `2`。错误以 `error: <code> [<json-path>]: <message>` 写入 stderr。

## 可选组件

- **Windows TUN：** 把 `wintun.dll`（0.14.1）放在可执行文件旁边，或用 `--tun-wintun-dll` 提供绝对路径；并从提升权限的终端运行。本产品不安装驱动。见 [Windows TUN 显式启用](windows-tun.md)。
- **系统代理：** 不需要额外二进制文件，但需要配置和按次同意的参数。尚未验证真实的操作系统代理变更。
- **Linux 网络调优：** `network-tuning apply/restore` 需要 root 和 `--consent`；见[协议与平台辅助功能](protocols.md#平台辅助功能显式启用)。

## 下一步

继续阅读[快速开始](quick-start.md)，或查看[服务端配置](server.md)与[客户端配置](client.md)参考。

---

[English](../en/install.md) | **简体中文** · [文档索引](index.md)
