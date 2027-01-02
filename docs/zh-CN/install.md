# 安装与运行时要求

**简体中文** | [English](../en/install.md) · [文档索引](index.md)

> [!IMPORTANT]
> 版本元数据为 **1.0.0**，CI 会构建 Windows x64、Linux x64/arm64 与 macOS x64/arm64 的可复现便携归档，以及分别标注的 Android 调试签名预览和 iOS 模拟器预览。它们是未签名便携归档，不是安装器、MSI/DEB/RPM/PKG 软件包、已交付或经资格验证的系统服务，也不是带标签/已发布的 GitHub Release。桌面归档在 `service/README.md` 中说明可选的 C# ServerHost `service` 命令（systemd、launchd、Windows SCM）；归档不会安装服务，其真实服务管理器安装与运行时也未经资格验证。不声明生产资格。工作流定义描述了这些构建/打包任务；`e5dfbe80` 没有托管 `ci.yml` 运行，所以本候选下的产物与任务状态均未验证。见[发布说明](release-notes.md)与[发布检查清单](release-checklist.md)。

## 需要什么

| 要求 | 说明 |
| :--- | :--- |
| **便携归档** | Windows x64 为 `lingran-1.0.0-<rid>.zip`，Linux/macOS 为 `.tar.gz`。每个归档包含版本 1.0.0 的自包含 CLI、ServerHost 与 Desktop 预览，目标机无需另行安装 .NET 运行时。 |
| **.NET SDK 11.0.101** | 由 `global.json` 固定；项目目标为 `net11.0`。仅在从源码构建或打包时需要。 |
| **Python 3.10+** | 每个归档内的 `smoke.py`、`scripts/ci/stage-msquic.py`、文档检查与打包辅助脚本使用。归档 smoke 仅用标准库。 |
| **PowerShell 7**（`pwsh`） | 可选：仅用于 Windows 归档内的 `smoke.ps1` 脚本；它是转发到 `smoke.py` 的薄包装器，仍需 Python 3.10+（跨平台 `smoke.py` 使用 Python）。 |
| **MsQuic 2.6.5 OpenSSL 运行时** | 每个桌面归档都在应用本地附带 `msquic.dll`、`libmsquic*.so*` 或 `libmsquic*.dylib`；不提交到 git。Linux 还需要系统包 `libssl3t64` 与 `libnuma1`（Ubuntu 24.04 名称）。固定的 macOS dylib 部署目标为 macOS 13。 |
| **TLS 材料** | 服务器证书与私钥，以及给客户端使用的 PEM 信任根包。见[服务器配置](server.md#证书)。 |
| **Wintun 0.14.1**（可选） | Windows 归档在每个应用旁暂存 `wintun.dll`，供显式旧版 Windows TUN 启用；普通代理使用与归档 smoke 不会加载它。L3 Windows 客户端后端通过自己的显式 L3 启用项使用同一驱动。 |

### 平台状态

| 平台 | 分发与支持 |
| :--- | :--- |
| **Windows x64** | `lingran-1.0.0-win-x64.zip`（CLI、ServerHost、Desktop 预览），应用本地附带 MsQuic 2.6.5 OpenSSL 与 Wintun 0.14.1。`packaging` CI 任务定义为运行完整 Windows 归档 smoke，包括回环流程；`e5dfbe80` 没有托管 `ci.yml` 运行。不是签名安装器；可选 C# ServerHost `service` 命令见 `service/README.md`（不会自动安装，也未经运行时资格验证）。 |
| **Linux x64 / arm64** | `lingran-1.0.0-linux-x64.tar.gz` 与 `lingran-1.0.0-linux-arm64.tar.gz`（CLI、ServerHost、Desktop 预览），附带固定的 MsQuic `.so` 文件与可执行权限。需要 `libssl3t64` 与 `libnuma1`。`packaging` CI 任务定义为在对应 Ubuntu 运行器上运行两个 RID；`e5dfbe80` 未验证。可选的 C# ServerHost `service` systemd 命令见 `service/README.md`（不会自动安装，也未经运行时资格验证）。不声明 Linux 运维/生产资格。 |
| **macOS x64 / arm64** | `lingran-1.0.0-osx-x64.tar.gz` 与 `lingran-1.0.0-osx-arm64.tar.gz`（CLI、ServerHost、Desktop 预览），附带固定、自构建的 MsQuic 2.6.5 dylib（macOS 13 部署目标）。`packaging` CI 任务定义为在 macOS 15 arm64/Intel 上分别运行两者；`e5dfbe80` 未验证。归档未签名且未公证；不提供 `.app` 应用包或签名安装器。可选的 C# ServerHost `service` 命令可渲染/安装 launchd LaunchDaemon（见 `service/README.md`）；归档不会自动安装，真实 launchd 安装与运行时未经资格验证。 |
| **Windows ARM64** | 不在 v1.0.0 分发矩阵内。源码构建/交叉构建支持仍见[开发与测试](development.md)。 |
| **Android 预览** | 工作流定义为将 Release APK 打包为 `lingran-1.0.0-android-preview.zip`，明确标注为 `android-debug-signature`，不是发布签名，也不可用于 Play 上架。仅执行构建、签名、16 KB 对齐、badging 与固定原生库检查；**`e5dfbe80` 没有托管运行，也不声明设备或模拟器运行时验证**。 |
| **iOS 模拟器预览** | 工作流定义为将未签名 `iossimulator-arm64` `.app` 与内嵌数据包隧道 `.appex` 打包为 `lingran-1.0.0-ios-simulator-unsigned.zip`。仅托管测试/构建/静态 bundle 检查；**`e5dfbe80` 没有托管运行，也不声明 Apple 签名、provisioning profile、真机 IPA、App Store 上传或设备/模拟器运行时验证**。 |

## 方式 A：使用便携归档（推荐）

v1.0.0 打包流水线受跟踪于 [packaging/release](../../packaging/release/README.md)。目前没有带标签发布版本或 `e5dfbe80` 的托管产物；在通过验证的 CI 运行后，从确切提交对应的 `release-index` 产物中取得当前 RID 的归档。工作流定义 `packaging`、`android-build` 与 `ios-build` 上传产物，`release-index` 校验全部七个资产并生成 `release-manifest.json` 与顶层 `SHA256SUMS`；这些任务在 `e5dfbe80` 上尚未运行。

| 目标 | 归档 |
| :--- | :--- |
| Windows x64 | `lingran-1.0.0-win-x64.zip` |
| Linux x64 | `lingran-1.0.0-linux-x64.tar.gz` |
| Linux arm64 | `lingran-1.0.0-linux-arm64.tar.gz` |
| macOS x64 | `lingran-1.0.0-osx-x64.tar.gz` |
| macOS arm64 | `lingran-1.0.0-osx-arm64.tar.gz` |
| Android 预览 | `lingran-1.0.0-android-preview.zip` |
| iOS 模拟器预览（未签名） | `lingran-1.0.0-ios-simulator-unsigned.zip` |

解压桌面归档后得到一个顶层目录 `lingran-1.0.0-<rid>/`，包含：

```text
lingran-1.0.0-<rid>/
  cli/       lingran[.exe] + self-contained runtime + pinned MsQuic files
  server/    Lingran.ServerHost[.exe] + self-contained runtime + pinned MsQuic files
  desktop/   Lingran.Desktop[.exe] + self-contained runtime + pinned MsQuic files
  config/    server.example.json, client.example.json
  service/   README.md，说明可选 C# ServerHost 服务命令（无辅助脚本）
  licenses/  AGPL-3.0-only license, THIRD-PARTY-NOTICES, MsQuic/OpenSSL provenance,
             NuGet/INDEX.md + NuGet/<package>/<version>/ license texts and NOTICE.txt
  manifest.json, sbom.cdx.json, SHA256SUMS
  README.md, smoke.py
```

Windows 归档还包含 `smoke.ps1`；各平台的 `service/` 目录只包含 `README.md`，说明 C# ServerHost `service` 命令。桌面归档在每个 Windows 应用旁带有 `wintun.dll`。在解压目录内验证：

```bash
python smoke.py
```

它会检查每个 `SHA256SUMS` 条目、清单负载哈希、逐包 NuGet 许可证与 SBOM 声明（不允许 `NOASSERTION`）、配置模板、CycloneDX SBOM 引用、原生固定值与二进制架构，随后运行归档内 CLI `help`、ServerHost `--help`、客户端模板 `check-config`，以及仅使用临时合成 PKI/令牌的本地 SOCKS5 -> StreamCoreV1 -> TCP echo 回环流程。默认回环模板是带同端口 T1/TLS-TCP 回退的 StreamCoreV1（UDP）；smoke 读取 ServerHost 的 `streamcore:` 或 `tcp-fallback:` 端口行，而不是固定的旧载体字符串。使用 `python smoke.py --skip-loopback` 可只做静态与命令检查，不启动本地进程。程序还会校验 `service/README.md` 并运行 `service --help`（只校验 README/help，不执行真实服务安装）。Desktop 预览在这里只做静态验证，smoke 不会启动 GUI；请在图形会话中启动它。**候选状态（release-prep，2027-01-02）：** 检出的 `smoke.py`、`smoke.ps1`、`release_index.py`、模板与 bundle README 匹配 StreamCoreV1 + T1/TLS-TCP；两份打包配置模板现在显式写出 `profile: streamCoreV1` 与 `tcpFallback: true`，且不含 `fastTcpRaw` 块。先前只读审计记录了干净 `e5dfbe80` 上的本地 `win-x64` 构建与完整归档 smoke；release-prep 在模板/文档改动后没有重建该归档。其他四个桌面 RID、七归档 release index、移动打包与 `e5dfbe80` 上的托管 CI 仍未验证，且未创建 tag 或 Release。smoke 不启动 Desktop GUI，也不通过阻断 UDP 验证 T1 回退。

> [!WARNING]
> 随附的 `server.example.json` 会按平台渲染为校验器要求的绝对部署路径（Linux/macOS 为 `/etc/lingran/...`，Windows 为 `C:/ProgramData/Lingran/...`）。请替换 `edge.example.com` 并提供自己的证书/令牌材料；如果选择其他部署根目录，请同步修改三处路径。`check-config` 与 `serve` 要求绝对路径。客户端模板没有路径字段。

Android 与 iOS 预览 zip 是独立产物，各自包含 `manifest.json`、`sbom.cdx.json`、`SHA256SUMS`、`licenses/` 与 README，不属于桌面归档。配置方式与全部运行时限制见 [Android 客户端基础](android-client.md) 与 [iOS 客户端基础](ios-client.md)。

任何归档都不会安装 systemd 单元、Windows 服务、安装器、卸载器、自动更新、防火墙规则，也不会修改操作系统代理或 DNS。macOS L3 LaunchDaemon 辅助功能是显式的操作者命令，解压时不会安装任何内容。可选的 C# ServerHost `service install|uninstall|status` 命令（systemd、launchd 与 Windows SCM）见 `service/README.md`，必须显式运行；归档 smoke 只校验 `service/README.md` 与 `service --help`（C# 单元测试使用 fake runner/filesystem），不验证真实服务安装或运行时。接下来请看[快速开始](quick-start.md)。

## 方式 B：从源码构建与打包

### 1. 构建二进制

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
```

只构建用户宿主：

```powershell
dotnet build src/Lingran.Cli/Lingran.Cli.csproj -c Release
dotnet build src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release
dotnet build src/Lingran.Desktop/Lingran.Desktop.csproj -c Release
```

### 2. 构建 v1.0.0 便携归档

在干净的受跟踪代码树中，使用 Python 3.10+ 与固定 SDK（可联网，或已有填充好的 `tmp/native-supply-cache`）：

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/lingran-1.0.0-linux-x64 \
  --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

`--rid` 接受 `win-x64`、`linux-x64`、`linux-arm64`、`osx-x64` 或 `osx-arm64`。构建器通过 `scripts/ci/stage-msquic.py` 暂存并校验固定的 MsQuic 输入，将每个应用自包含发布（`DebugType=None`、`DebugSymbols=false`、`PublishReadyToRun=false`），用固定文件替换运行时包自带的任何 MsQuic 二进制，复制许可证/模板，并生成 `manifest.json`、`sbom.cdx.json`、`SHA256SUMS`、确定性归档与 `.sha256` 旁文件。`--native-dir`、`--offline`、`--archive` 与 `--dotnet` 供受控环境使用。代码树有未提交改动时默认拒绝构建；仅本地非再分发试验可传 `--allow-dirty`。

Windows x64 归档由同一构建器直接构建（见上文第 2 步）：

```powershell
python packaging/release/build.py --rid win-x64 --output-dir artifacts/windows-x64
```

输出被 git 忽略。资产矩阵、可复现性说明、手工原生暂存、移动预览打包与汇总索引见 [packaging/release/README.md](../../packaging/release/README.md)。

### 3. 手工发布与暂存（单个应用）

`scripts/ci/stage-msquic.py --rid <rid> --out-dir tmp/native-staged` 校验固定哈希并写出对应原生文件。单独发布一个应用：

```powershell
dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained true -o out/cli -p:PublishReadyToRun=false -p:ErrorOnDuplicatePublishOutputFiles=false
Copy-Item tmp/native-staged/msquic.dll out/cli/msquic.dll -Force
```

发布的可执行文件是 `out/cli/lingran.exe`（Unix 无 `.exe`）。用相同参数可发布 `Lingran.ServerHost` 与 `Lingran.Desktop`。在 Windows 上，框架依赖的 `dotnet run` 或 apphost 可能先从 .NET 共享运行时加载较旧的 `msquic.dll`，再考虑应用本地副本；优先使用自包含归档。Linux 上把暂存的 `libmsquic.so*` 文件复制到各可执行文件旁，并安装 `libssl3t64`/`libnuma1`；macOS 上把暂存的 `libmsquic*.dylib` 复制到各可执行文件旁。确切的固定文件见 `native/msquic/manifest.json`，用 `scripts/ci/stage-msquic.py` 暂存（`--offline` 使用缓存；`--archive` 提供本地产物）。

## TLS 材料与权限

开始快速开始前，请准备：

| 文件 | 用途 | 权限 |
| :--- | :--- | :--- |
| `ca.pem` | 作为 `--trust-root` 传给 QUIC 客户端的信任根包。加密 DNS 需要单独的 `--dns-trust-root` 包来信任 DNS 端点证书（见[客户端配置：DNS](client.md#dns)）；仅当该文件确实包含 DNS 服务器的签发根时，才可用于 DNS。UTF-8 PEM，包含 1–64 个 `CERTIFICATE` 块，最大 1 MiB。 | 按你的环境保护。 |
| `server.pem` | 面向客户端连接主机名的叶证书，包含匹配 SAN 与 `serverAuth` EKU，并由客户端信任的 CA 签发。 | 仅属主可读。 |
| `server-key.pem` | `server.pem` 的私钥。 | 仅属主可读。 |
| 令牌存储目录 | 保存仅含摘要的 `bearer-tokens.json`。 | 仅属主可访问（目录 700）。 |

服务端 JSON 中的路径（`certificate.certificate.path`、`certificate.privateKey.path`、`quicStream.tokenStoreDirectory`、`l3.tokenStoreDirectory`、`l3.stateDirectory`，以及适用时的 cover `rootDirectory` 与 `stateDirectory`）必须是**绝对路径**。证书/私钥路径直接解析，不使用 `--secret-file-root`。`token issue --store` 参数也必须是绝对路径。

在 Unix 上运行 `chmod 600 pki/server.pem pki/server-key.pem` 并保持令牌目录为 `700`。在 Windows 上，把两个 TLS 文件与令牌存储 ACL 限制为当前用户、`SYSTEM` 与 `Administrators`；ServerHost 会直接检查证书与密钥权限并拒绝过宽的 ACL（即使证书文件权限过宽，错误也可能指向私钥）。可直接复制的 `icacls` 命令见[快速开始：保护 TLS 文件](quick-start.md#保护-tls-文件)。

为本演练从自有 CA 或公共 CA 获取证书（manual PEM 文件）。schema 也支持 `manualPfx`、`selfSigned`（`acknowledgeRisk: true`，临时且高风险）与 `acme`；ServerHost 组合了带显式同意设置的宿主自有 ACME 生命周期，但公共 CA 签发与实时 DNS 验证尚未资格验证，也没有专用 ACME CLI 管理。见[服务器配置](server.md#证书)。

## 验证二进制

```powershell
.\cli\lingran.exe help
.\server\Lingran.ServerHost.exe --help
```

Unix 上使用 `./cli/lingran help` 与 `./server/Lingran.ServerHost --help`。`lingran` 成功或干净退出返回 `0`，配置或运行时检查失败返回 `1`，用法错误返回 `2`。错误以 `error: <code> [<json-path>]: <message>` 写到 stderr。完整命令与参数列表见 [CLI 参考](cli.md)。

## 可选扩展

- **Windows TUN（旧版）：** `wintun.dll`（0.14.1）已暂存在每个 Windows 应用旁；显式 TUN 模式仍需管理员权限终端、配置和系统侧设置。归档 smoke 不会执行它。见 [Windows TUN 显式启用](windows-tun.md)。
- **QUIC-L3/1 原始 IP 宿主：** 客户端使用显式 `l3` 配置与 `--l3 --l3-state-dir`；服务端使用 Linux 或 macOS 14+ 内核网关，或带 WinDivert 2.2.2 的 Windows WinDivert Model R2 网关。官方 WinDivert 2.2.2 采用 LGPLv3/GPLv2 双许可，获准在落实并验证许可文本/声明/源码获取/可替换库义务后随 Windows 包分发；本代码树的打包/声明尚待落地，在此之前目录仍由操作者提供。见 [QUIC-L3/1 宿主显式启用](l3-host.md)。
- **系统代理：** 不需要额外二进制；需要配置与单次运行的同意标志。尚未验证真实操作系统代理变更。
- **Linux 网络调优：** `network-tuning apply/restore` 需要 root 加 `--consent`；见 [CLI 参考](cli.md)。
- **系统服务：** 不预装；ServerHost 与 CLI 默认是前台进程。在 macOS 上，`ServerHost service render|install|status|uninstall` 是未签名、显式启用且仅针对 L3 的 LaunchDaemon 辅助功能（见 [L3 宿主](l3-host.md#macos-launchdaemon-服务辅助命令)）；其受控真实 launchd ServerHost 生命周期门禁已在 CI `53011403330` 通过，但守护进程下的路由化客户端流量、签名软件包与通用服务管理仍未证明。 可选的 C# ServerHost `service install|uninstall|status` 命令管理 systemd、launchd 与 Windows SCM（见 `service/README.md`）；不附带 shell 或 PowerShell 辅助脚本。归档 smoke 不验证真实服务管理器安装与运行时。

## 后续步骤

继续阅读[快速开始](quick-start.md)，在 [CLI 参考](cli.md)中查询参数，或阅读[服务器配置](server.md)与[客户端配置](client.md)。

---

**简体中文** | [English](../en/install.md) · [文档索引](index.md)
