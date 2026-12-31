# 开发与测试

[English](../en/development.md) | **简体中文** · [文档索引](index.md)

本页面向贡献者与从源码构建的操作者。面向用户的安装步骤见[安装](install.md)与[快速开始](quick-start.md)。

## 前置要求

- 由 `global.json` 固定的 **.NET SDK 11.0.101**（目标框架 `net11.0`）。
- **Python 3.10+**，用于 `scripts/ci/stage-msquic.py`、文档检查与打包辅助脚本。
- **PowerShell 7**（`pwsh`），用于 Windows x64 打包脚本。
- 原生门控的 QUIC-STREAM/1 测试需要暂存的 **MsQuic 2.6.5 OpenSSL** 运行时。`scripts/ci/stage-msquic.py` 支持从固定来源获取 `win-x64`、`win-arm64`、`linux-x64`、`linux-arm64`、`osx-arm64` 与 `osx-x64`；二进制文件不随仓库提交。Linux 需要 `libssl3t64` 与 `libnuma1`。macOS dylib 由 `.github/workflows/build-msquic-darwin.yml` 从固定的 MsQuic v2.6.5 与 OpenSSL 源码自构建，并作为部署目标为 macOS 13 的发布资产固定下来；见 [MsQuic 来源说明](../../native/msquic/PROVENANCE.md)。
- Android 构建所需的 Android 工作负载/SDK/JDK 工具链与验证说明见 [Android 客户端基础](android-client.md)。Android 的 `android-arm64`/`android-x64` 是 MsQuic 清单中的 `source-build` 条目：需按 [MsQuic 来源记录](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64) 的固定配方在本地构建 `libmsquic.so`，再用 `--archive <已构建文件>` 暂存，脚本会按清单校验。iOS 的 `ios-arm64` 与 `iossimulator-arm64` 也是 MsQuic 清单中的 `source-build` 条目：在带 Xcode 27.3 的 macOS 上运行 `bash scripts/ci/build-msquic-ios.sh` 从固定源码归档构建这两个静态归档（CI 按清单校验并上传，不提交二进制），应用与扩展通过 `-p:MsQuicIosLibrary=<libmsquic.a 绝对路径>` 链接。见 [iOS 客户端基础](ios-client.md)。
- 运行可选的 Linux 网关 netns 门禁需要：一台一次性 Linux 宿主，具备 root（或免密 sudo）、TUN、`iproute2`、`nftables`、conntrack 支持与 `python3`。门禁命令为 `sudo DOTNET=/path/to/dotnet bash scripts/v1/l3-linux-netns-test.sh`；脚本会创建全新网络命名空间，不能在 Windows 或 macOS 上运行。已记录的通过来自 A1 Ubuntu aarch64 宿主，不属于默认 CI 工作流。

## 构建与测试

暂存固定运行时并校验归档/成员哈希（`--offline` 支持缓存）：

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=$msquic
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

原生集成用例受环境门控。用以下方式包含它们：

```powershell
$env:TSUBASHARP_MSQUIC_INTEGRATION = '1'
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

在 Linux x64 上暂存并传入 `libmsquic.so.2`：

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

在 macOS 上，为宿主架构暂存固定 dylib（`osx-arm64` 或 `osx-x64`；Apple Silicon 用 `osx-arm64`，Intel 用 `osx-x64`），并传入 `libmsquic.dylib`：

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
```

暂存会生成 `libmsquic.dylib`，以及版本别名 `libmsquic.2.dylib` 与 `libmsquic.2.6.5.dylib`。`libmsquic.dylib` 是 `System.Net.Quic` 在 macOS 上加载的名称；`Http3NativeRuntime` 也接受这些暂存的版本别名。

`-p:MsQuicNativeDll` 只让原生测试项目针对当前主机 RID（或显式提供的 RID）自包含，并把库复制到测试程序集旁边。相对路径从仓库根目录解析。不提供该参数时，构建为纯托管模式，原生测试被跳过。辅助脚本按 `native/msquic/manifest.json` 校验每个归档和成员，缺失或不匹配即失败。

原生门控用例是回环测试。CI 会暂存固定运行时，并在 Windows x64 与 Ubuntu 24.04 x64 上运行原生门控套件。`macos-native` 任务在 macOS 15 arm64（`osx-arm64`）与 Intel（`osx-x64`）上使用固定 dylib，完整运行 `QuicStreams.Tests` 与 `CLI.Tests` 项目以及选中的 ServerHost 原生组（4 项测试），并断言选中的测试无跳过。H3 `ServerHostHttp3NativeTests` 组与 Cover HTTP/3 原生测试在 Windows/Ubuntu x64 原生任务上运行，不在 `macos-native` 筛选范围内。`build-test` 的 macOS 任务运行纯托管套件，包括单独的 Network.framework TLS 1.3 显式启用步骤。CI 还会使用暂存库交叉构建 `win-arm64` 与 `linux-arm64` 的 CLI/ServerHost 输出，但不执行它们。Linux L3 网关真实 netns 门禁（`scripts/v1/l3-linux-netns-test.sh`，需要 root）、`src/TsubasaSharp.L3.Hosts/README.md` 记录的 macOS 网关真实内核门禁，以及独立的 `.github/workflows/v1-macos-l3-client-gate.yml` macOS 客户端 utun 门禁（CI 运行 `52734662828`；并在 main `650bcc98` 的运行 `52740444092` 中再次通过）均独立于这些主 CI 回环任务，也不计入主 CI 矩阵。这些测试不覆盖远程节点、有损网络、移动平台或 OpenWrt，也不是生产资格验证。

本代码树（iOS L3 切片，已合并 main `ced5a8bb`，其后合并 main `267e82ba`）包含 **102 个项目**（`TsubasaSharp.slnx` 中 95 个：51 个源码、44 个测试；`TsubasaSharp.Mobile.slnx` 中 7 个：5 个源码、2 个测试）。其 iOS 托管套件记录 **55 个测试通过、0 失败、0 跳过**。CI run `52771984168`（代码提交 `9db1e6a4`，已合并 main `ced5a8bb`）**成功**，全部 12 个展开任务通过：`ios-native-build`（job `163339073560`）重新构建并按清单校验两个固定的 `ios-arm64`/`iossimulator-arm64` 静态归档，`ios-build`（job `163341725214`）运行 55 个测试并构建未签名模拟器应用及内嵌 `.appex`（静态链接模拟器归档；12 条既有 RuleSets.Tool 警告、0 错误，构建耗时 00:06:51.37）。该 run 之后分支合并了当前 main `267e82ba`（有界 HARQ 反馈修复，不涉及 iOS 代码）并做纯文档引用更新；该最终 tip 的仓库检查另行运行。最近一次可用的本地完整套件快照来自 2026-12-30 合并 main `79bdb9de` 后的 l3-host 代码树（`v1/agent/l3-host`），早于 Windows L3 客户端、QuicLook M4、iOS 基础与测试同步修复的合并：桌面解决方案构建 0 警告、0 错误，其 Windows x64 Debug 原生门控串行运行（`TSUBASHARP_MSQUIC_INTEGRATION=1`、暂存 MsQuic 2.6.5 DLL、`-m:1`）记录 44 个程序集共 **4,076 个测试：4,064 通过、12 跳过、0 失败**。同一工作站的全并行尝试遇到了不相关的负载敏感偶发失败（ACME ALPN 握手超时、DNS 宿主 DoH 超时、诊断 TLS 探测超时、ServerHost 固定端口绑定，以及已知的 `L3QuicSmokeTests` 握手超时）；受影响测试在定向/单独重跑中通过，串行全量运行全绿。单独的移动核心测试项目历史快照记录 **66 个测试：64 通过、2 跳过、0 失败**。不声明当前已合并的 102 项目 tip 有完整套件快照。跳过不等于通过。main `650bcc98` 的 CI 运行 `52740443952` 在 `ios-native-build` 之前的七任务工作流中全部 11 个任务通过（该快照时工作流有 8 个任务定义，展开后 12 个任务；当前工作流有 9 个任务定义，展开后 17 个任务）；日期快照与 CI 证据见[状态与限制](status.md)。

组合服务端的本地主动探测基线可通过 [ADR-0001](../adr/ADR-0001-anti-detect-hardening.md) 所述的原生门控验收测试复现：

```powershell
./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json
```

## 仓库检查

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` 校验 `TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 恰好列出所有受跟踪的 `*.csproj`，且不含退役项目引用或目录。
- `check-docs.py` 校验中英文页面集合一致、相对链接可解析，并让两个 README 参与链接检查。
- `privacy-scan.py --tracked` 扫描受跟踪文件中的禁止私有/密钥内容，必须报告无发现。
- `stage-msquic.py --check-manifest` 在不访问网络的情况下校验固定 MsQuic 产物清单，并打印支持/未提供的 RID。

## 文档工作流

用户文档位于 `docs/en/` 与 `docs/zh-CN/` 下成对的页面中，相对路径相同。新增或重命名页面时，同时新增或重命名对应页面，更新[索引](index.md)中的导航链接，并运行 `python scripts/ci/check-docs.py`。保持中英文内容对齐；命令、JSON 字段名、错误代码与限制必须完全一致。尚未解决的设计记录放在内部问题跟踪中，不要写进面向用户的说明。

## 发布打包（v1.0.0）

受跟踪的分发流水线位于 [`packaging/release/`](../../packaging/release/README.md)。需要 Python 3.10+、固定的 .NET SDK **11.0.101**、git，以及联网下载固定 MsQuic 的能力或已填充的 `tmp/native-supply-cache`。在干净的受跟踪检出中，为任意桌面 RID 构建并运行 smoke：

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/tsubasa-sharp-1.0.0-linux-x64 \
  --archive artifacts/release/tsubasa-sharp-1.0.0-linux-x64.tar.gz
```

`--rid` 接受 `win-x64`、`linux-x64`、`linux-arm64`、`osx-x64` 与 `osx-arm64`。`build.py` 校验版本一致性（`packaging/release/inputs.json`、`Directory.Build.props`、移动显示版本），默认拒绝有未提交改动的受跟踪代码树（除非 `--allow-dirty`），通过 `scripts/ci/stage-msquic.py` 暂存并校验哈希的 MsQuic 2.6.5 OpenSSL，自包含发布 CLI、ServerHost 与 Desktop（`DebugType=None`、`DebugSymbols=false`、`PublishReadyToRun=false`），用固定文件替换运行时包自带的 MsQuic，并复制许可证、配置模板与 `smoke.py`。组装步骤会把逐包 NuGet 许可证/声明文本与规范 SPDX 文本收集到 `licenses/NuGet/`，拒绝未解析的包许可证元数据，并把归档文本输入/输出统一规范化为 LF。输出写入 `artifacts/release/`（被 git 忽略）：包目录、确定性归档（Windows ZIP；Linux/macOS tar.gz）与 `.sha256` 旁文件。包内包含 `manifest.json`、`sbom.cdx.json`、`SHA256SUMS`、`licenses/`、`config/`、`README.md` 与 `smoke.py`；Windows 归档还在所有应用旁带有 `smoke.ps1` 与 `wintun.dll`。

现有 Windows 命令仍作为同一流水线的兼容包装：

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 `
  -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg
```

它们默认写入 `artifacts/windows-x64/`；`-MsQuicPath <msquic.dll>` 仍可用，输入由 `native/msquic/manifest.json` 固定。生成清单/校验和之后不要手工修改包内文件。

`smoke.py` 不依赖第三方库（仅 Python 标准库），覆盖 `SHA256SUMS` 与清单覆盖范围、源码提交/干净状态、PE/ELF/Mach-O 架构、原生 MsQuic 固定值、Windows 上的 Wintun、逐包 NuGet 许可证文本与非 `NOASSERTION` 的 SBOM 声明、配置模板 schema、CycloneDX 1.5 SBOM 一致性、归档旁文件/成员/Unix 可执行权限、归档内 CLI `help`、ServerHost `--help`、CLI 对客户端模板的 `check-config`，以及（除非 `--skip-loopback`）真实归档回环流程：合成 PKI/令牌、临时监听端口、SOCKS5 -> QUIC-STREAM/1 -> TCP echo（8193 字节）、令牌泄漏检查与清理。`--skip-run` 仅用于跨平台构建的静态校验；`--skip-loopback` 只跳过本地流程。CI 中使用 `--expected-commit <sha>`。

移动预览打包是独立步骤，并保留明确的签名/运行时标注：

```bash
python packaging/release/package_mobile.py --kind android --apk <release-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned .app> --output-dir dist
```

这两个命令分别检查 APK ZIP 完整性与固定的 `libmsquic.so` 成员，或模拟器 `.app` 与内嵌 `.appex`，并生成带 `manifest.json`、`sbom.cdx.json`、`SHA256SUMS`、许可证与 README 的确定性 zip。Android 标注为 `android-debug-signature` / `releaseSigned=false` / `runtimeVerified=false`；iOS 标注为 `unsigned-simulator` / `appleProvisioned=false` / `runtimeVerified=false`。`release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` 校验全部七个归档与旁文件，复制顶层许可声明，并写出 `release-manifest.json` + `SHA256SUMS`，其中 `taggedRelease=false`、`publishedRelease=false`。

CI（`ci.yml`）有 9 个任务定义、展开后共 17 个任务。仓库 `checks` 运行 `python -m unittest discover -s packaging/release -p "test_*.py" -v`。`packaging` 任务是五项矩阵（`windows-latest`、`ubuntu-24.04`、`ubuntu-24.04-arm`、`macos-15`、`macos-15-intel`）：每项构建对应 RID，带 `--expected-commit $GITHUB_SHA` 运行完整 `smoke.py`，并上传归档与旁文件。`android-build` 与 `ios-build` 在现有 APK/bundle 检查后运行 `package_mobile.py` 并上传预览产物。`release-index` 等待 `packaging`、`android-build` 与 `ios-build`，校验全部七个资产并上传汇总索引。该切片确切的托管 CI 全绿结果必须另行记录在状态/PR 中；不会自动创建标签或 GitHub Release。

可复现性说明：清单/SBOM/校验和为排序 JSON/列表且无时间戳；ZIP 使用固定 1980-01-01 条目时间、排序名称与固定模式；tar.gz 使用排序条目、uid/gid 0、空属主名、mtime 0 与确定性 0755/0644 模式。相同暂存输入在相同 Python/zlib 运行时产生相同归档字节；不声明跨主机二进制逐位一致。不交付 Authenticode/公证/Apple/Google 凭据、签名安装器/软件包、自动更新、商店上传或移动设备/TUN/root 资格验证。`service/` 中附带可选的未签名 ServerHost 服务辅助文件（systemd 单元模板、launchd plist 模板、Windows SCM 安装/卸载脚本），但不会自动安装，smoke 也不对其做服务管理器运行时资格验证。输入、归档细节与限制见 [packaging/release/README.md](../../packaging/release/README.md)。

## 仓库结构

| 目录 | 用途 |
| :--- | :--- |
| `src/` | 库、CLI、服务端、桌面预览与工具 |
| `tests/` | 单元、回环与端到端测试项目 |
| `docs/en/`、`docs/zh-CN/` | 成对的英文与中文文档 |
| `scripts/ci/` | 仓库检查、清单校验、固定原生运行时暂存与 macOS dylib 构建脚本 |
| `scripts/v1/` | 隐私扫描与验收探测脚本 |
| `packaging/release/` | v1.0.0 便携归档流水线（CLI/ServerHost/Desktop）、移动预览打包、发布索引、smoke 与单元测试 |
| `packaging/windows-x64/` | Windows x64 归档构建兼容包装与 PowerShell smoke |
| `native/` | 原生二进制来源、许可证文本与固定清单（不提交 MsQuic 二进制文件） |
| `tools/` | 桌面/应用资源与辅助工具 |

## 贡献规则

- 在自己的 worktree 和功能分支上工作；不要编辑其他 worktree。
- 新增或删除项目时保持解决方案与筛选器同步；项目删除时一并删除其 README。
- 声明必须有证据：区分为已实现的库切片、已接入路径、显式启用、未接入组件与不支持的功能。不要声称已发布 v1.0.0、存在完整的移动 VPN 应用、生产级 L3 客户端或已交付 Relay。Android 客户端基础仅构建已验证，尚未在 Android 上做运行时验证：它从应用私有 `files/l3` 加载共享客户端 v1 配置，在固定原生运行时预检通过后安装真实 `L3QuicTunClient`/`L3QuicClientSession`，并接入感知捕获的 `VpnService` TUN 路径与有界重连；配置缺失/无效或原生预检失败时失败关闭，已安装客户端在应用进程重启前不会重新加载。iOS 客户端基础有 CI 验证的未签名模拟器构建与 55 个通过的托管测试；它把操作者置入 App Group 的配置、信任根与仅属主可读的密钥文件加载到共享 `L3QuicTunClient`/`L3QuicClientSession`，驱动生产 `NETunnelProviderManager` 控制器与基于 `NEPacketTunnelFlow` 的 `NEPacketTunnelProvider`，并静态链接 CI 构建的固定 MsQuic/OpenSSL 归档。它尚未签名、配置 provisioning 或做设备测试；配置缺失或无效时在启动隧道前失败关闭，且没有配置导入 UI。QUIC-L3/1 仅作为显式启用的宿主路径接入（Linux/Windows/macOS 客户端路由后端；Linux/macOS 14+ 服务端内核网关，以及在操作者提供 WinDivert 目录时接入的 Windows WinDivert Model R2 网关；macOS 网关为双栈，并针对 XNU 的 IPv4 Fragmentation Needed 丢弃缺陷提供范围受控的有界 C# 回退（真实门禁运行 52879994546 通过；macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞，不接受为 M2-M））；Windows WinDivert 网关不是 WFP 内核 NAT，LGPL/发布批准仍待完成。Linux 客户端全链端到端门禁已在评审 tip `0b99e044` 于 2026-12-30 通过（真实 TUN + `L3TunHost` + QUIC + 内核网关 + 真实 TCP/UDP/ICMP 目标，含干净 `StopAsync` 回滚）。Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；Windows 与 macOS 客户端后端有真实 Wintun/utun 地址/路由事务门禁，这两个平台的 full-tunnel/IPv6 绕过路由仅有计划/伪系统覆盖，macOS 不增加签名或 DNS 接管。见 [QUIC-L3/1 宿主显式启用](l3-host.md)。旧未接入的 Gateway、KernelGateway、Firewall 与 Relay 项目已移除；Relay 未交付。QUIC-FEC/1 需两端显式启用、仅支持 TCP、未接入 Desktop，且不声明性能或抗检测优势。QuicLook M4 `lookProfile: u2Look` 是 `http3Exit` 上仅客户端显式启用的选项，大流量下仍比原生 MsQuic 慢约 2 倍；不声明速度优势或最终抗检测资格，且 u2Look 的抗检测评估尚未通过。
- 用户可见改动需同时更新英文和中文文档；示例配置只有在按当前 schema 验证后才能加入。
- 提交前运行树/文档/隐私/清单检查以及完整的 Release 构建与测试套件。改动涉及传输或平台代码时，使用固定运行时运行原生门控测试。
- v1 不要求兼容旧载体；不要重新引入 TS1/HTTP 通道宿主、回退 ALPN 或静默降级。

## 相关页面

[架构](architecture.md) · [模块地图](modules.md) · [安全与信任](security.md) · [状态与限制](status.md) · [文档索引](index.md)

---

[English](../en/development.md) | **简体中文** · [文档索引](index.md)
