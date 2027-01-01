# 开发与测试

[English](../en/development.md) | **简体中文** · [文档索引](index.md) · [安装](install.md) · [快速开始](quick-start.md)

本页面向从源码构建的贡献者和操作者。面向用户的设置见[安装与运行要求](install.md)。

## 前提条件

- **.NET SDK 11.0.101**，由 `global.json` 固定（目标框架 `net11.0`）。
- **Python 3.10+**，用于 MsQuic 暂存、文档检查和打包辅助脚本。
- **PowerShell 7**（`pwsh`），用于可选的 Windows 归档 `smoke.ps1` 脚本（跨平台 `smoke.py` 使用 Python）。
- 原生门控 QUIC-STREAM/1 测试需要由 `scripts/ci/stage-msquic.py` 暂存的 **MsQuic 2.6.5 OpenSSL** 运行时。支持的 RID：`win-x64`、`win-arm64`、`linux-x64`、`linux-arm64`、`osx-arm64`、`osx-x64`；二进制文件不提交到仓库。Linux 需要 `libssl3t64` 与 `libnuma1`。macOS dylib 由 `.github/workflows/build-msquic-darwin.yml` 从固定源码构建。Android 和 iOS 是 manifest 中的源码构建条目；见 [MsQuic 来源](../legal/msquic-PROVENANCE.md)、[Android 客户端](android-client.md)和 [iOS 客户端](ios-client.md)。
- 可选的 Linux L3 真实 netns 门禁需要一次性 Linux 主机，具备 root、TUN、`iproute2`、`nftables`、conntrack 和 `python3`。脚本 `scripts/v1/l3-linux-netns-test.sh` 仅限 root，绝不在 Windows 或 macOS 上运行。见 [QUIC-L3/1 主机显式启用](l3-host.md)。

## 构建与测试

为你的 RID 暂存固定运行时，并校验压缩包/成员哈希（`--offline` 支持已填充的缓存）：

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore Lingran.slnx -p:MsQuicNativeDll=$msquic
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

Linux x64 使用 `libmsquic.so.2`；macOS 为主机 RID 使用 `libmsquic.dylib`（`osx-arm64` 或 `osx-x64`）：

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
export LINGRAN_MSQUIC_INTEGRATION=1
dotnet restore Lingran.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

在 macOS 上，为宿主架构暂存固定 dylib（`osx-arm64` 或 `osx-x64`；Apple Silicon 用 `osx-arm64`，Intel 用 `osx-x64`），并传入 `libmsquic.dylib`：

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
export LINGRAN_MSQUIC_INTEGRATION=1
dotnet restore Lingran.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
```

暂存会生成 `libmsquic.dylib`，以及版本别名 `libmsquic.2.dylib` 与 `libmsquic.2.6.5.dylib`。`libmsquic.dylib` 是 `System.Net.Quic` 在 macOS 上加载的名称；`Http3NativeRuntime` 也接受这些暂存的版本别名。

`-p:MsQuicNativeDll` 只让原生测试项目针对当前主机 RID（或显式提供的 RID）自包含，并把库复制到测试程序集旁边。相对路径从仓库根目录解析。不提供该参数时，构建为纯托管模式，原生测试被跳过。辅助脚本按 `native/msquic/manifest.json` 校验每个归档和成员，缺失或不匹配即失败。

原生门控用例是回环测试。CI 会暂存固定运行时，并在 Windows x64 与 Ubuntu 24.04 x64 上运行原生门控套件。`macos-native` 任务在 macOS 15 arm64（`osx-arm64`）与 Intel（`osx-x64`）上使用固定 dylib，完整运行 `QuicStreams.Tests` 与 `CLI.Tests` 项目以及选中的 ServerHost 原生组（4 项测试），并断言选中的测试无跳过。H3 `ServerHostHttp3NativeTests` 组与 Cover HTTP/3 原生测试在 Windows/Ubuntu x64 原生任务上运行，不在 `macos-native` 筛选范围内。`build-test` 的 macOS 任务运行纯托管套件，包括单独的 Network.framework TLS 1.3 显式启用步骤。CI 还会使用暂存库交叉构建 `win-arm64` 与 `linux-arm64` 的 CLI/ServerHost 输出，但不执行它们。Linux L3 网关真实 netns 门禁（`scripts/v1/l3-linux-netns-test.sh`，需要 root）、`src/Lingran.L3.Hosts/README.md` 记录的 macOS 网关真实内核门禁，以及独立的 `.github/workflows/v1-macos-l3-client-gate.yml` macOS 客户端 utun 门禁（CI 运行 `52734662828`；并在 main `650bcc98` 的运行 `52740444092` 中再次通过）均独立于这些主 CI 回环任务，也不计入主 CI 矩阵。这些测试不覆盖远程节点、有损网络、移动平台或 OpenWrt，也不是生产资格验证。

本代码树包含两个解决方案共 **115 个项目**：`Lingran.slnx` 有 108 个（56 个源码、52 个测试），`Lingran.Mobile.slnx` 有 7 个移动项目（5 个源码、2 个测试），合计 61 个源码、54 个测试。带日期的测试套件与 CI 快照记录在[状态与限制](status.md)；跳过测试不计为通过。iOS 托管套件与原生门控测试仍按下文说明显式启用。

组合服务端的本地主动探测基线可通过 `tests/Lingran.ServerHost.Tests/ServerHostHttp3NativeTests.cs` 中的原生门控验收测试 所述的原生门控验收测试复现：

```powershell
./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json
```

## 仓库检查

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python -m unittest scripts/ci/test_check_docs.py -v
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` 校验解决方案和筛选器恰好列出已跟踪的 `*.csproj` 文件，没有已退休项目引用或目录。代码树当前有 **115 个项目**：`Lingran.slnx` 中 108 个（56 个源码、52 个测试），`Lingran.Mobile.slnx` 中 7 个（5 个源码、2 个测试）。
- `check-docs.py` 校验中英文页面集合一致、两个 README 都参与检查、本地行内/HTML/引用式链接与定义（含 Markdown 锚点）可解析，以及每对页面具有相同的有序标题级别结构、围栏代码块语言序列、表格形态（行数与列数）、链接数量和引用定义数量；还会拒绝未闭合或不匹配的围栏、损坏的表格行和过度转义的 Windows 盘符路径。代码树当前有 **23 对页面**；`python -m unittest scripts/ci/test_check_docs.py -v` 运行检查器回归自测。
- `privacy-scan.py --tracked` 扫描已跟踪文件中的禁止私有/密钥内容，必须无发现。
- `stage-msquic.py --check-manifest` 在不访问网络的情况下校验固定 MsQuic 产物 manifest。

## CI 与当前证据

- `.github/workflows/ci.yml` 有 **九个任务定义，展开为十七个任务**，覆盖仓库检查、Windows/Ubuntu/macOS 构建与测试、原生 MsQuic 任务、ARM64 交叉构建、Android 与 iOS 预览、五个桌面 RID 打包和汇总发布索引。
- 当前 main 是 `0c9c17c0`，它在 `2beaf5b5` 之后合入了 T1/TLS-TCP 与便携 TLS 1.3、T2 FastTCP 实验、StreamCore Fate/Brutal/BBR 速率控制与有界出站队列、FairBench 第二阶段（产品栈 runner、Hysteria2/thin-QUIC 交叉对照、Xray VLESS/REALITY 与 T1 runner、C# `tcp-netem`）、L3 下行 PMTU 合成与 A1 管理员 standard/PMTU E2E 通过、Desktop UI 第二轮、LegacyV0 默认 BBR、QuicLook/http3Exit 加固与 C1 harness 重建审计；并保留 StreamCoreV1 宿主接线、LUC/1 原型、UDP 载体批次工作、旧项目移除与 Lingran 改名。仓库检查在本 `0c9c17c0` 文档 worktree 上重跑；下文与状态页记录的全量 Release 构建、聚焦测试及分配观测来自各自交付提交，本次文档工作未重跑。`0c9c17c0` 的本地全量 Release 构建记录为 0 警告、0 错误，但没有为当前 main `0c9c17c0`、其前身 `2beaf5b5`/`8f417775`/`1dc36de7`/`b9d79597` 或本文档分支 tip 记录完整测试套件或托管 CI 运行。`origin/main` 最后记录的托管全绿 CI 是 **运行 52965820860，提交 `4c610085`**（所有任务，包括 iOS、隐私、macOS 门禁和 CodeQL），早于旧项目移除以及之后的工作。先前的 `tmp/v1.0.0-run` 报告与冻结包已在本地磁盘耗尽的重新构建中丢失，本检出中不存在；状态页中来自较早代码树的数字是历史记录。
- main `0c9c17c0` 各提交记录的新交付验证（本次文档工作未重跑）：T1/TLS-TCP 与便携 TLS——25 项 fake-transport 聚焦测试、后续便携 TLS/回退集成测试，以及 Windows 无整形回环产品烟测 357.156 Mbps、p95 96.81 ms、CPU 50.67 s/GiB，8,388,608 字节精确匹配（不是门槛结果）。T2 FastTCP——29 项 Release 套件、确定性瓶颈模拟（Cubic/Reno 公平但链路空闲 62–64%，Unbounded 使公平性崩溃）、TLS 1.2 回环 shim 与负向对照；当前原型不是产品默认，T1 仍是当前首选候选，真实提权/驱动下的透明接管 OS TCP、真实网络、公平性、吞吐、尾延迟与稳定性尚未实测（T2 可以管理员/系统服务权限并通过 C# P/Invoke 使用已有且许可证兼容的驱动/内核接口；除非另行获批，不编写新的 C/内核驱动）。StreamCore 速率控制/队列——统一的 Fate/Brutal/BBR API 取代 `FixedRateMbps`；本地 Windows 弱网 raw-engine 有效吞吐（Mbps，0%/5%）Fate 87.81–89.20/67.30–76.39、Brutal 96.97–96.40/81.20–81.05、BBR 93.65–93.35/85.03–81.43；记录 RateControlTests 21/21、engine 80/81（一个共享宿主吞吐烟测在完整运行中失败、单独运行通过）、carrier 46/46、blackbox 32/32、security 71 通过/13 跳过；每会话有界出站队列与本地 raw-wire A/B 探测 420.0→1004.8 Mbps、CPU 93.28→76.23 s/GB、分配 33.94→44.29 MB/run。FairBench 第二阶段——Windows 产品栈 thin-QUIC CUBIC 对 Hysteria2 交叉对照 A 76.77 对 78.74、B 77.63 对 75.37、C 4.60 对 79.22 Mbps（p95 13,838.6 对 578.3 ms）；无损时接近持平，1% 正向丢包时明确失败；Xray VLESS/REALITY 回环验证 974.145 Mbps/p95 4.05 ms/CPU 18.67 s/GiB 有效且字节精确；`tcp-netem` 仅有单元测试，尚无整形后的 T1/VLESS/REALITY/StreamCoreV1 Linux 运行。L3——requested-MTU OFFER 修复（较早的计数）、下行 PMTU 合成与 A1 standard/PMTU E2E 均以 0 退出且 gateway/client 各 1/1（standard 27 s/25 s；PMTU 31 s/28 s），计数器与干净清理已验证；限制仍在（不证明 EMSGSIZE/宿主机路由 PMTU/nft related 隔离，网关 MTU 为服务端配置，Windows/macOS 特权 L3 未重新验证）。Desktop——Fluent 2 加第二轮高对比度/减少动效/Refresh/页面标题；Release 下 Desktop.Tests 98/98，Desktop Release 构建 0 警告/0 错误，无头 Skia 帧不是原生验收；CUA 走查仍因审批超时/审批不可用受阻。LegacyV0 默认 BBR 并支持显式退出为 CUBIC；QuicLook spoof/GOAWAY 加固与 http3Exit 调优校验失败关闭有记录。LUC/1 与 C1 记录与状态页一致（LUC 36/36，C1 离线 85 OK/3 跳过，无抓包/批准/模型/R1/R2）。这些都不构成性能、抗检测或发布门禁结论。
- 移动端证据：Android CI `52746219529`，提交 `e7e0beae`（11/11 任务；共享移动核心 106 个受管 + 4 个原生门控 = 110 个测试）和 iOS CI `52771984168`，提交 `9db1e6a4`（12 个任务；未签名模拟器构建，55 个受管测试）。两者都没有设备运行时、iOS 签名/描述文件、VPN 同意、Keystore 或商店资格。已记录的本地 Windows 移动修复移植另有 Mobile.Core 110 通过/4 原生门控跳过与 iOS 58/58，仅为宿主托管/静态检查，不是设备或模拟器证据。
- 打包运行 `52912422508`（提交 `00f51fe1`）通过 17/17（历史记录；早于 StreamCoreV1 宿主接线、LUC/1 与 UDP 批次工作）。产物是未签名便携归档和带标签的移动预览；没有带标签的 GitHub Release、签名安装程序/包或 OS 服务。在本 `0c9c17c0` 文档 worktree 上打包单元测试 16/16 通过；较早一波本地 win-x64 归档从 `b9d79597` 构建并完整 smoke 通过（1,243 个载荷文件；ZIP 189,274,955 字节，SHA-256 `1fef4e49ca09982c43f63f2c588ad7231e6c8639c730015b86a1b174e5f51389`）。本 docs 提交未嵌入当前 main `0c9c17c0` 的 win-x64 归档，本次也未重建；v1.0.0 仍是非最终打包候选。仓库检查已在 `0c9c17c0` 上重跑，这不覆盖其他 RID 或移动预览。详见[状态与限制](status.md)。
- 分平台 L3 证据与缺口见 [QUIC-L3/1 主机显式启用](l3-host.md)和[状态与限制](status.md)。

## 文档工作流

文档位于 `docs/en/` 与 `docs/zh-CN/` 下相对路径一致的成对页面。新增或重命名页面时，更新对应语言页面、`index.md` 与 README 中的导航链接，并运行 `python scripts/ci/check-docs.py`。中英文页面必须保持相同的章节顺序、标题级别、围栏代码块语言序列、表格形态、链接数量和引用定义，且所有本地链接与锚点可解析。修改检查器时请同时运行其自测。命令、JSON 字段名、错误码、范围和链接数量必须保持一致。未解决的设计笔记放在内部跟踪器，而不是公开说明；绝不声明 v1 完成或未验证的硬性要求。

## 发布打包（v1.0.0 候选）

受跟踪流水线位于 `packaging/release/`（其中 `README.md`）。在干净的跟踪检出中构建并 smoke 一个桌面 RID：

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py \
  --bundle artifacts/release/lingran-1.0.0-linux-x64 \
  --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

`--rid` 接受 `win-x64`、`linux-x64`、`linux-arm64`、`osx-x64` 和 `osx-arm64`。`build.py` 校验版本一致，除非加 `--allow-dirty` 否则拒绝脏的跟踪树，暂存并哈希校验 MsQuic，发布 CLI/ServerHost/Desktop，用固定集合替换运行时包中的 MsQuic 文件，并收集许可证、配置模板、SBOM/校验和 manifest 和 `smoke.py`。输出进入 `artifacts/release/`（被 git 忽略）：bundle 目录、确定性压缩包和 `.sha256` 伴生文件。`smoke.py` 校验校验和与 manifest 覆盖、PE/ELF/Mach-O 架构、原生固定版本、内置许可证/SBOM、模板 schema，以及（除非跳过）使用合成 PKI/令牌的真实打包回环流。CI 中使用 `--expected-commit <sha>`。

Windows x64 归档由同一构建器直接构建：

```powershell
python packaging/release/build.py --rid win-x64 --output-dir artifacts/windows-x64
```

构建器按 `native/msquic/manifest.json` 暂存并校验固定 MsQuic 输入（默认输出目录为 `artifacts/release/`）；`--archive <nupkg>` 与 `--native-dir <dir>` 仍可用于受控离线输入。生成清单/校验和之后不要手工修改包内文件。

`smoke.py` 不依赖第三方库（仅 Python 标准库），覆盖 `SHA256SUMS` 与清单覆盖范围、源码提交/干净状态、PE/ELF/Mach-O 架构、原生 MsQuic 固定值、Windows 上的 Wintun、逐包 NuGet 许可证文本与非 `NOASSERTION` 的 SBOM 声明、配置模板 schema、CycloneDX 1.5 SBOM 一致性、归档旁文件/成员/Unix 可执行权限、归档内 CLI `help`、ServerHost `--help`、CLI 对客户端模板的 `check-config`，以及（除非 `--skip-loopback`）真实归档回环流程：合成 PKI/令牌、临时监听端口、SOCKS5 -> QUIC-STREAM/1 -> TCP echo（8193 字节）、令牌泄漏检查与清理。`--skip-run` 仅用于跨平台构建的静态校验；`--skip-loopback` 只跳过本地流程。CI 中使用 `--expected-commit <sha>`。

移动预览打包是独立步骤，并保留明确的签名/运行时标注：

```bash
python packaging/release/package_mobile.py --kind android --apk <release-apk> --output-dir dist
python packaging/release/package_mobile.py --kind ios-simulator --app <unsigned .app> --output-dir dist
```

这些命令检查 ZIP/app 和原生成员，并生成含 `manifest.json`、`sbom.cdx.json`、`SHA256SUMS`、许可证和 README 的确定性 zip。Android 标记为 `android-debug-signature`、`releaseSigned=false`、`runtimeVerified=false`；iOS 标记为 `unsigned-simulator`、`appleProvisioned=false`、`runtimeVerified=false`。`release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` 校验全部七个归档和伴生文件，并写入 `release-manifest.json` + `SHA256SUMS`，其中 `taggedRelease=false`、`publishedRelease=false`。不会自动创建标签或 GitHub Release。可选的 C# ServerHost `service install|uninstall|status` 命令实现 systemd/launchd/SCM 管理；`service/` 只包含 `service/README.md`（无 shell 或 PowerShell 辅助脚本），不会自动安装，smoke 也不对其做真实服务管理器运行时资格验证。归档细节和限制见 `packaging/release/README.md`。

## 仓库布局

| 目录 | 用途 |
| :--- | :--- |
| `src/` | 库、CLI、服务端、桌面预览与工具 |
| `tests/` | 单元、回环与端到端测试项目 |
| `docs/en/`、`docs/zh-CN/` | 成对的英文与中文文档 |
| `scripts/ci/` | 仓库检查、清单校验、固定原生运行时暂存与 macOS dylib 构建脚本 |
| `scripts/v1/` | 隐私扫描与验收探测脚本 |
| `packaging/release/` | v1.0.0 便携归档流水线（CLI/ServerHost/Desktop）、移动预览打包、发布索引、smoke 与单元测试 |
| `packaging/windows-x64/` | 随 Windows 归档打包的 PowerShell `smoke.ps1` 源码（静态包/原生/校验和检查与回环 smoke） |
| `native/` | 原生二进制来源、许可证文本与固定清单（不提交 MsQuic 二进制文件） |

## 贡献规则

- 在自己的 worktree 和功能分支上工作；不要编辑其他 worktree 或冻结证据。
- 新增或删除项目时保持解决方案和筛选器同步；随项目一起删除项目 README。
- 声明必须有证据：区分库切片、已接线路径、显式启用项、未接线组件和不支持的功能。不要声明 v1.0.0 发布、完整六平台交付、反探测优势、通过生产资格验证的 L3 客户端或 Relay 交付。
- 用户可见变更要同步更新中英文文档，并在提交前按当前 schema 验证示例配置。
- 提交前运行 tree/docs/privacy/manifest 检查以及完整的 Release 构建与测试套件。修改传输或平台代码时，用固定运行时运行原生门控测试。
- v1 没有旧载体兼容要求；不要重新引入 TS1/HTTP-lane 主机、回退 ALPN 或静默降级。

## 相关页面

[架构](architecture.md) · [模块地图](modules.md) · [安全与信任](security.md) · [状态与限制](status.md) · [文档索引](index.md)

---

[English](../en/development.md) | **简体中文** · [文档索引](index.md)
