# 开发与测试

**简体中文** | [English](../en/development.md) · [文档索引](index.md) · [安装](install.md) · [快速开始](quick-start.md)

本页面向从源码构建的贡献者与运维者。面向用户的安装见[安装与运行时要求](install.md)。

## 前置条件

- 由 `global.json` 固定的 **.NET SDK 11.0.101**（目标框架 `net11.0`）。
- **Python 3.10+**，用于 MsQuic 暂存、文档检查与打包辅助。
- **PowerShell 7**（`pwsh`）用于可选 Windows `smoke.ps1`；跨平台 `smoke.py` 使用 Python。
- 由 `scripts/ci/stage-msquic.py` 为原生门控 cover/L3 测试暂存的 **MsQuic 2.6.5 OpenSSL** 运行时。RID：`win-x64`、`win-arm64`、`linux-x64`、`linux-arm64`、`osx-arm64`、`osx-x64`；二进制不提交。Linux 需要 `libssl3t64` 与 `libnuma1`。macOS dylib 由 `.github/workflows/build-msquic-darwin.yml` 从固定源码构建。Android/iOS 是源码构建 manifest 条目；见 [MsQuic 来源](../legal/msquic-PROVENANCE.md)、[Android 客户端](android-client.md)与 [iOS 客户端](ios-client.md)。
- 可选 Linux L3 netns 门禁需要一次性 Linux 主机，带 root、TUN、`iproute2`、`nftables`、conntrack 与 `python3`。`scripts/v1/l3-linux-netns-test.sh` 仅 root 可运行，绝不在 Windows/macOS 运行。见 [QUIC-L3/1 宿主显式启用](l3-host.md)。

## 构建与原生测试

为当前 RID 暂存固定运行时并校验归档/成员哈希（`--offline` 支持已填充缓存）：

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore Lingran.slnx -p:MsQuicNativeDll=$msquic
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

Linux x64 使用 `libmsquic.so.2`；macOS 使用宿主 RID（`osx-arm64` 或 `osx-x64`）的 `libmsquic.dylib`：

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
export LINGRAN_MSQUIC_INTEGRATION=1
dotnet restore Lingran.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet build Lingran.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet test Lingran.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

`-p:MsQuicNativeDll` 只让原生测试项目为当前宿主 RID（或显式提供的 RID）自包含，并把库复制到测试程序集旁。相对路径从仓库根解析。省略时构建仅托管，原生测试跳过。辅助脚本按 `native/msquic/manifest.json` 校验归档与成员。暂存会创建 macOS 别名 `libmsquic.2.dylib`/`libmsquic.2.6.5.dylib`；`libmsquic.dylib` 是 `System.Net.Quic` 加载的名称。原生门控用例是 Windows x64/Ubuntu 24.04 x64 与选定 macOS 腿上的回环测试；ARM64 只交叉构建，不原生执行。它们不证明远程节点、弱网、移动或生产行为。StreamCoreV1/T1 聚焦测试包含真实便携 TLS 回退与同端口双监听器用例；OS 缺少 TLS 1.3 时平台门控仍会跳过。跳过的测试不是通过。

本代码树在两个解决方案中共有 **112 个项目**：`Lingran.slnx` 105 个（54 源码、51 测试），`Lingran.Mobile.slnx` 7 个（5 源码、2 测试），合计 59 源码、53 测试。带日期的测试套件与 CI 快照见[状态与限制](status.md)；本次文档工作不为当前 main `92bc6f96` 声明全量测试套件或托管 CI 结果。

## 仓库检查

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python -m unittest scripts/ci/test_check_docs.py -v
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` 校验解决方案/筛选器与已跟踪 `*.csproj` 完全一致，并拒绝已退役项目引用/目录。当前结果：**112 个项目**。
- `check-docs.py` 校验中英文页面集合一致、两个 README 都参与、本地行内/HTML/引用链接与锚点可解析，并且每对页面的标题层级顺序、围栏代码语言顺序、表格形态（行/列数）、链接数与引用定义数一致。它拒绝未闭合围栏、畸形表格行与过度转义的 Windows 路径。当前代码树：**29 对页面**；检查器自测：17 项。
- `privacy-scan.py --tracked` 扫描已跟踪文件中的禁止私有/密钥内容，必须零发现。
- `stage-msquic.py --check-manifest` 离线校验固定 MsQuic 产物 manifest。
- 打包单元测试：`python -m unittest discover -s packaging/release -p 'test_*.py' -v` 在 2027-01-02 审计分支记录 20/20（原有 16 项加 4 项收敛后 StreamCoreV1 模板/smoke/包装器守卫）。`git diff --check` 检查空白。

## 当前验证状态

2027-01-02 审计 worktree（基线 main `92bc6f96`）的仓库检查是当前实测。以下产品构建/测试与测量除注明外是交付提交记录，不是本次重跑：

- T1/TLS-TCP 与便携 TLS 已记录在 main：本地 Windows 便携 TLS 的 SOCKS5 端到端 42/42、Config 344/344、A1 TlsTcp 42/42、A1 T1 对 Xray 24/24 有效且精确，以及无整形进程内回环单流 1176.4 Mbps/四流 1311.9 Mbps。这些不是整形广域网或门槛结果。见 [TLS 1.3 与 T1/TLS-TCP](tls-tcp.md)。
- StreamCoreV1 真实回退/双监听器与 ClientHost 故障切换竞态修复见 main 提交 `e54e2a35` 与 `1159bf3f`。Main `7d09261f`（附 offload 证据 `22b3286b`）新增 Linux 共享 UDP 批处理快路径与可选 GSO/GRO offload：记录的聚焦结果为 StreamCore 95 通过、Carrier 53 通过、StreamCore CLI 测试 8 通过、ServerHost 206 通过。2027-01-01 A1 Linux 执行已连接引擎的 `sendmmsg`/`recvmmsg` + 可选 `UDP_SEGMENT`/`UDP_GRO` 路径：`BatchGsoSendmsgCalls`/`BatchGroDatagrams` 非零，16/64 Mbps 短回环样本精确（不是性能门槛；共享监听器 offload 端到端与完整安静窗口矩阵仍未完成）。见 [StreamCoreV1 Linux UDP offload](streamcore-linux-udp-offload.md)。当前 main 的 wire-v3（27 字节紧凑头、8 字节派生标签）、1412 字节 symbol 与默认共享批量接收在 `92bc6f96` 尚无托管 CI 或门槛级 A1 运行；ignored `tmp/v1.0.0-run` 状态/报告中的分支级弱网候选不是当前 main 证据，也不声明门槛通过。
- FairBench main `6cfde9c5` 新增通用 runner 适配器、不可运行的 T2 schema 模板（Linux x64/Windows amd64）与 Linux x64 基线模板；main `6b957a94` 新增 runner-owned shaping 元数据（`shaping`，显式 cpuAccounting/kernelSoftirqCpuExcluded，禁止双重整形）并记录 FairBench 测试 20/20 通过。没有运行 T2 可执行切片或 Linux x64 基准；本地适配器 smoke 只使用占位 SOCKS5 runner，另一个 scratch runner 只验证元数据机制。不声明 T2 或门槛结果。
- L3 在 2027-01-01 的 `d882324f` 真机 Linux PMTU 运行在通用 x86_64 主机通过未修改脚本的角色、IPv4/IPv6 目标 EMSGSIZE 与清理；TCP/UDP-only nft 隔离、Windows 到 Windows 拓扑与 macOS full-tunnel 仍未完成。见 [L3 宿主](l3-host.md)。
- T2 FastTCP 记录 66 项 Release 套件、确定性模拟与 Linux netns TUN 接管/端口过滤测试；Windows 真实抓包在非提权主机因 Win32 error 5 受阻。默认配置仍是 StreamCoreV1 → T1 两级。`v1/integration-3tier` 分支接入显式 opt-in 的三级 StreamCoreV1 → FastTCP → T1 链（`fastTcpFallback=true` 加 raw 独立端口），但 FastTCP 保持默认关闭，必须通过同场淘汰线后才升级。
- 移动端记录本地 Windows 检查：Mobile.Core 110 个托管通过/4 个原生门控跳过，iOS 58/58；Android/iOS 设备运行时、签名/provisioning/VPN 同意/Keystore 未验证。见 [Android 客户端](android-client.md) 与 [iOS 客户端](ios-client.md)。
- 2027-01-02 之前 `tmp/v1.0.0-run` 报告与冻结归档在磁盘耗尽重建中丢失，未恢复。2027-01-02 起 `tmp/v1.0.0-run` 下已有进行中分支的新 ignored 报告/状态文件，但它们属于分支本地记录，不是当前 main 或发布证据。

## 发布打包

跟踪的打包流水线位于 `packaging/release/`（见 [packaging/release](../../packaging/release/README.md)）。从干净的跟踪检出构建并 smoke 一个桌面 RID：

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py --bundle artifacts/release/lingran-1.0.0-linux-x64 --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

`--rid` 接受 `win-x64`、`linux-x64`、`linux-arm64`、`osx-x64` 与 `osx-arm64`。`build.py` 校验版本一致，除非 `--allow-dirty` 否则拒绝脏跟踪树，暂存/哈希校验 MsQuic，发布 CLI/ServerHost/Desktop，用固定集合替换运行时包中的 MsQuic 文件，并收集许可、模板、SBOM/校验和 manifest 与 `smoke.py`。输出被忽略在 `artifacts/` 下：bundle、确定性归档与 `.sha256` sidecar。`smoke.py` 校验校验和、manifest 覆盖、PE/ELF/Mach-O 架构、原生 pin、随包许可/SBOM、模板 schema 与（除非跳过）使用合成 PKI/令牌的打包回环流；该回环使用默认 StreamCoreV1 模板与同端口 T1/TLS-TCP 回退，并读取 ServerHost 的 `streamcore:` 或 `tcp-fallback:` 端口行，而不是固定的旧字符串。CI 使用 `--expected-commit <sha>`。`--archive <nupkg>` / `--native-dir <dir>` 提供受控离线输入；在 manifest/校验和组装后不要修改生成的 bundle。

- **打包状态（release-audit 分支 `5671bd3f`，2027-01-02）：** 检出的 `packaging/release/smoke.py`、`release_index.py`、模板、bundle README 与 Windows `smoke.ps1` 包装器已匹配收敛后的 StreamCoreV1 + T1/TLS-TCP 回退；不再期望或使用已退役的 `carrier: QUIC-STREAM/1` 与已移除的窗口/拥塞控制字段。在该干净提交上，`build.py --rid win-x64 --output-dir artifacts/release` 与完整归档 `smoke.py` 已在 Windows 本地通过（manifest、原生 pin、许可、SBOM、模板，以及打包后的回环 SOCKS5 → StreamCoreV1 → TCP echo 8193 字节）。这只是本地分支证据，不是托管 CI 或最终发布资格：其他四个桌面 RID、覆盖全部七个归档的 `release_index.py`、移动打包、当前 main `92bc6f96` 上的托管 `ci.yml` 以及最终 tag/Release 批准仍未完成。较早提交的归档属于历史，不是当前 main 证据。该分支后续改动在 `ad018742` 前缀重命名后刷新了四个 Android/iOS MsQuic 源码构建 pin（Android 暂存已在本地验证；iOS 与托管重跑待完成），并将 >1 Gbps 回环 smoke 限定为 Windows；本分支未触发托管 CI。

移动预览打包独立并保留明确标签：`package_mobile.py --kind android --apk <release-apk>` 或 `--kind ios-simulator --app <unsigned .app>`。它检查成员并生成带 `manifest.json`、`sbom.cdx.json`、`SHA256SUMS`、许可与 README 的确定性 zip。Android 标记 `android-debug-signature`、`releaseSigned=false`、`runtimeVerified=false`；iOS 标记 `unsigned-simulator`、`appleProvisioned=false`、`runtimeVerified=false`。`release_index.py --dist dist --version 1.0.0 --expected-commit <sha>` 校验全部七个归档/sidecar 并写入 `taggedRelease=false`、`publishedRelease=false` 的 `release-manifest.json` + `SHA256SUMS`；它从不创建标签或 Release。可选的 C# ServerHost `service` 命令见 `service/README.md`，不自动安装，也未经 smoke 做运行时资格验证。Windows 包装器 `packaging/windows-x64/smoke.ps1` 需要 PowerShell 7 与 Python 3.10+，转发给随包 `smoke.py`，不是独立实现。

## 文档工作流

文档位于 `docs/en/` 与 `docs/zh-CN/` 下相对路径一致的成对页面。新增或改名页面时，更新对应页面、`index.md` 导航链接和两个 README，然后运行 `check-docs.py`。中英文页面必须保持相同的章节顺序、标题层级、围栏代码语言顺序、表格形态、链接数与引用定义，且所有本地链接/锚点可解析。命令、JSON 字段名、错误码、范围与链接数必须对齐。本轮文档位置政策：只允许修改根 README 与 `docs/**/*.md` markdown；不要改脚本或新增 `.py`/`.sh` 辅助。未解决的设计笔记放在内部跟踪器，不写进公开指令；绝不声明 v1 完成或未证明的硬性要求。第三方 provenance 已移到 [docs/legal](../legal/native-PROVENANCE.md)；请链接这些路径，而不是已退役的 `native/msquic/PROVENANCE.md` 标签。

## 仓库布局

| 目录 | 用途 |
| :--- | :--- |
| `src/` | 库、CLI、ServerHost、Desktop 预览与工具（112 项目代码树含两个解决方案共 59 个源码项目） |
| `tests/` | 单元、回环与端到端测试项目（53 个测试项目） |
| `docs/en/`、`docs/zh-CN/` | 成对英文与中文文档（29 对） |
| `docs/legal/` | 第三方声明与来源（`MsQuic-*`、`msquic-PROVENANCE.md`、`native-PROVENANCE.md`） |
| `scripts/ci/`、`scripts/v1/` | 仓库检查、manifest 校验/暂存、隐私扫描与验收探针；文档工作不修改 |
| `packaging/release/`、`packaging/windows-x64/` | 便携归档、移动预览、发布索引、smoke 与单元测试 |
| `native/` | 原生二进制来源、许可文本与固定 manifest（不提交 MsQuic 二进制） |

## 贡献规则

- 在自己的 worktree 功能分支工作；不要修改其他 worktree 或冻结证据。
- 添加/移除项目时保持解决方案与筛选器同步；随项目删除其 README。
- 声明必须有证据：区分库切片、已接入路径、显式启用、未接入组件与不支持功能。不声明 v1.0.0 发布、完整六平台交付、抗检测优势、经生产资格验证的 L3 客户端或 Relay 交付。
- 用户可见变更同时更新中英文文档，并在提交前用当前 schema 校验示例配置。
- 提交前运行代码树/文档/隐私/manifest 检查与完整 Release 构建/测试套件；改动传输或平台代码时用固定运行时跑原生门控测试。
- 每个载体有唯一容量权威；不要引入绕过拥塞控制的上层恒定速率泵。v1 不要求旧载体兼容：不要重新引入 LegacyV0/QUIC-FEC/thin-QUIC/LUC 回退 ALPN 或静默降级。
- 第三方二进制政策：MsQuic 许可/来源保留在 docs/legal；官方 WinDivert 2.2.2（LGPLv3/GPLv2）在补全声明/源码获取义务后可随包分发。绝不提交上游 Tsubasa 二进制或复制协议源码。

## 相关页面

[架构](architecture.md) · [模块地图](modules.md) · [安全与信任](security.md) · [状态与限制](status.md) · [文档索引](index.md)

---

**简体中文** | [English](../en/development.md) · [文档索引](index.md)
