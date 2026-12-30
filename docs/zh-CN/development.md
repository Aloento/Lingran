# 开发与测试

[English](../en/development.md) | **简体中文** · [文档索引](index.md)

## 前置条件

- 由 `global.json` 固定的 .NET SDK **11.0.101**（目标框架 `net11.0`）。使用仓库本地或已安装的 .NET SDK。
- 仅运行 JavaScript 工具脚本时需要 Node.js。
- `scripts/ci/stage-msquic.py` 与仓库检查需要 Python 3.12+。
- 原生门控 QUIC-STREAM/1 测试：需要已暂存的 MsQuic **2.6.5 OpenSSL** 运行时。暂存脚本从固定来源支持 `win-x64`、`win-arm64`、`linux-x64`、`linux-arm64`、`osx-arm64` 与 `osx-x64`；原生二进制未入库。Linux 包依赖 `libssl3t64` 与 `libnuma1`。macOS dylib 由 `.github/workflows/build-msquic-darwin.yml` 从固定的 MsQuic v2.6.5 与 OpenSSL 源码自建，并作为固定哈希的发布资产提供。Android 的 `android-arm64`/`android-x64` 是 `source-build` 条目：需按 [MsQuic 来源记录](../../native/msquic/PROVENANCE.md#android-source-build) 的固定配方在本地构建 `libmsquic.so`，再用 `--archive <已构建文件>` 暂存，脚本会按清单校验。见 [MsQuic 来源记录](../../native/msquic/PROVENANCE.md)。

## 构建与测试

暂存固定运行时并校验归档/成员哈希（支持 `--offline` 使用已校验缓存）：

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/native-staged
$msquic = 'tmp/native-staged/msquic.dll'
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=$msquic
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=$msquic
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

原生集成用例有环境门控。启用方式：

```powershell
$env:TSUBASHARP_MSQUIC_INTEGRATION = '1'
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

在 Linux x64 上改为暂存并传入 `libmsquic.so.2`：

```bash
python3 scripts/ci/stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.so.2
```

在 macOS 上按主机架构（`osx-arm64` 或 `osx-x64`）暂存固定 dylib，并传入 `libmsquic.dylib`（暂存别名内容完全相同；`libmsquic.dylib` 是 macOS 上 `System.Net.Quic` 加载的文件名，`Http3NativeRuntime` 同时接受版本化暂存名 `libmsquic.2.dylib`/`libmsquic.2.6.5.dylib`）：

```bash
python3 scripts/ci/stage-msquic.py --rid osx-arm64 --out-dir tmp/native-staged
export TSUBASHARP_MSQUIC_INTEGRATION=1
dotnet restore TsubasaSharp.slnx -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet build TsubasaSharp.slnx -c Release --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/native-staged/libmsquic.dylib
```

`-p:MsQuicNativeDll` 只让四个原生测试项目按当前主机 RID（或显式指定的 RID）自包含构建，并把该库复制到测试程序集旁；相对路径从仓库根目录解析。不提供该属性时仍为纯托管构建，原生测试保持跳过。暂存脚本按 `native/msquic/manifest.json` 校验每个归档与成员，缺失或不匹配即失败。

原生门控用例是回环测试；本机已记录证据为 Windows x64。CI 会暂存固定运行时，并在 Windows x64 与 Ubuntu 24.04 x64 上运行原生测试；`macos-native` 作业在 macOS arm64 与 x64（`macos-15`、`macos-15-intel`）上用固定 dylib 执行 QuicStreams（72）、CLI（119）与 ServerHost 原生组（4），并断言所选测试无一跳过。H3 的 `ServerHostHttp3NativeTests` 组（18 项）与 Cover HTTP/3 原生测试在 Windows/Ubuntu x64 原生作业中运行，但不在 `macos-native` 过滤器中。在 macOS .NET 11 上，两个 ServerHost 原生测试只把正向 `SslStream` TLS 1.3 cover 探测置于平台门控之后（`Tls13Platform.CanAssertSslStreamTls13Client`），因为 SecureTransport 无法协商 TLS 1.3，而可选的 Network.framework 提供程序存在 dotnet/runtime#138774 记录的进程内握手缺陷；它们的 MsQuic TLS 1.3 握手、证书重载与服务器生命周期断言仍会执行。`build-test` 的 macOS 运行器执行纯托管测试套件（含单独的 Network.framework TLS 1.3 opt-in 步骤）。CI 还对 `win-arm64`、`linux-arm64` 的 CLI/ServerHost 输出做交叉构建（不执行），附带已暂存库。这些测试不覆盖远程节点、丢包网络、Android 或 iOS。

组合服务端的本地主动探测基线（冻结的 v0 观测与 JSON 报告）可通过原生门控验收测试重复执行；
设计见 [ADR-0001](../adr/ADR-0001-anti-detect-hardening.md)（英文）：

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

- `check-v1-tree.py` — 校验 `TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 恰好列出受跟踪的 `*.csproj`，且无已退役项目引用/目录。
- `check-docs.py` — 校验中英文配对页面、相对链接可解析与文档集一致。
- `stage-msquic.py --check-manifest` — 不联网校验固定的 MsQuic 工件清单，并列出支持/未提供的 RID。
- `privacy-scan.py --tracked` — 扫描受跟踪文件中的禁止私有/敏感内容；必须为 0 发现。

## Windows x64 参考打包

Windows x64 参考包由 `packaging/windows-x64/build.ps1` 从干净的受跟踪工作树生成；要求、部署布局、验证方式与已知缺口见 [packaging/windows-x64/README.md](../../packaging/windows-x64/README.md)。需要 PowerShell 7、Python 3.10+、固定的 .NET SDK（11.0.101），以及操作者提供的 MsQuic 2.6.5 OpenSSL x64 输入（官方 NuGet 包或完全相同的 `msquic.dll`；DLL 未提交）。构建与 smoke：

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 -MsQuicPackage <path-to-Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg>
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 -Bundle .\artifacts\windows-x64\tsubasa-sharp-0.7.0-win-x64
```

产物生成在 `artifacts/windows-x64/` 下（包目录、ZIP 与 `.sha256` 边车文件），不提交入库。脚本生成 `manifest.json`、`sbom.cdx.json` 与 `SHA256SUMS`；smoke 脚本覆盖哈希/固定项校验、CLI 帮助、`check-config` 与回环 QUIC-STREAM/1 TCP 回显流程。这是单平台参考切片，不是六平台发布版本或 CI 任务。

## 仓库布局

| 目录 | 用途 |
| :--- | :--- |
| `src/` | 44 个库、CLI、服务端、桌面与工具项目 |
| `tests/` | 39 个测试项目（单元、回环与端到端） |
| `docs/en/`、`docs/zh-CN/` | 双语文档（7 个配对页面） |
| `scripts/ci/`、`scripts/v1/` | 仓库检查、固定原生运行时暂存与隐私扫描 |
| `native/` | 原生二进制来源、许可证文本与固定的 MsQuic 清单（未提交 MsQuic 二进制） |
| `tools/` | 桌面/应用资源与辅助工具 |

## 贡献规则

- 在功能分支的独立 worktree 中构建与测试；切勿编辑其他 worktree。
- 增删项目时同步解决方案与筛选器；项目 README 随项目删除。
- 声明须有证据：区分已实现库切片、已接入路径、显式启用项、未接入组件与禁用特性。不要声称 v1.0.0 已发布。
- 提交前运行树/文档/隐私/清单检查，以及完整 Release 构建与测试套件。
- v1 不要求旧载体兼容；不要重新引入 TS1/HTTP-lane 宿主或回退 ALPN。

## 相关文档

- [架构](architecture.md) — 组件与流程
- [项目状态](status.md) — 能力与证据
- [安全模型](security.md) — 信任边界与局限
- [模块参考](modules.md) — 按角色列出每个项目
- [文档索引](index.md) · [README](../../README.zh-CN.md)
- [ADR-0001：QUIC-STREAM/1 抗检测加固](../adr/ADR-0001-anti-detect-hardening.md)
- [MsQuic 2.6.5 运行时来源记录](../../native/msquic/PROVENANCE.md)

---

[English](../en/development.md) | **简体中文**
