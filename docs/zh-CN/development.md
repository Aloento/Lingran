# 开发与测试

[English](../en/development.md) | **简体中文** · [文档索引](index.md)

本页面向贡献者与从源码构建的操作者。面向用户的安装步骤见[安装](install.md)与[快速开始](quick-start.md)。

## 前置要求

- 由 `global.json` 固定的 **.NET SDK 11.0.101**（目标框架 `net11.0`）。
- **Python 3.12+**，用于 `scripts/ci/stage-msquic.py`、文档检查与打包辅助脚本。
- **PowerShell 7**（`pwsh`），用于 Windows x64 打包脚本。
- 原生门控的 QUIC-STREAM/1 测试需要暂存的 **MsQuic 2.6.5 OpenSSL** 运行时。`scripts/ci/stage-msquic.py` 支持从固定官方来源获取 `win-x64`、`win-arm64`、`linux-x64` 和 `linux-arm64`；二进制文件不随仓库提交。Linux 需要 `libssl3t64` 与 `libnuma1`。目前没有固定的 macOS dylib；见 [MsQuic 来源说明](../../native/msquic/PROVENANCE.md)。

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

`-p:MsQuicNativeDll` 只让原生测试项目针对当前主机 RID（或显式提供的 RID）自包含，并把库复制到测试程序集旁边。相对路径从仓库根目录解析。不提供该参数时，构建为纯托管模式，原生测试被跳过。辅助脚本按 `native/msquic/manifest.json` 校验每个归档和成员，缺失或不匹配即失败。

原生门控用例是回环测试。CI 会暂存固定运行时，并在 Windows x64 与 Ubuntu 24.04 x64 上运行原生门控套件；macOS 只运行纯托管构建/测试（没有固定 dylib）；ARM64 的 CLI/ServerHost 只交叉构建、不执行。它们不覆盖远程节点、有损网络、移动平台或 OpenWrt，也不是生产资格验证。

组合服务端的本地主动探测基线可通过 [ADR-0001](../adr/ADR-0001-anti-detect-hardening.md) 所述的原生门控验收测试复现：

```powershell
./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json
```

## 仓库检查

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/check-privacy.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` 校验 `TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 恰好列出所有受跟踪的 `*.csproj`，且不含退役项目引用或目录。
- `check-docs.py` 校验中英文页面集合一致、相对链接可解析，并让两个 README 参与链接检查。
- `check-privacy.py` 与 `privacy-scan.py --tracked` 扫描禁止的私有/密钥内容，必须报告无发现。
- `stage-msquic.py --check-manifest` 在不访问网络的情况下校验固定 MsQuic 产物清单，并打印支持/未提供的 RID。

## 文档工作流

用户文档位于 `docs/en/` 与 `docs/zh-CN/` 下成对的页面中，相对路径相同。新增或重命名页面时，同时新增或重命名对应页面，更新[索引](index.md)中的导航链接，并运行 `python scripts/ci/check-docs.py`。保持中英文内容对齐；命令、JSON 字段名、错误代码与限制必须完全一致。尚未解决的设计记录放在内部问题跟踪中，不要写进面向用户的说明。

## Windows x64 参考打包

`packaging/windows-x64/` 下的受跟踪参考切片需要 PowerShell 7、Python 3.10+、固定 SDK，以及操作者提供的 MsQuic 2.6.5 OpenSSL x64 输入（官方 NuGet 包或相同的 `msquic.dll`；DLL 不随仓库提交）。构建并运行 smoke：

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 `
  -MsQuicPackage <path-to-Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg>
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 `
  -Bundle .\artifacts\windows-x64\tsubasa-sharp-<version>-win-x64
```

输出生成在 `artifacts/windows-x64/`（包目录、ZIP 与 `.sha256` 旁文件），并被 git 忽略。脚本生成 `manifest.json`、`sbom.cdx.json` 与 `SHA256SUMS`。smoke 脚本覆盖哈希/固定版本校验、CLI 帮助、`check-config` 以及回环 QUIC-STREAM/1 TCP echo 流程。这是单平台参考切片，不是安装器、六平台门禁或 CI 打包任务。见 [packaging/windows-x64/README.md](../../packaging/windows-x64/README.md)。

## 仓库结构

| 目录 | 用途 |
| :--- | :--- |
| `src/` | 库、CLI、服务端、桌面预览与工具 |
| `tests/` | 单元、回环与端到端测试项目 |
| `docs/en/`、`docs/zh-CN/` | 成对的英文与中文文档 |
| `scripts/ci/` | 仓库检查、清单校验与固定原生运行时暂存 |
| `scripts/v1/` | 隐私扫描与验收探测脚本 |
| `packaging/windows-x64/` | Windows x64 参考包构建器与 smoke 测试 |
| `native/` | 原生二进制来源、许可证文本与固定清单（不提交 MsQuic 二进制文件） |
| `tools/` | 桌面/应用资源与辅助工具 |

## 贡献规则

- 在自己的 worktree 和功能分支上工作；不要编辑其他 worktree。
- 新增或删除项目时保持解决方案与筛选器同步；项目删除时一并删除其 README。
- 声明必须有证据：区分为已实现的库切片、已接入路径、显式启用、未接入组件与不支持的功能。不要声称已发布 v1.0.0、存在 L3/网关或 Relay 运行时、移动应用或 macOS 原生载体。
- 用户可见改动需同时更新英文和中文文档；示例配置只有在按当前 schema 验证后才能加入。
- 提交前运行树/文档/隐私/清单检查以及完整的 Release 构建与测试套件。改动涉及传输或平台代码时，使用固定运行时运行原生门控测试。
- v1 不要求兼容旧载体；不要重新引入 TS1/HTTP 通道宿主、回退 ALPN 或静默降级。

## 相关页面

[架构](architecture.md) · [模块地图](modules.md) · [安全与信任](security.md) · [状态与限制](status.md) · [文档索引](index.md)

---

[English](../en/development.md) | **简体中文** · [文档索引](index.md)
