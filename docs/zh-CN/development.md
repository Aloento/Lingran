# 开发与测试

[English](../en/development.md) | **简体中文** · [文档索引](index.md)

## 前置条件

- 由 `global.json` 固定的 .NET SDK **11.0.101**（目标框架 `net11.0`）。使用仓库本地或已安装的 .NET SDK。
- 仅运行 JavaScript 工具脚本时需要 Node.js。
- 原生门控 QUIC-STREAM/1 测试：Windows x64，以及操作者提供的 MsQuic 2.6.5 OpenSSL 运行时 DLL（`msquic.dll`）。二进制未入库。

## 构建与测试

```powershell
$msquic = '<path-to-msquic.dll>'
dotnet build TsubasaSharp.slnx -c Release -p:MsQuicNativeDll=$msquic
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

原生集成用例有环境门控。启用方式：

```powershell
$env:TSUBASHARP_MSQUIC_INTEGRATION = '1'
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore -p:MsQuicNativeDll=$msquic
```

原生门控用例仅为 Windows x64 回环测试，不覆盖远程节点、丢包网络、Linux 或 ARM64。

组合服务端的本地主动探测基线（冻结的 v0 观测与 JSON 报告）可通过原生门控验收测试重复执行；
设计见 [ADR-0001](../adr/ADR-0001-anti-detect-hardening.md)（英文）：

```powershell
./scripts/v1/anti-detect-probe.ps1 -MsQuicNativeDll $msquic -ReportPath tmp/anti-detect/probe-report.json
```

## 仓库检查

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
```

- `check-v1-tree.py` — 校验 `TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 恰好列出受跟踪的 `*.csproj`，且无已退役项目引用/目录。
- `check-docs.py` — 校验中英文配对页面、相对链接可解析与文档集一致。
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
| `src/` | 47 个库、CLI、服务端、桌面与工具项目 |
| `tests/` | 42 个测试项目（单元、回环与端到端） |
| `docs/en/`、`docs/zh-CN/` | 双语文档（6 个配对页面） |
| `scripts/ci/`、`scripts/v1/` | 仓库检查与隐私扫描 |
| `tools/` | 桌面/应用资源与辅助工具 |

## 贡献规则

- 在功能分支的独立 worktree 中构建与测试；切勿编辑其他 worktree。
- 增删项目时同步解决方案与筛选器；项目 README 随项目删除。
- 声明须有证据：区分已实现库切片、已接入路径、显式启用项、未接入组件与禁用特性。不要声称 v1.0.0 已发布。
- 提交前运行树/文档/隐私检查，以及完整 Release 构建与测试套件。
- v1 不要求旧载体兼容；不要重新引入 TS1/HTTP-lane 宿主或回退 ALPN。

## 相关文档

- [架构](architecture.md) — 组件与流程
- [项目状态](status.md) — 能力与证据
- [安全模型](security.md) — 信任边界与局限
- [模块参考](modules.md) — 按角色列出每个项目
- [文档索引](index.md) · [README](../../README.zh-CN.md)
- [ADR-0001：QUIC-STREAM/1 抗检测加固](../adr/ADR-0001-anti-detect-hardening.md)

---

[English](../en/development.md) | **简体中文**
