# 开发

**简体中文** | [English](../en/development.md) · [项目 README](../../README.zh-CN.md)

仓库是以 **C# 15 / .NET 11** 编写、面向最新 v2 世代的解决方案，并用 Python 工具做文档、打包与发布检查。产品配置见[配置](configuration.md)，归档与安装器见 [packaging/README.md](../../packaging/README.md)，更新 feed/rollout 的验证规则见[UPDATE-CONTRACT.md](../../packaging/UPDATE-CONTRACT.md)。

## 前置条件与目录

- **.NET SDK 11.0.101**，由 [`global.json`](../../global.json) 钉住，启用 `latestFeature` roll-forward 并禁用预发布。`Directory.Build.props` 设置 `net11.0`、C# 15、nullable、把警告视为错误以及确定性构建。
- **Python 3.12**（或兼容的 `python3`）用于 `scripts/ci` 与 `scripts/release`。文档与隐私检查只用标准库；Windows 上用 `python`，Unix 上用 `python3`。
- **原生载荷。** `native/<rid>` 下的 AWS-LC 是首选的 AES-256-GCM 后端，适当处有托管回退；Wintun 0.14.1 随 Windows x64/arm64 附带，WinDivert 2.2.2 只随 Windows x64 附带。只有构建相应的桌面/移动端才需要额外工作负载。

| 领域 | 主要项目 |
| --- | --- |
| CLI 与会话核心 | `src/TsubasaSharp.Cli`、`src/TsubasaSharp.Client.Core`、`src/TsubasaSharp.TunnelHost` |
| 最新 raw-IP 路径 | `src/TsubasaSharp.Client.Transport`（raw-IP 客户端）、`src/TsubasaSharp.Transport`、`src/TsubasaSharp.Crypto`、`src/TsubasaSharp.DatagramCarrier` |
| 外层前端与恢复 | `src/TsubasaSharp.FakeTcp`、`src/TsubasaSharp.Obfs`、`src/TsubasaSharp.Look`、`src/TsubasaSharp.RelayPaths`、`src/TsubasaSharp.Carrier` |
| 代理与流 | `src/TsubasaSharp.Client.Relay`、`src/TsubasaSharp.Client.Net`、`src/TsubasaSharp.Streams`、`src/TsubasaSharp.UpstreamStreams`、`src/TsubasaSharp.Socks5`、`src/TsubasaSharp.RelayRuntime` |
| 操作系统捕获 | `src/TsubasaSharp.Tun`、`src/TsubasaSharp.Tun.Runtime`、`src/TsubasaSharp.SystemProxy`、`src/TsubasaSharp.Dns` |
| 界面、分享与运维 | `src/TsubasaSharp.Presentation`、`src/TsubasaSharp.App.Avalonia`、Android/iOS 工程、`TsubasaSharp.Share`、`Qr`、`Update`、`Rollout`、`Telemetry` |

`tun` 实际走 `LatestRawIpTunnelClient` 与最新 v2 Transport，不再走旧的托管 TUN 流水线或 gVisor；`serve` 在一个监听器里使用 `LatestLayer3Gateway` 和最新流服务。仓库中可能保留仅供归档测试或旧依赖使用的退役源码（例如老网关帧与托管 TCP 栈相关文件），它们没有接入 v0.5.0 的命令或配置，不应视为受支持的线格式或 CLI 接口。

## 构建与运行

NuGet restore 不接受 `-c`。先恢复核心解决方案过滤器，再对同一配置构建/测试：

```bash
dotnet restore TsubasaSharp.Core.slnf
dotnet build TsubasaSharp.Core.slnf -c Release --no-restore
dotnet test TsubasaSharp.Core.slnf -c Release --no-build --no-restore
```

`TsubasaSharp.Core.slnf` 覆盖服务端/客户端工作所需的核心项目与测试；完整 `TsubasaSharp.slnx` 还需要 .NET Android 与 iOS 工作负载。CI 在 Linux 与 Windows x64 上设置 `TSUBASA_AEAD_REQUIRE_NATIVE=1`，让缺失的 AWS-LC 后端直接失败，而不是静默回退。桌面与 CLI 基本检查：

```bash
dotnet build src/TsubasaSharp.App.Avalonia/TsubasaSharp.App.Avalonia.csproj -c Release
dotnet run --project src/TsubasaSharp.Cli -c Release -- --help
dotnet run --project src/TsubasaSharp.App.Avalonia -c Release
```

NativeAOT CLI 的快速验证属于打包测试；`dotnet run` 不能证明 AOT 兼容。若 restore 因 SDK 版本失败，请用 `dotnet --list-sdks` 检查已安装 SDK 与 `global.json` 的 roll-forward 设置。

## 测试与证明范围

各测试工程覆盖 Argon2id、AES、HKDF 与混合 KEM 向量；最新 v2 会话、能力与短帧；FEC/HARQ/重排（含不完整代）；UDP、fake-TCP、数据报载体；混淆、Look/形状；中继多路径、CapHops 与 CC；raw-IP 校验与最新网关策略；上游流；SOCKS5/HTTP 解析；档案/捕获配置；分享/二维码；DNS；系统代理恢复；带注入宿主的 TUN 恢复/运行时逻辑；TunnelHost 与配置严格性；遥测/控制；更新/rollout 签名；界面与移动端静态检查。

先运行受影响的测试工程，再跑核心过滤器查回归。除非测试明确说明，它们使用回环套接字、内存载体与假的平台宿主；**不能**证明真实操作系统提示、每个系统上的路由/DNS 修改、真实网络上的 fake-TCP、带权限的服务安装、实体 Android/iOS 隧道运行或与第三方的实时互操作。验证声明见[运维与故障排查](operations.md#验证状态)。

## 本地检查

在仓库根目录运行：

```bash
python scripts/ci/check-docs.py
python scripts/ci/check-privacy.py
python scripts/ci/check-release.py
python scripts/ci/check-package.py
python scripts/ci/check-mobile-metadata.py
python scripts/ci/test-affected.py
```

- `check-docs.py` 检查恰好十篇英文与十篇简体中文文档、文件名一一对应、H1 标题、每页顶部的语言切换与 README 链接、README 文档链接与架构图引用、相对链接/锚点、代码围栏配对，以及 README 末尾必需的许可证声明。两种语言需要一起改。
- `check-privacy.py` 扫描受跟踪文本中的私有路径、主机名与凭据形字面量，只报告类别而不打印机密值。不要把真实密钥、令牌、网络地址、分享 URI 或本机绝对路径粘进文档、夹具、配置或提交信息。
- 打包/发布检查验证归档布局、Linux 单元加固、安装器 shell/自测夹具、工作流契约与更新/rollout schema。部分检查需要 Bash、PowerShell 或 YAML 工具；被跳过的检查不能替代真实平台验证。安装与卸载布局见 [packaging/README.md](../../packaging/README.md)。

## v0.5.0 预览边界

latest-only 重写是有意的：以前的 TSMS/1、TSLV/1 格式、CapTsm/私有能力位、可靠 fake-TCP、旧普通 TUN 流水线、gVisor、规则集/fake-IP 以及私有 Layer 3 中继数据报扩展都不在受支持范围。不要在文档中加入依赖已移除参数（`client`、`server`、`--rules`、`--dns`、`--l3-vpn`、`--hop-limit`、`--fec fixed`、旧 TUN `--dns-*`）或已移除服务端字段（`preset`、`postQuantum`、流调优字段）的内容；命令语法以 `src/TsubasaSharp.Cli/CommandLine.cs` 与当前帮助为准，而不是旧发布说明。

**v1.0.0 实测性能门槛尚未通过。** 残留 fake-TCP/自动模式 CPU 约为 1.3 倍，自动投递 94 对 96，干净基线的吞吐与尾延迟测量仍未达标。功能测试全绿不是性能达标。Look、混淆、fake-TCP、多路径、CapHops/CapCarry 链、CC/pacing 与自动切换仍是实验性/预览功能；移动端未在实体硬件验证，iOS ad-hoc 构建在未签名授权时不能启用扩展。测试通过也不代表获得隐私、匿名或抗审查保证。

## 打包与发布

`.github/workflows` 中的工作流是当前任务矩阵的权威。通常 CI 会评估受影响项目，运行文档/隐私/包/发布检查，在 Windows 与 Ubuntu 上构建并测试核心过滤器，并在相应输入变更时运行桌面/移动端基本检查；带权限的网络集成与真实移动硬件不在普通单元 CI 里。

发布打包构建 CLI、桌面与移动资产，再生成带签名的校验和/更新 feed/rollout 清单。v0.5.0 示例使用版本号 `0.5.0`（`TSUBASA_VERSION` 不带前导 `v`）。桌面更新 feed v1 使用 ECDSA P-256 签名；Linux 签名 rollout 使用签名清单与运营者本地信任密钥；演示签名密钥不代表发布者身份，也不要提交签名材料。详见 [packaging/README.md](../../packaging/README.md)、[UPDATE-CONTRACT.md](../../packaging/UPDATE-CONTRACT.md) 与[安全与隐私](security.md#认证更新与签名)。`upgrade`、`rollback`、`rollout` 与 `update download` 在 v0.5.0 中只验证并暂存，不会自动安装。

## 修改代码或文档

1. 线格式更改要接入最新 raw-IP/流 Transport 与公开能力。v0.5.0 的目标是上游 `tsubasa` `0fcb1e0` / `yamabiko` `f1d997d`（v312.25 世代）；当前发布是独立实现，不内嵌上游源码，历史发布/快照也不被宣称为净室。不要把上游实现代码复制进项目。
2. 同步更新已知答案/协议测试、受影响项目检查以及两种语言页面。未读接收该选项或字段的解析器/模型前，不要写入文档。
3. 密码学/签名依赖及原生载荷的来源声明保留在 [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md)；原生载荷变化时更新所需哈希与打包检查。
4. 明确保留安全声明与预览/性能限制；缺少实体硬件验证是发布说明的一部分，不能靠单元测试消除。
