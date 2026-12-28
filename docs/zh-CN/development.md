# 开发与测试

**简体中文** | [English](../en/development.md) · [文档索引](index.md)

> [!NOTE]
> Tsubasa-Sharp 以源码为先，仍处于预发布阶段。以下命令用于构建和测试仓库；它们都不会产生可安装的 v1.0.0 包或受支持的部署。

## 概览

仓库是一个 .NET 解决方案，包含组件库、两个开发宿主（`tsubasa` CLI 与 `ServerHost`）、仅本地运行的 Avalonia 桌面壳及其测试项目。所有产品代码均为 C#/.NET。不存在辅助语言进程，也不依赖 Go 工具链。

开发围绕边界清晰的切片进行。改动应把一项小约定讲清楚、为它补上测试，并说明测试实际覆盖了什么、没有覆盖什么。文档遵循同样的原则：结论的强度不应超过证据。

## 环境要求

- **.NET SDK 11.0.101**，由 `global.json` 固定（`rollForward: latestFeature`）。解决方案面向 `net11.0`。
- **Python 3**，用于文档、隐私与解决方案边界检查；它不是产品的运行时依赖。
- 只有在启动 Avalonia 桌面壳时才需要桌面会话。普通的库、CLI 或 ServerHost 构建不需要桌面。
- 默认的回环测试套件不需要外部服务、数据库或网络账户。

## 构建与测试

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

部分平台或权限相关检查属于可选项，缺少前提条件时会跳过。常规套件使用回环套接字、本地夹具和伪实现。请阅读测试输出，不要假设被跳过的测试运行过。

要从源码调用 CLI，把参数放在 `--` 之后：

```bash
dotnet run --project src/TsubasaSharp.Cli -- check-config --config client.json
dotnet run --project src/TsubasaSharp.Cli -- run --config client.json
```

构建出的程序集名为 `tsubasa`。服务器配置也可用同样方式验证：

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
```

在具备桌面能力的环境中，可用 `dotnet run --project src/TsubasaSharp.Desktop` 启动桌面壳。它是本地预览：现有切片可校验配置、显示 TS1 节点快照、预览导入并浏览诊断目录，但没有接入运行时连接。

## 仓库布局

| 路径 | 内容 |
| :--- | :--- |
| `src/` | 组件库、CLI、`ServerHost`、桌面壳与支撑项目。每个项目的 README 是其工程说明。 |
| `tests/` | 测试项目，包括回环与组合测试。 |
| `docs/en/`、`docs/zh-CN/` | 本手册的成对英文与简体中文页面。 |
| `scripts/ci/`、`scripts/v1/` | 文档、隐私与解决方案边界检查。 |
| `.github/workflows/` | 持续集成定义。 |
| `assets/` | README 使用的品牌资源。 |

项目名按层分组：传输层的 `TS1`、`Session`、`HttpLane` 与 `HttpLane.Hosting`；客户端路径的 `Entry`、`ClientHost` 与 `Cli`；服务器边缘的 `ServerHost`、`Cover`、`Auth`、`Exit` 与 `Acme`；路由数据的 `Policy` 与 `RuleSets*`；支撑约定的 `Dns*`、`Config`、`Nodes` 与 `Identity`；平台边界的 `Tun*`、`SplitTun` 与 `SystemProxy.Host`；本地洞察的 `Diagnostics*` 与 `Desktop*`。完整清单见[模块参考](modules.md)。

## 测试覆盖什么

- **协议与库测试。** 内存伪实现与回环套接字覆盖 TS1 会话与流、会话运行时、HTTP/2 通道成帧、策略求值、规则集编译与更新、配置、DNS、出口服务、认证、ACME、中继和平台规划器。
- **宿主组合测试。** CLI 与 ServerHost 在严格配置校验、回环 SOCKS5 与 HTTP CONNECT、数字 TCP/UDP 出口、显式自定义 DNS、规则集存储与订阅调度、令牌生命周期等方面接受测试。这些测试不会访问真实远程节点。
- **平台边界。** Windows TUN 路由处理通过伪 PowerShell 运行器进行；只读快照探针解析真实命令输出。系统代理适配器使用注入后端。Windows 真实路由变更、Linux 内核往返和提权适配器测试需显式启用，不在默认套件内。
- **桌面。** 自动检查覆盖浅色 Fluent 调色板、亮度与对比度、无障碍元数据以及无头渲染。一次记录在案的 Windows 10 原生无障碍走查打开了全部七个中文页面以及英文 Dashboard。这是有边界的证据，并非完整键盘或读屏审计。
- **文档。** 链接检查器验证每个本地 Markdown 链接以及中英文页面配对关系。这些检查不能证明某一说法为真；这仍由评审负责。

## 文档与仓库检查

提交 Pull Request 前运行：

```bash
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
python scripts/ci/check-v1-tree.py
```

`check-docs.py` 检查本地链接，并要求 `docs/en` 与 `docs/zh-CN` 的页面集合一致。`privacy-scan.py --tracked` 扫描私有标识、凭据和敏感产物；不要通过弱化允许列表来消除发现项。`check-v1-tree.py` 守护 v1 解决方案边界，拒绝已移除的旧项目回归。CI 还会构建并测试整个解决方案；确切的完整步骤以工作流文件为准。`git diff --check` 可用于发现空白错误。

## 贡献

- **一次只改一条边界。** 补充或更新证明新行为的测试，并注明测试环境：伪实现、回环还是真实环境。
- **不要夸大结果。** 伪运行器测试不是真实操作系统验证；回环测试也不是远程节点测试。让[状态矩阵](status.md)与[安全模型](security.md)和证据保持一致。
- **文档成对。** 本手册的任何改动都应同时更新对应的英文与简体中文页面，保留互为语言入口的链接，并沿用模块 README 的既有路径。只使用保留示例名，以及回环地址或文档用地址。
- **不要引入其他实现语言。** 产品是 .NET/C#。引入其他运行时或辅助语言进程的改动超出边界。
- **不要提交密钥或个人数据。** 使用占位符，绝不提交真实端点、凭据、密钥、抓包或个人路径。不要通过向隐私允许清单添加排除项来绕过发现项。
- **保留许可证。** 所有贡献均按 AGPL-3.0-only 许可提交。第三方材料需要附上适当的声明。

## 相关文档

- [架构](architecture.md) —— 各切片如何组合
- [模块参考](modules.md) —— 项目级工程说明
- [安全模型](security.md) —— 信任边界与验证局限
- [项目状态](status.md) —— 能力矩阵与非目标
- [文档索引](index.md) · [README](../../README.md)

---

**简体中文** | [English](../en/development.md)
