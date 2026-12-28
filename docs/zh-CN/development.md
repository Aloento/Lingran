# 开发与测试

**简体中文** | [English](../en/development.md) · [文档索引](index.md)

> [!NOTE]
> Tsubasa-Sharp 以源码为先，仍处于预发布阶段。以下命令用于构建和测试仓库；它们都不会产生可安装的 v1.0.0 包或受支持的部署。

## 概览

仓库是一个 .NET 解决方案，包含组件库、两个命令行开发宿主（`tsubasa` CLI 与 `ServerHost`）、由 `Desktop.Runtime` 控制器支撑的 Avalonia 桌面客户端壳，以及它们的测试项目。所有产品代码均为 C#/.NET。不存在辅助语言进程，也不依赖 Go 工具链。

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

在具备桌面能力的环境中，可用 `dotnet run --project src/TsubasaSharp.Desktop` 启动桌面壳。Avalonia 界面共享真实的进程内 `Desktop.Runtime` 控制器：它可以加载经过严格校验的配置、显示配置诊断与节点/策略快照，并尝试经一个回环 SOCKS5/HTTP 入口、通过 TLS 1.3 HTTP/2 建立连接。界面提供连接、取消、断开、重试、刷新，并在连接期间展示运行时长等脱敏本地状态。运行时范围不包含 HTTP/3 与 QUIC、TUN、系统代理变更、Fake-IP、LAN 共享、流量或延迟测量、界面内的诊断执行以及持久化设置。由于 Schannel 不支持 TLS 1.3，本机 Windows 10 尚未成功建立真实对外连接；失败的启动与生命周期转换经过测试，但不宣称实际连通。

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
- **桌面。** 自动检查覆盖 Fluent 2 浅色/深色调色板、对比度、无障碍元数据，以及对真实 Avalonia 窗口的 46 次 Skia 无头渲染。这些渲染覆盖双语七个页面、窄布局，以及已加载运行时和无效配置状态。一次记录在案的 Windows 10 原生走查随后在默认尺寸窗口上通过真实无障碍树看到了七个导航入口、Light/Dark/System 主题单选控件与语言控件；指针与 Invoke 操作切换了浅色/深色外观，并将 Dashboard 切换为英文。只截取并操作了默认尺寸窗口；这不是完整的键盘、读屏或 DPI 审计。跟随系统、浅色与深色的选项只作用于当前会话，不会持久化。运行时测试覆盖严格校验、对拒绝连接的回环端点进行失败启动清理，以及伪服务的成功/错误/取消状态转换；未声称在 Windows 10 上成功建立真实 TLS 1.3 连接。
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
