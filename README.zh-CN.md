# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp 标志" width="160" />
</p>

**独立从零构建的网络传输与路由基础，按有边界的切片逐步实现并验证。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [项目状态](docs/zh-CN/status.md)

> [!IMPORTANT]
> **预发布基础阶段，尚未成为可发布产品。** Tsubasa-Sharp 是仍在积极开发中的独立净室实现。目前没有 v1.0.0 标签、可安装包、安装器或可完整部署的主机，代码也尚未经过生产级验证。

## 概览

Tsubasa-Sharp 是面向现代、会话式代理路径的网络传输与路由基础。核心是 **TS1**：一个不依赖承载方式的会话与流协议内核。围绕它的是策略评估、传输载体、回环代理入口与数值出口服务——每个都是有明确边界的小型库，而不是单体里看不见的一部分。

项目为 v1 线路从零编写：配置、协议决策与安全行为都在本仓库内定义，不继承旧实现。每个切片都力求可检查、严格校验，并如实说明它连接到了哪里。

### 一览

| 方面 | 当前状态 |
| :--- | :--- |
| **阶段** | v1 净室基础；积极开发中 |
| **发布** | 尚无 v1.0.0 标签、软件包、安装器或托管服务 |
| **协议核心** | TS1 会话与流运行时，支持可靠字节流、可靠 IP 包流与不可靠消息流 |
| **载体** | 仅支持经 TLS 1.3 的 HTTP/2；CLI 默认使用，服务器必须显式配置才会提供 |
| **主机** | `tsubasa` 客户端 CLI、`ServerHost` 开发服务器、由进程内运行时支撑的 Avalonia 桌面壳 |
| **许可** | AGPL-3.0-only |

## 能力

| 领域 | 仓库中已有的内容 | 状态 |
| :--- | :--- | :--- |
| **TS1 会话内核** | 不依赖载体的会话运行时：可靠字节流、可靠 IP 包流、不可靠消息、建立、窗口、生命周期、ping/pong 与可选修复。 | 已实现的库切片；由开发主机承载 |
| **策略与路由** | 不可变的已编译快照、有序首命中规则、规则集匹配、失败关闭的默认值与保护底线。新流的出口健康来自实时已连接的 TS1 状态。 | 已接入 `ClientHost` 与 CLI |
| **载体** | 经 TLS 1.3 的认证 HTTP/2 全双工通道。HTTP/3/QUIC 明确不可用。 | 唯一已接通的 TS1 载体；服务器需显式启用 |
| **本地入口** | 回环 SOCKS5（CONNECT 与 UDP ASSOCIATE）和 HTTP CONNECT。默认只接受数值目标；域名目标仅在显式自定义 DNS 下可用。 | 已接入 `tsubasa` CLI |
| **出口服务** | 基于 TS1 流的数值 TCP 请求/状态协议和 UDP 数据报出口，由调用方提供授权器与连接器。 | 库；在 `ServerHost` 通道中可选 |
| **服务器主机** | HTTPS Cover 站点、bearer 令牌生命周期、可选 HTTP/2 通道，以及主机自持的 ACME 证书生命周期。 | 边界明确的开发可执行程序 |
| **规则集** | 内嵌的规范规则集、经过校验的本地存储、显式开启的授权订阅更新与离线初始化。 | 通过显式 CLI 参数接入 |
| **桌面壳** | Fluent 2 浅色/深色 Avalonia 壳，共享进程内运行时：经过校验的配置加载、会话生命周期、实时 TS1 出口健康、已编译策略卡片、按需运行的配置派生诊断，以及区分结构有效性与运行时准入的设置。 | 本地优先的开发者预览；经一个回环 SOCKS5/HTTP 入口提供 TLS 1.3 HTTP/2 客户端会话；尚未打包 |
| **平台集成** | Linux TUN 路由后端；Windows Wintun 设备与有界的 IPv4 路由事务后端；系统代理计划与主机适配器。 | 多为独立库，尚未端到端接通 |
| **DNS 工具包** | DoH、DoT 与 UDP/TCP 上游、按池隔离的缓存、Fake-IP 与回环监听器。 | 库；CLI 只使用其进程内自定义 DNS 路径 |
| **诊断** | 25 项检查目录、证据分类、脱敏报告与按需选择的主机探针适配器。 | CLI 不运行探针。桌面 Tools 仅在显式操作后运行配置派生检查（含规则集快照）并展示全部 25 项结果；不可用或不确定的检查会如实保留，不执行网络或操作系统探针，也不执行修复。 |

完整的[能力矩阵](docs/zh-CN/status.md)说明了已实现的库切片、已接通的主机路径与明确不支持的范围之间的区别。

## 架构

当前开发切片是一条由策略驱动的路径：从回环代理入口出发，经 TS1 会话承载，到达数值出口。载体不会被自动发现：CLI 固定使用 HTTP/2，服务器只有在显式配置后才暴露 TS1 通道。

```mermaid
flowchart LR
    App["支持代理的应用程序"] --> Entry["入口<br/>SOCKS5 · HTTP CONNECT"]
    CLI["tsubasa CLI"] --> Host["ClientHost<br/>策略 + TS1 会话"]
    Entry --> Host
    Host -- "HTTP/2 通道，基于 TLS 1.3" --> Server["ServerHost<br/>Cover HTTPS + TS1 通道"]
    Server --> Exit["数值 TCP / UDP 出口"]
    Exit --> Target["目标"]
```

这是今天实际存在的切片，不是完整的 VPN 设计。HTTP/3 与 QUIC 不在其中：由于需要 .NET 原生或直接库实现且标准互通尚未具备，它们目前被明确禁用；不会使用替代协议填充这个空位。

1. **入口**接受回环 SOCKS5 或 HTTP CONNECT 请求，并将其转换为有类型的流请求。
2. **ClientHost**依据已编译的策略快照评估请求，按需执行显式自定义 DNS 解析，再通过 HTTP/2 建立 TS1 会话。
3. **TS1**通过经认证的 HTTP/2 通道承载该流。当前没有其他已接通的 TS1 载体。
4. **出口**收到数值目标，通过调用方提供的连接器与授权器拨号。这里不做 DNS，也不会自动回退直连。

关于组件分层与组合规则，请读[架构](docs/zh-CN/architecture.md)；关于每个项目，请读[模块参考](docs/zh-CN/modules.md)。

## 使用

目前尚未打包。请使用[开发与测试](docs/zh-CN/development.md)所述的固定 .NET SDK 从源码构建。示例使用 CLI 程序集名称 `tsubasa`。

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

先校验严格的客户端配置，再运行前台客户端：

```bash
tsubasa check-config --config client.json
tsubasa run --config client.json
```

CLI 只监听回环地址，并通过 HTTP/2 转发数值 TCP CONNECT 与 SOCKS5 UDP ASSOCIATE 请求。`tsubasa simulate-policy --config client.json --facts flow-facts.json` 是离线 what-if：严格合成的流事实（版本 1，至多 256 条流、262,144 字节）由真实的已编译策略求值；只有带已选出口的 `Route` 才标记为可派发。它输出有序解释，可用只读的 `--rule-set-store`，从不打开套接字或监听器、解析域名、读取密钥或修改设置。

需要主动启用的能力如下：

| 要启用 | 需要添加 |
| :--- | :--- |
| **域名目标** | 自定义 DNS，设置 `dns.mode: custom`；只要配置了任何 DoH 或 DoT 上游，就必须提供 `--dns-trust-root <file>`。 |
| **规则集存储与订阅** | `--rule-set-store <dir>`。新存储请用 `tsubasa rule-sets-bootstrap --store <dir>` 做一次离线初始化。 |
| **系统代理应用与还原** | `systemProxy.enabled: true`，再加上单次运行的同意参数与应用数据目录；确切参数见架构页。 |

CLI 没有载体选择参数。服务器端用 `serve --config server.json` 启动 Cover HTTPS；只有当服务器文档中配置了 `httpLane` 时，才会出现 TS1 通道。组合规则见[架构](docs/zh-CN/architecture.md)，运行命令见[开发与测试](docs/zh-CN/development.md)。

## 验证与当前状态

- [x] TS1 核心、不依赖载体的会话运行时，以及基于 TLS 1.3 的认证 HTTP/2 通道
- [x] 边界明确的 CLI：回环 SOCKS5 / HTTP CONNECT、数值 TCP 与 UDP 出口，以及仅为显式自定义 DNS 开放的域名范围
- [x] 通过显式开关接入的有序策略规则与授权规则集订阅
- [x] 以实时已连接 TS1 状态为依据的运行时出口健康，用于新流的故障切换
- [x] Fluent 2 浅色/深色 Avalonia 桌面壳，提供会话级主题选择，以及由真实进程内运行时承载的有界 TLS 1.3 HTTP/2 客户端会话
- [x] Windows TUN 有界 IPv4 路由事务后端（以伪 PowerShell 运行器验证），以及只读快照探针
- [ ] 可安装的发布、完整主机、安装器或服务
- [ ] 端到端接通的 TUN、中继或网关，或在 GUI 中接入的网络/操作系统诊断探针（其中只开放配置派生检查）
- [ ] Windows 实际路由变更、生产级验证、独立安全审计，以及性能、公平性或抗检测门禁

批处理、缓冲与会话泵送方面的优化已经合入，但项目没有承诺、也没有设置吞吐、公平性或抗检测阈值。HTTP/3 与 QUIC 载体当前不可用并已被明确禁用，因为尚不存在纯 .NET 原生或直接库、且已证明标准互通的实现。[状态页](docs/zh-CN/status.md)是面向读者的权威总结。

桌面的证据包括自动调色板与对比度检查、真实 Avalonia 窗口的 Skia 无头渲染，以及在默认尺寸窗口上记录的原生 Windows 10 走查。真实指针与 Invoke 操作切换了浅色/深色外观，并将 Dashboard 从中文切换为英文；原生无障碍树暴露了七个导航入口、Light/Dark/System 主题单选控件与语言控件。这不是完整的键盘、读屏或 DPI 审计，原生覆盖也仅限于默认尺寸窗口。无头渲染与原生走查早于当前检查卡片；尚无这些新卡片的原生截图。自动测试覆盖真实运行时的检查数据绑定与生命周期保护。本机 Windows 10 上尚未验证真实对外连接成功。

## 安全与边界

- **开发阶段，未经审计。** 目前没有生产级验证，也没有独立安全审计。除非某切片另有说明，测试只使用回环、本地夹具与合成对端。
- **失败关闭。** 拒绝不是路由，也没有直连回退。只有明确的有序规则才能放行；保护底线适用于默认路由，受平台保护的目标保持受保护。
- **信任必须显式声明。** 认证通道使用 TLS 1.3 与 bearer 凭据，不使用 0-RTT。自定义 DNS 有独立的信任根设置，不存在隐式的系统 DNS 回退。
- **密钥留在本地。** 令牌存储只保存摘要，不保存令牌明文。配置中的密钥引用来自环境变量或仅所有者可读的文件。ACME 与身份密钥在磁盘上未加密，依赖主机文件权限；项目不附带密钥保护器。
- **不是 VPN。** TUN 抓取尚未接入 CLI 或完整主机，默认也不会修改系统级 DNS、防火墙或路由。系统代理变更需要单次运行的同意，并且只在注入后端上测试过。
- **不使用其他语言的载体。** HTTP/3 与 QUIC 不可用：尚不存在纯 .NET 原生或直接库、且已证明标准互通的实现，不会用替代协议填位。

信任边界、资源限制与验证证据的确切含义见[安全模型](docs/zh-CN/security.md)。

## 相关文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 手册地图，以及如何理解其中的状态用语 |
| [架构](docs/zh-CN/architecture.md) | 分层、请求流、当前已接通范围与组合规则 |
| [模块参考](docs/zh-CN/modules.md) | 按职责划分的所有项目，并链接到各模块工程说明 |
| [安全模型](docs/zh-CN/security.md) | 信任边界、认证、失败关闭行为与验证局限 |
| [项目状态](docs/zh-CN/status.md) | 能力矩阵，以及库切片、主机路径与显式禁用的区别 |
| [开发与测试](docs/zh-CN/development.md) | 构建要求、测试层次、仓库布局与贡献规则 |

## 许可

Tsubasa-Sharp 以 **AGPL-3.0-only** 许可发布。完整条款见 [LICENSE](LICENSE)，第三方声明见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
