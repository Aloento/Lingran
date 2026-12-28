# Tsubasa-Sharp

[English](README.md) · **简体中文** · [文档索引](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp 是一个 v1 网络传输与路由基础项目。**它处于独立 v1 工作的基础阶段，不是已发布的 v1.0.0，不可安装或部署。** 仓库包含相互独立的库、局部原型、一个有界的前台客户端命令行、一个部分桌面外壳与若干开发宿主切片，不是完整端到端系统、产品客户端或安装器。

## 项目状态

当前开发线包括 TS1 协议核心、带版本的 V1.Config 契约，以及 Cover、Auth、ACME、Policy、RuleSets、DNS、Nodes、Identity、Entry、H3Bridge、Diagnostics 与 Session 等模块。V1.Gateway 与 KernelGateway 提供局部网关构件。V1.HttpLane.Hosting 提供 HTTP/2 通道载体适配器与会话宿主；V1.Exit 定义严格的数字 TCP 出口请求协议；V1.ClientHost.Http2 是面向按节点 HTTP/2 通道载体的显式组合辅助库。V1.Exit.Hosting 把已准入的 HTTP 通道会话接入数字 TCP 出口服务；V1.Cli 提供有界的前台客户端命令行；部分 Avalonia 外壳 V1.Desktop（配合 V1.Desktop.Core）只提供本地配置、节点快照、导入预览与诊断目录切片。RuleSets.Builtin、Policy.RuleSets 与 RuleSets.Update 分别提供内置规则数据、策略适配器与纯数据更新。V1.Tun 提供独立的、仅限 Linux 的原生 `/dev/net/tun` 设备与路由事务后端库；它未接入宿主。

现有构件使用 V1.Config，可按有界切片组合，但尚未组成完整或可打包的宿主。可执行的 V1.ServerHost 默认提供 Kestrel HTTPS Cover；通过库选项，可在同一监听器上显式启用一条经认证的 TS1 HTTP/2 通道，并由调用方提供自己的 Bearer 令牌仓库与处理器。该选项不属于 ServerConfig 或 ServerHost 命令行。ServerHost 还可通过显式服务器设置与类型化宿主生命周期 API 管理选择启用的 ACME 证书，包括 HTTP-01 与手动 DNS-01 流程、已存证书采用、续期与 Cover 证书滚动；ACME 没有命令行命令，且仅使用模拟服务与本地 Pebble CA 测试过，从未针对公共 CA 或实时 DNS 测试。只有调用方提供 TCP 出口授权器与连接器时，V1.Exit.Hosting 才会把已准入的会话接入 TcpExitService；现成的全部拒绝授权器不会形成开放中继。V1.ClientHost 仍是一个库，通过调用方注入的载体与安全闸门驱动 Policy、Entry 与 TS1 会话。V1.ClientHost.Http2 按已配置节点绑定一个 HTTP/2 通道载体与认证闸门。V1.Cli 可执行文件提供 `tsubasa check-config` 与前台 `tsubasa run`：只接受严格的客户端配置、运维提供的环境变量或文件凭据、指向配置 default pool 的唯一终止路由，以及回环 SOCKS5/HTTP CONNECT 数字 IP TCP 流。两条命令都接受可选的 `--trust-root <file>`：至多 1 MiB、含 1–64 个 CERTIFICATE 锚点的严格 UTF-8 PEM 包，它替换所有节点的平台根，但仍要求 HTTPS、HTTP/2、TLS 1.3、证书有效期与主机名校验；无效或不可读文件会在查找密钥前失败关闭。编译后的 CLI 子进程回环测试针对真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口，覆盖使用环境变量凭据的 SOCKS5、使用仅所有者可读文件凭据与该信任根的 HTTP CONNECT，以及监听前拒绝 DNS 配置。它没有健康探测、域名或 UDP 支持，也不是安装器、服务或 GUI。V1.Desktop 这个 Avalonia 应用是部分本地外壳，提供配置校验、节点快照、导入预览与诊断目录等本地切片；它不承载运行时会话，尚未经过交互验证。Go HTTP/3 边缘仍是独立模块，未接入会话运行时。每次启动的 256 位 HMAC 密钥认证其回环 introspection 与 fabric 两段链路，一次性能力令牌授权每条通道；两段链路仍未加密，因此这缓解而非消除本地信任风险。准入后，边缘通过对 introspection 端点的经签名轮询复查每个活动的 subject/token 组（默认每秒一次；可配置为 50 毫秒至五分钟）：令牌特定的拒绝会关闭该组通道，其他 introspection 失败会关闭全部活动组。检测并非即时，没有逐数据报认证，已经准入的数据报仍可能到达。一项已记录的本地集成检查使用合成数据，覆盖活动通道的撤销、轮换与过期。

尚未证明生产级 QUIC 或 TCP 吞吐、抗检测能力、六平台支持或可用性验收。CI 在 597a14f 的所有工作流任务均已通过。其 Ubuntu 任务记录了 ServerHost 可选 HTTP 通道的有界真实宿主 TLS 1.3 HTTP/2 测试、五项经 TLS 1.3、HTTP/2、TS1 与 TcpExitService 的回环端到端数字 TCP 出口测试，以及全部三项编译后的 CLI 子进程端到端测试；本地 Windows 10 会跳过 TLS 1.3 测试。这些回环集成检查不构成生产资格认定。有些模块仍是实验性，只经过回环或合成数据测试。详细边界见[项目状态](docs/zh-CN/status.md)。

v1 是全新设计：不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议，也没有兼容模式或迁移导入器。

## 文档

- [文档索引](docs/zh-CN/index.md)
- [架构](docs/zh-CN/architecture.md)
- [模块参考](docs/zh-CN/modules.md)
- [安全模型](docs/zh-CN/security.md)
- [项目状态](docs/zh-CN/status.md)
- [开发与测试](docs/zh-CN/development.md)

## 构建源码

需要由 `global.json` 固定的 .NET SDK（11.0.101）。`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 85 个项目：44 个源代码项目与 41 个测试项目，包括 v1 模块、有界宿主与桌面项目、共享支撑库及测试。在仓库根目录运行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`src/TsubasaSharp.V1.Edge.H3` 下独立的 Go HTTP/3 边缘不属于 .NET 解决方案。环境要求、Go 模块以及测试不能证明什么，见[开发与测试](docs/zh-CN/development.md)。

构建或测试此源码不会产生可安装产物或生产验证结果。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero 通用公共许可证第 3 版授权。参见 [LICENSE](LICENSE)、[第三方声明](THIRD-PARTY-NOTICES.md) 与[文档索引](docs/zh-CN/index.md)。
