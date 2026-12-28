# Tsubasa-Sharp 文档

[English](../en/index.md) · **简体中文** · [项目 README](../../README.zh-CN.md)

> **开发状态。** Tsubasa-Sharp 处于独立 v1 实现的基础阶段。它**不是已发布的 v1.0.0**，也**没有可安装或可部署的产品**。仓库包含相互独立的库、局部原型、有界开发宿主切片与一个部分桌面外壳，尚无完整可运行宿主。

## 文档

- [项目状态](status.md) — 当前已有内容、仍属计划的能力，以及尚未证明的事项。
- [架构](architecture.md) — 计划中的端到端形态、当前模块边界、有界宿主切片与尚未接线的接缝。
- [模块参考](modules.md) — 当前各库、工具与原型的范围和限制。
- [安全模型](security.md) — 设计上的检查、边界与测试注意事项。
- [开发与测试](development.md) — 环境要求、构建与测试命令，以及测试不能证明什么。

## 项目现状

当前开发线包括 TS1 协议核心、带版本的 V1.Config 契约及独立的 v1 模块：Cover、Auth、ACME、Policy、RuleSets、DNS、Nodes、Identity、Entry、H3Bridge、Diagnostics 与 Session，另有局部网关库 V1.Gateway 与 KernelGateway 以及共享支撑库。V1.HttpLane.Hosting 提供 HTTP/2 通道载体适配器与会话宿主；V1.Exit 为 TS1 可靠字节流定义严格的数字 TCP 出口请求协议；V1.ClientHost.Http2 显式组合按节点的 HTTP/2 通道载体。V1.Exit.Hosting 把已准入的 HTTP 通道会话接入数字 TCP 出口服务；V1.Cli 提供有界的前台客户端命令行；部分 Avalonia 外壳 V1.Desktop（配合 V1.Desktop.Core）只提供本地配置、节点快照、导入预览与诊断目录切片。RuleSets.Builtin、Policy.RuleSets 与 RuleSets.Update 提供内嵌规则数据、策略适配器与纯数据的规则集更新。V1.Tun 提供独立的、仅限 Linux 的原生 `/dev/net/tun` 设备与路由事务后端库。

现有构件使用 V1.Config，可按有界切片组合，但尚未组成完整或可打包的宿主。可执行的 V1.ServerHost 默认根据显式服务器配置提供 Kestrel HTTPS Cover。.NET 调用方可以通过库选项，在同一 HTTPS 监听器上显式启用一条经认证的 TS1 HTTP/2 通道，并提供调用方拥有的 Bearer 令牌仓库与处理器；该选项不属于 ServerConfig 或 ServerHost 命令行。ServerHost 还可通过类型化宿主生命周期 API 管理显式配置的 ACME 证书，包括 HTTP-01 与手动 DNS-01 流程、已存证书采用、续期与 Cover 证书滚动；ACME 没有命令行命令，且仅使用模拟服务与本地 Pebble CA 测试过，未针对公共 CA、实时 DNS 或生产使用验证。只有调用方提供 TCP 出口授权器与连接器时，V1.Exit.Hosting 才会把已准入的会话接入 TcpExitService；现成的全部拒绝授权器不会形成开放中继。V1.ClientHost 库可使用调用方注入的载体工厂与安全闸门，为回环数字 TCP 代理流驱动 Policy、Entry 与 TS1 会话运行时。它使用严格的数字 TCP 出口请求协议，并可通过 V1.ClientHost.Http2 显式绑定 HTTP/2 通道。这些构件不是单一的完整宿主。V1.Cli 提供可执行的 `tsubasa check-config` 与前台 `tsubasa run` 命令：只接受严格的客户端配置、运维提供的环境变量或文件凭据、指向配置 default pool 的唯一终止路由，以及回环 SOCKS5/HTTP CONNECT 数字 IP TCP 流。两条命令都接受可选的 `--trust-root <file>`：至多 1 MiB、含 1–64 个 CERTIFICATE 锚点的严格 UTF-8 PEM 包，它替换所有节点的平台根，但仍要求 HTTPS、HTTP/2、TLS 1.3、证书有效期与主机名校验；无效或不可读文件会在查找密钥前失败关闭。编译后的 CLI 子进程回环测试针对真实 ServerHost TLS 1.3 HTTP/2 通道与 TCP 出口，覆盖使用环境变量凭据的 SOCKS5、使用仅所有者可读文件凭据与该信任根的 HTTP CONNECT，以及监听前拒绝 DNS 配置。它没有健康探测、域名或 UDP 支持，也不是安装器、服务或 GUI。V1.Desktop 是一个部分 Avalonia 本地外壳，提供配置校验、节点快照、导入预览与诊断目录切片；它不承载运行时连接，尚未经过交互验证。Go HTTP/3 边缘仍未接入会话运行时。每次启动的 256 位 HMAC 密钥认证其回环 introspection 与 fabric 两段链路，一次性能力令牌授权每条通道；链路仍未加密，因此这缓解而非消除本地信任风险。准入后，边缘通过对 introspection 端点的经签名轮询复查每个活动的 subject/token 组（默认每秒一次；可配置为 50 毫秒至五分钟）：令牌特定的拒绝会关闭该组通道，其他 introspection 失败会关闭全部活动组。检测并非即时，没有逐数据报认证，已经准入的数据报仍可能到达。一项已记录的本地集成检查使用合成数据，覆盖活动通道的撤销、轮换与过期。V1.Tun 提供有界的 Linux `/dev/net/tun` 设备与路由事务后端，但它仍是独立库，未接入 ClientHost、ServerHost 或完整捕获路径；Windows 与 macOS TUN 后端、DNS/UDP 捕获集成、系统代理、局域网共享与生产级载体验证仍然缺位或未经证明。

没有安装器、移动客户端、受支持的产品 CLI、服务、受支持的管理控制台、发布包或受支持的部署方式。上述命令行宿主与桌面应用是有界开发切片，不是可打包或受支持的产品。计划中的能力均标注为计划；草案行为与未经验证的功能不会被写成已有功能。

尚无生产级 QUIC 或 TCP 吞吐结果，没有已证明的抗检测能力，没有经过验证的六平台支持，也没有完成的产品可用性验收。CI 在 597a14f 的所有工作流任务均已通过。其 Ubuntu 任务记录了 ServerHost 可选 HTTP 通道的有界真实宿主 TLS 1.3 HTTP/2 测试、五项经 TLS 1.3、HTTP/2、TS1 与 TcpExitService 的回环端到端数字 TCP 出口测试，以及全部三项编译后的 CLI 子进程端到端测试；本地 Windows 10 的 TLS 1.3 测试会被跳过。这是局部开发证据，不是生产资格认定。

v1 是全新设计，不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议，也不包含兼容模式或迁移导入器。

要了解“已有”与“未有”的准确边界，请先读[项目状态](status.md)。
