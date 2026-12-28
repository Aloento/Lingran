# Tsubasa-Sharp

[English](README.md) · **简体中文** · [文档索引](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp 是一个 v1 网络传输与路由基础项目。**它处于独立 v1 工作的基础阶段，不是已发布的 v1.0.0，不可安装或部署。** 仓库包含相互独立的库、局部原型与两个有界的开发宿主切片，不是完整端到端系统、产品客户端或安装器。

## 项目状态

当前开发线包括 TS1 协议核心、带版本的 V1.Config 契约，以及 Cover、Auth、ACME、Policy、RuleSets、DNS、Nodes、Identity、Entry、H3Bridge、Diagnostics 与 Session 等模块。V1.Gateway 与 KernelGateway 提供局部网关构件。V1.HttpLane.Hosting 提供 HTTP/2 通道载体适配器与会话宿主；RuleSets.Builtin、Policy.RuleSets 与 RuleSets.Update 分别提供内置规则数据、策略适配器与纯数据更新。

两个有界宿主切片使用 V1.Config：可执行的 V1.ServerHost 仅提供 Kestrel HTTPS Cover；V1.ClientHost 库可通过调用方注入的载体与安全闸门驱动 Policy、Entry 与 TS1 会话运行时。它们不是同一个完整宿主，也不是产品。ServerHost 没有 TS1 数据面、Auth 或 ACME 集成；ClientHost 没有可执行文件或自带的生产级载体，且仅支持回环 TCP 代理流。Go HTTP/3 边缘仍是独立模块，未接入会话运行时。

尚未证明生产级 QUIC 或 TCP 吞吐、抗检测能力、六平台支持或可用性验收。已记录的测试尚未完成 TLS 1.3 握手。有些模块仍是实验性，只经过回环或合成数据测试。详细边界见[项目状态](docs/zh-CN/status.md)。

v1 是全新设计：不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议，也没有兼容模式或迁移导入器。

## 文档

- [文档索引](docs/zh-CN/index.md)
- [架构](docs/zh-CN/architecture.md)
- [模块参考](docs/zh-CN/modules.md)
- [安全模型](docs/zh-CN/security.md)
- [项目状态](docs/zh-CN/status.md)
- [开发与测试](docs/zh-CN/development.md)

## 构建源码

需要由 `global.json` 固定的 .NET SDK（11.0.101）。`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 71 个项目：37 个源代码项目与 34 个测试项目，包括 v1 模块、有界宿主项目、共享支撑库及测试。在仓库根目录运行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`src/TsubasaSharp.V1.Edge.H3` 下独立的 Go HTTP/3 边缘不属于 .NET 解决方案。环境要求、Go 模块以及测试不能证明什么，见[开发与测试](docs/zh-CN/development.md)。

构建或测试此源码不会产生可安装产物或生产验证结果。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero 通用公共许可证第 3 版授权。参见 [LICENSE](LICENSE)、[第三方声明](THIRD-PARTY-NOTICES.md) 与[文档索引](docs/zh-CN/index.md)。
