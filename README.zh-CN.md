# Tsubasa-Sharp

[English](README.md) · **简体中文** · [文档索引](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp 是一个 v1 网络传输与路由基础项目。**它处于独立 v1 工作的基础阶段，不是已发布的 v1.0.0，不可安装或部署。** 仓库包含相互独立的库与局部原型，没有完整可运行宿主、客户端、服务器、CLI 产品或安装器。

## 项目状态

当前开发线以 TS1 协议核心、带版本的 V1.Config 配置契约为重点，并包含 Cover、Auth、ACME、Policy、DNS、Nodes、Identity、Entry、H3Bridge、Diagnostics 与 Session 等独立模块。V1.Gateway 与 KernelGateway 提供局部网关构件。这些部分尚未组合成完整可运行宿主。

尚未证明生产级 QUIC 或 TCP 吞吐、抗检测能力、六平台支持或可用性验收。有些模块仍是实验性，只经过回环或合成数据测试。详细边界见[项目状态](docs/zh-CN/status.md)。

v1 是全新设计：不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议，也没有兼容模式或迁移导入器。

## 文档

- [文档索引](docs/zh-CN/index.md)
- [架构](docs/zh-CN/architecture.md)
- [模块参考](docs/zh-CN/modules.md)
- [安全模型](docs/zh-CN/security.md)
- [项目状态](docs/zh-CN/status.md)
- [开发与测试](docs/zh-CN/development.md)

## 构建源码

需要由 `global.json` 固定的 .NET SDK（11.0.101）。`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 59 个项目：31 个源代码项目与 28 个测试项目，包括 v1 库、共享支撑库及测试。在仓库根目录运行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`src/TsubasaSharp.V1.Edge.H3` 下独立的 Go HTTP/3 边缘不属于 .NET 解决方案。环境要求、Go 模块以及测试不能证明什么，见[开发与测试](docs/zh-CN/development.md)。

构建或测试此源码不会产生可安装产物或生产验证结果。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero 通用公共许可证第 3 版授权。参见 [LICENSE](LICENSE)、[第三方声明](THIRD-PARTY-NOTICES.md) 与[文档索引](docs/zh-CN/index.md)。
