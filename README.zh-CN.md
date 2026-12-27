# Tsubasa-Sharp

[English](README.md) · **简体中文** · [简体中文文档](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

## 项目状态

Tsubasa-Sharp 正在围绕新的协议设计进行 v1.0.0 重写。本分支处于 **Phase 0**：已经建立 v1 开发线、删除旧协议实现与兼容材料，并把可构建的核心与仍需迁移的产品模块分开。**这不是完成版或可安装的发布版本。** 本分支不产出发布产物或安装包。

v1.0.0 不兼容早期 Tsubasa-Sharp 的服务器、配置档案、配置、分享链接、API 或线协议。不存在兼容开关、回退路径，也不提供把旧线格式转换为新格式的导入器。

本项目早期文档曾称项目为独立实现并宣称兼容上游协议。本分支撤回这些表述：来源与独立性复核仍在进行，本分支不作 clean-room、不侵权、功能或性能对等的声明。详见[第三方声明](THIRD-PARTY-NOTICES.md)。

## 当前可构建子集

`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 目前包含相同的 20 个项目，它们无需已删除的协议代码即可构建和测试：

- **库：** Crypto（托管 AES-256-GCM 封装与 AWS-LC 本机后端）、Client.Net、Dns、Firewall、Qr、Rollout、Socks5、TcpStack、Tun。
- **独立工具：** NetemBench、UdpIoBench。
- **测试：** Crypto、Client.Net、Dns、Firewall、Qr、Rollout、Socks5、TcpStack、Tun 各有一个单元测试项目。

环境要求：Windows 或 Linux，以及 `global.json` 固定的 .NET SDK。在仓库根目录执行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

在 Windows 与 Linux x64 上，可用 `TSUBASA_AEAD_REQUIRE_NATIVE=1` 要求 AES-GCM 测试使用仓库内提供的 AWS-LC 后端。

## 保留但待迁移的能力

重写保留产品目标，但并非每个旧源码模块都会保留。下列模块被有意置于当前解决方案之外，在本提交中不参与构建，也未作为产品测试、打包或提供支持。其中部分模块仍依赖已删除的协议 API 或旧配置结构，在迁移到新规格前无法编译。

- **已完整删除，必须按新规格重建：** Mesh 身份、密钥、邀请、共享授权与台账（`TsubasaSharp.Mesh` 及测试）；Layer 3 VPN 协议、网关与对端控制面（`TsubasaSharp.L3Vpn` 及测试）；以及旧分享/导出及其 URI、JSON 与预设格式（`TsubasaSharp.Share` 及测试）。本树不再保留这些模块的源码。
- 内核网关、TUN 运行时（不含已删除的 Layer 3 VPN 模块）以及 Windows TUN 驱动资源。
- 客户端配置档案与预设（旧传输字段仍待重新设计）、展示层（仍引用已删除的分享模块与旧字段）、系统代理、更新与自更新。
- CLI、Avalonia 桌面端、移动端入口，以及其中保留的命令、界面和平台接线；部分文件仍引用已删除的协议、Mesh、Layer 3 VPN 或分享 API，需要迁移。
- 遥测、健康报告与管理/控制 API：保留的代码仍采用上游 yamabiko 风格的路径和字段，需要按 v1 重新规格化。
- 发布、签名与打包脚本：旧发布工作流已移除，这条 pre-v1 流水线不由 CI 或当前构建运行。它仍检查已删除的兼容负载（WinDivert）并打包旧产品假设；在按 v1 重写并验证前，只能视为待迁移源码。

每个被排除或删除的项目及无法进入当前构建的原因（包括不得沿用的旧 API 或配置字段）均记录在项目 v1 运行台账中（不随本仓库发布）。新的 v1 模块不得重新引入旧协议项目、命名空间、夹具或兼容开关。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero 通用公共许可证第 3 版授权。参见 [LICENSE](LICENSE)、[第三方声明](THIRD-PARTY-NOTICES.md) 与[文档索引](docs/zh-CN/index.md)。
