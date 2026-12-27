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

重写不会取消下列产品能力。其源码仍保留在仓库中，但这些模块被有意置于当前解决方案之外，在本提交中不参与构建，也未作为产品测试、打包或提供支持。其中部分模块仍依赖已删除的协议 API 或旧配置结构，在迁移到新规格前无法编译。

- Mesh 身份、密钥、邀请、共享授权与台账；旧线编解码与原始消息编解码已删除。
- Layer 3 VPN、内核网关、TUN 运行时以及 Windows TUN 驱动资源。
- 客户端配置档案与预设、分享/导出、展示层、系统代理、更新与自更新。
- CLI、Avalonia 桌面端、移动端入口，以及其中保留的命令、界面和平台接线。
- 遥测、健康报告与管理/控制 API：保留的代码仍采用上游 yamabiko 风格的路径和字段，需要按 v1 重新规格化。
- 发布、签名与打包脚本；旧发布工作流已移除，待 v1 流水线建立后再恢复。

每个被排除的项目、无法进入当前构建的原因、仍包含的旧 API 或配置字段以及迁移目标，均记录在项目 v1 运行台账中（不随本仓库发布）。新的 v1 模块不得重新引入旧协议项目、命名空间、夹具或兼容开关。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero 通用公共许可证第 3 版授权。参见 [LICENSE](LICENSE)、[第三方声明](THIRD-PARTY-NOTICES.md) 与[文档索引](docs/zh-CN/index.md)。
