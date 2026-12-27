# Tsubasa-Sharp 文档

[English](../en/index.md) · **简体中文** · [项目 README](../../README.zh-CN.md)

Tsubasa-Sharp 处于 v1.0.0 重写的起点。本分支包含 Phase 0 清理结果，以及首批不再依赖已删除协议实现即可构建的核心子集。它是开发树，不是已发布的 VPN 或代理产品。

## 当前可构建内容

`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 目前仅列出：

- `src/TsubasaSharp.Crypto`、`Client.Net`、`Dns`、`Firewall`、`Qr`、`Rollout`、`Socks5`、`TcpStack`、`Telemetry`、`Tun`
- `src/TsubasaSharp.NetemBench` 与 `src/TsubasaSharp.UdpIoBench`
- 对应的 `tests/TsubasaSharp.*.Tests` 测试项目：Crypto、Client.Net、Dns、Firewall、Qr、Rollout、Socks5、TcpStack、Telemetry、Tun

在仓库根目录构建并测试：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

## 兼容性与支持

v1.0.0 不兼容早期服务器、客户端、配置文件、分享链接、API 或线协议。不存在兼容模式。现有部署不应升级到此分支；新的部署与运维文档只会在替代组件和 v1 协议完成规格、实现与验证后发布。

为迁移而保留的产品能力包括 Mesh 身份与共享、Layer 3 VPN 与内核网关、本地/系统代理、客户端配置档案与展示层、CLI/桌面/移动端外壳、更新/自更新以及发布打包。其源码仍在仓库中，但不属于当前解决方案；部分项目在迁移前无法编译，本分支不提供这些能力。

当前状态见[项目 README](../../README.zh-CN.md)，依赖与来源状态见[第三方声明](../../THIRD-PARTY-NOTICES.md)。详细内部台账与迁移报告不属于面向用户的文档。
