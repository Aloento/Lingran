# 开发与测试

**简体中文** | [English](../en/development.md) · [文档索引](index.md)

> 本页说明如何构建源代码树并试用其有界开发宿主切片。这不是安装或部署指南：不存在可安装产品、完整受支持宿主或最终用户配置。

## 环境要求

- .NET SDK **11.0.101**，由 `global.json` 固定。解决方案目标为 `net11.0` 和 C# 15，启用可空引用类型，并把警告视为错误。
- Go **1.27.5**，只用于 `src/TsubasaSharp.V1.Edge.H3` 下的独立 HTTP/3 边缘模块。
- 平台专用模块需要相应的操作系统能力。完整的六平台支持矩阵尚未验证。

## 构建并运行测试

在仓库根目录执行：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 71 个项目：37 个源代码项目和 34 个测试项目。解决方案包含 v1 库、有界宿主切片、共享支撑库及测试；不包含 Go 边缘。该边缘是独立 Go 模块；参见[其 README](../../src/TsubasaSharp.V1.Edge.H3/README.md) 及自身的构建与检查脚本。在该目录中执行：

```sh
./build.sh
./check.sh
```

部分 ACME 测试是选择启用的，需要本地 ACME 测试服务器与挑战服务器；默认测试套件使用模拟实现。参见 [ACME README](../../src/TsubasaSharp.Acme/README.md)。不要把这类测试指向公共基础设施。

在撰写本文时，一次本地 Windows Release 的 .NET 解决方案测试运行记录了 **3,071 个通过、8 个跳过、0 个失败**。这是某一时点的开发观测，不是提交入库的测试日志、跨平台结论或生产证据。Go 边缘有独立的检查。

## 测试证明了什么——以及没有证明什么

测试套件是使用生成密钥与证书、合成数据以及回环或文档用地址的单元测试与回环测试。宿主测试覆盖有界切片：V1.ClientHost 用仅测试用载体与闸门驱动其真正的 TS1 运行时、Policy 与 Entry 回环路径；V1.ServerHost 用生成的证书与回环监听器测试其 Kestrel Cover 切片，其中包括在已记录的 Windows 10 主机上显式选择启用 TLS 1.2 兼容模式的烟雾路径；V1.HttpLane.Hosting 通过内部证据接缝在实际回环 Kestrel 上使用 h2c；RuleSets.Update 使用带自签名测试证书与注入时间的回环 HTTPS feed；Builtin 与 Policy.RuleSets 编译并评估内嵌的 16 集目录。Gateway 与 KernelGateway 测试使用内存会话、注入的数据包接收器以及模拟或注入的命令运行器。

这些测试不证明生产部署、公共 CA 签发、成功的 TLS 1.3 通道握手、完整的端到端宿主或外部协议互操作。构建或测试成功不是发布。基准测试工具（`NetemBench` 与 `UdpIoBench`）只是工具，不是生产吞吐证据；也不存在六平台验证。

## 持续集成

GitHub Actions 工作流运行仓库检查。`.github/workflows/ci.yml` 运行隐私、文档链接与解决方案图检查；在 Windows 和 Ubuntu 上以 Release 构建并测试 `TsubasaSharp.slnx`；并在 Ubuntu 上运行 Go 边缘的 `./check.sh`。`.github/workflows/v1-privacy.yml` 运行隐私扫描器测试、已跟踪文件扫描及差异/提交检查。这些是源码级检查，不是生产验收测试：不能证明吞吐、抗检测、六平台支持、可用性或互操作，也不产生可安装产物。

## 运行开发切片

不存在受支持的部署、桌面应用、服务、安装器或打包发布。可以在本地试用两个有界宿主切片：

- **V1.ServerHost** 是可执行文件，提供 `serve --config <server.json>` 与 `check-config --config <server.json>` 命令。它加载严格校验的 ServerConfig，并为欢迎、静态或镜像站点运行 Kestrel HTTPS Cover 监听器。证书模式、所需的风险确认与密钥解析器选项见[其 README](../../src/TsubasaSharp.V1.ServerHost/README.md)。该宿主不包含 TS1 数据面、Auth、ACME、网关、TUN、热重载、管理监听器或操作系统服务；`check-config` 不绑定监听器。
- **V1.ClientHost** 是库，没有可执行文件或 CLI。.NET 调用方从校验后的 ClientConfig 构建计划，显式解析节点密钥，并提供按节点的载体工厂与准入闸门。随后它为仅限数字目标的 SOCKS5/HTTP CONNECT TCP 流驱动真正的 TS1 会话运行时、策略评估和回环 Entry 服务器。它不自带生产载体工厂，也不实现 DNS、UDP、TUN、系统代理、局域网共享或 HTTP/3。

Go 边缘单独构建，并且没有接入任何一个 .NET 宿主。当前边界和缺失的验证见[项目状态](status.md)。

## 文档与贡献

- 文档以 `docs/en` 与 `docs/zh-CN` 下的成对集合维护，主题与链接相互对应。请在同一变更中保持两种语言一致。
- 文档、测试与夹具中只能使用回环或文档用地址、示例域名和合成凭据。不要贡献真实节点地址、域名、凭据或个人路径。
- `python scripts/v1/privacy-scan.py --tracked` 检查已跟踪文件中的常见敏感内容。它是一项自动检查，不是保证。

## 许可证

Tsubasa-Sharp 采用 AGPL-3.0-only 许可证。参见 [LICENSE](../../LICENSE) 与[第三方声明](../../THIRD-PARTY-NOTICES.md)。Go 边缘有独立的声明与 SBOM。
