# 开发与测试

[English](../en/development.md) · **简体中文** · [文档索引](index.md)

> 本页说明如何构建本源码树，不是安装或部署指南：目前不存在可安装产品、受支持的宿主或最终用户配置。

## 环境要求

- .NET SDK **11.0.101**，由 `global.json` 固定。解决方案目标框架为 `net11.0`、C# 15，启用可空引用类型并将警告视为错误。
- Go **1.27.5**，仅用于 `src/TsubasaSharp.V1.Edge.H3` 下独立的 HTTP/3 边缘模块。
- 与平台相关的模块需要相应的操作系统设施。尚未验证完整的六平台支持矩阵。

## 构建并运行测试

在仓库根目录：

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`TsubasaSharp.slnx` 与 `TsubasaSharp.Core.slnf` 列出相同的 59 个项目：31 个源代码项目与 28 个测试项目。解决方案包含 v1 库、共享支撑库与测试，不包含 Go 边缘。该边缘是独立 Go 模块；参见[其 README](../../src/TsubasaSharp.V1.Edge.H3/README.md) 及其自带的构建与检查脚本。在其目录中运行：

```sh
./build.sh
./check.sh
```

部分 ACME 测试需显式启用，并需要本地 ACME 测试服务器与挑战服务器；默认套件使用模拟实现。参见 [ACME README](../../src/TsubasaSharp.Acme/README.md)。不要将这些测试指向公共基础设施。

## 测试能证明什么，不能证明什么

测试套件是单元与回环测试，使用生成的密钥与证书、合成数据，以及回环或文档专用地址。网关测试使用内存会话、注入的数据包接收器以及模拟或注入的命令运行器。它们在隔离环境中验证库行为，不能证明生产部署、公共 CA 签发、成功的 TLS 1.3 通道握手、端到端宿主集成或外部协议互操作。

基准工具（`NetemBench` 与 `UdpIoBench`）是工具，不是生产吞吐证据。没有六平台验证。

## 持续集成

GitHub Actions 工作流运行仓库检查。`.github/workflows/ci.yml` 运行隐私、文档链接与解决方案关系图检查；在 Windows 与 Ubuntu 上以 Release 构建并测试 `TsubasaSharp.slnx`；并在 Ubuntu 上运行 Go 边缘的 `./check.sh`。`.github/workflows/v1-privacy.yml` 运行隐私扫描器测试、已跟踪文件扫描以及 diff/提交检查。这些是源码级检查，不是生产验收测试：不能证明吞吐、抗检测、六平台支持、可用性或互操作性，也不会生成可安装产物。

## 运行

没有可启动的受支持运行时。V1.Config 提供库级的配置契约，但没有宿主加载它，也没有 CLI 产品、桌面应用、服务、安装器或打包发布。这些库需要一个尚不存在的宿主。

## 文档与贡献

- 文档以 `docs/en` 与 `docs/zh-CN` 成对维护，主题与链接一一对应。同一次改动中应同步更新两种语言。
- 在文档、测试与夹具中只使用回环或文档保留地址、示例域名与合成凭据。不要贡献真实节点地址、域名、凭据或个人路径。
- `python scripts/v1/privacy-scan.py --tracked` 检查已跟踪文件中的常见敏感内容。它是一项自动检查，不是保证。

## 许可证

Tsubasa-Sharp 仅以 AGPL-3.0-only 授权。参见 [LICENSE](../../LICENSE) 与[第三方声明](../../THIRD-PARTY-NOTICES.md)。Go 边缘有自己的声明与 SBOM。
