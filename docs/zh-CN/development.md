# 开发与测试

**简体中文** | [English](../en/development.md) · [文档索引](index.md)

> [!NOTE]
> Tsubasa-Sharp 以源码为先，仍处于预发布阶段。以下命令用于构建和测试仓库；它们都不会产生可安装的 v1.0.0 包或受支持的部署。

## 概览

仓库是一个 .NET 解决方案，包含组件库、两个命令行开发宿主（`tsubasa` CLI 与 `ServerHost`）、由 `Desktop.Runtime` 控制器支撑的 Avalonia 桌面客户端壳，以及它们的测试项目。托管产品代码均为 C#/.NET。不存在辅助语言进程，也不依赖 Go 工具链。独立的实验性 MsQuic 库只在调用方使用时加载运营者提供的原生运行时。

开发围绕边界清晰的切片进行。改动应把一项小约定讲清楚、为它补上测试，并说明测试实际覆盖了什么、没有覆盖什么。文档遵循同样的原则：结论的强度不应超过证据。

## 环境要求

- **.NET SDK 11.0.101**，由 `global.json` 固定（`rollForward: latestFeature`）。解决方案面向 `net11.0`。
- **Python 3**，用于文档、隐私与解决方案边界检查；它不是产品的运行时依赖。
- 只有在启动 Avalonia 桌面壳时才需要桌面会话。普通的库、CLI 或 ServerHost 构建不需要桌面。
- 默认的回环测试套件不需要外部服务、数据库或网络账户。
- 默认套件不需要原生运行时。较低层的三项原生 MsQuic 集成测试与 MsQuic.Hosting 的两项原生集成测试均需显式启用：要求 Windows x64、运营者提供、获准且位于本地应用目录的 MsQuic 2.6.5 OpenSSL DLL，并设置 `TSUBASHARP_MSQUIC_INTEGRATION=1` 与 `-p:MsQuicNativeDll=<path>`。缺少任一条件时它们都会被发现并跳过。MsQuic.Hosting 另有 19 项非门控单元测试。`TsubasaSharp.QuicStreams` 套件有 11 项非门控单元测试与 34 项环境开关控制的 Windows x64 用例（27 项原始回环加 7 项客户端与组合测试），采用相同门控条件。CLI 套件中的六项薄路径用例（包含真实 server CLI / client CLI 端到端测试）与 ServerHost 的两项薄路径用例也使用同一门控。共享 .NET 运行时附带的较旧 2.5.12 版本不能替代 2.6.5。

## 构建与测试

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

部分平台或权限相关检查属于可选项，缺少前提条件时会跳过。常规套件使用回环套接字、本地夹具和伪实现。请阅读测试输出，不要假设被跳过的测试运行过。

要从源码调用 CLI，把参数放在 `--` 之后：

```bash
dotnet run --project src/TsubasaSharp.Cli -- check-config --config client.json --check-secrets --trust-root ./trust-root.pem
dotnet run --project src/TsubasaSharp.Cli -- run --config client.json --trust-root ./trust-root.pem
```

`run` 与 `check-config --check-secrets` 都必须提供 `--trust-root <file>`，它绝不会从配置读取。该 PEM 文件（1–64 个 CERTIFICATE 块，至多 1 MiB）会替换平台信任；`--secret-file-root` 与其他凭据选项的规则保持不变。`run` 与 `check-config --check-secrets` 都组合薄 QUIC-STREAM/1 主机（`QuicStreamClientHostComposer.CreateHost`）；没有协议选择器，也没有旧 TS1 回退。可选的客户端 `quicStream` 调优默认使用 16 MiB 流窗口、64 KiB 流缓冲、64 MiB 连接窗口与 CUBIC 拥塞控制。该路径不提供 UDP 出口，因此 SOCKS5 UDP ASSOCIATE 不可用。

用严格合成事实（版本 1，至多 256 条流、262,144 字节）离线评估策略 what-if：

```bash
dotnet run --project src/TsubasaSharp.Cli -- simulate-policy --config client.json --facts flow-facts.json
```

该命令输出真实已编译决定与有序解释，从不启动宿主或监听器，也不打开套接字、解析域名、读取密钥或修改设置。它只接受 `--config`、`--facts` 和可选的只读 `--rule-set-store`。凭据与信任根输入不会被解析或校验；仅运行时的 `systemProxy.enabled` 会被报告为已忽略，CLI 无法表示的配置形态仍会被拒绝。

单独的 Linux 管理员命令组从不会被 `check-config` 或 `run` 调用：

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

apply 与 restore 要求有效 root Linux 与显式同意；status 是只读的。它只作用于当前网络命名空间（因此 TCP 变更在该空间内为宿主全局），并且只允许把 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值提高至至多 32 MiB。管理器写入带 SHA-256 封条的日志、读回校验、失败时回滚，还可拥有 `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf` drop-in。它绝不改动 `net.core.*`，没有守护进程、看门狗、自动还原或跨进程锁，单元/CLI 测试只用注入文件系统。真实 Linux 适配器尚未经实机验证。

构建出的程序集名为 `tsubasa`。服务器配置也可用同样方式验证：

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
```

在具备桌面能力的环境中，可用 `dotnet run --project src/TsubasaSharp.Desktop` 启动桌面壳。Avalonia 界面共享真实的进程内 `Desktop.Runtime` 控制器：它可以加载经过严格校验的配置，并经一个回环 SOCKS5/HTTP 入口通过 TLS 1.3 HTTP/2 连接、取消、断开、重试与刷新。Desktop 尚未迁移到 QUIC-STREAM/1，仍使用这条 HTTP/2 路径。Nodes、Policy 与 Tools 检查同一运行时：实时已配置 TS1 出口与真实健康（只有经核实的已连接出口才显示载体与健康）、包含指纹、出口池、选择器与有序规则的已编译快照，以及显式运行配置派生检查后的全部 25 项诊断结果。这些检查含规则集快照；不可用或不确定的状态如实保留，不执行网络或操作系统探针，也不执行修复。Settings 把结构有效性与运行时准入门槛分开标注，运行时拒绝会清除 Valid 结论。Refresh 清除过期的 Connected/载体状态，只有全部出口均为 Healthy 时汇总健康才为 Healthy；取消校验会释放其组合资源，释放后的迟到操作会被拒绝或返回有类型的已释放结果。运行时范围不包含 HTTP/3、QUIC-STREAM/1、TUN、系统代理变更、Fake-IP、LAN 共享、流量或延迟测量以及持久化设置；GUI 的信任根与规则集存储选择以及等待完成的窗口退出清理仍暂缓。由于 Schannel 不支持 TLS 1.3，本机 Windows 10 尚未成功建立真实对外连接；失败的启动与生命周期转换经过测试，但不宣称实际连通。

## 仓库布局

| 路径 | 内容 |
| :--- | :--- |
| `src/` | 组件库、CLI、`ServerHost`、桌面壳与支撑项目。每个项目的 README 是其工程说明。 |
| `tests/` | 测试项目，包括回环与组合测试。 |
| `docs/en/`、`docs/zh-CN/` | 本手册的成对英文与简体中文页面。 |
| `scripts/ci/`、`scripts/v1/` | 文档、隐私与解决方案边界检查。 |
| `.github/workflows/` | 持续集成定义。 |
| `assets/` | README 使用的品牌资源。 |

项目名按层分组：旧传输层的 `TS1`、`Session`、`HttpLane` 与 `HttpLane.Hosting`（仍保留，Desktop 与旧服务器路径仍在用），以及较低层的实验性 `TsubasaSharp.MsQuic` 原生载体、其可选 `TsubasaSharp.MsQuic.Hosting` 库宿主组合、`TsubasaSharp.QuicStreams` QUIC-STREAM/1 薄 TCP 出口配置（CLI 的唯一载体，也是服务器可选 `quicStream` 监听器）与实验性的 `TsubasaSharp.HttpLane.Bond` 分组通道；客户端路径的 `Entry`、`ClientHost` 与 `Cli`；服务器边缘的 `ServerHost`、`Cover`、`Auth`、`Exit` 与 `Acme`；路由数据的 `Policy` 与 `RuleSets*`；支撑约定的 `Dns*`、`Config`、`Nodes` 与 `Identity`；平台边界的 `Tun*`、`SplitTun`、`SystemProxy.Host` 与 `SystemTuning`；本地洞察的 `Diagnostics*` 与 `Desktop*`。完整清单见[模块参考](modules.md)。

## 测试覆盖什么

- **协议与库测试。** 内存伪实现与回环套接字覆盖 TS1 会话与流、会话运行时、HTTP/2 通道成帧、策略求值、规则集编译与更新、配置、DNS、出口服务、认证、ACME、中继和平台规划器。传输测试覆盖 HTTP/2 窗口与队列默认值、调优配置传播、即时合批与缓冲区生命周期、TS1 可靠流窗口与预算默认值及惰性分配，实验性 MsQuic 包装器的数据报与流边界、可选 MsQuic.Hosting 的绑定/准入与本机回环测试、QuicStreams `ts1-quic-stream/1` 的准入、开放头、状态、中继、半关闭、重置、流上限与关闭用例、分组 HTTP/2 Bond 载体的有界与失败关闭行为，以及基于注入文件系统的 TCP 自动调优规划、日志、读回、回滚与冲突用例。
- **宿主组合测试。** CLI 测试覆盖严格配置校验、必需的 `--trust-root` 与凭据文件处理、回环 SOCKS5 与 HTTP CONNECT、显式自定义 DNS、规则集存储与订阅调度、令牌生命周期，以及薄 QUIC-STREAM/1 路径：`check-config --check-secrets` 解析并释放已组合主机、使用环境/仅属主文件凭据的薄 check-config 组合、多节点与自定义 DNS，以及真实 `ServerHost serve` + `Cli run --trust-root` 的 SOCKS5→QUIC-STREAM/1→TCP 出口端到端用例。CLI 旧的 HTTP/2 与 UDP 端到端路径已移除。ServerHost 测试覆盖 `quicStream` 校验与令牌存储存在性检查但不绑定、`quicStream` 与 `httpLane` 或 `--tls12-compatibility` 组合被拒绝，以及未配置 `quicStream` 的旧服务器路径；薄路径原生测试从配置启动 `QuicStreamServerHost` 并在释放时归还端口/证书，以及驱动 `serve` 在 cover 站点旁启动薄监听器并在取消时停止。较低层测试仍覆盖回环 SOCKS5/HTTP CONNECT、旧 TS1 通道的数字 TCP/UDP 出口与令牌生命周期；薄直连出口不承载 UDP。离线 `simulate-policy` 测试覆盖显式规则、内置目录与活动存储包，如实给出 block/reject/route/default/失败关闭决定，并检查严格事实拒绝、确定性输出和只读且不回退的存储使用。套接字事件观察器确证模拟不打开网络资源；它不创建宿主、不解析域名、不读取密钥、也不连接。宿主测试不会访问真实远程节点。MsQuic.Hosting 增加非门控单元测试与两项环境开关控制的 Windows x64 本机回环集成测试；后者默认跳过。QuicStreams 增加 11 项非门控线格式/选项/组合器单元测试，以及 34 项环境开关控制的 Windows x64 原始回环与 ClientHost 回环用例，包括 `no_application_protocol` 拒绝时的仅薄配置启动失败（不创建旧载体、不发送 bearer）；这些默认跳过。分组通道测试包括 h2 回环以及环境开关控制的真实 TLS 1.3 用例，在 `ecaf27a9` 当时仍在等待 Ubuntu CI 证实。Linux TCP 自动调优 CLI 测试使用注入时钟/文件系统，从不读取或改动主机 sysctl。
- **合入后的薄 QUIC 验证。** 在本机 Windows x64 Release 运行并开启原生门控时，`TsubasaSharp.QuicStreams.Tests` 通过 45 项测试（11 项非门控单元测试加 34 项原生测试），`TsubasaSharp.Cli.Tests` 通过 110 项（包含真实 server CLI / client CLI 端到端用例），`TsubasaSharp.ServerHost.Tests` 通过 145 项并有 11 项无关跳过，`TsubasaSharp.Config.Tests` 通过 332 项。未开启门控时原生用例会被跳过。这些是任务级本地结果，不构成生产、远程节点、反检测或吞吐资格结论。
- **平台边界。** Windows TUN 路由处理通过伪 PowerShell 运行器进行；只读快照探针解析真实命令输出。系统代理适配器使用注入后端。Windows 真实路由变更、Linux 内核往返和提权适配器测试需显式启用，不在默认套件内。
- **桌面。** 自动检查覆盖 Fluent 2 浅色/深色调色板、对比度、无障碍元数据，以及对真实 Avalonia 窗口的 46 次 Skia 无头渲染。这些渲染涵盖双语七个页面、窄布局、已加载运行时与无效配置状态，但早于新的检查卡片。一次记录在案的 Windows 10 原生走查在默认尺寸窗口上通过真实无障碍树看到了七个导航入口、主题单选控件与语言控件，指针与 Invoke 操作切换浅色/深色外观并将 Dashboard 切换为英文。该走查同样早于新的 Nodes、Policy 与 Tools 卡片，尚无这些卡片的原生截图。bc506cfb 上有针对性的本地 Release 运行通过了 51 项 Desktop.Runtime 测试与 84 项 Desktop 测试，涵盖真实运行时检查绑定、配置派生诊断与生命周期保护。只截取并操作了默认尺寸窗口，这不是完整的键盘、读屏或 DPI 审计；未声称在 Windows 10 上成功建立真实 TLS 1.3 连接。
- **较早记录的 9949f874 验证。** CI 通过了全部三个任务（仓库检查、Windows 构建/测试与 Ubuntu 构建/测试）；隐私闸门运行 `52425775084` 成功。一次完整的本地 Release 运行在 46 个程序集中共完成 4,182 项测试：4,144 通过、38 跳过、0 失败。针对性的本地 Release 运行通过了 TS1（98）、Session（59）与 ClientHost（128）；三项原生 MsQuic 回环测试在使用获准的 2.6.5 OpenSSL 运行时后另行通过。HTTP/2 调优测量来自进程内 Kestrel 与 HttpClient 的原始 h2c 回环：每方向 4,096 帧、每帧 16,384 字节，上传/下载的中位数从旧默认值的 2,581.74/2,038.12 Mbps，到仅启用合批并使用较小窗口时的 4,263.10/5,232.85 Mbps，再到完整调优默认值的 5,589.80/5,082.91 Mbps。完整设置记录到每个负载字节分配 0.123–0.155 字节，上传约 7–10、下载约 4.25–4.5 CPU 秒/GiB。另一次每次单向延迟 60 ms、32 MiB 的下行测试，使用 TS1 默认值测得 262.5 与 271.7 Mbps，旧预算为 93.6 与 93.2 Mbps。原生 MsQuic 回环测试架记录到约 1,406 Mbps 原始吞吐、经完整 TS1 会话约 480 Mbps，以及 TS1 快速路径之后一条连接上完整 TS1 会话的约 1,010.8 Mbps 汇总吞吐。这些是噪声主机上的本机描述性观测，不是生产、有损网络、跨平台或受门禁约束的性能结果。
- **e4e79f1b 与当前 100 个项目上的验证。** 已记录的 `e4e79f1b` CI 在工作流运行 `52523108551` 与隐私闸门运行 `52523108605` 成功。该修订包含 102 个项目（53 个源代码项目、49 个测试项目）。移除未被引用的旧 Crypto 项目与 AWS-LC 载荷后，当前树包含 100 个项目（51 个源代码项目、48 个测试项目）。本地仓库检查通过了 100 个项目与六对文档页面且链接均可解析；隐私扫描未发现问题，Release 解决方案构建无警告或错误，聚焦的 TS1 测试套件通过 99 项测试。MsQuic.Hosting 记录 19 项非门控单元测试与两项环境开关控制的 Windows x64 原生回环测试（默认跳过）；TCP 自动调优测试只用注入文件系统，真实 Linux 适配器尚未经实机验证。已记录的 CI 修订包含分组 HTTP/2 通道与隐私扫描夹具，且其 Ubuntu 构建成功，但早于本次清理。这些是任务级且有界的结果，不是生产级验证。
- **文档。** 链接检查器验证每个本地 Markdown 链接以及中英文页面配对关系。这些检查不能证明某一说法为真；这仍由评审负责。

## 文档与仓库检查

提交 Pull Request 前运行：

```bash
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
python scripts/ci/check-v1-tree.py
```

`check-docs.py` 检查本地链接，并要求 `docs/en` 与 `docs/zh-CN` 的页面集合一致。`privacy-scan.py --tracked` 扫描私有标识、凭据和敏感产物；不要通过弱化允许列表来消除发现项。`check-v1-tree.py` 守护 v1 解决方案边界，拒绝已移除的旧项目回归。CI 还会构建并测试整个解决方案；确切的完整步骤以工作流文件为准。`git diff --check` 可用于发现空白错误。

## 贡献

- **一次只改一条边界。** 补充或更新证明新行为的测试，并注明测试环境：伪实现、回环还是真实环境。
- **不要夸大结果。** 伪运行器测试不是真实操作系统验证；回环测试也不是远程节点测试。让[状态矩阵](status.md)与[安全模型](security.md)和证据保持一致。
- **文档成对。** 本手册的任何改动都应同时更新对应的英文与简体中文页面，保留互为语言入口的链接，并沿用模块 README 的既有路径。只使用保留示例名，以及回环地址或文档用地址。
- **托管代码保持 C#。** 托管产品代码是 .NET/C#。不要加入其他托管语言或辅助语言进程。实验性 MsQuic 载体的第三方原生运行时是外部提供的依赖，不是新的实现语言。
- **不要提交密钥或个人数据。** 使用占位符，绝不提交真实端点、凭据、密钥、抓包或个人路径。不要通过向隐私允许清单添加排除项来绕过发现项。
- **保留许可证。** 所有贡献均按 AGPL-3.0-only 许可提交。第三方材料需要附上适当的声明。

## 相关文档

- [架构](architecture.md) —— 各切片如何组合
- [模块参考](modules.md) —— 项目级工程说明
- [安全模型](security.md) —— 信任边界与验证局限
- [项目状态](status.md) —— 能力矩阵与非目标
- [文档索引](index.md) · [README](../../README.md)

---

**简体中文** | [English](../en/development.md)
