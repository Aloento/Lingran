# 共享隧道核心（T1 与 T2）

**简体中文** | [English](../en/tunnel-core.md) · [文档索引](index.md)

`Lingran.TunnelCore` 是从 T1 抽取出的载波无关会话与流层。T1 现已在它之上运行；当前 main 已把 FastTCP raw 载体与有序三级 selector 作为显式 opt-in 接线（默认关闭；`lossyWan` 是进一步的两端 opt-in，使用共享 mux 与自适应流窗）。本页说明共享契约、T1 重构边界、新流 selector 设计以及公平的 TCP 弱网验证计划。本页不记录速度门禁通过，也不作 T2 产品化声明。

## 架构

| 层 | 共享契约 | 语义归属 |
| :--- | :--- | :--- |
| 字节传输 | `ITunnelByteTransport` 暴露已连接的可靠有序 `Stream`、`CompleteWritesAsync` 与 `IAsyncDisposable`；`StreamTunnelByteTransport` 适配任意 `Stream`，可选半关闭与释放回调。 | 载波本身：T1 为内核 TCP，T2 为 FastTCP。 |
| TLS 1.3 认证 | `TunnelTlsClientAuthenticator` / `TunnelTlsServerAuthenticator` 是注入的 Stream 到 Stream 委托。T1 注入现有 `ITlsTcpStreamFactory`（`SslTcpStreamFactory` 或便携后端）与 ALPN `ts1-tls-tcp/1`；T2 可在其可靠 Stream 上注入同一工厂。 | 注入的 TLS 后端与证书策略；禁止 TLS 1.2 或 0-RTT。 |
| 准入 | `TunnelClientSession` 与 `TunnelSessionServer` 在 TLS 内通过 `BearerTokenService` 或 bearer token 调用现有 `StreamCoreTlsAdmission` 的 TS1Q 交换。 | 共享 TS1Q 协议与现有 token 服务。 |
| 流复用 | `TunnelProtocol`（10 字节大端头、DATA 负载上限 64 KiB、单流窗口上限 16 MiB）、`TunnelFlowMuxConnection`、`TunnelFlow`（`IEntryTcpFlow`）。 | 共享分帧、严格递增 flow id、单流接收信用、半关闭 FIN、RST 及整会话 fail-closed 协议校验。没有逐帧 ACK、SACK、重传、pacing 或拥塞控制。 |
| TcpExit 中继 | `TunnelSessionServer` 拥有 `ITcpExitAuthorizer`、`ITcpExitConnector`、池化 relay 缓冲、会话/流上限、计数与清理。 | 共享 TcpExit 授权与数据泵；各入口仍映射到自己的 relay 或 ClientHost 适配器。 |
| 会话生命周期 | `TunnelClientSession` 以有界超时执行握手、准入与 mux 启动；`TunnelSessionServer.TryStartSession` 接纳或拒绝已连接 transport 并跟踪会话。 | 共享层；载波适配器只负责 DNS、监听、accept 循环与建连。 |

## 载波边界

- 每个载波仍是唯一容量权威。T1 使用内核 TCP 拥塞控制；T2 必须使用 FastTCP 的拥塞控制、重传、SACK/RACK/TLP、窗口缩放与 pacing。共享层绝不叠加第二个拥塞控制器、pacer、FEC 或 HARQ。
- StreamCoreV1 UDP 保留自己的 FEC、HARQ、pacing 与速率控制；这些机制不会叠在 T1/T2 使用的可靠 TLS 字节流之上。
- FastTCP 不需要引用 `Lingran.TunnelCore`。其现有 `FastTcpClient.Stream`、`CompleteWritingAsync` 与 `DisposeAsync` 由 `new StreamTunnelByteTransport(client.Stream, client.CompleteWritingAsync, client.DisposeAsync)` 包装，不把 StreamCore datagram 会话放到 FastTCP 上。
- 共享核心不引用 `Lingran.FastTcp`、TUN、WinDivert、MsQuic 或 StreamCore engine 类型；项目引用只有 Entry、Exit、Auth 与 StreamCore.Security。

## T1 重构与兼容性

- `TlsTcpServer` 只保留真实 `TcpListener`、accept 循环与 `TlsTcpServerOptions`；统计映射到现有 `TlsTcpServerStats` 记录。
- `TlsTcpExitSession` 保留 DNS/IP 地址遍历、TCP 连接超时、客户端状态、克隆 trust roots、`IClientHostDirectTcpExit` 与入口错误映射；握手、TS1Q 准入、mux 与开流委托给 `TunnelClientSession`。
- T1 线协议与 ALPN `ts1-tls-tcp/1` 不变；现有 TLS stream factory 与服务端证书材料类型仍留在 `Lingran.TlsTcp`。
- 原 T1 mux/协议实现类型（`TlsTcpMuxConnection`、`TlsTcpMuxFlow`、`TlsTcpMuxOptions`、`TlsTcpServerOpenOutcome`、`TlsTcpProtocolException`、frame 枚举/头、协议辅助）迁移为中性的 `Lingran.TunnelCore` 类型。T1 保留 `TlsTcpProtocol` 常量与 `TlsTcpOpenRejectedException`；T1 入口开流仍先把共享拒绝异常映射为该 T1 异常，再返回 `EntryFlowDispatchException`。

## 三级新流 selector（仅设计）

selector 由独立实现任务负责。其契约只做新流/会话选择，已建立的流绝不迁移或重放。

1. StreamCoreV1 UDP 可用且健康时优先使用。
2. UDP 受阻或劣化时，若 FastTCP 已通过淘汰线且平台允许，优先 FastTCP。
3. FastTCP 不可用、无权限、失败或尚未晋级时，回落到 T1 真实 TCP/TLS 1.3。
4. 所有候选都失败时显式失败关闭，绝不静默 DIRECT。

健康度按每 2 秒应用实际交付字节窗口判断，不使用原始丢包率。只有连续 4 个窗口证明明显优于当前路径，才晋升或保留更高级；晋升后可有界试点回切到上一级，对更快的路径做降频探测，而不是逐流或逐包探测。UDP 完全无响应时可为新会话绕过。

## 公平 TCP 弱网验证计划

**当前状态：没有 gate-eligible 结论。** 下列为单元/回归证据以及此前记录的 T1 A1 快照；不是同场 Lingran 对 Tsubasa/VLESS 门禁证据。

计划对比：

| 维度 | 计划口径 |
| :--- | :--- |
| 构建 | 同一提交、Release、固定工具链与依赖哈希；T1、FastTCP（仅通过自己的淘汰线后）、仓库外官方 Tsubasa v314.72 二进制作为外部非商业黑盒，以及官方 Xray-core VLESS/REALITY。绝不复制或嵌入上游源码到产品代码。 |
| 栈 | Lingran 使用完整产品栈（CLI/ServerHost、真实 TLS 1.3、TS1Q 准入、TcpExit、SOCKS5/入口、真实 exit echo），不是 raw engine 或 relay-only 测量。 |
| 网络 | 两台主机或隔离 Linux netns，在真实 TCP/UDP 路径上共享瓶颈；仅在独占分配时使用测试主机或 A1。条件：20 ms 与 120 ms RTT、双向 0% 与 1% 随机丢包，另加突发丢包恢复与低带宽瓶颈场景。netem 只整形目标传输流，不可把内层 echo TCP 整形成假瓶颈。 |
| 负载 | 固定 seed，预热加测量负载，至少 32 MiB 单向加 8 MiB 预热，64 KiB 应用 chunk；每格 3 次重复并交替 arm 顺序；报告原始 JSON/日志与精确字节/SHA 验证。安全时再增加多流与混合瓶颈运行。 |
| 指标 | 应用 goodput Mbps、完成 wall time、p95 chunk 时延、明确进程/内核口径的 CPU 秒/GiB、托管分配/GiB、socket/队列丢弃、重传/丢包计数与突发丢包恢复时间。吞吐胜出必须 valid 且字节精确；即使吞吐更高也要报告 CPU 与时延。 |
| 公平性 | 同主机、CPU 亲和策略、socket buffer、MTU、TLS profile 与流量方向一致；一次只跑一个负载；避免其他代理并发重压；记录完整命令、配置、commit SHA、二进制哈希与环境。 |
| 淘汰规则 | 只有 FastTCP 在同一弱网格中可测且可复现地明显优于 T1/VLESS，才可晋级；否则保留 T1 作为标准回退。Tsubasa 是尽力贴近目标，不替代硬门。 |

本分支不声称任何上游 Tsubasa 或 VLESS 数字。下面的 T1 测试与共享核心测试只是本机回环证据，不构成 A1、公网、混合 CUBIC/BBR、AQM 或抗检测结论。

## 验证

```powershell
dotnet test tests/Lingran.TunnelCore.Tests/Lingran.TunnelCore.Tests.csproj -c Release -v minimal
dotnet test tests/Lingran.TlsTcp.Tests/Lingran.TlsTcp.Tests.csproj -c Release -v minimal
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj -c Release -v minimal --filter "FullyQualifiedName~ServerHostCarrierConfigurationTests|FullyQualifiedName~StreamCoreServerHostTests"
dotnet test tests/Lingran.Cli.Tests/Lingran.Cli.Tests.csproj -c Release -v minimal --filter "FullyQualifiedName~CliCommandLineTests"
```

Windows x64、.NET 11.0.1 实测记录：TunnelCore 8 通过 / 0 失败（2s），T1 40 通过 / 0 失败（17s），ServerHost 聚焦 18 通过 / 0 失败，CLI 聚焦 12 通过 / 0 失败。测试覆盖非 TCP 成对 Stream 上的共享 mux、TS1Q 准入拒绝与统计、超限会话拒绝清理、认证失败清理、StreamTunnelByteTransport 半关闭/释放，以及 T1 真实 TLS 回环/回落/ClientHost 集成。此次抽取没有数据路径优化并有意保持 T1 行为，因此不作吞吐声明。

## 限制与下一步

- FastTCP transport 适配器、主/被动 FastTCP 主机集成与三级 selector 不在本分支实现；属于 FastTCP 与 auto-switch 任务。
- TLS 1.3 工厂/证书校验类型仍在 `Lingran.TlsTcp` 中，通过委托注入；后续可在不改本会话边界的前提下迁移到中性 TLS 命名空间。
- TcpExit pacing、拥塞控制与线传输仍完全归载波所有；T1/T2 不添加 FEC/HARQ/pacing。
- 下一步：在独立集成 worktree 用 `StreamTunnelByteTransport` 接线 FastTcpClient，实现每 2 秒应用交付、四窗口确认与试点回切的选择器，然后在任何 TCP 速度门禁声明前完成双主机弱网矩阵。
