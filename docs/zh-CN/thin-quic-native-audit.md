# Thin QUIC-STREAM/1 TCP 中继：原生互操作审计、回环实测与弱网验证计划

本页记录 `speed-tcp-native` 与 `speed-tcp-bbr` 分支对 LegacyV0 thin QUIC-STREAM/1 TCP 中继（`ts1-quic-stream/1`）、vendored MsQuic P/Invoke 绑定以及可选 QUIC-FEC/1 TCP 配置的审计与验证工作。第二轮迭代新增了拥塞控制/流控配置审计、对 `http3Exit` 栈静默忽略的调优执行 fail-closed 校验，以及可重复的本地时延/丢包代理基准：对比 CUBIC 与 BBR、多种窗口/缓冲组合，并测量 p50/p95 应用回显 RTT。它是审计与计划，不是生产资格认证。这里的全部测量都是单一 Windows x64 主机上的本地测量（真实回环或测试专用进程内 UDP 代理）；不存在远程节点、双主机 WAN、A1 或 gate-eligible 结论，本文也不作此类声明。

## 1. 范围、证据与非声明

- 审计代码：`src/Lingran.MsQuic`、`src/Lingran.MsQuic.Hosting`、`src/Lingran.QuicStreams`、`src/Lingran.QuicFec`、`src/Lingran.QuicLook`、`src/Lingran.ServerHost`、`src/Lingran.Cli` 以及 vendored 的 `src/Meziantou.Framework.MsQuic` 绑定。未修改 `StreamCoreV1`。
- 运行时：由操作者提供的 MsQuic 2.6.5 OpenSSL x64，按 `native/msquic/manifest.json` 中带 SHA-256 固定的 NuGet 制品暂存（暂存 DLL 的 SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`），运行在 .NET 11.0.1、Windows x64、16 核 32 逻辑处理器上。原生 DLL 只留在被 Git 忽略的 `tmp/` 目录，不提交。
- 已验证：托管单元测试与配置校验测试、聚焦的原生回环测试套件、可重复的进程内回环基准（测量吞吐、进程 CPU 时间、托管分配与 MsQuic 原生连接统计），以及本地 C# UDP 代理矩阵（单向 20 ms 时延，每方向 0% 或 1% 随机丢包）。原生测试仍由 `LINGRAN_MSQUIC_INTEGRATION=1` 加 `-p:MsQuicNativeDll=<path>` 门控；基准还要求 `LINGRAN_THINQUIC_BENCH=1`。
- 未声明：本分支没有 Linux、macOS 或 ARM64 原生测量；没有真实 WAN 或双主机仿真 WAN 测量（单主机 UDP 代理没有共享带宽瓶颈，不具备 gate 资格）；没有与 Tsubasa 或 VLESS 的对比运行；没有 A1 gate；没有生产速度、反检测或服务资格结论；没有新增非 C# 产品代码或原生依赖。

## 2. 当前 thin-QUIC TCP 中继与原生互操作清单

### 2.1 数据路径

准入流之后，每个客户端发起的双向 QUIC 流对应一条可靠的 TCP exit 流（`QuicStreamSessionServer` 与 `QuicStreamExitSession`）。在 `TcpExitProtocol` 打开头与两字节 `Success` 状态之后，原始字节直接在流上传输。排序、重传、流控与拥塞控制由 QUIC 负责。每个中继方向使用一个池化的 `StreamBufferSize` 缓冲（服务端默认 16 KiB，允许 16 KiB 到 1 MiB），并最多保留一个未完成写入；客户端入口中继（`Lingran.Entry`，与其他载体共享）使用 `EntryServerOptions.RelayBufferSize`（默认 16 KiB）。exit 侧是 `ITcpExitConnection`；`SocketTcpExitConnector` 包装普通 TCP `Socket`，提供 `ReceiveAsync`/`SendAsync`。

vendored 绑定把每次原生接收回调复制到 4 KiB 到 64 KiB 的托管分段中（最多缓冲 256 KiB；只有部分被消费时会暂停原生接收路径，直到读者排空分段），然后从这些分段的再复制到调用方缓冲。在本分支之前，每次写入会分配一个 `SendOperation`、一个 `TaskCompletionSource` 和一个原生 `QUIC_BUFFER`；每个接收分段都是新分配的托管数组。默认拥塞控制是 Cubic，BBR 是显式可选项。QUIC-FEC/1 配置（`ts1-quic-fec/1`，默认关闭）把 TCP 流数据放在 RFC 9221 DATAGRAM 帧中，由 C# 编码可靠层（CDRL、Cauchy Reed-Solomon 校验与尾部符号）负责恢复，而 QUIC 流只承载控制帧。

### 2.2 原生互操作清单

- `src/Meziantou.Framework.MsQuic` 通过从 `msquic.dll` / `libmsquic.so` 加载的 C# 函数指针调用 MsQuic API 函数表：流的打开/发送/接收/关闭、接收窗口与拥塞控制设置，以及 `QUIC_PARAM_CONN_STATISTICS_V2`（`GetStatistics`）。`MsQuicHostRuntime.EnsureSupported()` 要求版本 2.6.5，并拒绝其他运行时进入 thin host。
- `MsQuicConnectionStatisticsSnapshot` 仅用于诊断：平滑/最小/最大 RTT、PMTU、UDP 与流字节数、收发报文数、丢失报文、丢弃报文、拥塞事件与拥塞窗口。它没有线格式表示。
- 仓库中已有的 Linux `libc` P/Invoke（`sendmmsg`/`recvmmsg`）位于 `Lingran.StreamCore.FastUdpIo`、`Lingran.Entry.EntryServer.Udp.LinuxBatch`、`Lingran.Exit.LinuxUdpExitBatch` 与基准工具的 UDP 批量路径中。这些路径不在 thin-QUIC TCP 数据路径上，本分支没有扩展它们。没有新增 C/C++/Rust/Go 产品辅助程序。

## 3. 本分支已实施的 C# 改进

### 3.1 vendored MsQuic 绑定中的池化接收分段

`src/Meziantou.Framework.MsQuic/MsQuicReceiveBuffer.cs` 现在从 `ArrayPool<byte>.Shared` 租用每个 4 KiB 到 64 KiB 的接收分段，并在该分段被完全读取或缓冲被清空（流中止或释放）时立即归还。数据布局、`Count`、`AllocatedBytes` 统计口径与 256 KiB 背压阈值保持不变；没有线格式或配置变化。`tests/Lingran.MsQuic.Tests/MsQuicReceiveBufferPoolingTests.cs` 中的单元测试覆盖跨分段边界的逐字节追加/读取、分段大小上界、清空后复用，以及池预热后单次 1 MiB 追加/读取调用线程托管分配必须小于 8 KiB 的验证。整个 `Lingran.MsQuic.Tests` 项目 22/22 通过。

### 3.2 vendored MsQuic 绑定中的可复用发送操作槽

`src/Meziantou.Framework.MsQuic/MsQuicStream.cs` 为每条流保留一个可复用的 `SendOperation`（由现有 `_writing` 守卫保证同一时间只有一个未完成写入）。这个嵌套类型基于 `ManualResetValueTaskSourceCore<Exception?>` 实现 `IValueTaskSource<Exception?>`；`WriteCoreAsync` 在每次使用前重置该槽，而不是每次写入都分配 `SendOperation`、`Task`、`TaskCompletionSource` 与续体闭包。该槽在取消时只会中止本流的发送方向；当令牌不可取消（`CancellationToken.None`）时跳过 `cancellationToken.UnsafeRegister`。`CompleteWrites`、`SendComplete`、取消与释放顺序保持不变；原生 `QUIC_BUFFER` 描述符仍按写入分配和释放。原生回环测试 `ThinQuicStreamSendSlotTests.Thin_flow_relays_many_sequential_writes_with_cancelable_and_none_tokens` 通过一条长寿命流以 1 到 65,536 字节的分片发送 400,037 字节，交替使用可取消令牌与 `CancellationToken.None`，并校验回显、干净 EOF、流完成以及 exit-I/O 与客户端中止错误均为零。现有 `QuicStreamLoopbackTests` 与 `QuicStreamClientTests` 覆盖背压、半关闭、重置与连续流。

### 3.3 `http3Exit` 传输调优的 fail-closed 校验

配置审计发现，`quicStream.congestionControl` 和三个接收窗口字段在 `profile: http3Exit` 下也会通过校验，但平台 HTTP/3 客户端（`Http3ExitClient`，基于 `SocketsHttpHandler`）和封面 Kestrel HTTP/3 监听器自行决定 QUIC 传输参数。`Http3ExitTunnelHandler` 会使用认证、allow 规则、超时、`StreamBufferSize` 与会话/流上限，但不使用 thin-QUIC 接收窗口或拥塞控制。现在 `ConfigValidator` 对客户端与服务端 `http3Exit` 下每个非默认字段路径发出 `config.option_not_allowed`，`QuicStreamClientOptions.Validate` / `QuicStreamServerOptions.Validate` 对直接嵌入调用者也拒绝同样的组合。显式默认值仍可通过，`maxConcurrentSessions` 与 `receiveWindowBudgetBytes` 的变更也仍被接受（后者继续作为准入的校验预算）。`streamCoreV1` 的调优语义属于该载体，本次未改。

测试：`Http3_exit_rejects_thin_quic_transport_tuning_that_the_cover_stack_ignores`（客户端与服务端配置路径及诊断）、`Client_u2look_options_require_http3_fixed_defaults_and_cubic`、`Server_options_reject_invalid_bounds_missing_dependencies_and_fail_closed_receive_budget`、`Server_connection_options_carry_exact_transport_parameters_and_no_datagrams`（新增服务端 BBR 选项传递断言），以及 `Lingran.ServerHost.Tests` 中的 `Quic_stream_server_maps_bbr_for_legacy_v0_and_fails_closed_for_http3_exit`（`legacyV0` 主机映射，加上 `http3Exit` 下 `check-config` 非零退出与 `config.option_not_allowed` 诊断）。没有改默认值：`ClientQuicStreamConfig`/`ServerQuicStreamConfig` 与 `QuicStreamClientOptions`/`QuicStreamServerOptions` 的默认仍是 CUBIC，BBR 为显式启用，无自动回退。

### 3.4 测试专用 C# 时延/丢包代理与应用回显探针

`tests/Lingran.QuicStreams.Tests/ThinQuicWeakNetworkBenchmarkTests.cs` 加入 C# 实现的本地回环 UDP 代理：在准入握手后施加可配置的固定单向时延与每方向确定性随机丢包；另加一条 TCP exit 流发送固定 8 字节探针并校验每次回显。探针在共享 QUIC 连接上报告应用回显 RTT 的 p50/p95（约 20 ms 间隔，nearest-rank）。吞吐轮次复用既有的模式字节与 FIN 校验。代理没有带宽上限，也没有竞争流，因此这只是单流丢包/时延预筛，不是公平 WAN 或 A1 证据。所有基准类仍由 `LINGRAN_MSQUIC_INTEGRATION=1` 和 `LINGRAN_THINQUIC_BENCH=1` 门控。

## 4. 本机回环实测

### 4.1 方法与环境

基准测试类位于 `tests/Lingran.QuicStreams.Tests/ThinQuicThroughputBenchmarkTests.cs`。它在单进程中运行真实的 `QuicStreamExitSession` 与 `QuicStreamSessionServer`（本地回环 UDP，MsQuic 2.6.5），服务端 `TestConnector` 的处理程序转发到生产的 `SocketTcpExitConnector`，再连接到 `127.0.0.1` 上的本地 TCP 回显服务器。每一轮打开一条新流，把固定的 `N` 字节模式按 `chunkSize` 分片写入，读取回显直到 FIN，并在写任务与读任务完成后停表。吞吐是回显载荷字节除以墙钟时间（`MiB/s`）；每个回显字节也在两个中继方向上各传输一次。CPU 时间是整个测试进程（客户端、服务端、绑定拷贝与 TCP 回显）的 `Process.TotalProcessorTime` 除以回显载荷 GiB。托管分配是 `GC.GetTotalAllocatedBytes(true)` 除以回显载荷 GiB。计时轮次之前先做 16 MiB 预热；表格报告 2 或 3 轮的中位数，并注明载荷大小。部分运行期间主机与其他构建代理共享，轮间噪声很大（同一配置可见 65.9 到 107.2 MiB/s）；这些数字比较的是本机配置与改动前后，不是不同机器。

下面的测量矩阵每个计时轮使用 96 MiB 载荷、三轮，以及池化接收加可复用发送的构建。服务端缓冲是 `QuicStreamServerOptions.StreamBufferSize`；客户端分片是基准的调用方缓冲大小（不是入口中继设置）。

| 服务端中继缓冲 | 客户端分片 | 回显吞吐中位数 MiB/s | 每 GiB CPU 秒 | 每 GiB 托管分配 MiB | 各轮吞吐 MiB/s |
| :--- | :--- | ---: | ---: | ---: | :--- |
| 16 KiB | 16 KiB | 93.2 | 46.00 | 82.4 | 101.3, 93.2, 73.7 |
| 16 KiB | 256 KiB | 99.2 | 42.17 | 79.1 | 102.1, 99.2, 74.5 |
| 64 KiB | 64 KiB | 106.6 | 36.83 | 72.0 | 107.2, 106.6, 101.2 |
| 64 KiB | 256 KiB | 82.2 | 42.83 | 61.0 | 90.5, 82.2, 77.2 |
| 256 KiB | 256 KiB | 94.4 | 38.33 | 61.2 | 102.1, 94.4, 77.3 |
| 1024 KiB | 256 KiB | 68.9 | 36.00 | 49.0 | 79.5, 68.9, 65.9 |

### 4.2 缓冲与分片扫描及托管分配

改动之前，同样的扫描（64 MiB 载荷、两轮）在每个配置下每 GiB 回显载荷分配 2109.3 到 2133.5 MiB 托管内存。接收分段池化之后，分配降到每 GiB 51.1 到 111.3 MiB；再加上可复用发送槽后，在 96 MiB 轮次中降到每 GiB 49.0 到 82.4 MiB。剩余分配主要来自每次写入的异步状态机与取消注册，而非载荷缓冲。吞吐没有一致回退，但主机噪声大于任何吞吐变化（基线在相同矩阵中的中位数是 55.8 到 87.7 MiB/s，改动后中位数是 68.9 到 106.6 MiB/s）；因此本分支只声明分配下降，不声明吞吐加速。没有改默认缓冲大小；16 KiB 仍是安全默认，因为服务端每条流的内存是两个 `StreamBufferSize` 缓冲，而回环扫描不足以证明存在足以改默认值的 WAN 或内存预算收益。

| 服务端缓冲 / 客户端分片 | 池化前每 GiB 分配 MiB | 池化加发送槽后每 GiB MiB |
| :--- | ---: | ---: |
| 16 KiB / 16 KiB | 2133.5 | 82.4 |
| 16 KiB / 256 KiB | 2110.6 | 79.1 |
| 64 KiB / 256 KiB | 2110.9 | 61.0 |

### 4.3 拥塞控制：Cubic 与 BBR

在 64 KiB 服务端缓冲、256 KiB 客户端分片、64 MiB 载荷、三轮的条件下：Cubic（默认）中位数 89.5 MiB/s（96.9、89.5、89.2），每 GiB 38.25 CPU 秒，每 GiB 分配 69.7 MiB；BBR 中位数 125.0 MiB/s（132.3、125.0、107.8），每 GiB 32.00 CPU 秒，每 GiB 分配 63.5 MiB。预热加三轮之后的原生统计显示，Cubic 的客户端/服务端平滑 RTT 为 268.07/152.72 ms，拥塞窗口为 102,172,936/102,154,364 字节；BBR 为 1.39/0.93 ms 与 436,209/636,071 字节；两者丢失报文与拥塞事件均为零。在这个回环上，Cubic 的大窗口与自诱导排队时延相符；BBR 做 pacing 并保持小窗口。这是单主机观察，不是 WAN 建议：Cubic 保持默认，BBR 保持可选。

| 算法 | 回显吞吐中位数 MiB/s | 每 GiB CPU 秒 | 客户端 RTT ms | 服务端 RTT ms | 客户端 cwnd 字节 | 服务端 cwnd 字节 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cubic（默认） | 89.5 | 38.25 | 268.07 | 152.72 | 102172936 | 102154364 |
| BBR（可选） | 125.0 | 32.00 | 1.39 | 0.93 | 436209 | 636071 |

### 4.4 单向丢包：普通 QUIC 与 QUIC-FEC/1

丢包测试在客户端与服务端之间使用既有的测试专用 `LossyUdpProxy`，在握手与准入之后每 37 个客户端到服务端 UDP 报文丢弃一个。普通 `ts1-quic-stream/1` 在 0.428 s 内中继 8 MiB（回显 18.7 MiB/s，0.734 CPU 秒，每 GiB 分配 510.2 MiB），代理丢弃 178 个报文，客户端丢失报文 178、拥塞事件 159，一条流完成且 exit-I/O 错误为零；重传恢复了数据。QUIC-FEC/1 在 1.138 s 内中继 2 MiB（回显 1.8 MiB/s，0.922 CPU 秒，每 GiB 分配 11259.9 MiB），代理丢弃 56 个报文，客户端丢失报文 56、拥塞事件 52；流完成且 exit-I/O 错误为零。FEC 的应用字节走 DATAGRAM，在这个小块大小与载荷下 CDRL 分配占主导；本次运行确认恢复路径在回环上可用，不表示 FEC 更快。FEC 仍是实验性可选项。

| 配置 | 载荷 MiB | 每 N 个客户端报文丢一个 | 墙钟秒 | 回显 MiB/s | 客户端丢失 / 拥塞事件 | 代理丢弃 | 服务端完成流 / exit I/O 错误 |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | :--- |
| 普通 `ts1-quic-stream/1` | 8 | 37 | 0.428 | 18.7 | 178 / 159 | 178 | 1 / 0 |
| `ts1-quic-fec/1` | 2 | 37 | 1.138 | 1.8 | 56 / 52 | 56 | 1 / 0 |

### 4.5 本地时延/丢包代理矩阵：CUBIC 与 BBR、窗口/缓冲组合和回显 RTT

第二轮基准位于 `tests/Lingran.QuicStreams.Tests/ThinQuicWeakNetworkBenchmarkTests.cs`（filter `ThinQuicWeakNetworkBenchmarkTests`，仍由 `LINGRAN_MSQUIC_INTEGRATION=1` 与 `LINGRAN_THINQUIC_BENCH=1` 门控）。每个配置都启动全新的客户端/服务端 harness 与 TCP 回显服务器；测试专用 C# UDP 代理位于客户端路径，在准入之后启用固定单向时延与每方向确定性随机丢包（每方向各自的 xorshift 状态，与时间无关）。计时轮载荷为 16 MiB，先做 8 MiB 预热，共三轮；每轮新开一条 TCP exit 流，校验回显模式字节与干净 FIN，并报告三轮中位数与完整范围。同一条 QUIC 连接上的第二条 TCP 流约每 20 ms 发送固定 8 字节探针，报告应用回显 RTT 的 p50/p95（nearest-rank）；它包含 exit TCP 套接字与 QUIC 流调度，不是 TCP 线缆 RTT，且可能出现 RTO 量级的停顿。CPU 与托管分配是整进程每 GiB 回显载荷的值，包含测试代理与探针。调优配置：`default` = 16 KiB 服务端中继缓冲、64 KiB 流接收缓冲、16 MiB 流接收窗口、64 MiB 连接窗口；`wide` = 64 KiB 中继缓冲、256 KiB 接收缓冲、16 MiB 流窗口、64 MiB 连接窗口；`small` = 16 KiB 中继缓冲、64 KiB 接收缓冲、1 MiB 流窗口、8 MiB 连接窗口。

单向 20 ms 时延（标称 RTT 40 ms）、每方向 1% 独立随机丢包、三轮计时、每轮 16 MiB：

| 调优 | CC | 中位数 MiB/s | 各轮范围 MiB/s | 中位墙钟 s（16 MiB） | 每 GiB CPU 秒 | 每 GiB 分配 MiB | 回显 RTT 中位 p50/p95 ms |
| :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| default | Cubic | 0.6 | 0.6, 0.6, 0.6 | 25.996 | 83.00 | 370.4 | 62.53 / 25934.29 |
| default | BBR | 23.8 | 17.7, 23.8, 30.1 | 0.674 | 58.00 | 3063.9 | 62.45 / 105.18 |
| wide | Cubic | 0.5 | 0.5, 0.5, 0.5 | 32.499 | 128.00 | 358.9 | 62.12 / 32434.64 |
| wide | BBR | 15.8 | 3.7, 25.0, 15.8 | 1.010 | 56.00 | 2523.9 | 62.66 / 787.87 |
| small | Cubic | 0.6 | 0.6, 0.6, 0.6 | 26.028 | 60.00 | 364.0 | 62.74 / 24541.39 |
| small | BBR | 16.9 | 3.1, 17.1, 16.9 | 0.948 | 62.00 | 2336.7 | 62.42 / 328.56 |

干净回环与仅时延（标称 RTT 40 ms，代理丢包 0%）配置，同样 16 MiB 载荷、三轮：

| 条件 | 调优 | Cubic MiB/s（范围） | BBR MiB/s（范围） | Cubic / BBR 墙钟 s | Cubic / BBR 每 GiB CPU 秒 | Cubic / BBR p95 RTT ms |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 回环 | default | 94.8 (71.0–99.4) | 94.7 (85.5–95.2) | 0.169 / 0.169 | 46.00 / 44.00 | 149.19 / 146.72 |
| 回环 | wide | 107.9 (97.8–114.8) | 107.7 (98.4–126.8) | 0.148 / 0.149 | 34.00 / 30.00 | 118.81 / 95.98 |
| 回环 | small | 111.6 (108.1–115.0) | 120.0 (118.3–125.0) | 0.143 / 0.133 | 33.00 / 35.00 | 59.89 / 100.72 |
| 每向 20 ms 时延 | default | 78.7 (65.8–86.4) | 58.9 (2.8–64.2) | 0.203 / 0.271 | 59.00 / 40.00 | 141.33 / 124.98 |
| 每向 20 ms 时延 | wide | 74.6 (65.0–94.0) | 80.0 (28.2–80.8) | 0.215 / 0.200 | 47.00 / 107.00 | 150.54 / 138.08 |
| 每向 20 ms 时延 | small | 47.5 (30.7–52.4) | 21.5 (2.8–45.4) | 0.337 / 0.745 | 87.00 / 79.00 | 107.65 / 680.73 |

五轮仅时延确认运行（每轮 16 MiB，`LINGRAN_WEAKNET_ROUNDS=5`）结果：default Cubic 55.7 (44.0–77.0) 对 BBR 79.8 (20.9–82.3) MiB/s；wide Cubic 84.9 (81.7–94.0) 对 BBR 69.3 (4.4–85.3) MiB/s；small Cubic 51.1 (48.1–56.7) 对 BBR 48.8 (3.7–50.7) MiB/s。全部轮次通过载荷与 FIN 校验，exit-I/O 错误与客户端中止均为零；但 BBR 再次出现较低的首轮（20.9、4.4、3.7 MiB/s）和探针 p95 715、3566、4233 ms，而 default Cubic 在代理零丢包时出现 3538 个客户端声明的丢失报文。因此该 harness 中仅时延条件的大小关系并不稳定。

发现与限制：

- 干净回环上，各调优下 Cubic 与 BBR 处于主机噪声范围内（94.8 对 94.7、107.9 对 107.7、111.6 对 120.0 MiB/s）；没有一致的干净路径 BBR 优势，这些证据也不支持把默认从 CUBIC 改掉。
- 仅时延代理上，Cubic 中位数 47.5–78.7 MiB/s，BBR 21.5–80.0 MiB/s 且存在很大的轮间离群值（default BBR 第 0 轮 2.8 MiB/s、探针 p95 5.5 s；wide BBR 第 0 轮 28.2 MiB/s；small BBR 各轮 2.8、21.5、45.4 MiB/s，全部运行范围 3.1–45.4）。代理自身丢包计数为零，但 MsQuic 在 default BBR 运行中报告 502 个客户端声明的丢失报文，与代理计数之外的 OS 套接字缓冲丢包或主机调度一致；该条件噪声很大，既不能确立仅时延下的 BBR 回退，也不能确立其优势。上面的五轮确认运行显示了同样的不稳定性。
- 在每方向 1% 随机丢包加时延下，CUBIC 跌到 0.5–0.6 MiB/s（16 MiB 单轮 26.0–32.5 s），291–315 次拥塞事件，探针 p95 中位数 24.5–32.4 s；BBR 达到 15.8–23.8 MiB/s（单轮墙钟中位数 0.674–1.010 s），探针 p95 中位数 105–788 ms。所有轮次仍完成并通过校验；这一结果能推广到什么范围见下文限制。
- 18 个配置全部通过载荷与 FIN 校验（`payloadVerified=true`），每个配置均报告 4 条服务端完成流、exit-I/O 错误为零、客户端中止为零；丢包运行中代理每方向丢弃 389–418 个报文，与 MsQuic 累计丢失计数每方向 389–418 个相吻合。default 丢包运行结束后的原生快照：Cubic 客户端/服务端 cwnd 96,293 / 63,860 字节，拥塞事件 289 / 299；BBR 17,341,759 / 2,160,078 字节，拥塞事件 356 / 377。全部丢包运行中 BBR 的兆字节级 cwnd 表明它在丢包时仍持续发送，而 Cubic 保持很小；该代理没有共享带宽瓶颈，因此这不构成 BBR 公平性或 AQM/竞争流行为的证据。在这个整进程 harness 中，BBR 丢包运行的每 GiB 托管分配也更高（2.3–3.1 GiB/GiB，Cubic 为 0.36–0.37 GiB/GiB），每 GiB CPU 也并非一致更低（56–62 对 60–128 CPU 秒/GiB）。
- `small` 窗口设置降低了丢包下的 BBR（16.9 对 default 23.8 MiB/s），对 Cubic 没有帮助；`wide` 在丢包下没有优于 default（15.8 对 23.8 MiB/s，处于高噪声内）。这些证据不支持改变任何窗口或缓冲默认值：默认仍是 16 KiB 中继缓冲、64 KiB 流接收缓冲、16 MiB 流窗口和 64 MiB 连接窗口；CUBIC 保持默认，BBR 继续是两端显式启用（`quicStream.congestionControl: "bbr"`）。不涉及 TLS、ALPN、分帧或协议行为变化。

## 5. 原生加速与 FEC/CC 可行性

| 能力 | 本地证据 | 对 thin-QUIC TCP 中继的适用性 | 决定 |
| :--- | :--- | :--- | :--- |
| Linux `sendmmsg` / `recvmmsg` | `Lingran.StreamCore.FastUdpIo`、`Lingran.Entry` 与 `Lingran.Exit` 的 UDP 批量路径已有 C# P/Invoke | 只适用于 UDP 数据报批量；QUIC TCP 字节是 MsQuic 持有的加密流数据，exit TCP socket 是流式套接字 | 不适用于 TCP 中继；不在此处复制或扩展 |
| Linux `splice` / `sendfile` | 无本地封装；内核在管道/文件与套接字之间复制 | 不能跨越 QUIC/TLS 加密边界或托管流拷贝；仍需要用户态中继 | 没有重新设计前不成立 |
| Linux `io_uring` | 仓库中没有本地托管绑定 | 需要新的 unsafe P/Invoke ABI（SQE/CQE 环、注册缓冲）与内核版本门控；MsQuic 拥有 UDP 传输；只有 exit TCP socket I/O 在范围内 | 暂缓：尚无可测的 Linux socket 瓶颈 |
| Windows RIO / IOCP | `.NET Socket` 与 MsQuic 已经使用 IOCP；无本地 RIO 封装 | RIO 需要注册、完成队列与注册缓冲；exit 路径每条流是一个已连接/已接受的流，且基准没有测出系统调用瓶颈 | 目前不成立 |
| MsQuic 原生统计 / 配置 | 通过 `GetStatistics` 读取 `QUIC_PARAM_CONN_STATISTICS_V2`；`CongestionControlAlgorithm`；流级与连接级接收窗口 | 只读诊断与显式调优（仅 LegacyV0/FEC）；BBR 映射到原生算法 id 1；pacing 保持 MsQuic 默认，未暴露 | 保持只读诊断与显式启用；未新增原生参数、pacing 开关或 helper |
| FEC / CC 机制 | `Lingran.QuicFec` 中的 C# CDRL 与 Cauchy Reed-Solomon；Cubic 与 BBR 选项；4.3–4.5 的回环与时延/丢包代理结果 | 仅用 C# 即可工作；BBR 在本地代理中显示很大的单流丢包韧性收益，但公平性与 WAN 收益未证明 | 保持默认（Cubic、FEC 关闭）；BBR 显式启用；改默认前先做远程 gate |

### 5.1 Linux sendmmsg/recvmmsg、splice、io_uring

`sendmmsg` 与 `recvmmsg` 在单个套接字上批量收发数据报；它们不能批量收发 TCP 流载荷。thin-QUIC TCP 流是 QUIC 流，其报文由 MsQuic 在自有 UDP 套接字上收发；应用只调用 `StreamSend`、`StreamReceiveComplete` 与一个 TCP exit socket。因此把它们替换成 Linux 系统调用批量并不是可直接替换的改进。`splice` 与 `sendfile` 只在两个文件描述符都被内核理解时才避免用户态拷贝；TLS/QUIC 载荷在用户态产生与消费，所以它们无法把 exit socket 接到 QUIC 流。`io_uring` 理论上可以批量 exit socket 的读写，但没有现有 C# 绑定，会引入大量 unsafe ABI 与内核兼容性风险，而且当前服务端中继受每流协议处理限制，并未证明存在系统调用瓶颈。`StreamCoreV1` 与 `UdpCarrier` 中已有的批量 I/O 属于其他负责人，未被改动。

### 5.2 Windows RIO 与 IOCP

MsQuic 已用 IOCP 驱动其 UDP 套接字，Windows 上的 `.NET` 套接字使用基于 IOCP 的重叠 I/O。Registered I/O（RIO）面向高连接数、注册缓冲与完成队列场景，需要新增 C# P/Invoke 层，并重做 `SocketTcpExitConnection` 的生命周期与取消逻辑。由于没有 profile 显示 exit socket 调用开销是本主机的限制因素，现在加入 RIO 只是猜测且难以审查。

### 5.3 MsQuic 原生统计与配置

该绑定已经暴露原生 RTT、PMTU、字节/报文计数、丢失与丢弃报文、拥塞事件与 cwnd，以及接收窗口/CC 选项。这些足以暴露接收缓冲分配问题、Cubic/BBR 的回环差异，以及仿真丢包/时延行为。本分支的改动不需要额外原生库或自定义原生 shim。`MsQuicConfiguration.CreateSettings` 会设置 `QUIC_SETTINGS.IsSetCongestionControlAlgorithm`，把 `Bbr` 映射为原生 id 1、`Cubic` 映射为 0；pacing 保持 MsQuic 默认（绑定从不设置 pacing 标志），在没有证据的情况下拒绝暴露关闭 pacing 的开关，因为 BBR 依赖 pacing。绑定每次写入的原生 `QUIC_BUFFER` 分配保持不变：它是很小的原生分配，不计入托管 GC 指标，改变其生命周期会增加释放风险而收益很小。

### 5.4 FEC 与拥塞控制

两种机制都是 C# 实现。CDRL 的发送/接收、块校验与尾部校验、共享信用与反馈位于 `Lingran.QuicFec`，通过 `QuicFecFlowConnection` / `QuicFecTcpFlow` 接入；回环丢包测试确认 2 MiB 流在约 2.7% 单向丢包后完成且不会把损坏数据当作 EOF。拥塞控制是原生 MsQuic 设置（`Cubic` 默认，`Bbr` 可选），通过 `ClientQuicStreamConfig.CongestionControl` / `ServerQuicStreamConfig.CongestionControl` 暴露（默认值位于 `src/Lingran.Config/ClientQuicStreamModels.cs` 与 `ServerQuicStreamModels.cs`），由 CLI（`CliCommandLine.ComposeHostAsync`）、`ServerHost`（`QuicStreamServerConfiguration.CreateAsync`）和桌面运行时映射，并在 `QuicStreamClientOptions` / `QuicStreamServerOptions` 中再次校验。配置审计还发现 `http3Exit` 会静默忽略这些值；该缺口已按 3.3 关闭。本地时延/丢包代理显示随机丢包下 BBR 有明显优势，但没有共享瓶颈，不能替代双主机仿真 WAN 或混合 Cubic 公平性测量；没有改动默认值。公平对比计划见下一节。

## 6. 对 Tsubasa 与 VLESS 的公平 TCP 弱网验证计划

### 6.1 Gate 状态与规则

状态：尚未进行远程或双主机仿真 WAN 运行；4.5 的单主机本地代理矩阵只是预筛，不具备 gate 资格。本分支与产品都没有 gate-eligible 结论。本计划是一份提案，必须在第一次运行前冻结（提交 SHA、配置、阈值与分析脚本）。不得嵌入、复制或翻译 Tsubasa 或 VLESS 源码；Tsubasa 只有在操作者提供并授权独立构建的黑盒对端时才作为对端使用，VLESS 使用其自身未修改的对端实现公开协议。Lingran 保持纯 C#。提交的配置中只能出现 RFC 5737 文档地址（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）与 example/test 令牌；不提交真实 IP、令牌、抓包或密钥。

### 6.2 环境与参照设置

使用两台专用主机（客户端与 exit/目标），保持相同 OS 镜像与硬件等级；或者先在一台主机上用 Linux network namespace 做冒烟测试。在面向 WAN 的路径上放置 `tc netem`（或等效硬件损伤设备），并用独立测量验证其效果，而不只是检查配置文本。所有变体在同一天以随机、交错顺序运行，使漂移对所有变体影响一致。客户端入口路径在各变体间保持一致（例如同一个本地 SOCKS5 监听，除非流数本身是矩阵维度，否则一次一条流），使用相同目标与载荷模式，并记录客户端侧与服务端侧的双向报文计数。Tsubasa 必须是单独构建、由操作者提供的参照；VLESS 必须是其自身发布的对端；不得只修改或插桩其中一个变体。记录版本、提交 SHA、原生库哈希、内核、CPU 调频策略、网络缓冲大小、MTU、TLS 设置与精确命令行。

### 6.3 测试矩阵

| 维度 | 要运行的值 |
| :--- | :--- |
| 单向时延（RTT） | 10、40、120、250 ms |
| 随机丢包（双向与单向） | 0%、0.1%、1%、3%、5%；另加突发 Gilbert-Elliott 丢包 |
| 链路速率与不对称 | 下行 10、50、200 Mbit/s；上行/下行比 1:1 与 1:8 |
| 并发 TCP 流数 | 1、8、64，并在适用处使用固定的单流上限 |
| 拥塞控制 / 公平性 | 两端 CUBIC/CUBIC、BBR/BBR 与混合 CUBIC/BBR；另设与竞争 CUBIC 流及 AQM 队列并存的混合流测试块 |
| 流大小 | 64 KiB、1 MiB、64 MiB；另加连接建立/关闭抖动与空闲超时恢复 |
| 路径事件 | 乱序、重复、黑洞/PMTU、NAT 重绑定、空闲间隔 |
| Lingran 配置 | 普通 `ts1-quic-stream/1`（Cubic 默认，以及 BBR 可选）、`ts1-quic-fec/1`（在配置启用时）；对比只用 LegacyV0 |

### 6.4 指标与预注册验收

每个变体收集：goodput（每秒载荷字节）、完成时间 p50/p95/p99、首字节时间、超过固定阈值的停顿时间、重传/修复开销、MsQuic 原生统计中的丢包与拥塞事件（以及对端公开的等效指标）、两端每 GiB 的 CPU 秒与峰值 RSS、跨流公平性（Jain 指数或最小/最大份额）、逐字节一致性、失败/中止率、干净半关闭与释放行为，以及配置错误率。样本量必须提前固定（例如每个点五次重复、不同随机种子），报告所有运行，计算置信区间，除记录原因外不删除任何点。下面列出拟议 gate，必须在测量前明确批准；目前没有任何一项已作为 gate-eligible 结果满足。

| 拟议 gate | 第一次运行前要冻结的要求 | 当前状态 |
| :--- | :--- | :--- |
| 数据完整性 | 所有运行 100% 逐字节回显正确，EOF/半关闭干净 | 本地回环测试通过；远程矩阵未运行 |
| 完成时间与停顿 | 每个丢包/时延点预注册的 p95 完成时间上界与 p95 停顿上界 | 未在任何远程或仿真 WAN 路径测量 |
| 吞吐持平 | 每个矩阵点相对更快参照的预注册最低比例，并给出置信区间 | 尚无 Tsubasa/VLESS 对比运行 |
| 效率 | 两端预注册的每 GiB CPU 秒与 RSS 上限 | 只有本地回环；无 WAN 测量 |
| 丢包恢复 | 在各丢包点下，普通重传与可选 FEC 均 100% 完成，并报告开销 | 只有回环单点恢复 |
| 可复现性 | 将冻结脚本、配置、哈希、原始输出与分析脚本随报告提交 | 尚未创建 |

### 6.5 流程、产物与报告

1. 冻结 gate manifest：Lingran SHA、Tsubasa/VLESS 版本与哈希、主机镜像、`tc` 脚本、载荷生成器、种子、指标定义与分析代码。2. 在每个变体上无损伤地冒烟验证逐字节中继与释放。3. 以随机交错块运行矩阵，在两台主机上采集客户端/exit 原始计数并用已提交脚本汇总。4. 对异常值重跑一次并同时报告两次值；绝不静默丢弃运行。5. 发布报告，包含每个预注册 gate 的通过/失败表，以及对未覆盖内容明确的不作声明。6. 保留本地回环基准（`LINGRAN_THINQUIC_BENCH=1`）作为回归信号，但绝不把它当作弱网或竞争证据。

## 7. 复现

在仓库根目录的 PowerShell 中运行。暂存固定运行时并用原生库构建：

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/msquic-native
dotnet build tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll
dotnet test tests/Lingran.MsQuic.Tests/Lingran.MsQuic.Tests.csproj -c Release
```

运行原生契约测试与可选本地基准：

```powershell
$env:LINGRAN_MSQUIC_INTEGRATION='1'
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll --filter 'FullyQualifiedName~ThinQuicStreamSendSlotTests'
$env:LINGRAN_THINQUIC_BENCH='1'
$env:LINGRAN_THINQUIC_BENCH_MB='96'
$env:LINGRAN_THINQUIC_BENCH_ROUNDS='3'
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll --filter 'FullyQualifiedName~ThinQuicThroughputBenchmarkTests' --logger 'console;verbosity=detailed'
$env:LINGRAN_WEAKNET_PAYLOAD_MB='16'
$env:LINGRAN_WEAKNET_ROUNDS='3'
$env:LINGRAN_WEAKNET_CONDITIONS='loopback,delay,delay-loss'
$env:LINGRAN_WEAKNET_TUNINGS='default,wide,small'
$env:LINGRAN_WEAKNET_CCS='cubic,bbr'
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll --filter 'FullyQualifiedName~ThinQuicWeakNetworkBenchmarkTests' --logger 'console;verbosity=detailed'
```

吞吐基准 filter 会依次运行缓冲/分片扫描、Cubic/BBR 对比与普通/FEC 丢包测量；在共享主机上每项需要数十秒到几分钟。16 MiB 载荷、三轮、全部三个条件/调优/算法的弱网矩阵在这台共享主机上耗时 6.8 分钟。原生二进制与基准输出留在被忽略的 `tmp/` 或测试输出目录，绝不提交。

## 8. 限制与下一步

- 本分支只测了 Windows x64 本地回环与进程内 UDP 时延/丢包代理；Linux 原生 MsQuic、macOS、ARM64 与双主机仿真 WAN 运行仍待完成。
- 本地基准在同一进程内运行客户端、服务端与 TCP 回显，不包含真实 SOCKS5/HTTP 入口中继；扫描中的客户端分片不是默认的 `EntryServerOptions.RelayBufferSize`（16 KiB），所以默认产品客户端路径会低于 256 KiB 分片的行。修改共享入口默认值被有意留在范围之外。
- 主机与其他构建代理共享；吞吐与每 GiB CPU 数字噪声很大，不能当作加速声明。托管分配下降（改动前每 GiB 约 2.1 GiB 降到改动后每 GiB 49 到 111 MiB）是可复现的，也是主要的实测收益。
- 在这个单点测试的小块与回环设置下，FEC/1 明显慢于普通 QUIC；尚无关于弱网收益或开销的 gate-eligible 结论。
- 没有加入 Linux 原生加速或 Windows RIO 工作；上面的评估说明了原因。下一步是在改动任何默认值或声明速度/弱网收益之前，按第 6 节做双主机仿真 WAN 验证。
- `http3Exit` 校验修复有意采用 fail-closed：现有在 `profile: http3Exit` 下设置非默认接收窗口或 `bbr` 的配置现在会以 `config.option_not_allowed` 失败，而不是被静默忽略；请把该调优移到 `legacyV0`（或在 HTTP/3 下移除）。`streamCoreV1` 的调优语义仍归该载体所有，本次未改。
- 弱网代理是单主机且没有共享瓶颈/AQM；仅时延结果噪声很大（BBR 低首轮与多秒探针 p95；代理零丢包时 MsQuic 仍声明丢失报文）。丢包矩阵是初步可复现性信号，不是 WAN/公平性 gate：改默认值或声明速度优势前，必须在两台主机上用 `tc netem` 与混合 CUBIC/BBR 流重复验证。
