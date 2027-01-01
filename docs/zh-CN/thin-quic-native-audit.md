# Thin QUIC-STREAM/1 TCP 中继：原生互操作审计、回环实测与弱网验证计划

本页记录 `speed-tcp-native`、`speed-tcp-bbr` 与 `speed-bbr-default` 分支对 LegacyV0 thin QUIC-STREAM/1 TCP 中继（`ts1-quic-stream/1`）、vendored MsQuic P/Invoke 绑定以及可选 QUIC-FEC/1 TCP 配置的审计与验证工作。第二轮迭代新增了拥塞控制/流控配置审计、对 `http3Exit` 栈静默忽略的调优执行 fail-closed 校验，以及可重复的本地时延/丢包代理基准：对比 CUBIC 与 BBR、多种窗口/缓冲组合，并测量 p50/p95 应用回显 RTT。第三轮迭代把两端 LegacyV0 默认拥塞控制改为 BBR，保留显式 CUBIC 作为 opt-out，复跑了本地回环与时延/丢包检查，并新增 Linux arm64 A1 单主机真实 `tc netem` 预筛。它是审计与计划，不是生产资格认证。全部测量均为单主机（Windows x64 本地回环/进程内 UDP 代理，或 Linux arm64 A1 回环上仅对 UDP 施加 `tc netem`）；不存在双主机 WAN、同场上游对比或 gate-eligible 结论，本文也不作此类声明。

## 1. 范围、证据与非声明

- 审计代码：`src/Lingran.MsQuic`、`src/Lingran.MsQuic.Hosting`、`src/Lingran.QuicStreams`、`src/Lingran.QuicFec`、`src/Lingran.QuicLook`、`src/Lingran.ServerHost`、`src/Lingran.Cli` 以及 vendored 的 `src/Meziantou.Framework.MsQuic` 绑定。未修改 `StreamCoreV1`。
- 运行时：由操作者提供的 MsQuic 2.6.5 OpenSSL x64，按 `native/msquic/manifest.json` 中带 SHA-256 固定的 NuGet 制品暂存（暂存 DLL 的 SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`），运行在 .NET 11.0.1、Windows x64、16 核 32 逻辑处理器上。原生 DLL 只留在被 Git 忽略的 `tmp/` 目录，不提交。
- 已验证：托管单元测试与配置校验测试、聚焦的原生回环测试套件、可重复的进程内回环基准（测量吞吐、进程 CPU 时间、托管分配与 MsQuic 原生连接统计）、本地 C# UDP 代理矩阵（单向 20 ms 时延，每方向 0% 或 1% 随机丢包），以及 Linux arm64 A1 单主机运行（14 项协议测试、完整原生套件 142 passed / 4 个基准跳过、Config 默认 BBR 测试）配合仅对 UDP 生效的真实 `tc netem`。原生测试仍由 `LINGRAN_MSQUIC_INTEGRATION=1` 加 `-p:MsQuicNativeDll=<path>` 门控；基准还要求 `LINGRAN_THINQUIC_BENCH=1`。
- 未声明：除上述主机外没有 macOS 或更多 Windows/Linux 主机证明；没有真实 WAN 或双主机仿真 WAN 测量（单主机回环/代理/tc 没有共享带宽瓶颈，不具备 gate 资格）；没有与 Hysteria2、VLESS/REALITY 或 Tsubasa 的对比运行；没有 A1 gate；没有生产速度、反检测或服务资格结论；没有新增非 C# 产品代码或原生依赖。

## 2. 当前 thin-QUIC TCP 中继与原生互操作清单

### 2.1 数据路径

准入流之后，每个客户端发起的双向 QUIC 流对应一条可靠的 TCP exit 流（`QuicStreamSessionServer` 与 `QuicStreamExitSession`）。在 `TcpExitProtocol` 打开头与两字节 `Success` 状态之后，原始字节直接在流上传输。排序、重传、流控与拥塞控制由 QUIC 负责。每个中继方向使用一个池化的 `StreamBufferSize` 缓冲（服务端默认 16 KiB，允许 16 KiB 到 1 MiB），并最多保留一个未完成写入；客户端入口中继（`Lingran.Entry`，与其他载体共享）使用 `EntryServerOptions.RelayBufferSize`（默认 16 KiB）。exit 侧是 `ITcpExitConnection`；`SocketTcpExitConnector` 包装普通 TCP `Socket`，提供 `ReceiveAsync`/`SendAsync`。

vendored 绑定把每次原生接收回调复制到 4 KiB 到 64 KiB 的托管分段中（最多缓冲 256 KiB；只有部分被消费时会暂停原生接收路径，直到读者排空分段），然后从这些分段的再复制到调用方缓冲。在本分支之前，每次写入会分配一个 `SendOperation`、一个 `TaskCompletionSource` 和一个原生 `QUIC_BUFFER`；每个接收分段都是新分配的托管数组。自 `speed-bbr-default` 起，LegacyV0 在客户端与服务端都默认使用 BBR；`cubic` 仍是显式 opt-out，`http3Exit` 的缺省仍解析为 Cubic。QUIC-FEC/1 配置（`ts1-quic-fec/1`，默认关闭）把 TCP 流数据放在 RFC 9221 DATAGRAM 帧中，由 C# 编码可靠层（CDRL、Cauchy Reed-Solomon 校验与尾部符号）负责恢复，而 QUIC 流只承载控制帧。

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

测试：`Http3_exit_rejects_thin_quic_transport_tuning_that_the_cover_stack_ignores`（客户端与服务端配置路径及诊断）、`Client_u2look_profile_requires_http3_and_rejects_wire_tuning_and_bbr`、`Server_options_reject_invalid_bounds_missing_dependencies_and_fail_closed_receive_budget`、`Client_options_reject_invalid_receive_settings_timeouts_and_algorithms`、`Server_connection_options_carry_exact_transport_parameters_and_no_datagrams`（默认 BBR 与显式 CUBIC 的选项传递），以及 `Lingran.ServerHost.Tests` 中的 `Quic_stream_server_defaults_to_bbr_for_legacy_v0_allows_cubic_and_fails_closed_for_http3_exit`（`legacyV0` 默认 BBR 主机映射、显式 CUBIC opt-out，以及 `http3Exit` + BBR 的 `check-config` 非零退出与 `config.option_not_allowed` 诊断）。`http3Exit`、`u2Look` 或 `streamCoreV1` 下缺省 `congestionControl` 解析为 CUBIC，`legacyV0` 下缺省解析为 BBR；`http3Exit` 下显式 `bbr` 仍被拒绝，绝不会被静默降级或忽略。

### 3.4 测试专用 C# 时延/丢包代理与应用回显探针

`tests/Lingran.QuicStreams.Tests/ThinQuicWeakNetworkBenchmarkTests.cs` 加入 C# 实现的本地回环 UDP 代理：在准入握手后施加可配置的固定单向时延与每方向确定性随机丢包；另加一条 TCP exit 流发送固定 8 字节探针并校验每次回显。探针在共享 QUIC 连接上报告应用回显 RTT 的 p50/p95（约 20 ms 间隔，nearest-rank）。吞吐轮次复用既有的模式字节与 FIN 校验。代理没有带宽上限，也没有竞争流，因此这只是单流丢包/时延预筛，不是公平 WAN 或 A1 证据。所有基准类仍由 `LINGRAN_MSQUIC_INTEGRATION=1` 和 `LINGRAN_THINQUIC_BENCH=1` 门控。

### 3.5 LegacyV0 默认 BBR 与显式 CUBIC opt-out

`speed-bbr-default` 把 BBR 从 A/B 可选提升为 MsQuic LegacyV0 thin-QUIC 载体的默认拥塞控制，客户端与服务端同时生效。`ClientQuicStreamConfig.CongestionControl` 与 `ServerQuicStreamConfig.CongestionControl` 在 `LegacyV0` 下把缺省值解析为 `Bbr`，在 `Http3Exit`、`StreamCoreV1` 与 u2Look 下解析为 `Cubic`（这些不消费该旋钮的平台/载体配置）。`QuicStreamClientOptions.CongestionControlAlgorithm` 与 `QuicStreamServerOptions.CongestionControlAlgorithm` 采用同样的按 profile 默认规则，因此直接嵌入调用者和默认的 `new QuicStreamClientOptions()` 使用 BBR，而 `Profile = Http3Exit` 缺省为 CUBIC，并且仍拒绝显式 `Bbr`。JSON、配置模型与底层选项仍支持显式 `cubic`（`quicStream.congestionControl: "cubic"` 是文档化的 opt-out），不改变线格式、TLS、ALPN 或分帧。JSON 读取器按 profile 决定缺省值，写入器总是输出生效值（默认 LegacyV0 写 `bbr`，默认 Http3Exit 写 `cubic`）；`packaging/release/templates/server.example.json` 现在显式写出 `"congestionControl": "bbr"`，不含 `quicStream` 段的客户端模板则继承 BBR。CLI 通过 `CliCommandLine.CreateThinQuicClientOptions` 映射；ServerHost 的 `QuicStreamServerConfiguration.CreateAsync` 与桌面 `DesktopRuntimeComposition.BuildQuicOptions` 映射配置的生效值。拥塞控制按发送方向生效、不协商：两端现在都默认 BBR，混合对端可互操作，并且没有从 BBR 到 CUBIC 的自动回退（要恢复旧默认请在两端显式选择 `cubic`）。新增/更新的测试：`Legacy_v0_defaults_to_bbr_with_cubic_opt_out_and_other_profiles_keep_cubic_defaults`、`Quic_stream_server_defaults_to_bbr_for_legacy_v0_allows_cubic_and_fails_closed_for_http3_exit`、`Thin_client_options_default_to_bbr_for_legacy_v0_and_allow_explicit_cubic_opt_out`、`Thin_client_options_keep_http3_exit_omitted_congestion_control_cubic_and_reject_explicit_bbr`、`LoadAsync_LegacyV0DefaultsToBbrAndExplicitCubicOptsOutInDesktopQuicOptions`，以及 `QuicStreamProtocolTests` 中更新的默认/opt-out 断言。

### 3.6 自适应 BBR 发送端在途字节守卫（LegacyV0 默认启用，可显式退出）

第四轮迭代为 MsQuic BBRv1 路径加入应用层发送端在途字节守卫。动机来自 120 ms RTT / 100 Mbit/s / 1 MiB 队列探测与公开 MsQuic v2.6.5 源码机制学习（未复制上游代码）：BBRv1 的带宽估计可以正确，但其 ProbeBW 拥塞窗口（2×BDP）和恢复突发会在浅瓶颈队列上一次性放行超过队列容量的数据，造成反复排队丢弃。守卫通过现有 P/Invoke 绑定读取两个只读原生统计：`QUIC_PARAM_CONN_NETWORK_STATISTICS`（新增 `MsQuicConnection.GetNetworkStatistics()`，暴露已投递字节数与 Bps 带宽估计）与 `QUIC_PARAM_CONN_STATISTICS_V2`（最小 RTT，失败时回退到平滑 RTT）。计算 `target = clamp(bandwidth × minRtt × gain, 256 KiB, 256 MiB)`，仅在 `bandwidth × minRtt ≥ 512 KiB` 时启用；低于激活门槛时目标为上限（快速路径）。写入在 `posted + committed_since_sample + reserved + bytes ≤ target` 时放行；单次写入本身大于 target 时放行一次并预占（后续写入等待），避免死锁。守卫最多每 10 ms 采样一次、每 100 ms 刷新一次最小 RTT，超限时以 5 ms 步长等待；连接已释放或原生估计不可用时失败开放（fail-open）。仅在 MsQuic 流写入成功后提交租约；写入失败释放预占且不计入已提交字节。不改变线格式、ALPN、TLS、流控窗口或原生拥塞控制算法。

配置：客户端与服务端配置均新增可选 `quicStream.bbrInflightGain`（`double?`）。省略/null 为自动：仅当解析后的 profile 为 `legacyV0` 且生效拥塞控制为 `bbr` 时取 1.5，其它组合不启用。`0` 显式禁用（任意 profile 下允许，作为 no-op）。显式有限增益须在 `[1.0, 2.0]` 且仅允许 `legacyV0`+`bbr`；非有限或越界值报 `config.out_of_range`，错误 JSON 类型报 `config.invalid_type`，其它 profile 或 CUBIC 下的非零值报 `config.option_not_allowed`。`QuicStreamClientOptions.Validate` / `QuicStreamServerOptions.Validate` 对直接嵌入调用者执行同样规则（`ArgumentOutOfRangeException` / `ArgumentException`，`EffectiveBbrInflightGain` 暴露自动/禁用结果）。JSON 写入器序列化显式配置值（包括 `0`），未配置字段保持省略；ServerHost 模板保持省略以使用自动默认。CLI、ServerHost 与 Desktop 组合映射透传 `BbrInflightGain`。守卫对所有批量出站流写入对称生效：`QuicStreamExitSession` 为每条非 FEC/非 UDP-FEC 的 LegacyV0 BBR 客户端连接创建一个守卫，`QuicStreamTcpFlow.WriteAsync` 获取并在成功后提交租约；`QuicStreamSessionServer` 为每条通过校验的普通 `ts1-quic-stream/1` 连接创建一个 `SendGuard`，`PumpExitToClientAsync` 在写入 exit→client 数据前后获取/提交租约。CUBIC、`http3Exit`、FEC、UDP-FEC 路径以及不使用这两个中继的小控制写入不启用。受跟踪的 runner 示例 `tests/Lingran.FairBench/examples/thin-quic.product.bbr.runner.json` 现在在客户端与服务端均显式写出 `"bbrInflightGain": 1.5`。

测试：`tests/Lingran.QuicStreams.Tests/BbrInflightGuardTests.cs` 中的 `BbrInflightGuardTests` 与 `BbrInflightGainOptionsTests`（target/clamp 与激活阈值、限流/放行判断、已释放连接/无效调用 fail-open、低于激活 BDP 的延迟、已提交/放弃的预占记账、超大写入防死锁、构造参数校验，以及客户端/服务端默认/自动/0/边界/CUBIC/Http3Exit/WithCertificateSource 传播）；`tests/Lingran.Config.Tests/QuicStreamConfigTests.cs` 中的 `Bbr_inflight_gain_roundtrips_and_rejects_out_of_range_values` 与 `Bbr_inflight_gain_fails_closed_for_non_bbr_and_non_legacy_profiles`；映射断言位于 `CliQuicStreamOptionsTests`（2）、`ServerHostQuicStreamConfigurationTests`（11）与 Desktop `RuntimeConfigurationTests`（15）。最终本地运行：guard/options/protocol 聚焦 filter 25 通过、0 失败；`LINGRAN_MSQUIC_INTEGRATION=1` 且未设置基准环境变量时完整 `Lingran.QuicStreams.Tests` 163 通过、4 个基准测试跳过、0 失败（59 秒）；`Lingran.Config.Tests` 346 通过。`QuicStreamProtocolTests` 同时在变基后的 main 上更新了仅追加 carrier-kind 预期（`QuicStream`、`StreamCore`、`TlsTcp`），并非守卫改动。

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

在 64 KiB 服务端缓冲、256 KiB 客户端分片、64 MiB 载荷、三轮的条件下（这是 `speed-bbr-default` 改变默认值之前的历史运行）：Cubic 中位数 89.5 MiB/s（96.9、89.5、89.2），每 GiB 38.25 CPU 秒，每 GiB 分配 69.7 MiB；BBR 中位数 125.0 MiB/s（132.3、125.0、107.8），每 GiB 32.00 CPU 秒，每 GiB 分配 63.5 MiB。预热加三轮之后的原生统计显示，Cubic 的客户端/服务端平滑 RTT 为 268.07/152.72 ms，拥塞窗口为 102,172,936/102,154,364 字节；BBR 为 1.39/0.93 ms 与 436,209/636,071 字节；两者丢失报文与拥塞事件均为零。在这个回环上，Cubic 的窗口与自诱导排队时延相符；BBR 做 pacing 并保持小窗口。这是单主机观察，不是 WAN 建议；默认策略决定记录在 4.6。

| 算法 | 回显吞吐中位数 MiB/s | 每 GiB CPU 秒 | 客户端 RTT ms | 服务端 RTT ms | 客户端 cwnd 字节 | 服务端 cwnd 字节 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cubic（历史默认） | 89.5 | 38.25 | 268.07 | 152.72 | 102172936 | 102154364 |
| BBR（历史可选） | 125.0 | 32.00 | 1.39 | 0.93 | 436209 | 636071 |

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

- 干净回环上，各调优下 Cubic 与 BBR 处于主机噪声范围内（94.8 对 94.7、107.9 对 107.7、111.6 对 120.0 MiB/s）；没有一致的干净路径 BBR 优势，但干净路径持平也不是在丢包链路上继续保留 CUBIC 的理由。复核与默认决定见 4.6。
- 仅时延代理上，Cubic 中位数 47.5–78.7 MiB/s，BBR 21.5–80.0 MiB/s 且存在很大的轮间离群值（default BBR 第 0 轮 2.8 MiB/s、探针 p95 5.5 s；wide BBR 第 0 轮 28.2 MiB/s；small BBR 各轮 2.8、21.5、45.4 MiB/s，全部运行范围 3.1–45.4）。代理自身丢包计数为零，但 MsQuic 在 default BBR 运行中报告 502 个客户端声明的丢失报文，与代理计数之外的 OS 套接字缓冲丢包或主机调度一致；该条件噪声很大，既不能确立仅时延下的 BBR 回退，也不能确立其优势。上面的五轮确认运行显示了同样的不稳定性。
- 在每方向 1% 随机丢包加时延下，CUBIC 跌到 0.5–0.6 MiB/s（16 MiB 单轮 26.0–32.5 s），291–315 次拥塞事件，探针 p95 中位数 24.5–32.4 s；BBR 达到 15.8–23.8 MiB/s（单轮墙钟中位数 0.674–1.010 s），探针 p95 中位数 105–788 ms。所有轮次仍完成并通过校验；这一结果能推广到什么范围见下文限制。
- 18 个配置全部通过载荷与 FIN 校验（`payloadVerified=true`），每个配置均报告 4 条服务端完成流、exit-I/O 错误为零、客户端中止为零；丢包运行中代理每方向丢弃 389–418 个报文，与 MsQuic 累计丢失计数每方向 389–418 个相吻合。default 丢包运行结束后的原生快照：Cubic 客户端/服务端 cwnd 96,293 / 63,860 字节，拥塞事件 289 / 299；BBR 17,341,759 / 2,160,078 字节，拥塞事件 356 / 377。全部丢包运行中 BBR 的兆字节级 cwnd 表明它在丢包时仍持续发送，而 Cubic 保持很小；该代理没有共享带宽瓶颈，因此这不构成 BBR 公平性或 AQM/竞争流行为的证据。在这个整进程 harness 中，BBR 丢包运行的每 GiB 托管分配也更高（2.3–3.1 GiB/GiB，Cubic 为 0.36–0.37 GiB/GiB），每 GiB CPU 也并非一致更低（56–62 对 60–128 CPU 秒/GiB）。
- `small` 窗口设置降低了丢包下的 BBR（16.9 对 default 23.8 MiB/s），对 Cubic 没有帮助；`wide` 在丢包下没有优于 default（15.8 对 23.8 MiB/s，处于高噪声内）。这些证据不支持改变任何窗口或缓冲默认值：默认仍是 16 KiB 中继缓冲、64 KiB 流接收缓冲、16 MiB 流窗口和 64 MiB 连接窗口。`speed-bbr-default` 重新评估了拥塞控制默认值：LegacyV0 两端现在默认 BBR，显式 `cubic` 为 opt-out（4.6）；`http3Exit` 仍只接受 CUBIC。不涉及 TLS、ALPN、分帧或协议行为变化。

### 4.6 `speed-bbr-default` 的 BBR 默认复核

第三轮迭代在改变默认值之前，于同一台 Windows x64 主机（与其他构建代理共享；MsQuic 2.6.5 OpenSSL DLL 的 SHA-256 未变）复跑了本地检查。弱网基准参数为 `LINGRAN_WEAKNET_PAYLOAD_MB=16`、`LINGRAN_WEAKNET_ROUNDS=3`、`LINGRAN_WEAKNET_CONDITIONS=loopback,delay,delay-loss`、`LINGRAN_WEAKNET_TUNINGS=default` 与 `LINGRAN_WEAKNET_CCS=cubic,bbr`（耗时 2 分 02 秒，exit 0，全部轮次通过校验）。吞吐 filter `Thin_quic_relay_throughput_by_congestion_control` 使用 `LINGRAN_THINQUIC_BENCH_MB=64` 与 `LINGRAN_THINQUIC_BENCH_ROUNDS=3` 运行。

| 条件（default 调优） | CC | 中位数 MiB/s | 各轮吞吐 MiB/s | 中位墙钟 s（16 MiB） | 每 GiB CPU 秒 | 每 GiB 分配 MiB | 回显 RTT 中位 p50/p95 ms |
| :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| 回环 | Cubic | 97.6 | 98.9, 97.6, 97.5 | 0.164 | 39.00 | 110.5 | 145.93 / 145.93 |
| 回环 | BBR（新默认） | 98.1 | 92.2, 102.3, 98.1 | 0.163 | 35.00 | 81.3 | 146.90 / 146.90 |
| 每向 20 ms，无丢包 | Cubic | 74.0 | 67.2, 74.0, 84.0 | 0.216 | 66.00 | 2221.4 | 63.32 / 149.50 |
| 每向 20 ms，无丢包 | BBR（新默认） | 77.7 | 74.5, 84.7, 77.7 | 0.206 | 74.00 | 2393.8 | 62.64 / 144.14 |
| 每向 20 ms 时延 + 每向 1% 丢包 | Cubic | 0.6 | 0.6, 0.7, 0.6 | 26.790 | 82.00 | 368.2 | 382.26 / 14998.77 |
| 每向 20 ms 时延 + 每向 1% 丢包 | BBR（新默认） | 22.0 | 2.9, 22.0, 34.2 | 0.727 | 80.00 | 3421.7 | 62.45 / 428.09 |

单独吞吐对比（64 KiB 服务端中继缓冲、256 KiB 客户端分片、64 MiB 载荷、三轮）结果：Cubic 中位数 82.1 MiB/s（86.4、82.1、60.6）、每 GiB 40.50 CPU 秒、每 GiB 分配 68.4 MiB；BBR 中位数 121.9 MiB/s（124.5、121.9、69.6）、每 GiB 35.00 CPU 秒、每 GiB 分配 65.3 MiB。全部 6 个弱网配置均为 `payloadVerified=true`、4 条服务端完成流、exit-I/O 错误为零、客户端中止为零；丢包运行每方向代理丢弃 397–416 个报文，与 MsQuic 的丢失报文计数吻合。

决定与权衡：干净回环与仅时延运行中 BBR 相对 CUBIC 没有超出主机噪声的回退（98.1 对 97.6、77.7 对 74.0 MiB/s），而每向 20 ms 时延加 1% 丢包把中位吞吐从 0.6 提升到 22.0 MiB/s、中位 p95 回显 RTT 从 14,998.77 降到 428.09 ms。由于目标就是高时延/丢包线路的开箱体验，且干净路径吞吐没有回退，LegacyV0 现在在客户端与服务端均默认 BBR；显式 `cubic` 可恢复旧控制器。BBR 在这个整进程 harness 的丢包运行中托管分配更高（3421.7 对 368.2 MiB/GiB），CPU 相近（80.00 对 82.00 s/GiB），因此内存/CPU 上限以及混合 CUBIC/AQM 公平性仍是 gate 项目。BBR 丢包首轮噪声较大（2.9 MiB/s，p95 4422.40 ms），之前的五轮仅时延确认中大小关系也不稳定，所以这是本地单流预筛，不是 A1/WAN/gate-eligible 证据。窗口与缓冲默认值未改。

### 4.7 `speed-bbr-default` 的 Linux arm64 A1 真实 tc/netem 验证

在获得独占使用共享 Linux arm64 A1 主机的明确许可后，本分支在该主机上构建并测量。主机：4 vCPU Neoverse-N1、23 GiB 内存、Ubuntu 内核 `7.0.0-1013-oracle` aarch64、.NET SDK `11.0.101`、MsQuic 2.6.5 OpenSSL `linux-arm64`（`libmsquic_2.6.5_arm64.deb` SHA-256 `88ae3c3087cdc6774b5eeea30471d79a21beaf94347d15b44192b7c1174d48ab`；暂存 `libmsquic.so` SHA-256 `b6f8f5ac5bf2f750549f9f2ee2b8a0d42961e1d6de0d67218d22bae6b48c7cfe`）。已记录前态（`tc qdisc show dev lo` 为 `noqueue`，`ip netns list` 为空）；所有文件位于自有的单个 `/tmp` 目录，结束后已删除，lo 已恢复为 `noqueue`。

方法：弱网基准使用 `LINGRAN_WEAKNET_CONDITIONS=loopback`（进程内代理不施加损伤），由真实 `tc netem` 仅整形 lo 上的 UDP。根 qdisc 为四 band 的 `prio`（全零 `priomap`），普通流量走 band 1；band 4 挂 `netem ... limit 100000`，由 IPv4 `u32` 过滤（`protocol 17`）与 IPv6 `u32` 过滤（偏移 6 处 `u8 0x11`）选中，因此内层 TCP echo/exit socket 不受整形，对应外网 QUIC 路径受损而目标较近的场景。若把 netem 直接挂在整个 lo 上（不用过滤器），内层 TCP echo 也会受损并出现误导性的 2.2 MiB/s 平台；这些早期整 lo 运行已丢弃，不用于任何结论。netem 的 drop 计数是 GSO skb 数而非 QUIC 报文数，QUIC 丢包另由 MsQuic lost 计数报告。

传输设置采用新的 LegacyV0 开箱默认值：服务端中继缓冲 16 KiB、流接收缓冲 64 KiB、流窗口 16 MiB、连接窗口 64 MiB。每次调用运行三轮计时加预热，并在基准 harness 中显式选择 `Cubic` 或 `Bbr`（默认解析为 BBR 另由 A1 上通过的 Config/QuicStreams 测试验证）。每个条件以交换 CC 顺序跑两次（A = Cubic→BBR，B = BBR→Cubic）；表内为每次调用的中位数。

| 真实 tc netem 条件（回环） | CC | 中位 MiB/s（A；B） | 每 GiB CPU 秒（A；B） | 每 GiB 分配 MiB（A；B） | p95 回显 RTT ms（A；B） |
| :--- | :--- | ---: | ---: | ---: | ---: |
| 无整形（16 MiB 载荷） | Cubic | 104.4; 107.9 | 17.81; 19.16 | 40.5; 50.1 | 53.10; 28.60 |
| 无整形（16 MiB 载荷） | BBR（新默认） | 102.5; 120.5 | 17.73; 18.48 | 40.1; 52.3 | 65.08; 47.64 |
| UDP 时延 20 ms，无丢包（16 MiB） | Cubic | 101.2; 97.5 | 22.76; 24.96 | 49.0; 48.5 | 66.23; 54.19 |
| UDP 时延 20 ms，无丢包（16 MiB） | BBR（新默认） | 80.3; 98.2 | 23.96; 25.00 | 38.4; 48.1 | 89.17; 75.73 |
| UDP 时延 20 ms + 1% 丢包（8 MiB） | Cubic | 7.2; 6.1 | 72.78; 57.80 | 120.8; 114.8 | 1060.64; 1260.79 |
| UDP 时延 20 ms + 1% 丢包（8 MiB） | BBR（新默认） | 39.5; 50.5 | 22.30; 23.86 | 55.3; 57.0 | 68.83; 68.09 |
| UDP 时延 40 ms + 1% 丢包（8 MiB） | Cubic | 2.0; 2.8 | 94.51; 78.81 | 186.8; 149.2 | 3891.10; 2653.66 |
| UDP 时延 40 ms + 1% 丢包（8 MiB） | BBR（新默认） | 30.4; 29.7 | 22.97; 27.74 | 56.8; 68.9 | 108.62; 90.64 |

所有配置均报告 `payloadVerified=true`、4 条服务端完成流、exit-I/O 错误为零、客户端中止为零；完整原生 QuicStreams 套件通过 142 项并跳过 4 个基准，Config 默认 BBR 测试也在 A1 通过。MsQuic 统计与吞吐一致：20 ms 时延 + 1% 丢包顺序 A 下，Cubic 客户端/服务端丢失 254/169 个报文、拥塞事件 25/19、cwnd 0.26/0.47 MB，BBR 丢失 400/159、拥塞事件 26/15、cwnd 20.6/8.0 MB；40 ms 时延 + 1% 丢包顺序 A 下，Cubic 丢失 292/339、拥塞事件 64/60、cwnd 0.15/0.24 MB，BBR 丢失 235/237、拥塞事件 20/20、cwnd 22.9/4.4 MB。两次 20 ms + 1% 调用合计 netem 丢弃 274 个 GSO skb，两次 40 ms + 1% 合计 445 个。无整形与仅时延行没有可复现的 BBR 吞吐回退（20 ms 仅时延两种顺序结果混合），而丢包运行吞吐提升 5.5–15 倍、每 GiB CPU 降低 2.4–4.1 倍、p95 回显 RTT 降低 15–36 倍。A1 丢包运行的分配也偏向 BBR，与 Windows 进程内代理中 BBR 分配更高相反；不要跨 harness/主机泛化分配结论。这仍是单主机回环 + `tc netem`、单流，没有共享瓶颈、AQM、竞争 CUBIC/BBR 或上游对端，因此只作为支持默认决策的 Linux arm64 预筛，不具备 gate 资格。

### 4.8 `speed-thinquic-regression` 的完整产品栈 FairBench 矩阵：BBR 守卫开/关与 Hysteria2

守卫正式化后，在与此前相同的共享 Windows 10.0.19045 x64 主机（32 个逻辑处理器、.NET 11.0.1、其他构建代理仍在运行）上，使用 `Lingran.FairBench` 的 `--arm proxy` 完整产品栈 runner 测量了发布的自包含 `Lingran.ServerHost` 与 `Lingran.Cli` 二进制。临时 runner 副本放在被忽略的 `tmp/`；没有把基准源码或上游协议源码加入产品。每个单元对比三个 runner：`lingran-thinquic-bbr-v1`（LegacyV0、BBR、省略 `bbrInflightGain` → 自动启用 1.5 守卫）、`lingran-thinquic-bbr-off-v1`（相同配置但客户端与服务端均显式 `bbrInflightGain: 0`）与 `hysteria2-v2.14.1-windows-amd64`（未修改的对端，生成配置中 `bandwidth.up/down: {mbps} mbps`）。每次运行统一使用：32 MiB 计时载荷加 8 MiB 预热、64 KiB 分片、seed 1、100 Mbit/s 整形速率、1024 KiB 队列、`--loss-pct` 仅前向随机丢包（反向路径不整形；Hysteria2 与 Lingran runner 使用同一个 shaper），以及通过 `--target-host` 传入的非回环私有实验网 echo 目标（不提交）。共 4 条件 × 3 变体 × 3 轮 = 36 次最终运行，在每个条件块内轮转变体顺序以交错执行。第 1 轮 `a20` 块曾因临时循环脚本轮转错误重跑一次；最终平衡的 JSON 结果替换了它，早期尝试只保留在被忽略的控制台日志中。

| 条件（RTT；前向丢包） | 变体 | 吞吐中位数 Mbit/s（范围） | p95 分片时延 ms 中位数（范围） | 总 CPU 秒/GiB 中位数（范围） | 前向队列丢弃（范围） | 前向随机丢包报文（范围） |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| 20 ms；0% | 守卫开启（默认） | 82.89（76.88–84.36） | 808.30（801.19–829.02） | 24.67（22.67–52.00） | 0 | 0 |
| 20 ms；0% | 守卫关闭（`bbrInflightGain: 0`） | 80.87（78.08–80.97） | 805.54（800.07–810.97） | 32.00（26.00–34.67） | 0 | 0 |
| 20 ms；0% | Hysteria2 v2.14.1 | 75.70（74.59–79.22） | 549.19（538.08–564.54） | 34.00（32.67–34.67） | 0 | 0 |
| 120 ms；0% | 守卫开启（默认） | 76.41（74.37–82.85） | 860.45（851.82–861.91） | 42.67（35.33–46.67） | 0 | 0 |
| 120 ms；0% | 守卫关闭（`bbrInflightGain: 0`） | 47.27（37.31–54.80） | 1819.18（1711.93–3133.95） | 33.33（25.33–42.67） | 6,122–38,523 | 0 |
| 120 ms；0% | Hysteria2 v2.14.1 | 75.71（75.25–76.96） | 590.61（584.66–622.77） | 54.67（37.33–58.00） | 0 | 0 |
| 20 ms；前向 1% 丢包 | 守卫开启（默认） | 47.35（46.77–63.76） | 1389.38（1005.63–1439.68） | 22.00（20.00–22.00） | 0 | 229–232 |
| 20 ms；前向 1% 丢包 | 守卫关闭（`bbrInflightGain: 0`） | 50.27（49.04–53.00） | 1330.01（1291.76–1375.04） | 28.00（14.00–35.33） | 0 | 231–232 |
| 20 ms；前向 1% 丢包 | Hysteria2 v2.14.1 | 76.41（72.68–78.12） | 564.32（558.20–651.22） | 35.33（21.33–36.67） | 0 | 237 |
| 120 ms；前向 1% 丢包 | 守卫开启（默认） | 41.96（35.72–43.83） | 1757.18（1502.90–1860.43） | 32.67（31.33–36.67） | 897–2,206 | 247–276 |
| 120 ms；前向 1% 丢包 | 守卫关闭（`bbrInflightGain: 0`） | 41.70（40.16–43.47） | 2070.57（2005.96–2325.97） | 40.67（26.67–40.67） | 13,212–19,514 | 470–573 |
| 120 ms；前向 1% 丢包 | Hysteria2 v2.14.1 | 72.34（70.55–73.64） | 749.44（705.56–791.37） | 30.67（30.00–41.33） | 0 | 239 |

全部 36 次最终运行均报告 `valid=true`、`bytesExact=true`、`sha256Match=true`，`receivedBytes = expectedBytes = 33,554,432`，canonical 载荷 SHA-256 均为 `93be6d417914e825fa26a760e8971ac7cb318b819f10d7519058c546132252ce`；shaper 的 `SendErrors` 以及反向随机丢包/队列丢弃始终为 0（丢包仅注入前向）。版本/哈希锚点：MsQuic 2.6.5 OpenSSL `msquic.dll` 4,196,136 字节，SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`（两个发布输出哈希一致）；发布的 `Lingran.QuicStreams.dll` SHA-256 `14b24fe116fa831aac851e3822e4faa4d97987d4a97fc6ea70fb76c07a83f692`（客户端与服务端一致）；ServerHost exe SHA-256 `207d2d9f1bf095e21054a59b2796fa763ca025007d4ceb900039f777270f490b`；CLI exe SHA-256 `7530a8e657e79df9506c0a1ca4628c4d44045131698ac977fc523f7b62347a5e`；Hysteria2 Windows amd64 二进制 SHA-256 `e7548e893a8af8e50126595795641201433ba820907ba63e8fd931899b39b84a`（其服务端与客户端复用同一二进制）。原始 JSON/日志保留在被忽略的 `tmp/hybench/matrix/` 与运行目录中，不进入提交。本矩阵是单主机、用户态 UDP shaper 的完整产品栈预筛，不是双主机 WAN、AQM 或混合流实验。

发现：
- 20 ms RTT 无丢包下守卫在本样本中中性偏正：82.89 对 80.87 Mbit/s（中位数 +2.5%，范围重叠），p95 808.30 对 805.54 ms，均无队列丢弃。Hysteria2 为 75.70 Mbit/s 且 p95 更低（549.19 ms），因此守卫开启的 Lingran 中位吞吐约高 9.5%，但不构成严格胜出的 gate 结果。
- 120 ms RTT 无丢包下守卫阻止了缓冲膨胀/队列丢弃：中位吞吐 76.41 对 47.27 Mbit/s（+61.6%），队列丢弃 0 对 6,122–38,523，p95 860.45 对 1819.18 ms。Hysteria2 为 75.71 Mbit/s（p95 590.61 ms），守卫开启的 Lingran 中位吞吐只与 Hysteria2 持平且 p95 更高，不是胜出。
- 20 ms RTT + 前向 1% 丢包时守卫在本 harness 中没有优势：47.35 对 50.27 Mbit/s 中位数（−5.8%；守卫开启范围 46.77–63.76，关闭范围 49.04–53.00，范围重叠），p95 1389.38 对 1330.01 ms。Hysteria2 为 76.41 Mbit/s；守卫开启的 Lingran 约为其 62%，明显更慢。
- 120 ms RTT + 前向 1% 丢包时守卫开/关中位数持平（41.96 对 41.70 Mbit/s，+0.6%，在噪声内）；守卫开启降低了队列丢弃（897–2,206 对 13,212–19,514）与 p95（1757.18 对 2070.57 ms），前向丢包报文数更少只是因为发出的报文更少。Hysteria2 为 72.34 Mbit/s（p95 749.44 ms），比守卫开启的 Lingran 高约 58%，因此该对比中没有丢包路径胜出。
- 总 CPU 秒/GiB（端点 + shaper + harness）并非所有条件下守卫开启都更优（守卫开 24.67/42.67/22.00/32.67，守卫关 32.00/33.33/28.00/40.67；Hysteria2 34.00/54.67/35.33/30.67）。共享主机上噪声很大，不能据此确立 CPU 效率优势。
- 解读：守卫针对 BBRv1 以 BDP 为尺度的突发排队行为，确实在 120 ms 无丢包时消除了队列丢弃、在 120 ms 丢包时降低了队列丢弃，同时低 RTT 吞吐在噪声内；它没有在这些单元中提升丢包吞吐，也没有缩小与 Hysteria2 速率控制发送端的差距。LegacyV0 默认仍为 BBR+守卫，保留显式 `cubic` 或 `bbrInflightGain: 0` 退出；所有窗口/缓冲默认值未改。这些结果未满足硬门，而且 Hysteria2 此处只是 UDP 参照，不是 TCP VLESS/REALITY 的 gate。

## 5. 原生加速与 FEC/CC 可行性

| 能力 | 本地证据 | 对 thin-QUIC TCP 中继的适用性 | 决定 |
| :--- | :--- | :--- | :--- |
| Linux `sendmmsg` / `recvmmsg` | `Lingran.StreamCore.FastUdpIo`、`Lingran.Entry` 与 `Lingran.Exit` 的 UDP 批量路径已有 C# P/Invoke | 只适用于 UDP 数据报批量；QUIC TCP 字节是 MsQuic 持有的加密流数据，exit TCP socket 是流式套接字 | 不适用于 TCP 中继；不在此处复制或扩展 |
| Linux `splice` / `sendfile` | 无本地封装；内核在管道/文件与套接字之间复制 | 不能跨越 QUIC/TLS 加密边界或托管流拷贝；仍需要用户态中继 | 没有重新设计前不成立 |
| Linux `io_uring` | 仓库中没有本地托管绑定 | 需要新的 unsafe P/Invoke ABI（SQE/CQE 环、注册缓冲）与内核版本门控；MsQuic 拥有 UDP 传输；只有 exit TCP socket I/O 在范围内 | 暂缓：尚无可测的 Linux socket 瓶颈 |
| Windows RIO / IOCP | `.NET Socket` 与 MsQuic 已经使用 IOCP；无本地 RIO 封装 | RIO 需要注册、完成队列与注册缓冲；exit 路径每条流是一个已连接/已接受的流，且基准没有测出系统调用瓶颈 | 目前不成立 |
| MsQuic 原生统计 / 配置 | 通过 `GetStatistics` 读取 `QUIC_PARAM_CONN_STATISTICS_V2`；新增只读 `QUIC_PARAM_CONN_NETWORK_STATISTICS` 通过 `GetNetworkStatistics()`（已投递字节、平滑 RTT、带宽估计）；`CongestionControlAlgorithm`；流级与连接级接收窗口 | 只读诊断/调优与 C# BBR 在途守卫；BBR 映射到原生算法 id 1；pacing 保持 MsQuic 默认；不新增原生库/shim/进程 | 保持只读原生统计；LegacyV0 默认 BBR+守卫，支持显式 CUBIC 或 `bbrInflightGain: 0` 退出；不暴露 pacing 或初始窗口开关，不新增 helper |
| BBR 发送端在途守卫 | C# `BbrInflightGuard` 基于 `GetNetworkStatistics()`/`GetStatistics()`；target = `clamp(bw × minRTT × gain, 256 KiB, 256 MiB)`，激活门槛 BDP ≥ 512 KiB；连接释放/估计不可用时 fail-open；4.8 | 每连接的批量出站流写入；仅在 LegacyV0+BBR 下默认 1.5；`bbrInflightGain: 0` 禁用；非 LegacyV0+BBR 拒绝非零值 | LegacyV0 BBR 默认启用；120 ms 无丢包时消除队列丢弃，20 ms 无丢包中性，丢包吞吐无收益；不是原生 CC 替代品 |
| FEC / CC 机制 | `Lingran.QuicFec` 中的 C# CDRL 与 Cauchy Reed-Solomon；Cubic 与 BBR 选项；4.3–4.6 的回环与时延/丢包代理结果、4.7 的 Linux arm64 A1 真实仅 UDP `tc netem` 预筛，以及 4.8 完整产品栈守卫开/关对 Hysteria2 | 仅用 C# 即可工作；BBR 在本地代理与 A1 `tc netem` 中显示很大的单流丢包韧性收益，但公平性与 WAN 收益未证明；守卫降低高 RTT 队列丢弃但不提升丢包吞吐 | FEC 保持关闭；LegacyV0 默认 BBR+守卫（显式 CUBIC 或 `bbrInflightGain: 0` opt-out）；双主机 VLESS/REALITY 公平性 gate 仍待做；本地 Hysteria2 矩阵不是胜出 |

### 5.1 Linux sendmmsg/recvmmsg、splice、io_uring

`sendmmsg` 与 `recvmmsg` 在单个套接字上批量收发数据报；它们不能批量收发 TCP 流载荷。thin-QUIC TCP 流是 QUIC 流，其报文由 MsQuic 在自有 UDP 套接字上收发；应用只调用 `StreamSend`、`StreamReceiveComplete` 与一个 TCP exit socket。因此把它们替换成 Linux 系统调用批量并不是可直接替换的改进。`splice` 与 `sendfile` 只在两个文件描述符都被内核理解时才避免用户态拷贝；TLS/QUIC 载荷在用户态产生与消费，所以它们无法把 exit socket 接到 QUIC 流。`io_uring` 理论上可以批量 exit socket 的读写，但没有现有 C# 绑定，会引入大量 unsafe ABI 与内核兼容性风险，而且当前服务端中继受每流协议处理限制，并未证明存在系统调用瓶颈。`StreamCoreV1` 与 `UdpCarrier` 中已有的批量 I/O 属于其他负责人，未被改动。

### 5.2 Windows RIO 与 IOCP

MsQuic 已用 IOCP 驱动其 UDP 套接字，Windows 上的 `.NET` 套接字使用基于 IOCP 的重叠 I/O。Registered I/O（RIO）面向高连接数、注册缓冲与完成队列场景，需要新增 C# P/Invoke 层，并重做 `SocketTcpExitConnection` 的生命周期与取消逻辑。由于没有 profile 显示 exit socket 调用开销是本主机的限制因素，现在加入 RIO 只是猜测且难以审查。

### 5.3 MsQuic 原生统计与配置

该绑定已经暴露原生 RTT、PMTU、字节/报文计数、丢失与丢弃报文、拥塞事件与 cwnd，以及接收窗口/CC 选项。这些足以暴露接收缓冲分配问题、Cubic/BBR 的回环差异，以及仿真丢包/时延行为。本分支的改动不需要额外原生库或自定义原生 shim。`MsQuicConfiguration.CreateSettings` 会设置 `QUIC_SETTINGS.IsSetCongestionControlAlgorithm`，把 `Bbr` 映射为原生 id 1、`Cubic` 映射为 0；pacing 保持 MsQuic 默认（绑定从不设置 pacing 标志），在没有证据的情况下拒绝暴露关闭 pacing 的开关，因为 BBR 依赖 pacing。绑定每次写入的原生 `QUIC_BUFFER` 分配保持不变：它是很小的原生分配，不计入托管 GC 指标，改变其生命周期会增加释放风险而收益很小。`speed-thinquic-regression` 增加了只读 `QUIC_PARAM_CONN_NETWORK_STATISTICS` 路径（`ConnectionNetworkStatistics = 0x05000020`，48 字节显式 LayoutKind 布局；`MsQuicNetworkStatistics` 暴露在途字节、已投递字节、理想字节、平滑 RTT、拥塞窗口与 bytes/s 带宽），经 `MsQuicConnection.GetNetworkStatistics()` 访问。守卫只使用已投递字节、平滑 RTT（作为最小 RTT 回退）与带宽。最终验证前已删除实验性的 `LINGRAN_EXP_*` 覆盖：pacing 关闭、`InitialWindowPackets` 4/20/40、`SendBufferingEnabled=0` 与固定接收窗口。120 ms 探测中 pacing 关闭或初始窗口改动没有稳定 goodput 收益，关闭发送缓冲会阻塞写入并挂起测试，固定小接收窗口会封顶高 BDP 路径；因此均不暴露。MsQuic 2.6.5 没有运行时 CC 切换、BBR gain 或 pacing gain 设置，所以守卫留在 C# 层并只读原生统计，从不改变原生算法。

### 5.4 FEC 与拥塞控制

两种机制都是 C# 实现。CDRL 的发送/接收、块校验与尾部校验、共享信用与反馈位于 `Lingran.QuicFec`，通过 `QuicFecFlowConnection` / `QuicFecTcpFlow` 接入；回环丢包测试确认 2 MiB 流在约 2.7% 单向丢包后完成且不会把损坏数据当作 EOF。拥塞控制是原生 MsQuic 设置，通过 `ClientQuicStreamConfig.CongestionControl` / `ServerQuicStreamConfig.CongestionControl` 暴露（`src/Lingran.Config/ClientQuicStreamModels.cs` 与 `ServerQuicStreamModels.cs` 中按 profile 决定默认：LegacyV0 为 BBR，其余为 CUBIC），由 CLI（`CliCommandLine.CreateThinQuicClientOptions`）、`ServerHost`（`QuicStreamServerConfiguration.CreateAsync`）和桌面运行时映射，并在 `QuicStreamClientOptions` / `QuicStreamServerOptions` 中再次校验。配置审计还发现 `http3Exit` 会静默忽略这些值；该缺口已按 3.3 关闭，显式 `cubic` 仍是 LegacyV0 的 opt-out（3.5、4.6）。本地时延/丢包代理与 Linux arm64 A1 单主机仅 UDP `tc netem` 预筛（4.7）都显示随机丢包下 BBR 有明显优势；A1 丢包运行还显示更低的每 GiB CPU、p95 回显 RTT 与托管分配，而 Windows 代理中 BBR 分配更高。两者都没有共享瓶颈，不能替代双主机仿真 WAN 或混合 Cubic/AQM 公平性测量。`BbrInflightGuard`（3.6、4.8）是 C# 发送端补充，不是新的拥塞控制算法：它把 MsQuic 中排队的应用字节限制在 gain ×（原生交付速率估计 × 最小 RTT）以内，在 BDP ≥ 512 KiB 时激活，目标夹在 256 KiB–256 MiB，估计不可用时 fail-open。它对两端批量出站流写入对称生效，对 CUBIC/http3Exit/FEC/UDP-FEC 关闭，仅在 LegacyV0 BBR 下默认 gain 1.5；`bbrInflightGain: 0` 禁用。在完整产品栈 FairBench 矩阵（4.8）中，它在 120 ms 无丢包时消除队列丢弃、在 120 ms 丢包时降低队列丢弃，20 ms 无丢包吞吐在噪声内，但不提升丢包吞吐，也未超过 Hysteria2。窗口默认值未改。公平对比计划见下一节。

## 6. 对 Tsubasa 与 VLESS 的公平 TCP 弱网验证计划

### 6.1 Gate 状态与规则

硬门目标（用户最新澄清）：最终产品必须在同场、可复现地严格快于 Hysteria2（UDP）与 VLESS/REALITY（TCP），相等或更慢都不通过；尽可能贴近 Tsubasa 的 UDP 与 fakeTCP 传输速度是次要的尽力目标。Lingran 必须使用真实标准栈（TLS 1.3/QUIC/MsQuic），不得自创假 TCP、假 QUIC 或自定义 TCP 头。本 thin-QUIC TCP 中继使用标准 QUIC/TLS 1.3，对照 VLESS/REALITY；UDP 侧由独立的公平载体矩阵决定。

状态：尚未进行远程或双主机仿真 WAN 运行，也没有同场上游对比。4.5–4.6 的单主机本地代理矩阵、4.7 的 Linux arm64 A1 单主机真实仅 UDP `tc netem` 预筛，以及 4.8 的 36 次完整产品栈 FairBench 矩阵（守卫开/关与 Hysteria2）都只是预筛，不具备 gate 资格。特别是 4.8 的对照是 Hysteria2（UDP 参照），没有 VLESS/REALITY 或 Tsubasa 对端，并且在任何条件下都没有满足严格胜出硬门。本分支与产品都没有 gate-eligible 结论。本计划是一份提案，必须在第一次运行前冻结（提交 SHA、配置、阈值与分析脚本）。不得嵌入、复制或翻译 Tsubasa 或 VLESS 源码；Tsubasa 官方公开最新稳定版 v314.72（[发布页](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72)）可作为未修改黑盒对端，仅放在仓库外被忽略的 tmp/ 下、依据 PolyForm Noncommercial 1.0.0 许可证用于非商业基准测试；需校验官方 SHA-256（SHA256SUMS-314.72 与 .sig），不得把其源码、二进制、夹具、构建输入或发布物提交到仓库；FairBench 正在加入 v314.72 的 Windows/Linux arm64 黑盒 runner（v313.05 仅作历史参考）。VLESS 使用其自身未修改的对端实现公开协议。Lingran 保持纯 C#。提交的配置中只能出现 RFC 5737 文档地址（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）与 example/test 令牌；不提交真实 IP、令牌、抓包或密钥。

### 6.2 环境与参照设置

使用两台专用主机（客户端与 exit/目标），保持相同 OS 镜像与硬件等级；或者先在一台主机上用 Linux network namespace 做冒烟测试。在面向 WAN 的路径上放置 `tc netem`（或等效硬件损伤设备），并用独立测量验证其效果，而不只是检查配置文本。所有变体在同一天以随机、交错顺序运行，使漂移对所有变体影响一致。客户端入口路径在各变体间保持一致（例如同一个本地 SOCKS5 监听，除非流数本身是矩阵维度，否则一次一条流），使用相同目标与载荷模式，并记录客户端侧与服务端侧的双向报文计数。Tsubasa 必须使用官方公开、未修改的黑盒发布版本（最新稳定版 v314.72；v313.05 仅历史参考），放在仓库外被忽略的 tmp/ 下并校验官方 SHA-256；FairBench 正在加入 v314.72 Windows/Linux arm64 黑盒 runner；VLESS 必须是其自身发布的对端；不得只修改或插桩其中一个变体。记录版本、提交 SHA、原生库哈希、内核、CPU 调频策略、网络缓冲大小、MTU、TLS 设置与精确命令行。

### 6.3 测试矩阵

| 维度 | 要运行的值 |
| :--- | :--- |
| 单向时延（RTT） | 10、40、120、250 ms |
| 随机丢包（双向与单向） | 0%、0.1%、1%、3%、5%；另加突发 Gilbert-Elliott 丢包 |
| 链路速率与不对称 | 下行 10、50、200 Mbit/s；上行/下行比 1:1 与 1:8 |
| 并发 TCP 流数 | 1、8、64，并在适用处使用固定的单流上限 |
| 拥塞控制 / 公平性 | 新默认 BBR/BBR 加自动在途守卫（gain 1.5）、显式 `bbrInflightGain: 0` 关闭守卫、显式 CUBIC/CUBIC opt-out 与混合 CUBIC/BBR；另设与竞争 CUBIC 流及 AQM 队列并存的混合流测试块 |
| TCP 参照 | 在相同 `tcp-netem` shaper 下运行未修改的 VLESS/REALITY 对端（FairBench README 第 10 节）；Hysteria2 只作 UDP 参照，绝不替代 TCP 硬门；Tsubasa 只作操作者授权的黑盒对端 |
| 流大小 | 64 KiB、1 MiB、64 MiB；另加连接建立/关闭抖动与空闲超时恢复 |
| 路径事件 | 乱序、重复、黑洞/PMTU、NAT 重绑定、空闲间隔 |
| Lingran 配置 | 普通 `ts1-quic-stream/1`（LegacyV0 默认 BBR+守卫 gain 1.5，显式关闭守卫 `bbrInflightGain: 0` 或 CUBIC opt-out）、`ts1-quic-fec/1`（在配置启用时）；对比只用 LegacyV0 |

### 6.4 指标与预注册验收

每个变体收集：goodput（每秒载荷字节）、完成时间 p50/p95/p99、首字节时间、超过固定阈值的停顿时间、重传/修复开销、MsQuic 原生统计中的丢包与拥塞事件（以及对端公开的等效指标）、两端每 GiB 的 CPU 秒与峰值 RSS、跨流公平性（Jain 指数或最小/最大份额）、逐字节一致性、失败/中止率、干净半关闭与释放行为，以及配置错误率。样本量必须提前固定（例如每个点五次重复、不同随机种子），报告所有运行，计算置信区间，除记录原因外不删除任何点。下面列出拟议 gate，必须在测量前明确批准；目前没有任何一项已作为 gate-eligible 结果满足。

| 拟议 gate | 第一次运行前要冻结的要求 | 当前状态 |
| :--- | :--- | :--- |
| 数据完整性 | 所有运行 100% 逐字节回显正确，EOF/半关闭干净 | 本地回环与 A1 单主机 `tc netem` 测试通过；远程矩阵未运行 |
| 完成时间与停顿 | 每个丢包/时延点预注册的 p95 完成时间上界与 p95 停顿上界 | 未在任何远程或仿真 WAN 路径测量 |
| 严格吞吐胜出（硬门） | 每个矩阵点相对同场更快参照的预注册置信区间下界严格胜出——UDP 严格快于 Hysteria2、TCP 严格快于 VLESS/REALITY；相等或更慢均失败；Tsubasa UDP/fakeTCP 只作尽力参照 | 4.8 本地单主机完整产品栈预筛：守卫开启在 120 ms 无丢包时与 Hysteria2 持平，在两个 1% 丢包单元更慢，仅在 20 ms 无丢包领先；尚无 VLESS/REALITY/Tsubasa 对比运行 |
| 效率 | 两端预注册的每 GiB CPU 秒与 RSS 上限 | 只有单主机本地/A1 预筛；无 WAN 测量 |
| 丢包恢复 | 在各丢包点下，普通重传与可选 FEC 均 100% 完成，并报告开销 | 只有回环与 A1 单点恢复 |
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


Linux arm64 A1（bash；需独占主机，仅 `tc` 需要 root；结束后恢复状态）。`LINGRAN_WEAKNET_CONDITIONS=loopback` 让进程内代理保持中性，只由 `tc` 整形外层 UDP 路径；prio+u32 过滤器使内层 TCP echo 不受整形：

```bash
python3 scripts/ci/stage-msquic.py --rid linux-arm64 --out-dir tmp/msquic-native
dotnet build tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release -p:MsQuicNativeDll=tmp/msquic-native/libmsquic.so
sudo tc qdisc add dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
sudo tc qdisc add dev lo parent 1:4 handle 40: netem delay 20ms loss 1% limit 100000
sudo tc filter add dev lo protocol ip parent 1:0 prio 4 u32 match ip protocol 17 0xff flowid 1:4
sudo tc filter add dev lo protocol ipv6 parent 1:0 prio 5 u32 match u8 0x11 0xff at 6 flowid 1:4
export LINGRAN_MSQUIC_INTEGRATION=1 LINGRAN_THINQUIC_BENCH=1
export LINGRAN_WEAKNET_PAYLOAD_MB=8 LINGRAN_WEAKNET_ROUNDS=3 LINGRAN_WEAKNET_CONDITIONS=loopback LINGRAN_WEAKNET_TUNINGS=default LINGRAN_WEAKNET_CCS=cubic,bbr
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/msquic-native/libmsquic.so --filter 'FullyQualifiedName~Thin_quic_relay_cubic_vs_bbr_under_emulated_weak_network' --logger 'console;verbosity=detailed'
sudo tc qdisc del dev lo root
```

要对称检查顺序，使用 `LINGRAN_WEAKNET_CCS=bbr,cubic` 再跑一次；仅时延用 `netem delay 20ms limit 100000`（不带 `loss`），40 ms 丢包用 `delay 40ms loss 1%`。不要为该基准把 netem 直接挂到整个 lo：它也会损伤内层 TCP echo，造成人为吞吐瓶颈。A1 上 Python 的 IPv6 路由使下载卡住，因此用 `curl -4` 下载固定的 `.deb`、校验 SHA-256 后以 `--offline --archive <deb>` 传给暂存脚本。结束后用 `tc qdisc del dev lo root` 把 qdisc 恢复为 `noqueue`，netns 列表保持为空，删除自有 `/tmp` 目录，并用 `dotnet build-server shutdown` 停止 SDK 构建服务器后再归还主机。A1 原始日志只保存在被忽略的 `tmp/`，未提交。

吞吐基准 filter 会依次运行缓冲/分片扫描、Cubic/BBR 对比与普通/FEC 丢包测量；在共享主机上每项需要数十秒到几分钟。16 MiB 载荷、三轮、全部三个条件/调优/算法的弱网矩阵在这台共享主机上耗时 6.8 分钟；4.6 的 BBR 默认复核使用 `LINGRAN_WEAKNET_TUNINGS='default'`，耗时 2 分 02 秒。原生二进制与基准输出留在被忽略的 `tmp/` 或测试输出目录，绝不提交。

4.8 的完整产品栈 FairBench 矩阵（操作者提供的 echo 主机与 Hysteria2 二进制；不提交）。发布自包含二进制、把固定版 MsQuic DLL 放到两个可执行文件旁，并构建 FairBench。仓库示例 `tests/Lingran.FairBench/examples/thin-quic.product.bbr.runner.json` 现已显式写出 `bbrInflightGain: 1.5`；对守卫关闭组，复制该文件并在两个生成的 `quicStream` 对象中设置 `"bbrInflightGain": 0`。Hysteria2 使用 `tests/Lingran.FairBench/examples/hysteria2.runner.json`，并以 `--upstream-dir` 指向含未修改二进制的目录。下面 `--target-host 192.0.2.10` 等是 RFC 5737 占位符，运行时替换为实验 echo 地址：

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/msquic-native
dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained true -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll -o tmp/fair/product/cli
dotnet publish src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release -r win-x64 --self-contained true -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll -o tmp/fair/product/server
Copy-Item -Force tmp/msquic-native/msquic.dll tmp/fair/product/cli/msquic.dll
Copy-Item -Force tmp/msquic-native/msquic.dll tmp/fair/product/server/msquic.dll
dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release
$fb='tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll'
dotnet $fb run --arm proxy --runner tests/Lingran.FairBench/examples/thin-quic.product.bbr.runner.json --upstream-dir tmp/fair/product --target-host 192.0.2.10 --multi-endpoint --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms 120 --loss-pct 0 --mbps 100 --queue-kib 1024 --label guard-on-b120 --out tmp/fair/matrix/guard-on-b120.json
# 对 --rtt-ms 20 --loss-pct 0/1 与 --rtt-ms 120 --loss-pct 1 重复，交替运行守卫开启、守卫关闭与 Hysteria2 runner。
dotnet $fb run --arm proxy --runner tests/Lingran.FairBench/examples/hysteria2.runner.json --upstream-dir <hysteria-dir> --target-host 192.0.2.10 --multi-endpoint --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms 120 --loss-pct 0 --mbps 100 --queue-kib 1024 --label hysteria-b120 --out tmp/fair/matrix/hysteria-b120.json
```

该 harness 中 `--loss-pct` 只注入前向随机丢包；不要把它描述为双向。完整的 36 次守卫/Hysteria2 矩阵在共享 Windows 主机上约耗时四分钟。这些命令只复现本地预筛，不产生具备 gate 资格的 VLESS/REALITY 或双主机结果。

## 8. 限制与下一步

- 本分支实测主机：Windows x64 本地回环/进程内 UDP 代理、一次独占 Linux arm64 A1 单主机会话的真实仅 UDP `tc netem`（4.7，属较早的 `speed-bbr-default` 分支），以及 36 次 Windows x64 单主机完整产品栈 FairBench 用户态 UDP 整形对 Hysteria2 v2.14.1 的矩阵（4.8）。macOS、双主机仿真 WAN、跨主机 Linux/Windows 矩阵、共享瓶颈/AQM、VLESS/REALITY 与任何远端/运营商路径仍未完成；未来使用 A1 仍需明确独占许可并记录前态/清理。
- 本地基准在同一进程内运行客户端、服务端与 TCP 回显，不包含真实 SOCKS5/HTTP 入口中继；扫描中的客户端分片不是默认的 `EntryServerOptions.RelayBufferSize`（16 KiB），所以默认产品客户端路径会低于 256 KiB 分片的行。修改共享入口默认值被有意留在范围之外。
- 主机与其他构建代理共享；吞吐与每 GiB CPU 数字噪声很大，不能当作加速声明。托管分配下降（改动前每 GiB 约 2.1 GiB 降到改动后每 GiB 49 到 111 MiB）是可复现的，也是主要的实测收益。
- 在这个单点测试的小块与回环设置下，FEC/1 明显慢于普通 QUIC；尚无关于弱网收益或开销的 gate-eligible 结论。
- 没有加入 Linux 原生加速或 Windows RIO 工作；上面的评估说明了原因。基于本地与 A1 单主机单流预筛，LegacyV0 默认值现为 BBR；下一步是按第 6 节做带共享瓶颈、AQM 与混合 CUBIC/BBR 流的双主机仿真 WAN 验证，之后再声明生产速度/弱网收益。
- `http3Exit` 校验修复有意采用 fail-closed：现有在 `profile: http3Exit` 下设置非默认接收窗口或 `bbr` 的配置现在会以 `config.option_not_allowed` 失败，而不是被静默忽略；请把该调优移到 `legacyV0`（或在 HTTP/3 下移除）。`bbrInflightGain` 对 LegacyV0+BBR 之外的非零值执行同样规则；`0` 作为显式 no-op 被接受，省略/null 自动解析（LegacyV0+BBR 为 1.5，其余关闭）。守卫是基于只读原生统计的 C# 发送端限流器：统计不可用时 fail-open，无法拆分单次超大写入，也不改变原生 CC 算法或线格式。`streamCoreV1` 的调优语义仍归该载体所有，本次未改。
- 弱网代理与 A1 `tc netem` 运行都是单主机单流，没有共享瓶颈/AQM；Windows 仅时延结果噪声很大（BBR 低首轮与多秒探针 p95；代理零丢包时 MsQuic 仍声明丢失报文）。丢包矩阵是推动 BBR 默认的初步可复现性信号，不是 WAN/公平性 gate。BBR 的分配方向在不同 harness/主机上相反（Windows 进程内代理更高、A1 丢包运行更低），竞争流/AQM 下的公平性影响仍未验证。在 A1 上基准 harness 显式选择了 Cubic 或 BBR；默认映射由 Config/QuicStreams 测试验证，并未用端到端产品 CLI/ServerHost 运行验证。
- A1 的 `tc netem` 必须只过滤外层 QUIC UDP 路径：把 netem 直接挂在整个 lo 上也会整形内层 TCP echo，造成约 2.2 MiB/s 的人为平台（这些运行已丢弃）。netem 的 drop 计数是 GSO skb 数，不是逐 QUIC 报文丢包；后者使用 MsQuic lost 计数。A1 原始日志留在被忽略的 `tmp/`，不是已提交产物；本次预筛也没有运行 Hysteria2、VLESS/REALITY 或 Tsubasa 对端。
- 4.8 的完整产品栈 FairBench 矩阵是单主机、单流、用户态 shaper 的预筛，使用仅前向 1% 丢包（`--loss-pct`），不是双向 WAN 损伤。它使用了临时 FairBench 副本与受跟踪 runner 模板；Hysteria2 v2.14.1 是来自被忽略 `tmp/` 的未修改黑盒对端（其 SHA 记录在 4.8），没有运行 VLESS/REALITY、Xray 或 Tsubasa 对端。守卫开启在 20 ms 无丢包时中性偏正，在 120 ms 无丢包与 120 ms 丢包时明显降低队列丢弃，但在 1% 丢包时中位数与守卫关闭持平或略低，且远低于 Hysteria2（约为其吞吐的 58–62%）；没有任何条件展示严格胜出。共享主机上轮间方差很大（例如守卫关闭 120 ms 无丢包为 37.31–54.80 Mbit/s），且第 1 轮 `a20` 块因临时循环轮转错误重跑（报告的是最终平衡 JSON 结果；早期尝试只留在被忽略的控制台日志）。没有原始 gate manifest 或双主机 netem/VLESS 运行，因此这不是 gate-eligible 结果。
- 守卫的默认 gain 1.5、激活 BDP 512 KiB、256 KiB/256 MiB 上下限与 10 ms/100 ms/5 ms 时序是经测试与本地探测验证的固定常量；尚未在双主机 WAN 或竞争流/AQM 下调优。固定小接收窗口因会封顶高 BDP 路径而被否决；pacing/初始窗口原生旋钮未显示收益，未暴露。
