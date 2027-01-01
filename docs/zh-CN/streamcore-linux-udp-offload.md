# StreamCoreV1 Linux UDP 批处理与 offload 快路径

状态：已用纯 C# 与 libc P/Invoke 实现；已连接引擎的 `sendmmsg`/`recvmmsg` + 显式 opt-in `UDP_SEGMENT`/`UDP_GRO` 路径已于 2027-01-01 在 A1 上实际执行（见下文）。共享监听器 Linux offload 端到端 harness 与完整安静窗口矩阵仍未验证。Windows、不支持的 libc ABI 或探测失败时继续使用既有托管路径。

## 范围与边界

- 唯一 StreamCoreV1 主线：`Lingran.StreamCore.Carrier` 中共享的未连接 UDP 监听 socket，以及 `Lingran.StreamCore` 中客户端自有的已连接 UDP socket。扩展现有已连接 `LinuxUdpBatchSocket`（`sendmmsg`/`recvmmsg`）；共享监听器原先每个 datagram 一次 `ReceiveFromAsync` + 一次 `SendToAsync`，现在有共享 `recvmmsg`/`sendmmsg` 路径。
- 每个 UDP datagram 仍恰好是一个 StreamCore 线协议包。握手、AEAD/TLS 1.3 记录层、TS1Q 准入与重放/FEC/会话序列处理都在该 I/O 边界之上，看到的逐 datagram 语义不变。
- GSO（`UDP_SEGMENT`，cmsg 103）只用于至少两个等长且连续排队、在发送暂存区中连续的 datagram；遇到长度变化就拆分，单次总负载封顶 65535 字节、最多 64 段，以符合 Linux UDP GSO 限制；单个或变长批次继续走 `sendmmsg`。共享监听器每个会话 pump 最多批 32 个，只有整批等长才使用 GSO。
- GRO（`UDP_GRO` 选项 104）仅在 `setsockopt` 成功时启用。共享路径分配 32 个接收消息槽，每槽 128 KiB 步长 + 64 字节 control；已连接路径使用 8 个至少 128 KiB 步长的接收槽。`UDP_GRO` control 消息给出 `gso_size`，负载按 `ceil(total/gso_size)` 切成独立 span（最后一段可更短），每个 span 都走正常 demux；下游绝不会把合并的多包缓冲当成一个包。
- 任何带 `MSG_TRUNC` 或 `MSG_CTRUNC` 的消息都被丢弃并计数（`UdpTruncatedDatagrams` / 接收错误），不会继续解析，因为截断可能隐藏 `UDP_GRO` 元数据并破坏 datagram 边界。
- Ancillary ABI：`cmsghdr` 16 字节、cmsg 数据偏移 16；`MSG_DONTWAIT = 0x40`、`MSG_TRUNC = 0x20`、`MSG_CTRUNC = 0x8`、`SOL_UDP = 17`。探测要求 64 位 libc 的 `msghdr` 56 / `mmsghdr` 64 / `iovec` 16 / `cmsghdr` 16；只有 LP64 布局（x86_64/arm64 等）满足。
- `recvmmsg` 使用 `MSG_DONTWAIT`；共享监听器空闲时才调用托管 `Socket.Poll(50ms, SelectRead)`，随后最多排空 32 条消息。已连接路径保留既有 poll/唤醒机制。
- `sendmmsg`/`sendmsg(UDP_SEGMENT)` 背压重试有界（256 次、50 ms）；失败时报告精确已确认前缀，会话队列只完成该前缀。

## 控制开关

| 层 | 开关 | 默认 | 效果 |
| --- | --- | --- | --- |
| 已连接引擎 | `ProtocolConfig.EnableLinuxBatchIo` | true | 既有自有已连接 socket 的 Linux `sendmmsg`/`recvmmsg` |
| 已连接引擎 | `ProtocolConfig.EnableLinuxUdpOffload` | false | 在该 batch 路径上显式启用 `UDP_SEGMENT` + `UDP_GRO` |
| 客户端/服务端 CLI | `--streamcore-udp-offload` | 关 | 设置引擎开关（客户端）或共享监听器开关（服务端）；客户端仅允许 streamCoreV1 profile |
| 共享监听器 | `StreamCoreUdpServerOptions.EnableLinuxUdpFastPath` | true | 自动探测 libc/ABI；false 强制既有托管 `ReceiveFromAsync` + 单包发送 pump 以便对比 |
| 共享监听器 | `StreamCoreUdpServerOptions.EnableLinuxUdpOffload` | false | 显式启用共享监听器 GSO/GRO；依赖 fast path |
| 服务端嵌入 | `ServerHostOptions.StreamCoreUdpOffload` | false | 由 `StreamCoreServerHost` 映射到共享监听器开关 |

回退：非 Linux、缺少 libc 导出、ABI 尺寸不匹配或 fast path 构造失败时选托管路径；`setsockopt(UDP_GRO)` 失败只是保持 GRO 关闭并继续 `recvmmsg`。首次 `sendmsg(UDP_SEGMENT)` 返回 `EINVAL`/`EMSGSIZE`/`ENOPROTOOPT`/`EOPNOTSUPP`/`ENOSYS` 时，对该 socket/batch 对象永久关闭 GSO、递增 `UdpOffloadFallbacks`，并把同一批未发送输出改用 `sendmmsg`；已部分确认的前缀绝不会经失败的 GSO 路径重放（GSO 是一次 UDP 发送，发送具原子性）。

## 诊断

`StreamCoreUdpServer.GetStats()` 保留 `UdpIoMode`（`managed` 或 `linux-recvmmsg-sendmmsg`），新增 `UdpGsoEnabled`、`UdpGroEnabled`、`UdpRecvmmsgCalls`、`UdpSendmmsgCalls`、`UdpGsoSendmsgCalls`、`UdpGroDatagrams`、`UdpTruncatedDatagrams`、`UdpOffloadFallbacks`。已连接会话在 `StreamCoreSessionStats` 暴露 `BatchGsoEnabled`、`BatchGroEnabled`、`BatchGsoSendmsgCalls`、`BatchGroDatagrams`。

## Windows 上已验证（2027-01-01，作者）

- Release 构建：`Lingran.StreamCore`、`Lingran.StreamCore.Carrier`、`Lingran.Cli`、`Lingran.ServerHost`、bench 与测试工程（0 警告 / 0 错误）。
- 测试（记录的交付交接）：`Lingran.StreamCore.Tests` 95 通过；`Lingran.StreamCore.Carrier.Tests` 53 通过；StreamCore CLI 测试 8 通过；`Lingran.ServerHost.Tests` 206 通过。所有新增 Windows 运行只覆盖托管回退、选项默认值、GSO 分组规划、批量 pump 记账与 span demux 记账。
- privacy/tree 既有检查在提交前原样运行，结果随交接汇报。

## A1 Linux 已连接引擎验证（2027-01-01）

- **主机与代码树：** 专用 A1 Linux 测试虚拟机（hostname `test`），Ubuntu 24.04.5 LTS，kernel `6.8.0-155-generic` x86_64，4 vCPU，.NET SDK 11.0.101；测试源码由分支 `v1/agent/streamcore-gso@0aa781b1` 打包。操作窗口为独占；主机无外部 NuGet 网络。
- **构建与测试：** `Lingran.StreamCore` 与 `Lingran.StreamCore.Carrier` 的 Release 构建在 A1 上 0 警告 / 0 错误。`dotnet test tests/Lingran.StreamCore.Tests/... -c Release` 在离线还原测试依赖时卡住，按指示中止；因此 Linux 测试运行**未完成**，已执行的测试证据仍为上面的 Windows 测试。
- **实际运行：** 操作者误在 `-c Release` 后加了 `--nologo`，字面 `--` 被当作应用参数 0 传给 bench；四次运行实际等价于 `384 256 16` 与 `384 256 64`（不是 `32 16 800`），JSON `config.InitialRateMbps` 确认初始速率 16/64 Mbps、单向 384 MB（测量窗口 256 MB）、双向各 256 MB。`offload` 第五参数仍被识别。四次都退出 0、字节精确（`exactLength`/`exactLengths=true`、`IsFullyDelivered=true`、收发错误为 0）。

| 实际运行（单向 384 MB / 双向各 256 MB） | 单向 Mbps | 单向 CPU-s / 每 GB CPU-s | 双向聚合 Mbps | 双向 CPU-s / 每 GB CPU-s | GSO/GRO 启用 | 实际观察到的 offload 计数 |
| :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| 16 Mbps 默认 | 348.82 | 1.526 / 6.10 | 206.66 | 0.458 / 9.78 | false / false | GSO calls 0，GRO datagrams 0 |
| 16 Mbps offload | 351.25 | 1.163 / 4.65 | 206.48 | 0.393 / 8.42 | true / true | 单向 client `BatchGsoSendmsgCalls=13938`、单向 server `BatchGroDatagrams=268720`；双向 client/server GSO calls 2691/2780、GRO datagrams 22772/23113 |
| 64 Mbps 默认 | 485.66 | 1.409 / 5.63 | 279.55 | 1.295 / 6.91 | false / false | GSO calls 0，GRO datagrams 0 |
| 64 Mbps offload | 352.55 | 1.187 / 4.75 | 351.84 | 0.988 / 5.27 | true / true | 单向 client GSO calls 14204、单向 server GRO datagrams 268996；双向 client/server GSO calls 8134/8016、GRO datagrams 88859/89147 |

- **解释：** `BatchGsoEnabled` 与 `BatchGroEnabled` 只在显式 opt-in 后变为 true，且原生 GSO-sendmsg / GRO-datagram 计数非零，证明内核接受并使用了已连接引擎的 `UDP_SEGMENT` 与 `UDP_GRO`；每次 `IoMode` 都是 `linux-sendmmsg-recvmmsg`，数据精确。以上只是初始速率 16/64 Mbps 的单次短回环样本，不是安静窗口矩阵或性能门槛；当前 bench JSON 不输出 p95、吞吐/J 或分配字段。共享 Carrier 监听器的原生 offload 计数未在该窗口端到端验证。完整原始 JSON/日志保留在构建机的忽略目录 `C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gso-a1-20270101/`。
- **最新 A1 产品栈对比（独立于本次 offload smoke）：** 报告全线落后 Hysteria2——Brutal A 64.86 对 87.48、wire/app 1.166、endpoint CPU 173 对 97；没有性能门槛通过。

## A1 Linux 验证命令与剩余矩阵

前提：独占 A1 窗口（不要与其他代理的重负载基准并行），检出分支 `v1/agent/streamcore-gso`，有 `dotnet`，若主机无外网需已还原/缓存测试项目 NuGet 包。bench 参数放在普通 `--` 后，不要在 `dotnet run` 选项中加入 `--nologo`。不要改脚本。

1. Release 构建与测试：
   `dotnet build src/Lingran.StreamCore/Lingran.StreamCore.csproj -c Release`
   `dotnet build src/Lingran.StreamCore.Carrier/Lingran.StreamCore.Carrier.csproj -c Release`
   `dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release`
   `dotnet test tests/Lingran.StreamCore.Carrier.Tests/Lingran.StreamCore.Carrier.Tests.csproj -c Release`
   预期：0 失败；Carrier 中绑定共享监听器的 Linux 测试会走原生路径，未开 offload 时 `UdpIoMode` 应为 `linux-recvmmsg-sendmmsg`。
2. 用 bench 做短 smoke 能力探测（先短跑；输出 `config.EnableLinuxUdpOffload`）：
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800`（默认 batch，offload 关；基线 `sendmmsg`/`recvmmsg`）
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800 offload`（显式 GSO/GRO；JSON 应显示 `EnableLinuxUdpOffload: true`）
   记录 `StreamCoreSessionStats`（`BatchGsoEnabled`、`BatchGroEnabled`、`BatchGsoSendmsgCalls`、`BatchGroDatagrams`、`IoMode`）与 complete-length equality。回环吞吐不作硬门；先检查计数与无致命错误。若 `uname -r` 低于 4.18，GSO/GRO 探测失败应自动回退而不使运行失败。
3. 安静窗口完整矩阵（等 lead 协调）：单向 384 MB、双向各 256 MB，初始速率 800/1200/2000 Mbps，各跑 `managed`、默认 batch、batch+offload（第五参数 `args[4]` = `offload`；`managed` 是第四参数 `args[3]`），多次交错重复。按现有 harness 记录 Mbps、CPU-s/GiB、p95、吞吐/J、分配；用 `UdpGsoSendmsgCalls`/`UdpGroDatagrams` 证明 offload 真正生效；若为 0，如实报告负面证据。
4. 共享监听器 Linux 端到端（若有测试 harness）：构造 `StreamCoreUdpServerOptions { EnableLinuxUdpFastPath = true, EnableLinuxUdpOffload = true }`，确认 `GetStats().UdpIoMode == "linux-recvmmsg-sendmmsg"`；从已建立会话发送等长 StreamCore DATA 突发，断言 `UdpGsoSendmsgCalls > 0`、`TxDatagrams` 等于突发数、接收重组精确。另跑关 offload / 无 GRO 内核验证回退。
5. 内核版本/系统调用：`uname -r`；`strace -f -e trace=sendmsg,sendmmsg,recvmmsg,setsockopt`（如可用）在显式 opt-in 运行中应看到带 `SOL_UDP/UDP_SEGMENT` cmsg 的 `sendmsg` 与带 `UDP_GRO` control 的 `recvmmsg`；默认运行只应看到 `sendmmsg`/`recvmmsg`。

## 尚未验证的边界

- A1 已连接引擎执行证明了基本 LP64 系统调用 ABI、`sendmmsg`/`recvmmsg`、GSO sendmsg 与 GRO 接收切分在 kernel 6.8 x86_64 上工作且数据精确；其他架构（如 arm64）/内核、强制 GSO 回退路径以及负载下 `Socket.Poll` 延迟尚未执行。
- `UDP_GRO`/`UDP_SEGMENT` 可用性和行为仍取决于内核版本、NIC/驱动与回环 GSO 支持；回退路径已实现并有单元测试，但探测失败/回退系统调用行为尚未在 Linux 主机执行。Linux 测试套件因 A1 离线 NuGet 还原卡住未完成；已执行测试证据仍为 Windows 套件。
- 上述初始速率 16/64 Mbps 的短回环样本不构成吞吐/CPU/p95/吞吐-J/分配的性能声明；仍需安静窗口矩阵，且回环不作硬门。
- bench 只测已连接引擎会话；共享 Carrier 监听器仅有单元/回退覆盖，其原生 GSO/GRO 计数仍需 A1 端到端 harness。
- `Socket.Poll(50ms)` 是原始 libc 接收路径外侧的托管等待；Linux 上空闲等待每次一次 poll 系统调用且不忙旋，但负载下唤醒延迟与共享监听器背压尚未在 A1 测量。
