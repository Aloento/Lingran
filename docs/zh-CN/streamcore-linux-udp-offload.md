# StreamCoreV1 Linux UDP 批处理与 offload 快路径

状态：已用纯 C# 与 libc P/Invoke 实现；本次变更作者尚未在 A1 Linux 内核上验证（仅有 Windows 构建/测试窗口）。Windows、不支持的 libc ABI 或探测失败时继续使用既有托管路径。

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
- 测试：`Lingran.StreamCore.Tests` 95 通过；`Lingran.StreamCore.Carrier.Tests` 53 通过；`StreamCoreCliTests` 8 通过；ServerHost 的 StreamCore 过滤测试 14 通过。所有新增 Windows 运行只覆盖托管回退、选项默认值、GSO 分组规划、批量 pump 记账与 span demux 记账。
- privacy/tree 既有检查在提交前原样运行，结果随交接汇报。

## A1 Linux 验证步骤（尚未执行；需 lead 窗口）

前提：独占 A1 窗口（不要与其他代理的重负载基准并行），检出分支 `v1/agent/streamcore-gso`，有 `dotnet`，worker 磁盘 C: 保持 >25 GB 可用；不要改脚本。

1. Release 构建与测试：
   `dotnet build src/Lingran.StreamCore/Lingran.StreamCore.csproj -c Release`
   `dotnet build src/Lingran.StreamCore.Carrier/Lingran.StreamCore.Carrier.csproj -c Release`
   `dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --no-build`
   `dotnet test tests/Lingran.StreamCore.Carrier.Tests/Lingran.StreamCore.Carrier.Tests.csproj -c Release --no-build`
   预期：0 失败；Carrier 中绑定共享监听器的 Linux 测试会走原生路径，未开 offload 时 `UdpIoMode` 应为 `linux-recvmmsg-sendmmsg`。
2. 用 bench 做短 smoke 能力探测（先短跑；输出 `config.EnableLinuxUdpOffload`）：
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800`（默认 batch，offload 关；基线 `sendmmsg`/`recvmmsg`）
   `dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 32 16 800 offload`（显式 GSO/GRO；JSON 应显示 `EnableLinuxUdpOffload: true`）
   记录 `StreamCoreSessionStats`（`BatchGsoEnabled`、`BatchGroEnabled`、`BatchGsoSendmsgCalls`、`BatchGroDatagrams`、`IoMode`）与 complete-length equality。回环吞吐不作硬门；先检查计数与无致命错误。若 `uname -r` 低于 4.18，GSO/GRO 探测失败应自动回退而不使运行失败。
3. 安静窗口完整矩阵（等 lead 协调）：单向 384 MB、双向各 256 MB，初始速率 800/1200/2000 Mbps，各跑 `managed`、默认 batch、batch+offload（第 4 参数 `offload`），多次交错重复。记录 Mbps、CPU-s/GiB、p95、吞吐/J、分配；用 `UdpGsoSendmsgCalls`/`UdpGroDatagrams` 证明 offload 真正生效；若为 0，如实报告负面证据。
4. 共享监听器 Linux 端到端（若有测试 harness）：构造 `StreamCoreUdpServerOptions { EnableLinuxUdpFastPath = true, EnableLinuxUdpOffload = true }`，确认 `GetStats().UdpIoMode == "linux-recvmmsg-sendmmsg"`；从已建立会话发送等长 StreamCore DATA 突发，断言 `UdpGsoSendmsgCalls > 0`、`TxDatagrams` 等于突发数、接收重组精确。另跑关 offload / 无 GRO 内核验证回退。
5. 内核版本/系统调用：`uname -r`；`strace -f -e trace=sendmsg,sendmmsg,recvmmsg,setsockopt`（如可用）在显式 opt-in 运行中应看到带 `SOL_UDP/UDP_SEGMENT` cmsg 的 `sendmsg` 与带 `UDP_GRO` control 的 `recvmmsg`；默认运行只应看到 `sendmmsg`/`recvmmsg`。

## 尚未验证的边界

- 本会话无法运行 Linux 内核（A1 未授权；无 WSL 发行版）。系统调用 ABI 布局、cmsg 解析、GRO 切分、GSO 回退与 `Socket.Poll` 交互按 Linux LP64 语义审阅，但未在 Linux 主机执行。
- `UDP_GRO`/`UDP_SEGMENT` 可用性和行为取决于内核版本、NIC/驱动与回环 GSO 支持；回退路径已实现，且 Windows 上仅测试了非 Linux 探测。
- 在安静窗口 A1 矩阵前不作吞吐/CPU-s/GiB/p95/吞吐-J/分配的性能声明；回环不作硬门。
- bench 只测已连接引擎会话；共享 Carrier 监听器目前有单元/回退覆盖，原生计数验证需要 A1 端到端 harness。
- `Socket.Poll(50ms)` 是原始 libc 接收路径外侧的托管等待；Linux 上空闲等待每次一次 poll 系统调用且不忙旋，但负载下唤醒延迟尚未在 A1 测量。
