# LUC/1 公平测量预案与当前差距

> 范围：对 v1.0.0 源码树中独立 LUC/1 原型（`src/Lingran.UdpCarrier`）的审计，2027-01-01。
> LUC/1 **未接入任何产品路径**，也没有改动任何产品默认值。产品 UDP 继续使用
> QUIC DATAGRAM / QUIC-STREAM 路径（`Lingran.QuicStreams`、`EntryServer.Udp*`、`LinuxUdpExitBatch`）。
> 本次工作没有阅读、复制或翻译 Tsubasa 或 Hysteria2 源代码。尚不存在 A1、公网
> 或 Hysteria2 对比结果；本文数字仅为单进程操作系统回环。

## 审计摘要（实际发现并修复的问题）

- LUC/1 仅被自身工具、项目和测试引用；产品服务端/出口/客户端项目均未引用 `Lingran.UdpCarrier`。
  旧分支 `v1/agent/udp-speed` 的提交 `89e87868` 已包含在 main 中，对应 `d1c8dd63`
  （SOCKS 中继分配修复）；main 上没有遗漏。
- `LucUdpBatchIo` 托管回退路径：热循环每次调用都把 `_socket.Send` / `_socket.Receive` 方法组
  转换为新委托；接收循环在空轮询时调用 `Socket.Receive`，每次都要抛出并捕获 `WouldBlock` 的
  `SocketException`。两条路径现在使用注入 seam 或缓存委托；在没有注入 seam 且
  `Socket.Available == 0` 时，托管接收循环立即返回。
- `LoopbackRunner` 每个轮询迭代分配两个 lambda（`DrainIo`）；现在在循环前
  为每个端点缓存一个处理器委托。
- 新回归 `BatchIo_ManagedSteadyState_DoesNotAllocatePerSendReceive` 通过 `LucUdpBatchIo(Managed)`
  驱动已连接的回环 UDP 套接字，要求双向各 1024 个数据报在调用线程上的分配少于 16 KiB。
  独立探针测得预热后的托管一轮（双向各 8 条消息）、空 `ReceiveBatch` 和静默 `Socket.Available`
  检查均为 **0.00 B/op**；仅入队的首次存储为 54.46 B/op，不是稳态路径。
- 既有 flake：`Loopback_RealUdpSockets_Aead_Datagram_Smoke` 在干净 HEAD 快照上单独运行
  5 次失败 2 次（窗口交付率 0.7512 / 0.7698）。该 smoke 测试现在使用固定 100 Mbps 限速、
  500/1000/300 ms 预热/测量/排空和 16 MiB 套接字缓冲；单独运行 6/6 通过，全套测试也通过。
  吞吐结论仍以下方基准命令为准，而不是这个 smoke 测试。
- 改动后全套测试：**36/36 通过**（`dotnet test tests/Lingran.UdpCarrier.Tests -c Release`）。

## 离线回环基线（可复现）

结果 JSON 记录的环境：Windows 10.0.19045、.NET 11.0.1、Intel64 Family 6 Model 173
Stepping 1、32 个逻辑处理器、托管套接字 I/O（`ioNativeBatchAvailable=false`）、1100 字节数据报、
64 符号块、启用 FEC、开启 echo。主机与其他构建/测试代理共享，因此吞吐和 RTT 在运行间波动。
基线二进制由同一源码树的干净 `git archive` 构建；修复后运行使用 worktree 二进制。JSON 结果
在审计期间保存在被忽略的 `.tmp/` 目录中，未提交。

```powershell
$dotnet = 'C:/Users/Aloento/.dotnet/dotnet.exe'
& $dotnet build src/Lingran.UdpCarrier/Lingran.UdpCarrier.csproj -c Release
& $dotnet test tests/Lingran.UdpCarrier.Tests/Lingran.UdpCarrier.Tests.csproj -c Release
$dll = 'src/Lingran.UdpCarrier/bin/Release/net11.0/Lingran.UdpCarrier.dll'
& $dotnet $dll loopback --label aead --warmup-ms 1000 --measure-ms 3000 --drain-ms 300 --aead --io-mode auto --out .tmp/luc/aead.json
& $dotnet $dll loopback --label plain --warmup-ms 1000 --measure-ms 3000 --drain-ms 300 --io-mode auto --out .tmp/luc/plain.json
```

边界：两个端点和紧轮询的单线程驱动位于同一进程内的 127.0.0.1；没有 HTB/netem、RTT 或丢包注入，
没有第二台主机、A1 或 Hysteria2 对端。只要 `TrySendDatagram` 报告背压（`echoBackpressureDrops*` 计数器），
回环 echo 就会丢弃数据报，这是交付率和有效吞吐波动的原因之一。

AEAD 取 5 次运行的中位数，非 AEAD 取 3 次运行的中位数；括号内为范围。

| 模式 | 指标 | 修复前 | 修复后 |
| :--- | :--- | ---: | ---: |
| AEAD | 交付 app 吞吐，Mbps | 523.5（480.4–567.5） | 469.2（364.2–556.9） |
| AEAD | 前向 app 吞吐，Mbps | 707.5（496.9–777.1） | 560.9（368.3–745.3） |
| AEAD | 严格 CPU，s/GB 交付 | 15.52（15.12–17.26） | 17.14（14.53–21.97） |
| AEAD | 进程分配，MB/GB 交付 | 361.0（293.7–656.1） | **20.3（11.8–40.2）** |
| AEAD | 协议线字节 / 交付 app 字节 | 2.359（2.117–2.656） | 2.141（2.118–2.692） |
| AEAD | 窗口交付，单位比值 | 0.783（0.643–0.963） | 0.942（0.631–0.979） |
| AEAD | RTT p95 / p99，ms | 0.764 / 1.147 | 1.352 / 4.895（一次运行 p95 183.0 / p99 375.1） |
| 非 AEAD | 交付 app 吞吐，Mbps | 506.6（494.5–651.2） | 625.7（624.5–651.2） |
| 非 AEAD | 前向 app 吞吐，Mbps | 815.4（743.5–825.0） | 651.2（638.4–666.0） |
| 非 AEAD | 严格 CPU，s/GB 交付 | 13.67（12.54–14.57） | 12.85（12.35–12.88） |
| 非 AEAD | 进程分配，MB/GB 交付 | 361.3（357.7–435.5） | **15.7（11.1–15.7）** |
| 非 AEAD | 协议线字节 / 交付 app 字节 | 2.529（2.308–2.742） | 2.073（2.051–2.116） |
| 非 AEAD | 窗口交付，单位比值 | 0.681（0.599–0.802） | 0.973（0.937–1.000） |
| 非 AEAD | RTT p95 / p99，ms | 0.885 / 3.787 | 0.699 / 0.966（最大 3.569 / 9.694） |

解读：分配降低（约占每交付 GB 的 94–96%）和每交付 app 字节协议线开销下降是可重复的，与
零分配探针一致。AEAD 下这台主机**未**显示出中位有效吞吐或 CPU-s/GB 的优势（一次带 FEC 校验和
22 个失败块的运行产生了 183 ms p95 / 375 ms p99，拉低了中位数）；非 AEAD 的中位有效吞吐和
CPU-s/GB 改善，但前向吞吐下降而 echo 交付率上升。请把吞吐/CPU 差值视为有噪声的回环观察，
而不是相对于其他载体的性能声明。CPU-s/GB 包含驱动轮询循环，是保守上界。

## 对照框架：Hysteria2 的公开思路

以下机制层面的假设清单来自 Hysteria2 的公开描述（UDP/QUIC 传输、可配置上下行带宽并采用固定速率、
丢包补偿的 Brutal 拥塞控制及 BBR 选项、伪装为 HTTP/3、经不可靠数据报承载 UDP、更广泛生态中的
可选/相关 FEC 工作）。本环境无法获取外部文档（web provider 未注册），所以执行预案前应固定
Hysteria2 发布版本并记录其确切配置和版本，而不要依赖本摘要。除非所固定的版本文档明确说明，
不要把 FEC 当作 Hysteria2 的功能启用；把 FEC 视为对比中的一个可选维度。

- **传输：** LUC/1 是自定义 UDP 帧/AEAD/块协议；Hysteria2 运行在 QUIC 之上。LUC/1 没有
  PMTU 发现、QUIC 连接迁移、流多路复用或标准生态工具。
- **拥塞控制：** LUC/1 学习带宽估计并使用 Startup/Cruise/Probe/Drain，配合 pacing、
  cwnd 上限和 FEC 辅助恢复。Hysteria2 的 Brutal 让运营者声明带宽，以固定速率持续发送并做
  丢包补偿，而不是像基于丢包的拥塞控制那样退让；这是不同的公平性契约，必须实测，
  不能直接断言更好或更差。BBR 是通常应作为第三参考纳入的基于模型的替代方案。
- **公平性/速率：** LUC/1 没有每流公平排队、没有多流测试、没有混合 TCP 测量。
  Hysteria2 的固定速率行为在带宽被过度声明时，可能对竞争的基于丢包流不公平；
  因此任何对比都必须报告同质公平性、混合 TCP 公平性和声明速率敏感性，而不能只报告单流有效吞吐。
- **FEC：** LUC/1 增加每块校验（最多每 64 个数据符号 32 个校验符号；50% 开销上限）并自适应
  剩余丢包。这里的回环运行在零丢包下除一次瞬时运行外校验帧均为零。FEC 在测量矩阵中是可选项
  （开/关），必须在扣除开销后显示净有效吞吐或尾延迟收益；20% 丢包下 LUC/1 估计器饱和并退化，
  因此不能声明弱网优势。

## 可执行的公平测量预案

### 1. 测试床与隔离

- 两台 Linux x86_64 主机（或一台带三个网络 namespace 的 Linux VM）通过 Linux 路由器 namespace 连接：
  `client ns` → veth → `router ns`（HTB 类 + netem/AQM）→ veth → `server ns`。配置中只使用
  RFC 5737 文档地址：`198.51.100.10/24`（客户端）、`198.51.100.1/24` 和
  `203.0.113.1/24`（路由器）、`203.0.113.20/24`（服务端）；绝不记录真实公网地址。
- 开始前记录内核（`uname -a`）、CPU 型号、调频策略（`cpupower frequency-info`）、SMT 状态、
  NIC 型号与 offload（`ethtool -k`）以及可用磁盘。把客户端/服务端进程和中断处理绑定到
  不同物理核；在其余空闲的主机上同一时间只运行一项基准。
- 用 HTB 作为瓶颈、fq_codel（或 netem 队列上限）作为 AQM，在路由器出方向对每个方向施加延迟和随机丢包。
  模板（接口名是占位符；先创建匹配的 veth 对）：

```bash
# 在路由器 namespace 上，对每个方向执行：
tc qdisc add dev eth-client root handle 1: htb default 10
tc class add dev eth-client parent 1: classid 1:10 htb rate 200mbit ceil 200mbit burst 64k
tc qdisc add dev eth-client parent 1:10 handle 10: fq_codel limit 1000
# 做损伤测试时，把叶 qdisc 换成 netem 作为两个方向的 HTB 子节点：
# tc qdisc add dev eth-client parent 1:10 handle 10: netem delay 10ms loss 1% limit 1000
# tc qdisc add dev eth-server parent 1:10 handle 10: netem delay 10ms loss 1% limit 1000
tc -s qdisc show dev eth-client
tc -s qdisc show dev eth-server
```

每侧 10 ms 出方向延迟模拟 20 ms RTT。每个实验组之前用原始 UDP ping 验证实际 RTT/丢包，
并在每次运行前后记录 `tc -s qdisc`。
- 矩阵：瓶颈 {100, 500, 1000} Mbps；RTT {2, 20, 80, 160} ms；随机丢包 {0, 1, 5, 10, 20}%
  （外加一个突发丢包配置）；队列 {1×BDP, 2×BDP, 100 packets} 配合 fq_codel；AEAD {关, 开}；FEC
  {关, 开}；LUC/1 的 CC 取 {auto, fixed}，Hysteria2 取 {声明带宽 = 0.8×、1.0×、1.2× 瓶颈}。
  只有在 smoke 子集（100 Mbps、20/80 ms RTT、0/1/5% 丢包）通过后才运行完整矩阵。

### 2. 被测对端

- **LUC/1：** 需要一个基于公开 `LucSession` API（单所有者线程、`TrySendDatagram`、`OnPacket`、`Tick`、
  echo 服务端）的两主机数据报 runner，绑定真实测试 IP 套接字。**它目前尚不存在**；在它存在之前，
  只有单进程回环证据。回环工具是 smoke/驱动开销检查，不能替代两主机运行。
- **Hysteria2：** 获取固定版本的官方发布二进制，并记录版本、SHA-256、许可证、服务端和客户端
  配置文件（令牌/地址只用占位符）。对相同的 UDP echo 负载运行其 UDP 转发，并把 `bandwidth.up` /
  `bandwidth.down` 设为配置的瓶颈。把它保留为外部测量对端；不要把代码复制进产品，也不要提交第三方二进制。
- **参考基线：** 同一拓扑上的原始内核 UDP echo（有效吞吐/CPU/延迟的下界）、单个 LUC/1 流、
  Hysteria2；为公平性实验组再加 4 条以上同质流和 2 条 CUBIC TCP 批量流（`iperf3`/qdisc 统计）。
- 负载：1100 字节有效载荷，用有界生成器持续提供，echo 方向可选；使用单调递增的有效载荷模式，
  使每个交付字节都被校验。预热 5 s、测量 60 s、排空 1 s，每个实验组至少 5 次重复，
  用 ABBA/交替顺序交错运行以抵消主机漂移。

### 3. 指标与验收规则

- **有效吞吐（Goodput）：** 交付 app 字节 × 8 / 测量秒数，按方向（前向与 echo）计算。报告
  中位数、最小值、最大值和全部五次运行值；绝不因为某次有效运行结果不利就丢弃它。
- **效率：** 交付 app 字节 / L3 线字节（双向）；提供字节与交付字节对比；
  双端和 qdisc 的丢包、重复、FEC 校验与恢复计数器。
- **CPU：** cgroup v2 `cpu.stat` 中 `usage_usec` 增量按每个端点和合计除以交付 GB（客户端、服务端
  以及总计的 s/GB）。同时报告单核利用率（s/s），避免 625 Mbps 的结果掩盖已饱和的驱动线程。
  任何代表加密传输的 CPU 对比都应保持开启 `--aead`。
- **分配：** 对 LUC/1，报告 `GC.GetTotalAllocatedBytes(false)` 增量 / 交付 GB 以及分配跟踪
  采样；与进程 CPU 分开报告。托管 I/O 的稳态分配预期为 0 B/op。
- **尾延迟：** echo 有效载荷携带发送方时间戳；记录直方图 p50/p95/p99/p99.9/max 和样本数。
  只有时钟同步时才报告 RTT 和单向延迟；否则只报告 RTT。
- **公平性：** 对 N 条流，在 1 秒有效吞吐桶上计算 Jain 指数 J = (Σxi)² / (N Σxi²)，并报告
  最小/中位/最大流份额、p10 份额、饥饿比例（份额小于链路 5%）以及收敛到最终份额 10% 以内所需时间
  （以最后 30 s 为基准）。同质流与混合 CUBIC/BBR 流分别报告。
- **运行前预先登记判定规则：** 仅当中位数和所有重复均达到下述标准时才声明胜出：丢包 ≤1% 时有效吞吐
  ≥ 瓶颈的 90%，5% 丢包时 ≥80%，CPU-s/GB 不劣于最佳参考 +20%，无丢包时 p99 RTT ≤ 2×基础 RTT + 20 ms，
  同质 N=4 时 Jain ≥0.90，混合运行中没有流的份额低于 5% 持续超过 3 s。10–20% 丢包下报告差距，
  不声明优越。这些阈值是在采集数据前固定下来的建议，不是结果。
- 每次运行保存：提交 SHA、命令行、配置文件、操作系统/内核、qdisc 统计、原始端点计数器、
  时间序列以及一行有效性说明。只可排除有记录证明测试台故障的运行。

## 当前差距登记表

| 维度 | 当前 LUC/1 | Hysteria2 公开设计（需按固定版本核验） | 任何声明前所需证据 |
| :--- | :--- | :--- | :--- |
| 产品接入 | 独立项目，未被 Entry/Exit/Client 引用；无 CLI/Config 选择项 | 作为代理发布的成熟 QUIC 载体 | 不作声明；原型保持显式启用 |
| 真实网络运行器 | 无；仅同进程回环 | 基于真实 UDP 的客户端/服务端二进制 | 两主机 C# runner 与 Linux 测试床 |
| 拥塞控制 | 延迟/速率学习的 Startup/Cruise/Probe/Drain + pacing；自动启动增益 1.12 | 固定速率、丢包补偿的 Brutal，使用配置的上下行带宽；可选 BBR | 单流有效吞吐随 RTT/丢包变化、声明速率敏感性 |
| 公平性 | 无每流公平排队，无多流或混合 TCP 测试，无公平性证明 | 固定速率在过度声明带宽时可能使基于丢包的对端饥饿 | Jain N 流与混合 CUBIC 结果 |
| FEC | 每块最多 32/64 校验，自适应剩余丢包目标；未在有损测试床验证 | 以丢包补偿为主；FEC 可选/生态 | 1/5/10/20% 丢包下 FEC 开关净收益、开销上界 |
| 弱网行为 | 20% 丢包使估计器饱和并退化（README 历史） | 实测前未知 | 10/20% 丢包与突发丢包行；不声明优越 |
| 尾延迟 | 修复后 AEAD 回环 p99 中位 4.9 ms，一次 375 ms 的 FEC 修复离群 | 未知 | 20/80/160 ms netem 上的 RTT 直方图 |
| CPU/分配 | 单线程 CPU 受限；托管路径分配降低 94–96%；在噪声主机上 AEAD 吞吐/CPU 未改善 | quic-go 栈，多核潜力 | 加密场景下 cgroup CPU-s/GB 与单核利用率 |
| 原生批量 I/O | Linux sendmmsg/recvmmsg 路径无法在 Windows 测试；Windows 运行使用托管回退 | 不适用 | 同一提交上的 Linux VM 回环 + netem 批量运行 |
| 安全 | 静态 PSK，带 rekey epoch 但无 PFS，无 0-RTT/迁移/cookie，无正式审查 | 带标准握手的 QUIC/TLS 1.3（需核验） | 不属于本次性能审计范围 |
| 测量 | 仅 127.0.0.1 单进程；背压下 echo 丢包；主机共享/噪声大 | 未执行 | 按已执行测试床预案提交原始证据 |

## 非声明

- 未运行任何 A1 主机、公网、HTB/netem 或 Hysteria2 对比。回环行不是网络结果，不得如此宣传。
- 未使用任何上游 Tsubasa 或 Hysteria2 源码；预案仅将 Hysteria2 作为外部对端调用。
- 本文数据不能得出 LUC/1 比 Hysteria2 更快、更公平或更稳健的结论。

## 下一步

1. 增加仅用 C# 的两主机数据报 runner（或把内部 `LucSession` 绑定到未来的显式启用产品适配器），
   使 LUC/1 能使用现有计数器和 JSON schema 在真实套接字上测量。
2. 在固定提交上的 Linux namespace 测试床执行 smoke 子集；扩展矩阵前先归档原始 JSON 和 tc 输出作为证据。
3. 固定 Hysteria2 发布版本并运行同样的 UDP echo 负载；记录版本/配置/许可证，绝不把其代码或二进制复制进产品。
4. 根据公平性/FEC 矩阵结果决定 LUC/1 保持实验还是值得继续投入（多核驱动、每流公平、丢包估计改进、PFS）。
   在此之前保持未接入状态。
