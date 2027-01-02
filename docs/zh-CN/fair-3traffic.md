# fair-3traffic：UDP 与 ICMP 基准语义（本地 socket 入口）

本页说明新增在 `tests/Lingran.FairBench` 的纯 C# `fair-3traffic` 测量命令、指标口径、被阻塞的产品/TLS-TCP runner 模板，以及 2027-01-02 在本机 Windows 上得到的本地自测结果。它只是**本地 socket 入口自测**：既不是产品三载体测量，也不是 WAN/弱网测量或上游协议对比。

## 基线 f45ee3dd 上的状态与非声明

- 基线提交：`f45ee3ddb03806dd71dbd68e8ca6edd38de86145`。原有 FairBench TCP 测量和 JSON 字段保持不变；`udp-bench`、`udp-peer`、`icmp-echo` 为新增命令。
- 本基线的产品 CLI/ServerHost 三载体契约（StreamCoreV1 / FastTCP raw / TLS-TCP）没有为 UDP/ICMP 接好统一全局 TUN 入口。StreamCoreV1 与 TLS-TCP 的 `quicStream` 配置只承载 TCP；显式 `--l3` / `l3` 的 QUIC-L3/1 原始 IP 选项是独立载体，**不是**这个三载体入口，不能拿来充数。产品模板的 `udp-echo`、`udp-stream`、`icmp4`、`icmp6` 能力均为 `blocked`。
- T1/TLS-TCP 模板只承载 TCP，UDP ASSOCIATE 失败关闭；它既不承载 UDP echo/连续报文，也不承载 ICMPv4/ICMPv6。四个 fair-3traffic 能力均为 `blocked`。
- `blocked` 表示基线缺少该能力/入口，报告必须带原因与基线提交；`not_run` 表示能力存在但该主机/窗口未执行；`ready` 表示入口已接通、允许启动。blocked/not_run 模板不会被启动，命令返回码为 3。
- 本页没有做整形 UDP/ICMP 运行、RTT/丢包/带宽弱网矩阵、上游协议运行、Linux 运行或 A1 运行。新测量命令拒绝 `--transport-shape udp`，因为当前没有接入 FairBench UDP shaper；未整形的本机运行绝不会被标成已整形。
- FairBench 原有 TCP shaper、netem、goodput 窗口与上游 runners 均未改动。本地 socket 与 OS Ping 的 `wire.available=false`，不声明任何 wire/app 字节比。

## 入口能力矩阵

| 入口 | udp-echo | udp-stream | icmp4 | icmp6 | 证据含义 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `udp-bench --local-loopback`、`udp-bench --target` + `udp-peer` | ready（基准 socket） | ready（仅本地回环 stream） | 不适用 | 不适用 | 主机 UDP socket 入口自测，不是代理或产品载体。 |
| `icmp-echo`（本地 socket/OS 入口） | 不适用 | 不适用 | ready 或显式 blocked | ready 或显式 blocked | 经 `System.Net.NetworkInformation.Ping` 的 OS ICMP；权限/协议限制报告为 blocked，绝不绕过。 |
| `fair3.product-cli-serverhost.global-tun.template.runner.json` | blocked | blocked | blocked | blocked | 基线 f45ee3dd 产品入口尚未接通；返回 3 且不启动进程。 |
| `fair3.tls-tcp.linux-arm64.template.runner.json` | blocked | blocked | blocked | blocked | T1/TLS-TCP 只承载 TCP；返回 3 且不启动进程。 |
| 显式 `--l3` QUIC-L3/1 | 不属于本契约 | 不属于本契约 | 不属于本契约 | 不属于本契约 | 独立原始 IP 选项，绝不记为新三载体入口。 |

## 测量模型与指标

### UDP 报文格式与确定性载荷

- 每个基准数据报在应用字节前带 32 字节小端头：magic `0x314E5254`、版本 `1`、kind（`1` echo 请求，`2` echo 应答，`3` stream）、direction（`1` 客户端，`2` 对端）、保留零字节、u32 序号、u16 载荷长度（最大 65000）、u16 保留、i64 发送 Stopwatch ticks、u64 flow tag。
- 每个方向的规范载荷由 `PayloadGenerator(seed)` 在 `datagrams * datagram-bytes` 字节上确定性填充（payload plan 支持最后一个数据报较短）。双向 stream 的反向使用 `seed ^ 0xD1B54A32D192ED03`。期望 SHA-256 只覆盖规范应用载荷；32 字节基准头绝不算应用字节，另行计入 `benchHeaderBytesSent`。
- 收到数据报只有在头部可解析、总长度与头部一致、kind/direction 正确且载荷等于该序号规范字节时才算有效。序号越界计入 `unknown`；字节错误或畸形计入 `corrupt`；重复的有效序号计入 `duplicate`；有效但序号低于已见最大序号计入 `outOfOrder`。
- `exactPayloadSha256=true` 必须同时满足：每个期望数据报各发送一次、均被唯一接收且载荷逐字节一致、corrupt 与 unknown 均为零。`receivedPayloadSha256` 在不精确时是**null**；缺失或有丢包时绝不返回看似成功的哈希。重复单独报告，本身不掩盖完整精确送达；缺数据一定 `exact=false` 且 `receivedPayloadSha256=null`。零数据报边界使用空字符串 SHA-256，零损坏时即为精确。

### UDP echo、stream 与延迟

- `udp-bench --mode echo --local-loopback` 在一个进程内打开两个真实回环 UDP socket，对端仅改 kind 字节回显请求。`--mode echo --target <IP>:port` 向独立 `udp-peer --listen <IP>:port --mode echo` 进程发 echo。echo 延迟是从头部 `SendTicks` 到应答接收 tick 的 RTT，不需要跨主机时钟同步。本地回环标 `crossHostLatencyValid=false`；外部 target echo 标 `true`（本页本地测试仍是同主机）。
- `udp-bench --mode stream --local-loopback` 测连续单向数据报流；`--bidirectional` 增加独立反向流，拥有独立 seed 与 direction。stream 延迟是单向 `Stopwatch` 差值，标为 `one-way`、`same-host-stopwatch-monotonic`、`crossHostLatencyValid=false`，仅同主机有意义。`--target` stream 模式不支持，因为本工具的外部 sink 没有对端报告通道；当前 ready runner 也只接受 echo。
- goodput 是首个 measured 发送到最后一个 measured 接收之间送达的应用字节；warmup 数据报不计入送达字节和延迟样本，measured 窗口从首个 measured 发送开始。p50/p95/p99 是延迟样本的最近秩；`ppsSent` 与 `ppsDelivered` 以完整运行时间计。delivery rate 与精确哈希覆盖含 warmup 的全部期望数据报，`measured*` 字段覆盖 warmup 之后的 measured 数据报。

### ICMP echo 语义

- `icmp-echo --family ipv4|ipv6 --target <literal>` 使用 `System.Net.NetworkInformation.Ping.SendPingAsync`，每个请求携带由 `PayloadGenerator(seed)` 生成的 `size` 字节确定性载荷，TTL 64；不使用 raw socket 或任何提权绕过。`--interval-ms` 控制请求间隔，`--timeout-ms` 是每次请求的 OS Ping 超时。
- 只有状态为 `Success` 且返回 buffer 与发送载荷逐字节一致时才计入 `matched`。不一致载荷、超时和 Ping 错误分别计数。`exactPayloadSha256=true` 要求每个请求均已发送并 matched，且 mismatched、Ping 错误和超时均为零；否则 `receivedPayloadSha256=null` 且 `exact=false`。期望 SHA-256 覆盖 `count` 份每包规范载荷（count 为零用空字符串）。
- RTT 用高分辨率 `Stopwatch` 包住 `SendPingAsync` 测量；不使用 `Ping.RoundtripTime`，因为回环会取整到毫秒。顺序与重复的可观测性明确报告为 `not_observable_with_System.Net.NetworkInformation.Ping`。
- Ping 权限或协议不支持异常归类为 `blocked`，原因包含 family、target 以及“no raw-socket ... bypass attempted”；无路由、超时等瞬态错误保持为失败（`icmpError`），不标 blocked。本地入口名为 `local-socket`。

### CPU、runner 证据与资源口径

- CPU 同时报告整个运行的总进程 CPU（启动、measured 窗口、停止准备）和 measured 窗口 CPU。`cpuSecondsPerDeliveredGiB` 与 `cpuSecondsPerOfferedGiB` 分别用 measured 窗口 CPU 除以 measured 送达或提供应用载荷的 GiB 数（1 GiB = 1073741824 字节）；分母为零时为 null。本地回环覆盖基准进程及其同进程对端线程；外部 target 模式只覆盖基准进程（独立对端不在该快照内）。runner 模式只在记录到时加上其启动的 client/server 子进程 CPU。内核 netem/qdisc softirq CPU 仅在 runner shaping 声明 `kernelSoftirqCpuExcluded=true` 时明确排除；ICMP 的 OS/内核 worker CPU 不在进程快照内。64 字节 ping 的 CPU-s/GiB 由逐次调用开销主导，只作完整性报告，不用于吞吐排名。
- runner 规格可写 `fair3: { entry, scope, baseCommit, description, capabilities: { udp-echo|udp-stream|icmp4|icmp6: { status, reason } }, notes }`。加载时能力键大小写不敏感归一，status 去空白转小写后只能是 `ready`、`blocked` 或 `not_run`，其他值拒绝。缺少 `fair3` 或缺少该模式能力均按 `blocked`。blocked/not_run 报告带 runner 状态、entry、base commit、能力原因和 `blocked=true`，不启动任何子进程。
- ready runner 先以 FairBench shaping 未启用状态校验 `RunnerShapingValidation`，要求 `--transport-shape none`，按声明生成 fixture/PKI/bearer，带就绪检查启动 server/client；流量结束后收集 observations、stats（原始与映射）、evidence 文件 SHA-256、辅助输出、子进程退出码及 cleanup 失败。缺少必需 observation 或 stats 会把运行标为失败（`runnerEvidence`）。该适配器用合成的 `udp-peer` server/client 在测试中走通；产品/TLS 模板仍为 blocked，绝不会被启动。
- 本版本本地 socket、外部 `udp-peer` 与 OS Ping 的 `wire` 始终不可用；`wireBytes`、`wireToAppRatio` 与 wire scope 为 null/未测量。只有将来接入真实 shaper 或 runner 提供计数时才可能填入 wire 字节；这里不声明任何此类数字。

## 命令与测试

```powershell
$dotnet = 'dotnet'
& $dotnet build tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release
& $dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release --no-build --filter 'FullyQualifiedName~Fair3TrafficTests'
$bench = 'tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll'
& $dotnet $bench udp-bench --mode echo --local-loopback --datagrams 2000 --warmup-datagrams 200 --datagram-bytes 1200 --seed 101 --send-rate-mbps 100 --drain-ms 1000 --timeout-seconds 30 --out local-udp-echo.json
& $dotnet $bench udp-bench --mode stream --bidirectional --local-loopback --datagrams 3000 --warmup-datagrams 300 --datagram-bytes 1200 --seed 251 --send-rate-mbps 50 --drain-ms 2000 --timeout-seconds 30 --out local-udp-bidir.json
& $dotnet $bench icmp-echo --family ipv6 --target ::1 --count 50 --size 64 --interval-ms 10 --timeout-ms 1000 --seed 401 --out local-icmp6.json
& $dotnet $bench udp-bench --mode echo --runner tests/Lingran.FairBench/examples/fair3.product-cli-serverhost.global-tun.template.runner.json --upstream-dir tmp/missing --transport-shape none --out blocked-product.json
```

2027-01-02 的本地原始报告与日志按设计留在 git 之外的 ignored `C:/Codes/Lingran/tmp/fair-3traffic-local/`（矩阵重复在 `matrix/`，外部 peer 和 blocked 模板报告在其根目录）；不提交入库。

## 本地 socket 入口自测结果（2027-01-02）

主机：Windows 10、.NET SDK/运行时 11.0.1、仅回环，每个用例三次重复，seed 见上；无产品进程、无整形、无 WAN。数值为 median [min..max]。这些数字只用来证明 C# 测量与精确 SHA 路径可运行并展示方差。

| 用例（实测配置） | 3 份 送达/期望应用字节 | goodput Mbps 中位 [最小..最大] | p50 / p95 / p99 ms 中位 [p95/p99 最小..最大] | CPU-s/送达 GiB 中位 [最小..最大] | 精确 SHA 次数 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| UDP echo 本地回环，2000×1200 B，warmup 200，节流 100 Mbps，seed 101-103 | 每次 2,400,000 / 2,400,000 | 97.54 [97.536..98.453] | 0.0448 / 0.3998 [0.2398..0.8825] / 2.9934 [2.1655..3.3685] | 116.51 [116.51..132.04] | 3/3 |
| UDP stream 单向本地，3000×1200 B，warmup 300，节流 100 Mbps，seed 301-303 | 每次 3,600,000 / 3,600,000 | 97.508 [97.504..97.512] | 0.0196 / 0.0882 [0.0479..0.1340] / 0.2781 [0.1772..0.4505] | 108.74 [103.56..119.10] | 3/3 |
| UDP stream 双向本地，每向 3000×1200 B，warmup 300，节流 50 Mbps，seed 251-253 | 每次 7,200,000 / 7,200,000（双向合计） | 正向 48.74 [48.739..48.751]，反向 48.73 [48.721..48.737] | 正向 0.0219 / 0.0905 [0.0543..0.1011] / 0.3258 [0.2907..0.5332]；反向 0.0218 / 0.1533 [0.0653..0.2243] / 0.4119 [0.4119..1.2869] | 196.77 [194.18..214.89] | 3/3 |
| ICMPv4 回环 127.0.0.1，50×64 B，间隔 10 ms，seed 401-403 | 每次 matched 3,200 / 3,200，50/50 应答 | 0.03332 [0.03322..0.03349] | 0.441 / 1.0364 [0.7795..1.2110] / 13.5858 [9.5033..13.9003] | 31,457 [15,729..36,700] | 3/3 |
| ICMPv6 回环 ::1，50×64 B，间隔 10 ms，seed 401-403 | 每次 matched 3,200 / 3,200，50/50 应答 | 0.03331 [0.03245..0.03333] | 0.4657 / 0.9984 [0.9589..1.2189] / 15.2554 [12.7564..16.8648] | 41,943 [31,457..89,129] | 3/3 |

已观察到的方差与诚实说明：100 Mbps 节流的探索性双向运行（seed 202）单方向 7200 个数据报中丢了 2 个（送达 7,197,600 / 7,200,000 字节；`exactPayloadSha256=false`、`receivedPayloadSha256=null`、corrupt 为零）；上表 50 Mbps 三次重复 3/3 精确。更早的不节流 3000 包本地回环突发在 kernel socket buffer 中丢掉 4-24% 并正确得到 `exact=false`；可复现本地检查需要节流。旧 FairBench TCP 产品行的 CPU-s/GiB 绝不能与这些 UDP/ICMP 本地 socket 数字相比。

## 限制与下一步

- 产品与 TLS-TCP 模板在基线 f45ee3dd 上均 blocked；还没有产品三载体 UDP/ICMP 结果。下一步产品工作必须把真实 UDP echo/连续数据报与 IPv4/IPv6 ICMP 接入统一全局 TUN（或被明确接受的既有入口），再用已验证的 runner 命令、target/peer 与证据替换 blocked 原因。
- runner 接口已可用于 echo 入口（外部 `udp-peer` echo 或产品 echo 端点），带 observations/stats/evidence 收集；stream runner 需要先有对端报告通道才可标 ready，当前外部 stream 不支持。ICMP runner ready 复用同一证据适配器；OS 权限限制必须保持显式 blocked 报告。
- 要做整形 UDP/ICMP 弱网矩阵，必须接入真实 shaper（runner 自管的 netns/veth/TUN + tc-netem，或 FairBench UDP shaper），并声明是否排除内核 softirq CPU；shaper/测试框架 CPU 必须计入总预算并报告扣除方式。本分支没有做这类矩阵，不对 WAN、上游、Tsubasa、Hysteria2、VLESS 做任何性能声明。
- 新增内容只有纯 C#、JSON 模板/测试与双语文档；没有复制或改动上游源码/二进制，也没有新增 Python/shell 辅助脚本。
