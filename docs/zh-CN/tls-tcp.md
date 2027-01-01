<!-- privacy-scan: allow-file secret.assignment reason="Configuration example contains the tokenStoreDirectory schema key with a directory path; not a credential" -->
# T1/TLS-TCP 载体（仅 TCP 出口）

[English](../en/tls-tcp.md) | **简体中文** · [文档索引](index.md)

T1 是默认 StreamCoreV1 UDP 路径的唯一 TCP 回退载体，也是仅 TCP 运行时的显式直接载体（`quicStream.profile: tlsTcpV1`）。它用真实 TCP 连接承载 TLS 1.3，并在其上以长度帧和信用窗口多路复用现有 TcpExit 协议；它不是自定义 TCP 头，也不运行逐帧 ACK、SACK 或重传机制。在 `streamCoreV1` 上 `tcpFallback` 默认 `true`，服务端在同一绑定 IP 与数值 UDP 端口监听 T1。已移除的 LegacyV0/thin-QUIC 配置不再被接受。会话与流复用引擎现已通过[共享隧道核心](tunnel-core.md)与 T2 共享。完整配置列表见[协议与模式](protocols.md)。

## 架构

| 层 | 机制 |
| :--- | :--- |
| 传输 | 内核 TCP 套接字启用 `NoDelay`；没有用户态 TCP 状态机。可靠性、拥塞控制与丢包恢复由内核 TCP 栈负责。 |
| 安全 | 仅 TLS 1.3，ALPN `ts1-tls-tcp/1`，使用服务端伪装证书。Linux 与 Windows Server 20348+ 使用平台 `SslStream`；Windows 10 选择仅 C# 的可移植 TLS 1.3 后端（`PortableTlsTcpStreamFactory`）。 |
| 准入 | 现有 TS1Q bearer 准入在 TLS 内执行一次，复用现有令牌存储；失败会在接受任何流之前关闭连接。 |
| 分帧 | 10 字节大端首部：type u8、flags u8（必须为 0）、flow id u32、payload length u32。类型为 Open、OpenResult、Data（1–65536 字节）、WindowUpdate、Fin 与 Reset。 |
| 流复用 | 客户端流 ID 严格递增且不复用。Open 携带现有 TcpExit 请求；服务端执行数字允许列表与连接器后返回 OpenResult。一个 TLS/TCP 会话最多承载 `maxConcurrentFlows` 条并发流（默认 64）。 |
| 流控 | 每流接收信用默认 4 MiB，在约四分之一被消费后通过 WindowUpdate 通告。信用、排队字节数与并发均有界；服务端校验总接收窗口预算。 |
| 数据路径 | 帧读取使用 128 KiB 预读缓冲，帧写入把首部与载荷合并为一次流写入。服务端出口中继与 CLI T1 入口中继使用 256 KiB 中继缓冲。Fin 承载半关闭；取消与错误使用 Reset 或关闭连接。 |

## 配置

两端显式启用 T1。客户端 endpoint 是 HTTPS URL，只用于主机、端口与 SNI；T1 监听器是 TLS/TCP 监听器，不是 HTTP/3 伪装监听器。

```json
"quicStream": {
  "profile": "tlsTcpV1",
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "/var/lib/lingran/tokens",
  "allow": [ { "cidr": "203.0.113.10/32", "ports": [443] } ],
  "tlsTcpFlowWindowBytes": 4194304
}
```

```json
"quicStream": {
  "profile": "tlsTcpV1",
  "tlsTcpFlowWindowBytes": 4194304
},
"nodes": [ {
  "id": "edge-a",
  "endpoint": "https://edge.example.com:8443/",
  "serverName": "edge.example.com",
  "credential": { "kind": "environment", "name": "LINGRAN_EDGE_TOKEN" }
} ]
```

在 `streamCoreV1` 上默认 UDP 优先并使用 T1 回退。两端使用相同绑定 IP 与数值端口；服务端启动共享 StreamCore UDP 监听器，并在启用 `tcpFallback` 时启动同端口 T1 TLS/TCP 监听器。省略 `profile` 即 `streamCoreV1`；省略或 null 的 `tcpFallback` 表示 `true`。

```json
"quicStream": { "profile": "streamCoreV1", "tcpFallback": true }
```

客户端首先要求真实 UDP 就绪探测。有界指数恢复探测与熔断器在 UDP 无法启动、握手失败或失联时把**新流**切换到 T1。已有流绝不迁移或重放，打开失败不会在另一载体重试，后台探测只影响后续流。回退启用时，UDP ASSOCIATE 请求失败关闭，因为 T1 仅承载 TCP 出口。两个载体都不可用时主机状态为 Unavailable，新打开请求失败关闭；没有 DIRECT 路径或按包重连。

## 限制与调优

| 字段 | 默认值 | 允许值/规则 |
| :--- | :--- | :--- |
| `quicStream.profile` | `streamCoreV1` | `http3Exit`、`streamCoreV1`、`tlsTcpV1`；已移除/未知值校验失败。T1 仅由 `tlsTcpV1` 直接选择。 |
| `quicStream.tcpFallback` | 在 `streamCoreV1` 上默认 `true` | 布尔值；仅对 `streamCoreV1` 合法（省略/null 表示 `true`，`false` 禁用）。服务端启动额外同端口 TCP 监听器；客户端组合 UDP 优先/TCP 回退主机。 |
| `quicStream.tlsTcpFlowWindowBytes` | 4194304（4 MiB） | 4096–16777216 字节；适用于 `tlsTcpV1` 或 `streamCoreV1` 回退。服务端有效流数 × 窗口不得超过 `receiveWindowBudgetBytes`（默认 256 MiB）。 |
| `quicStream.streamReceiveBufferBytes` | 65536 | 仅用于 QUIC。`tlsTcpV1` 拒绝非默认值；请改用 `tlsTcpFlowWindowBytes`。 |
| T1 并发 | 4 个会话、每连接 64 条流、总共 64 条流 | 受 `maxConcurrentSessions`、`maxConcurrentFlowsPerConnection`、`maxConcurrentFlows` 限制；服务端同时校验流与窗口上限。 |
| T1 服务端接收窗口预算 | 268435456 字节（256 MiB） | 复用 `receiveWindowBudgetBytes`；提高每流窗口前需降低流上限或提高预算。 |

T1 拒绝已移除的 UDP 出口、DATAGRAM 与 FEC 设置、HTTP/3 伪装共用监听、`lookProfile`、QUIC 接收窗口/拥塞调优与 StreamCore 速率控制覆盖。它只承载 TCP 出口流；没有 UDP 出口、DATAGRAM、FEC、HTTP 伪装握手或 0-RTT。已移除/未知的配置名会使校验失败，只要配置了 `quicStream`，TLS 1.2 兼容模式就会被拒绝。

## 安全边界

客户端要求显式信任根（`--trust-root`）、HTTPS 端点与严格的 `serverName` 校验；系统根证书绝不会被隐式信任。证书、TLS 或 bearer 准入失败会把 T1 会话转为 Faulted 并失败关闭，不会尝试另一个载体。TLS 1.3 与 ALPN 是强制项。TLS 内的 TS1Q 准入就是现有 bearer 协议。未知帧类型、非零 flags、非法长度、未来/乱序流 ID、OpenResult 之前的 DATA、重复 FIN 与信用溢出都会关闭整条连接；超额的窗口信用与超限并发会被拒绝。每流接收窗口、流数量、队列上限与服务端预算共同限制缓冲数据。不声明自定义 TCP 头、逐帧 ACK/SACK/重传、抗检测 C1 通过、优势或抗审查能力。

## 验证与测量

本地 Windows 10 真实 TLS 1.3（可移植后端）SOCKS5 端到端测试 42/42 通过，其中包括主载体启动失败后由真实 T1 回退承载流、双载体均不可用时失败关闭、同一 TLS/TCP 会话上的并发多流打开，以及替换 T1 监听器后的恢复；Config 测试 344/344 通过。在 A1（Ubuntu 26.04 aarch64，4 核，.NET 11.0.1，平台 `SslStream`）上 TlsTcp 测试 42/42 通过。FairBench T1 产品 runner 与未修改的官方 Xray-core v26.12.31 VLESS/REALITY 黑盒 runner 在 A1 的同一网络命名空间中测量（回环 MTU 1500）。工作负载：总计 32 MiB（8 MiB 预热），64 KiB 分块，双向 100 Mbps，netem 上限 1024 KiB，seed 1–3，每格 3 次重复，载体顺序交替（T1→Xray、Xray→T1、T1→Xray）。全部 24 次运行都报告 valid=true，字节精确且 SHA-256 匹配。此前在 FairBench 隔离命名空间中仅运行 T1 的结果相近（A 74.38、B 72.65、C 58.40、D 73.64 Mbps）。

| 单元（100 Mbps，32+8 MiB） | 载体 | 有效吞吐 Mbps 中位数 [最小..最大] | p95 分块 ms 中位数 [最小..最大] | CPU s/GiB 中位数 [最小..最大] |
| :--- | :--- | :--- | :--- | :--- |
| 20 ms RTT，0% 丢包 | T1/TLS-TCP | 74.41 [74.33..74.45] | 694.4 [692.9..729.5] | 53.00 [49.70..55.79] |
| 20 ms RTT，0% 丢包 | Xray VLESS/REALITY | 73.79 [73.54..73.95] | 708.4 [699.2..714.4] | 25.12 [24.33..29.24] |
| 120 ms RTT，0% 丢包 | T1/TLS-TCP | 74.78 [67.05..74.87] | 659.6 [652.2..939.3] | 35.28 [33.42..37.77] |
| 120 ms RTT，0% 丢包 | Xray VLESS/REALITY | 73.73 [72.57..74.97] | 656.6 [635.0..658.9] | 17.55 [17.03..18.04] |
| 120 ms RTT，1% 丢包 | T1/TLS-TCP | 57.11 [50.30..67.84] | 1249.7 [871.9..1279.9] | 21.74 [20.38..24.31] |
| 120 ms RTT，1% 丢包 | Xray VLESS/REALITY | 62.93 [62.19..66.70] | 939.8 [830.9..983.4] | 14.51 [12.69..15.28] |
| 20 ms RTT，1% 丢包 | T1/TLS-TCP | 73.61 [72.41..73.85] | 730.8 [721.0..745.7] | 51.42 [47.16..52.76] |
| 20 ms RTT，1% 丢包 | Xray VLESS/REALITY | 73.32 [72.92..74.39] | 699.8 [697.2..729.8] | 22.25 [20.74..23.13] |

这些是 4 核 A1 网络命名空间回环测量，不是 WAN 结果。标准 FairBench `tcp-netem` 会创建无外网连接的隔离命名空间，REALITY runner 因无法访问 `www.microsoft.com:443` 而超时。因此对照使用带 veth+NAT 路由与 DNS 的专用命名空间来完成 REALITY 目的端握手；FairBench 内部模式运行相同的回环 `tc prio/netem` 命令，仅整形进出代理服务端 TCP 端口的流量（每向延迟 RTT/2、仅前向 1% 丢包、MTU 1500、内核 PRNG 不受 seed 控制）。Xray 载荷仍走回环；REALITY 目的端握手经 NAT 路由且不被整形。T1 与 Xray 在 20 ms/0%、120 ms/0% 与 20 ms/1% 下有效吞吐接近；在 120 ms/1% 下 T1 中位有效吞吐更低（57.11 对 62.93 Mbps），中位 p95 更高（1249.7 对 939.8 ms）。T1 的总 CPU 在各单元中为 Xray 的 1.3–2.2 倍。CPU 合计包含两端与测试工具进程，但两者都不含内核 softirq/netem CPU。Xray 是未修改的官方 Go 二进制与已提交 runner 配置；T1 使用默认 4 MiB 流窗口产品二进制；双方都未调优，这一单主机回环测试不构成速度优势、可复现性或硬门槛通过。完整 runner 与注意事项见 [FairBench README](../../tests/Lingran.FairBench/README.md)。

在 A1 上对真实 SOCKS5 -> T1 mux -> 服务端 -> SocketTcpExitConnector -> TCP echo 路径进行的进程内无整形基准（总计 32 MiB / 8 MiB 预热，64 KiB 分块，4 MiB 流窗口，客户端+服务端+echo+测试工具合并 CPU）：单流 1176.4 Mbps、15.50 CPU-s/GiB、p95 99.3 ms（服务端流信用等待 7 次，合计 47.1 ms）；一条 TLS/TCP 会话上 4 条并发流 1311.9 Mbps、15.34 CPU-s/GiB、p95 125.4 ms（等待 4 次，合计 40.9 ms）。两次运行字节均精确；这些是无整形回环数字，不是整形/WAN 对照。

## 相关页面

- [协议与模式](protocols.md)
- [客户端配置与使用](client.md)
- [服务端配置与运行](server.md)
- [状态与限制](status.md)
- [FairBench 审计工具](../../tests/Lingran.FairBench/README.md)
