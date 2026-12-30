# QUIC-UDP-FEC/1 配置（`ts1-quic-udp-fec/1`）

**状态：实验性 M1 tail 最小可用版本，默认关闭，仅支持 UDP。** tail 内核与线格式编解码位于 `TsubasaSharp.QuicFec`，MsQuic 适配层、ServerHost 映射与 CLI 参数已在本代码树接入；Desktop 尚未接入。当前只实现 `udpFec.mode=tail`：当连接级丢包上界估计达到阈值时，符合条件的小型尽力而为 UDP 数据报被发送两次（系统重复码，k=1、r=1）。**未实现** block/both 模式、多符号 FEC、HARQ、重传、每 flow 反馈报告或按 RTT/丢包自适应编码；block/both 会被拒绝。本配置是可选的尾部/突发丢包保护，不是提高饱和吞吐的手段，也不声明吞吐或 benchmark 结论。

## 1. 范围与不变式

- 使用真实 QUIC v1 与 TLS 1.3，沿用严格证书/主机名校验、bearer 准入，禁用 0-RTT。ALPN 精确为 `ts1-quic-udp-fec/1`。不提供从 `ts1-quic-stream/1` 的带内升级；线格式变更必须使用新后缀。
- 仅支持 UDP。客户端在任何网络操作前拒绝 TCP open；服务端在占用 flow 槽、调用 authorizer 或 exit connector 前，以既有 `InvalidRequest` 状态拒绝 TCP open。
- UDP flow 载荷只通过 RFC 9221 DATAGRAM 承载。每条 flow 的客户端发起双向控制流只承载既有 UDP OPEN 请求与两字节状态，不承载编码载荷，也不承载 FEC 控制帧。DATAGRAM 受 QUIC 完整性保护，但 QUIC 仍不保证其有序、可靠或去重；本配置只增加可选尾部重复与接收端去重。没有可靠 UDP 回退。
- `ts1-quic-stream/1` 与 `ts1-quic-fec/1` 保持不变。`quicStream.fec.udpFec=true` 仍被 TCP QUIC-FEC/1 拒绝，且不会启用本配置。
- 全部产品逻辑为基于 MsQuic 的 C#；本配置使用既有 GF(256) 系统重复恒等关系，不引入第三方编解码器或新的原生依赖。

## 2. 传输前提、ALPN 与回退

1. 两端必须协商 RFC 9221 DATAGRAM，且 `MaxDatagramSendSize - 12 >= 64`（即 `MaxDatagramSendSize >= 76`）。两端都在 TLS 握手后、打开准入流或发送 bearer 字节之前立即检查。失败对连接是致命的：服务端以 `0x1003` 关闭且不准入；客户端失败关闭且不打开 flow。客户端在准入前也会检查。
2. 仅当 `quicStream.udpFec.enabled=true` 时，服务端才把 `ts1-quic-udp-fec/1` 加入监听器协议。监听器启用 UDP-FEC ALPN 时，其 DATAGRAM 接收队列容量为 `256`（TCP FEC ALPN 为 1024；其他路径保持原容量）。
3. 客户端 `udpFec.allowPlainFallback=true` 时，仅当初始严格 ALPN 握手返回 `no_application_protocol`（`0x178`）且尚未发送任何 bearer 字节，才用 `ts1-quic-stream/1` 重试一次；重试时两个 FEC 配置都关闭。其他失败，以及发送 bearer/完成准入后的任何失败，都不回退、不重放 flow。

## 3. 准入流（stream 0）与能力协商

所有整数均为大端。

1. 客户端打开双向 stream 0，写入既有 v1 准入前导，随后在同一流写一条 6 字节 `FecHello`，然后 FIN。
2. 服务端读取准入前导后**立即认证**，此时尚未读取 hello。bearer 无效：回复一字节 `0x01`（Rejected），以 `0x1001` 关闭；不读取 hello。
3. 认证成功后，服务端读取恰好 6 字节 hello 至 FIN。过短、FIN 前多出字节或 `FecCapabilities.TryDecode` 失败的记录均为协议错误，以 `0x1003` 关闭。hello 的 flags 必须恰好为 `UDP_FEC`（`0x02`）；协商结果必须支持 UDP 且不支持 TCP。
4. 已认证对端没有公共 UDP 能力时（包括 TCP-FEC hello 或非法 flags），服务端回复一字节 `0x02`（AdmissionCapabilityMismatch），以 `0x1003` 关闭。格式错误的 hello 字节按协议错误处理，不返回能力回复。
5. 成功响应：一字节 `0x00`（Accepted）、6 字节协商后的 hello，然后 FIN。客户端校验响应字节、解码并校验服务端 hello，再次协商并要求结果等于服务端 hello，且 flags 恰好为 `UDP_FEC`、支持 UDP、不支持 TCP。

### FecHello（6 字节，共享编码）

| 偏移 | 字段 | 类型 | 规则 |
|---:|---|---|---|
| 0 | version | u8 | 必须等于 `1`。 |
| 1 | flags | u8 | 当前 UDP 配置发送并只接受 bit 1 = `UDP_FEC`（`0x02`）；零值、未知位和 TCP 位均被本配置拒绝。 |
| 2 | maxBlockK | u8 | 当前配置广播 `64`；通用协商逐字段取最小值。tail `k=1` 不受此下限约束。 |
| 3 | maxParityR | u8 | 当前配置广播 `96`；通用协商取最小值。 |
| 4..5 | maxSymbolBytes | u16 | 当前配置广播 `1400`；通用协商取最小值。 |

协商要求版本同为 1、flags 有交集、逐字段取最小值并重新校验；交集为空以 `NoCommonCapability` 失败。UDP 配置拒绝协商结果中包含 TCP 支持。

## 4. Flow 呈现、tag 与生命周期

- Accepted 后，UDP 关联由客户端在新的客户端发起双向流上使用既有 v1 UDP OPEN 请求打开，随后是常规两字节状态。本配置只允许 UDP open。
- flow tag 为控制流 QUIC stream ID 的低 24 位，`streamId & 0xFFFFFF`。它不得与待定 flow、活跃 flow 或隔离中的已关闭 tag 冲突。客户端遇冲突以 `0x2001` abort 新控制流并报告 `Unavailable`；服务端拒绝冲突，且不占用 flow 槽、不调用 authorizer/connector。
- 已关闭或失败的 tag 在 `clamp(2 * T_small, 100, 1000)` 毫秒内隔离，其中 `T_small = clamp(SRTT_ms + 25, 50, 300)`，SRTT 在 tag 释放/关闭时读取。入站数据报的 tag 格式错误、未知或已关闭时被丢弃并计数，绝不创建 flow 状态。入站数据报按头部 24 位 tag 路由并做防御性解码。
- 既有 UDP allowlist authorizer 与 UDP exit connector 不变。启用本配置不会打开 UDP allowlist 拒绝的出口；未配置 `udpExit` 时 authorizer 仍拒绝全部。

## 5. 线格式（RFC 9221 DATAGRAM 载荷）

所有整数均为大端。

### 5.1 kind 与头部

| kind | 布局 | 载荷长度 L 时总字节 | 说明 |
|---:|---|---|---|
| `0` PLAIN | `u8 kind=0; u24 flowTag` + 原始载荷 | `4 + L` | 干净、大包、配额受限或不符合条件的数据报。无 FEC 元数据。 |
| `1` DATA | `u8 kind=1; u24 flowTag; u32 blockId; u8 symbolIndex; u8 blockK; u16 blockW; u16 innerLen` + 原始载荷 | `14 + L` | 当前配置总是 `symbolIndex=0, blockK=1, blockW=innerLen+2`。 |
| `2` REPAIR | `u8 kind=2; u24 flowTag; u32 blockId; u8 parityRow; u8 blockK; u16 blockW` + `u16 innerLen; 载荷` | `12 + (2 + L) = 14 + L` | 当前配置总是 `parityRow=0, blockK=1, blockW=innerLen+2`。REPAIR 是完整的系统副本：符号为两字节内部长度加原始载荷；第 0 行的 Cauchy 系数为 1。 |

DATA 头部 14 字节；REPAIR 头部 12 字节，其 W 字节符号从两字节内部长度开始。元数据偏移：

| 字段 | DATA 偏移 | REPAIR 偏移 |
|---|---:|---:|
| kind | 0 | 0 |
| flowTag（u24） | 1..3 | 1..3 |
| blockId（u32） | 4..7 | 4..7 |
| symbolIndex / parityRow | 8 | 8 |
| blockK | 9 | 9 |
| blockW（u16） | 10..11 | 10..11 |
| innerLen（u16） | 12..13 | 12..13（符号最前两字节） |

### 5.2 严格解码规则

- 对畸形输入的解码绝不抛出异常。未知 kind、截断、头部字段超出协议限制（`k <= 64`、`W <= 1400`、`W >= 2`、`W != 1`）、`k/W` 只知其一、`symbol >= 64`、已知 k 时 `symbol >= k`、`innerLen > W - 2`、parity row `>= 96` 或 `>= 255-k`，以及总长度不等于上述精确值的情况，全部拒绝。
- DATA 的数据报长度必须等于 `14 + innerLen`，且 W 非零时 `innerLen <= W - 2`。REPAIR 的数据报长度必须等于 `12 + W`；其符号最前两字节给出内部长度，必须等于 `W - 2`。
- 当前发送端只发出 `k=1`，因此唯一合法的编码 DATA 为 `symbolIndex=0, blockK=1, blockW=innerLen+2`；唯一合法的编码 REPAIR 为 `parityRow=0, blockK=1, blockW=innerLen+2` 且嵌入长度匹配。接收端把其他 k 的编码数据报计入 `UnsupportedBlockDrops`；DATA 的 symbol 非零或 `W != innerLen+2`，以及 REPAIR 的 row 非零、`W < 2` 或嵌入长度不匹配，计入 `MalformedDrops`。格式合法但 tag 不同的编码数据报若直接送入 flow 接收器，计入 `ForeignFlowTagDrops`（正常适配层路由会在入站丢弃未知 tag）。
- 不使用 CRC：完整性由 QUIC AEAD 保证。任何畸形数据报都不得向 MsQuic 回调抛出异常、阻塞其他 flow 或分配每 block 的校验状态。

## 6. Tail 保护算法

### 6.1 发送

对每个长度为 L 的出站 UDP 载荷：

1. 适配层拒绝超大载荷：`L > min(UdpOptions.MaxDatagramPayloadBytes, 65507, MaxDatagramSendSize - 4)` 被丢弃（尽力而为，绝不分片）。此处沿用既有 UDP 载荷设置，默认 65507。
2. 有效 tail 容量为 `min(smallDatagramBytes, MaxDatagramSendSize - 14, 1398)`（`smallDatagramBytes=0` 时为零）。仅当 `L <= 有效 tail 容量`、`smallDatagramBytes > 0` 且发送端丢包上界估计达到 `tailMinLoss`（默认 `0.005`；初始估计为 0，因此干净路径不会重复）时才符合条件。
3. 不符合条件时发送一条 PLAIN 数据报。符合条件但每 flow 令牌桶不足一个令牌时，发送 PLAIN、增加 `TailQuotaSuppressed`，不排队也不延迟。
4. 否则消耗一个令牌，分配下一个每 flow 每方向 `blockId`（从 0 开始，只对受保护 tail 块递增；不特殊处理 u32 回绕），不等待地连续发送两条数据报：DATA `(tag, blockId, symbolIndex=0, k=1, W=L+2, innerLen=L, 载荷)`，随后 REPAIR `(tag, blockId, row=0, k=1, W=L+2, symbol=innerLen+载荷)`。两条总长均为 `14+L` 字节。对于不超过 2048 字节的载荷，两次发送共用 MsQuic 包装层的两段式 `TrySendDatagram` 路径；若受限发送池已满，包装层直接丢弃该数据报，不阻塞摄取。更大的载荷只走既有异步 PLAIN 发送路径（大 PLAIN 从不做 tail 保护）。
5. 令牌桶初始为满，即 `smallMaxPacketsPerSecond` 个令牌，按该速率连续补充（上限同值），一个令牌覆盖 DATA+REPAIR 这一对。时间使用进程单调毫秒时钟。发送端不保存重传缓冲，也没有定时器、HARQ 或等待修复步骤。

### 6.2 丢包估计

- 发送端复用既有 `FecLossEstimator`（最多 64 个近期观察、z=1.96 的 95% Wilson 上界、单次观察丢包率 >=20% 时触发的突发保护并按 0.85 衰减、上限 0.6）。无观察时估计为初始值，生产路径为 0。
- 客户端与服务端每 250 ms 采样 `MsQuicConnectionStatistics.PacketsSent` 与 `PacketsLost`，取相对上次的差值，把 `(deltaLost, deltaSent)` 传给该连接上所有活跃 flow 方向。发送增量为非正时不产生样本；lost 夹在 `0..deltaSent`。同一 SRTT 样本用于更新之后创建的接收端去重 tombstone 窗口。
- 这是**连接级、粗糙的**估计，包含 ACK/控制包，也不区分 UDP flow 符号；它不是每 block 或每 flow 报告。tail 可能反应不足或过度，尤其低速率 flow；这是 M1 已接受的限制，不是统计保证。

### 6.3 接收与去重

- 解码后的 PLAIN 数据报跳过四字节头部立即交付载荷。适配层已按 tag 选定 flow。
- 对 k=1 编码数据报，接收端先按 5.2 校验 DATA/REPAIR、提取载荷，再检查以 `blockId` 为键的每 flow tombstone 表。先清理过期项。存在未过期项时抑制该数据报并计入重复；这覆盖先 DATA 后 REPAIR、先 REPAIR 后 DATA 或重复副本。清理后表仍达到 256 项上限时，丢弃新副本并计数（`CapacityDrops`），不驱逐活跃 tombstone。否则记录 `blockId -> now + T_small` 并交付载荷：首个来自 DATA 计入 `DirectDelivered`，首个来自 REPAIR 计入 `RecoveredDelivered`。
- `T_small = clamp(SRTT_ms + 25, 50, 300)`，使用平台毫秒时钟。它只是去重窗口；交付绝不等待窗口过期、REPAIR、其他数据报或排序。若两份副本都丢失，该数据报就是丢失；没有重传，也没有超出常规 UDP 尽力而为语义的失败信号。
- 每 flow 计数器覆盖 PLAIN/直接/恢复交付、重复、畸形、外部 tag、不支持的 k、容量与过期 tombstone。适配层入站丢弃会统计畸形或未知 tag 数据报。

## 7. 配置、CLI 与有效值回显

`quicStream.udpFec` 是独立配置节，默认关闭。关闭时不提供 ALPN、不改变 v1 UDP 行为、不分配 tail 状态。M1 的六个字段全部在配置与 CLI 中暴露：

| 配置键 `quicStream.udpFec.*` | 默认 | 范围 / 语义 | CLI 参数 |
|---|---:|---|---|
| `enabled` | `false` | 显式启用；无带内升级 | `--quic-udp-fec` / `--no-quic-udp-fec` |
| `mode` | `tail` | `tail`、`block`、`both`；只实现 `tail`，其他模式由配置校验与运行时解析拒绝 | `--quic-udp-fec-mode <tail\|block\|both>` |
| `smallDatagramBytes` | `128` | `0..1400`；`0` 禁用 tail 重复；有效容量还受 QUIC 数据报大小与 1398 约束 | `--quic-udp-fec-small-bytes <0..1400>` |
| `smallMaxPacketsPerSecond` | `200` | `1..10000`，每 flow 复制对令牌桶 | `--quic-udp-fec-small-pps <1..10000>` |
| `tailMinLoss` | `0.005` | 有限值 `0..0.2`；丢包上界估计达到才触发 | `--quic-udp-fec-tail-min-loss <0..0.2>` |
| `allowPlainFallback` | `false` | 仅客户端；ALPN `0x178` 且未发 bearer 前重试一次 v1 | `--quic-udp-fec-allow-plain-fallback` / `--no-quic-udp-fec-allow-plain-fallback` |

- **M1 范围说明：** 已接受的长远设计还讨论了 block 模式参数（k/r/符号大小/flush/残差/开销/报告/window/buffer 上限）。本 M1 tail 配置均未实现也未暴露这些参数；不要把它们当作已配置或静默默认的功能。本文档不声明完整设计配置面已经接入。
- 客户端：`udpFec.enabled=true` 必须显式同时设置 `quicStream.enableDatagrams=true`；配置校验、CLI 校验与运行时校验都会拒绝 `false`，客户端任何层都不会用 OR 掩盖。客户端配置还拒绝 `http3Exit`，客户端与服务端都拒绝同时启用 `fec` 与 `udpFec`。服务端没有 `enableDatagrams` 配置字段：配置 `udpFec.enabled`（或 TCP `fec.enabled` / `udpExit`）时由 ServerHost 在监听器上开启 DATAGRAM。运行时同样拒绝同时启用两个配置。
- 范围错误、未知字段、JSON 类型错误、未知 mode 字符串及不支持的 block/both 都是 `$.quicStream.udpFec.*` 的解析/校验错误（block/both 在 `mode` 报 `OptionNotAllowed`；客户端缺少 DATAGRAM 在 `$.quicStream.enableDatagrams` 报 `OutOfRange`）。CLI 失败使用 `cli.udp_fec_config_invalid` 并带相同路径；ServerHost 使用 `host.quic_stream_options_invalid`。CLI 参数语法错误、重复或冲突会以退出码 2 结束，不打开配置。
- `check-config` 与 `run` 在 carrier/QUIC-FEC 行之后打印有效行，例如：`quic-udp-fec: enabled=true mode=tail smallDatagramBytes=128 smallMaxPacketsPerSecond=200 tailMinLoss=0.005 allowPlainFallback=false`。CLI 覆盖会反映在该行，被拒绝的值连同上述诊断一起输出。ServerHost 也为有效服务端设置打印同一行。Desktop 在本代码树不暴露这些参数。
- 配置/CLI 接线仅在 ServerHost 与 CLI。不改变 v1 线格式字段或默认行为。

## 8. 交互、失败模式、限制与安全

- **队头/顺序：** 不引入任何队头阻塞或额外排序；UDP 本就无序且可丢包。丢失的 tail 包只有在其唯一副本及时到达时才能恢复；接收端不会为等待另一副本而缓冲。
- **拥塞控制：** 两份副本都是真实 QUIC DATAGRAM 包，经过 MsQuic CC/调度。tail 重复消耗拥塞窗口与带宽，并计入 `PacketsSent`；丢包估计也会观察到包括这些副本在内的连接级丢包。不尝试对 CC 隐藏数据报或替代 QUIC 恢复。持续突发丢包下重复不能保证交付，且可能增加负载。
- **流控/credit：** DATAGRAM 不受流级流控。每 flow tombstone 有界（256），每连接接收队列有界（本配置为 256）；发送池耗尽时丢弃尽力而为的发送。不存在无界的每 tail-block 状态：发送端只保留 `_nextBlockId`、计数器、小型 scratch 符号与固定大小丢失估计器；接收端只保留 tombstone 与计数器。
- **畸形输入：** 严格解码与每 flow 状态绝不向 MsQuic pump 抛出异常；畸形/外部/未知 tag/容量丢弃都会计数并隔离。flow tag 冲突不会别名到活跃 flow；关闭的 tag 在有界窗口内保持隔离。TCP open 在出口授权/连接前被拒绝。
- **准入/认证：** 沿用 bearer 与严格 TLS/主机名校验；无 0-RTT。客户端发出 bearer 字节前检查 DATAGRAM 支持。ALPN 回退范围很窄（仅 bearer 前严格 `0x178`），准入后绝不重放。`udpFec.allowPlainFallback` 或启用 FEC 都不会绕过 UDP allowlist。
- **估计/自适应：** 当前自适应仅由 250 ms 连接统计驱动阈值与速率配额。M1 没有丢包报告帧、每 flow RTT 探测、反馈式修复或块编解码。因此 0–40% 丢包下的 tail 行为是有界复制策略，不是按上限/目标调参的编码方案；量化结论需要后续 benchmark，本文不作声明。
- **CPU/内存：** tail 路径头部使用 stackalloc，每 flow 一个小 scratch 缓冲，无每符号堆分配；k=1 重复路径不执行 GF 运算或 SIMD。更大的二进制/GC 行为未在此测量；不声明 benchmark/A1 结果。

## 9. 验证与证据边界

本页描述当前分支，不是带标签的发布。本 MVP 的本地 Release 验证覆盖：内核线格式编解码与 tail 收发单元测试、Config 解析/回读/校验、CLI/ServerHost 参数映射与有效值回显，以及驱动真实 MsQuic DATAGRAM 准入、UDP-only 拒绝、注入丢包下 tail 保护、原始对端畸形/传输负例与严格 ALPN 回退的原生回环测试。不覆盖 block/both、对端丢包报告、HARQ/重传、跨平台 ARM64、真实互联网丢包轨迹或性能门禁。原生测试使用固定 MsQuic 2.6.5 DLL，并由 `TSUBASHARP_MSQUIC_INTEGRATION=1` 门控；CI 与最终计数由分支评审记录，本静态页面不作保证。

本 M1 当前 tip 的本地 Windows x64 Release 快照（非 CI、非六平台资格验证）：QuicFec 内核 **115/115**（其中 43 个新 UDP 线格式/tail 测试）；Config **331/331**；CLI **135 个测试：125 通过、10 跳过、0 失败**；ServerHost **148 个测试：121 通过、27 跳过、0 失败**；原生 QuicStreams **109/109**，设置 `TSUBASHARP_MSQUIC_INTEGRATION=1` 并使用固定 MsQuic 2.6.5 DLL（含 5 个 UDP-FEC 回环测试）。CLI/ServerHost 跳过项为环境/平台门控测试（原生/HTTP3/L3/ACME/设备路径等），不在本次本地运行范围。仓库检查：文档 **18 对页面、链接全部解析**；项目树 **102 个项目、无已移除旧项目引用**。本 M1 tail 工作未执行 A1、benchmark、远端节点、TUN、抓包或跨平台运行。
