# QUIC-UDP-FEC/1 配置（`ts1-quic-udp-fec/1`）

**状态：实验性 M2，默认关闭，仅支持 UDP。** tail/block 内核与线格式编解码位于 `TsubasaSharp.QuicFec`，MsQuic 适配层、ServerHost 映射与 CLI 参数已在本代码树接入；Desktop 尚未接入。已实现 `udpFec.mode=tail`、`block` 与 `both`；启用后默认 `mode=both` 与 `maxOverheadRatio=1.25`。在默认 0.002 残差目标下，有界校验预算在字节精确丢包率下可对 **完整 k=64 块在 0%–40% 丢包范围内**达到该目标；这是二项分布设计计算，不是实测保证。部分块、更小 k、上界丢包估计以及超出 1.25 预算上限的丢包仍为尽力而为。tail 对符合条件的小型数据报使用 k=1、r=1 重复发送。block/both 使用基于 GF(256) 的系统 Cauchy Reed-Solomon 校验，块包含 1..k 个数据符号，在块关闭时一次性发送校验符号。**没有** HARQ、重传、排序缓冲、每 flow 反馈报告帧或 RTT 探测协议：`UDP_FEC_REPORT` 仍为保留且未实现，`reportIntervalMs` 是保留配置项。丢包自适应使用连接级、粗糙的 MsQuic 统计。本配置是可选的尾部/突发丢包保护，不是提高饱和吞吐的手段，也不提供统计保证；本文不作吞吐或 A1/benchmark 声明。

## 1. 范围与不变式

- 使用真实 QUIC v1 与 TLS 1.3，沿用严格证书/主机名校验、bearer 准入，禁用 0-RTT。ALPN 精确为 `ts1-quic-udp-fec/1`。不提供从 `ts1-quic-stream/1` 的带内升级；线格式变更必须使用新后缀。
- 仅支持 UDP。客户端在任何网络操作前拒绝 TCP open；服务端在占用 flow 槽、调用 authorizer 或 exit connector 前，以既有 `InvalidRequest` 状态拒绝 TCP open。
- UDP 载荷只通过 RFC 9221 DATAGRAM 承载。每条 flow 的客户端发起双向控制流只承载既有 UDP OPEN 请求与两字节状态，不承载编码载荷，也不承载 FEC 控制帧。QUIC 保护 DATAGRAM 完整性，但不保证有序、去重或重传。恢复仅是接收端尽力而为；没有可靠 UDP 回退。
- `ts1-quic-stream/1` 与 `ts1-quic-fec/1` 保持不变。`quicStream.fec.udpFec=true` 仍被 TCP QUIC-FEC/1 拒绝，且不会启用本配置。
- 全部产品逻辑为基于 MsQuic 的自有 C# GF(256)/Cauchy 编解码器，不引入第三方编解码器或新的原生依赖。

## 2. 传输前提、ALPN 与回退

1. 两端必须协商 RFC 9221 DATAGRAM，且 `MaxDatagramSendSize - 12 >= 64`（即 `MaxDatagramSendSize >= 76`）。两端都在 TLS 握手后、打开准入流或发送 bearer 字节之前立即检查。失败对连接是致命的：服务端以 `0x1003` 关闭且不准入；客户端失败关闭且不打开 flow。
2. 仅当 `quicStream.udpFec.enabled=true` 时，服务端才把 `ts1-quic-udp-fec/1` 加入监听器协议。连接选项在握手完成前按对端提供的 ALPN 选择：普通 `ts1-quic-stream/1` 保持监听器配置的 DATAGRAM 策略与常规 `32` 槽接收队列；`ts1-quic-udp-fec/1` 连接按自身 ALPN 启用 RFC 9221 DATAGRAM，接收队列容量为 `256`（`ts1-quic-fec/1` 连接为 `1024`）。因此启用 UDP-FEC 不会给普通 v1 对端授予 DATAGRAM 传输或更大队列。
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
| 2 | maxBlockK | u8 | 配置的 `maxBlockK`（`8..64`，默认 64）。tail `k=1` 不受此下限约束。 |
| 3 | maxParityR | u8 | 配置的 `maxParityR`（`0..96`，默认 96；且 `maxBlockK+maxParityR <= 255`）。 |
| 4..5 | maxSymbolBytes | u16 | 配置的 `maxSymbolBytes`（`64..1400`，默认 1400）。 |

协商要求版本同为 1、flags 有交集、逐字段取最小值并重新校验；交集为空以 `NoCommonCapability` 失败。两端都把协商最小值应用于块大小、校验数量和符号宽度。UDP 配置拒绝协商结果中包含 TCP 支持。

## 4. Flow 呈现、tag 与生命周期

- Accepted 后，UDP 关联由客户端在新的客户端发起双向流上使用既有 v1 UDP OPEN 请求打开，随后是常规两字节状态。本配置只允许 UDP open。
- flow tag 为控制流 QUIC stream ID 的低 24 位，`streamId & 0xFFFFFF`。它不得与待定 flow、活跃 flow 或隔离中的已关闭 tag 冲突。客户端本地冲突时以 `0x2001` abort 新控制流并报告 `Unavailable`；若服务端以 UDP `InvalidRequest` 状态拒绝冲突 flow，客户端将该状态映射为 `InvalidTarget`。服务端拒绝冲突，且不占用 flow 槽、不调用 authorizer/connector。
- 已关闭或失败的 tag 在 `clamp(2 * T_small, 100, 1000)` 毫秒内隔离，其中 `T_small = clamp(SRTT_ms + 25, 50, 300)`，SRTT 在 tag 释放/关闭时读取。每连接在其 5 ms pump 中清理到期隔离项；隔离表达到 `4096` 项时拒绝新 flow tag。服务端在同一 tag 门内原子地移除 flow 并记录其隔离 tag。入站数据报头部畸形、tag 未知或已关闭时被丢弃并计数，绝不创建 flow 状态。入站数据报按头部 24 位 tag 路由并做防御性解码。
- 既有 UDP allowlist authorizer 与 UDP exit connector 不变。启用本配置不会打开 UDP allowlist 拒绝的出口；未配置 `udpExit` 时 authorizer 仍拒绝全部。

## 5. 线格式（RFC 9221 DATAGRAM 载荷）

所有整数均为大端。

### 5.1 kind 与头部

| kind | 布局 | 载荷长度 L 时总字节 | 说明 |
|---:|---|---|---|
| `0` PLAIN | `u8 kind=0; u24 flowTag` + 原始载荷 | `4 + L` | 干净、大包、配额受限、不符合条件或超出可编码容量的数据报。无 FEC 元数据。 |
| `1` DATA | `u8 kind=1; u24 flowTag; u32 blockId; u8 symbolIndex; u8 blockK; u16 blockW; u16 innerLen` + 原始载荷 | `14 + L` | 载荷不补齐，`innerLen=L`。tail 发送 `symbolIndex=0, k=1, W=L+2`。block 模式立即发送 `k=0, W=0` 的 DATA；最终 `k,W` 从 REPAIR 获知。 |
| `2` REPAIR | `u8 kind=2; u24 flowTag; u32 blockId; u8 parityRow; u8 blockK; u16 blockW` + W 字节符号 | `12 + W` | 符号头两字节为 `u16 innerLen`；其后是 `innerLen` 字节载荷，再以零补齐至 W。tail 使用 `row=0, k=1, W=L+2`，为原始系统副本。block 校验对 `k>=2` 使用 GF(256) Cauchy 行及最终 `k,W`。 |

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

`blockId` 是每 flow、每方向由 tail 与 block 编码共享的计数器；PLAIN 不消耗 id。

### 5.2 严格解码规则

- 对畸形输入的解码绝不抛出异常。未知 kind、截断、头部字段超出协议限制（`k <= 64`、`W <= 1400`、`W >= 2`、`W != 1`）、`k/W` 只知其一、`symbol >= 64`、已知 k 时 `symbol >= k`、已知 W 时 `innerLen > W - 2`、parity row `>= 96` 或 `>= 255-k`，以及总长度不等于上述精确值的情况，全部拒绝。
- DATA 的数据报长度必须等于 `14 + innerLen`；W 非零时 `innerLen <= W - 2`。块形状未知前，DATA 头部可声明 `k=0, W=0`。REPAIR 的 `k` 为 1..64，`W` 为 2..1400，数据报长度必须等于 `12 + W`，嵌入内部长度必须 `<= W - 2`。k=1 时发送端总是令 `innerLen = W - 2`；接收端在 k=1 快速路径强制该等式。
- 接收端应用协商/有效上限：k 超过有效最大值的编码数据报计入 `UnsupportedBlockDrops`；畸形字段、块形状不一致或非法 symbol 索引计入 `MalformedDrops`/`BlockConflicts`。形状不一致绝不调整已存状态大小。PLAIN 与编码数据报在 flow 接收器两条路径都会拒绝与接收器 tag 不符的数据报并单独计数；正常适配层路由在入站丢弃未知 tag。
- 不使用 CRC：完整性由 QUIC AEAD 保证。任何畸形数据报都不得向 MsQuic 回调抛出异常、阻塞其他 flow 或绕过内存账本。

## 6. 保护算法

### 6.1 尾部重复（`mode=tail`，或 `mode=both` 中的小数据报）

1. 适配层拒绝超大载荷：`L > min(UdpOptions.MaxDatagramPayloadBytes, 65507, MaxDatagramSendSize - 4)` 被丢弃（尽力而为，绝不分片）。此处沿用既有 UDP 载荷设置，默认 65507。
2. 有效 tail 容量为 `min(smallDatagramBytes, effectiveMaxSymbolBytes - 2, MaxDatagramSendSize - 12 - 2)`（`smallDatagramBytes=0` 时为零），其中 `effectiveMaxSymbolBytes = min(配置 maxSymbolBytes, 协商 maxSymbolBytes, 1400, MaxDatagramSendSize - 12)`。仅当 `L` 不超过该容量、`smallDatagramBytes > 0` 且发送端丢包上界估计达到 `tailMinLoss`（默认 `0.005`；初始估计为 0，因此干净路径不会重复）时才符合条件。
3. 不符合条件时发送一条 PLAIN 数据报。符合条件但每 flow 令牌桶不足一个令牌时，发送 PLAIN、增加 `TailQuotaSuppressed`，不排队也不延迟。
4. 否则消耗一个令牌，分配下一个编码 `blockId`，不等待地连续发送两条数据报：DATA `(tag, blockId, symbolIndex=0, k=1, W=L+2, innerLen=L, 载荷)`，随后 REPAIR `(tag, blockId, row=0, k=1, W=L+2, 符号=innerLen+payload，即第 0 行为原始副本)`。两条总长均为 `14+L` 字节。对于不超过 2048 字节的载荷，适配层使用两段式 `TrySendDatagram` 受限发送池路径；发送池满时包装层直接丢弃该数据报，不阻塞。更大的载荷只走既有异步 PLAIN 路径，从不做 tail 保护。
5. 令牌桶初始为满，即 `smallMaxPacketsPerSecond` 个令牌，按该速率连续补充（上限同值），一个令牌覆盖 DATA+REPAIR 对。时间使用进程单调毫秒时钟。

### 6.2 自适应块校验（`mode=block`，以及 `mode=both` 中的非 tail 数据报）

1. 仅当发送端丢包估计达到 `tailMinLoss` 且 `L <= effectiveMaxSymbolBytes - 2` 时，载荷进入 block 模式；否则发送 PLAIN。在 `both` 中，不超过有效 tail 容量的载荷总是走 tail 路径（配额耗尽或低于阈值时退回 PLAIN）。估计为 0 时，干净流量保持 PLAIN 且不分配块状态。
2. 符合条件的载荷立刻作为 DATA 符号追加到每 flow 每方向的开放块中。DATA 立即发送，头部为 `blockK=0, blockW=0`、`innerLen=L`，绝不等待校验。块在达到有效 `maxBlockK` 个数据符号时同步关闭，或在首符号之后经过 `blockFlushMs` 后的 `Send`/`Tick` 关闭。关闭时计算 `W = max(2+L_i)`，把已存符号零补齐至 W，并以最终 `k,W` 写出各 REPAIR 头部。
3. 校验行数在关闭时由 `FecRedundancy.ChooseRepairCount(k, lossEstimate, targetResidual, effectiveMaxParityR, maxOverheadRatio)` 决定：选择使二项分布块/校验失败概率不超过 `targetResidual` 的最小 r，同时受校验上限、`floor(maxOverheadRatio * k)` 及 `255-k` 约束。若关闭时估计为 0，则 r=0、不发送校验。每个 REPAIR 行只发送一次；没有 HARQ、重传、按接收状态反馈或关闭后的发送端保留。在 k=64、精确丢包估计且 targetResidual=0.002 时，5% 丢包所需最小 r 为 10，10% 为 17，20% 为 31，40% 为 70，因此 0–40% 可达到目标；默认 `maxOverheadRatio=1.25` 在 k=64 时允许 r 最大到 80，而 0.25 只允许 r≤16，从 10% 丢包起就无法达到目标。1.25 上限并不能让所有 k/丢包组合都达到 0.002：40% 丢包时 k=8..35 在上限内全部失败（例如 k=8 取 r=10 时失败概率 0.057647；k=32 取 r=40 时为 0.002697），而 k=64 取 r=70 时为 0.001593。由于默认 `blockFlushMs`（5 ms）会刷新部分块，低速率 flow 往往以更小 k 关闭，因此完整块表格是完整 k=64 块的设计点，不是逐 flow 丢包保证。估计值是 95% Wilson 上界（加突发保护），所以实际 r 可能比字节精确值高出数行：8 个 13/64 丢包块得到估计 ≈0.240126、r=37（而非 31）；40% 丢包下 512 符号窗口估计 ≈0.449，r 被上限截到 80（而非 70）。50% 丢包时 k=64、r=80 的失败概率 ≈0.07817，即使放开到完整 maxParityR=96（超出 1.25 上限）也约 0.004437，因此该处 0.002 目标不可达，保护为尽力而为。`UdpFecSender.TargetUnmetBlocks` 统计 `ChooseRepairCount` 报告有界预算无法达到 `targetResidual` 的每个已关闭块；调用方不得把尽力而为的最大校验量当作达到目标。零校验预算（`maxParityR=0` 或 `maxOverheadRatio=0`，以及 `floor(ratio*k)` 为 0 的比值）在非零丢包下报告 `targetMet=false` 并递增该计数；只有零丢包才视为 r=0 达到目标。
4. `k>=2` 时，校验行 `row` 为系统 GF(256) Cauchy 码 `p[row] = sum_i coeff(k,row,i) * d[i]`，系数 `coeff(k,row,i) = inverse(row xor (255 - k + i))`，使用校验序列/行标识 `0..r-1` 与主多项式 `0x11D`。`k=1` 时校验行 0 是补齐后符号的原始系统副本（与 tail 线格式一致），不做 Cauchy 乘法。编解码与有限域运算为自有 C# 实现（GF(256) 查表，支持 AVX2 nibble 路径，否则标量回退）。
5. 发送端不保留已发送载荷，不处理 ACK/NACK/报告，也不重试。每个编码数据报都是独立尽力而为的 DATAGRAM，可能丢失。

### 6.3 丢包估计

- 发送端复用既有 `FecLossEstimator`（类默认窗口为 64 个观察，而生产 UDP-FEC 适配层为每个 flow 发送端传入 `lossWindowBlocks: 8`；z=1.96 的 95% Wilson 上界、单次观察丢包率 >=20% 时触发的突发保护并按 0.85 衰减、上限 0.6）。无观察时估计为初始值，生产路径为 0。参数变化只影响后续关闭决策，绝不改写已关闭块。
- 客户端与服务端每 250 ms 采样 `MsQuicConnectionStatistics.PacketsSent` 与 `PacketsLost`，取相对上次的差值，把 `(deltaLost, deltaSent)` 传给该连接上所有活跃 flow 发送端。发送增量为非正时不产生样本；lost 夹在 `0..deltaSent`。同一 SRTT 样本用于更新之后创建的接收端状态期限。
- 这是**连接级、粗糙的**估计，包含 ACK/控制包，不区分 UDP flow 符号或单个块；它不是保留的 `UDP_FEC_REPORT` 帧。没有每 flow 报告、每块反馈、HARQ 或 RTT 探测。tail/block 模式可能反应不足或过度，尤其在低速 flow 或丢包集中在其他 flow 时；这是已接受的 M2 限制，不是统计保证。

### 6.4 接收、恢复与期限

- PLAIN 数据报的 tag 与接收器一致时跳过四字节头部立即交付载荷；外部 tag 被计数并丢弃。
- **tail k=1 快速路径（无活跃块状态）：** 校验 DATA 的 `symbolIndex=0, W=innerLen+2` 或 REPAIR 的 `row=0, W=innerLen+2`，提取载荷，再检查以 `blockId` 为键的每 flow tombstone 表。先清理过期项。存在未过期项时抑制该数据报并计入重复（覆盖先 DATA 后 REPAIR、先 REPAIR 后 DATA 或重复副本）。清理后表仍达到 256 项上限时，丢弃新副本并计数 `CapacityDrops`；不驱逐活跃 tombstone。否则记录 `blockId -> now + T_small` 并交付载荷：首个来自 DATA 计入 `DirectDelivered`，首个来自 REPAIR 计入 `RecoveredDelivered`。`T_small = clamp(SRTT_ms + 25, 50, 300)`。交付不等待任何东西。
- **块路径：** 每个 DATA 符号到达时立即直接交付（尽力而为，不等待校验或排序）。接收端同时按 flow tag 与 `blockId` 在受限块状态中保留副本，保留状态计入内存账本。块最终 `k,W` 从首条 REPAIR 或已知形状 DATA 获知；之后形状冲突被拒绝，不调整状态大小。每个接收端最多跟踪 `maxBlocksAhead` 个活跃块。已知 `k` 后，块在所有 k 个 DATA 到达时、或更早由解码恢复缺失符号时完成，或到达期限 `T_block = clamp(2 * SRTT_ms + blockFlushMs, 80, 500)` ms 时到期；`k` 未知时状态保留到 REPAIR 给出形状或期限到期。完成/到期即释放内存，完成还会留下受限 tombstone 以在有效期内抑制迟到的重复 DATA/校验。活跃块容量或账本无法保留某个 DATA 符号时，该载荷直接交付且不保留状态，同时把 block id 记入每 flow 有界关闭块环（`1024` 项）；之后该 id 的 REPAIR 被丢弃而不创建状态。tombstone 过期后，关闭块或过旧块的 DATA 仍直接尽力而为交付，不保留状态、不计入 credit，而之后 REPAIR 被丢弃。这防止后续校验解码并重复交付已经直接交付的符号。
- 当块至少缺失一个 DATA 符号且接收端已有至少 `missing` 条互异校验行（方程足够）时，在 GF(256) 上执行 Cauchy 擦除解码。恢复出的 `innerLen` 校验为 `<= W-2`；每个缺失符号只按其载荷交付一次。已直接交付的符号不会再次交付。解码 scratch 在使用前计入同一账本，结束后释放。每块最多允许两次解码尝试；方程不足时只等待期限内的更多 DATA/REPAIR。到期/Tick 释放状态（`BlocksExpired`/`BlocksFailed`）；之后到达的 REPAIR 被丢弃（`OutOfWindowDrops`），而之后的 DATA 仍直接尽力而为交付且不保留状态。若 tail 的两份副本均丢失，或块丢符号超过校验能力，这些载荷无法交付：UDP 语义仍为尽力而为，绝不重传。
- k=1 的块关闭（例如仅含单符号的 flush 块）沿用同一 k=1 快速路径/原始副本约定。k=1 REPAIR 补全已有状态时计入 `BlocksDecoded`，若 DATA 缺失则交付载荷。
- 每 flow 计数器覆盖 PLAIN/直接/恢复交付、重复、畸形、外部 tag、不支持的 k、容量/内存丢弃、过期/失败块、解码失败、冲突与窗口外丢弃。适配层入站丢弃计入畸形或未知 tag 数据报。未知 flow tag 的 REPAIR 绝不创建 flow 状态。

## 7. 配置、CLI 与有效值回显

`quicStream.udpFec` 是独立配置节，默认关闭。关闭时不提供 ALPN、不改变 v1 UDP 行为、不分配 FEC 状态。M2 的全部字段都在配置与 CLI 中暴露：

| 配置键 `quicStream.udpFec.*` | 默认 | 范围 / 语义 | CLI 参数 |
|---|---:|---|---|
| `enabled` | `false` | 显式启用；无带内升级 | `--quic-udp-fec` / `--no-quic-udp-fec` |
| `mode` | `both` | `tail`、`block` 或 `both`，均已实现；`both` 对不超过 `smallDatagramBytes` 的载荷走 tail，其余走自适应块校验 | `--quic-udp-fec-mode <tail\|block\|both>` |
| `smallDatagramBytes` | `128` | `0..1400`；`0` 禁用 tail 重复；有效容量还受符号宽度与 QUIC 数据报大小约束 | `--quic-udp-fec-small-bytes <0..1400>` |
| `smallMaxPacketsPerSecond` | `200` | `1..10000`，每 flow 复制对令牌桶 | `--quic-udp-fec-small-pps <1..10000>` |
| `tailMinLoss` | `0.005` | 有限值 `0..0.2`；tail 或 block 编码所需的丢包上界估计阈值 | `--quic-udp-fec-tail-min-loss <0..0.2>` |
| `allowPlainFallback` | `false` | 仅客户端；ALPN `0x178` 且未发 bearer 前重试一次 v1 | `--quic-udp-fec-allow-plain-fallback` / `--no-quic-udp-fec-allow-plain-fallback` |
| `maxBlockK` | `64` | `8..64`；有效上限取配置与协商最小值 | `--quic-udp-fec-block-k <8..64>` |
| `maxParityR` | `96` | `0..96`；`maxBlockK+maxParityR <= 255`；有效上限取配置与协商最小值 | `--quic-udp-fec-parity-r <0..96>` |
| `maxSymbolBytes` | `1400` | `64..1400`；有效上限还受 `MaxDatagramSendSize-12` 约束 | `--quic-udp-fec-symbol-bytes <64..1400>` |
| `blockFlushMs` | `5` | `1..20` ms，从首 DATA 符号起计；也参与 `T_block` | `--quic-udp-fec-block-flush-ms <1..20>` |
| `targetResidual` | `0.002` | 有限值 `0.0001..0.05`；决定 r 的二项分布残差目标 | `--quic-udp-fec-target-residual <0.0001..0.05>` |
| `maxOverheadRatio` | `1.25` | 有限值 `0..1.25`；将 r 限制为不超过 `floor(ratio*k)`；默认在 k=64 时允许 r 最大到 80，并在精确 40% 丢包/0.002 下对完整 k=64 块取 r=70 | `--quic-udp-fec-max-overhead-ratio <0..1.25>` |
| `reportIntervalMs` | `50` | `20..200`；为未来 `UDP_FEC_REPORT` **保留**，M2 运行时不使用 | `--quic-udp-fec-report-interval-ms <20..200>` |
| `flowWindowBytes` | `1048576` | `262144..16777216`；每 flow 接收账本上限（块、符号、tombstone、解码 scratch） | `--quic-udp-fec-flow-window-bytes <262144..16777216>` |
| `connectionWindowBytes` | `8388608` | `1048576..67108864`；每连接共享接收账本，且 `>= flowWindowBytes` | `--quic-udp-fec-connection-window-bytes <1048576..67108864>` |
| `maxBlocksAhead` | `8` | `1..32`；每 flow 接收端最多活跃块状态数 | `--quic-udp-fec-max-blocks-ahead <1..32>` |

- **范围说明：** `UDP_FEC_REPORT`（线类型 0x06）以及每块/每 flow 反馈保留给未来工作，尚未实现。丢包估计仅为 6.3 节的连接级粗糙采样。`reportIntervalMs` 被接受并回显以保持配置前向兼容，但当前运行时尚无效果。
- 客户端：`udpFec.enabled=true` 必须显式同时设置 `quicStream.enableDatagrams=true`；配置校验、CLI 校验与运行时校验都会拒绝 `false`，客户端任何层都不会用 OR 掩盖。客户端配置还拒绝 `http3Exit`，客户端与服务端都拒绝同时启用 `fec` 与 `udpFec`。服务端没有 `enableDatagrams` 配置字段：ServerHost 仅在配置 `udpExit` 时为普通 v1 设置 `EnableDatagrams`（`EnableDatagrams = udpExit is not null`），TCP-FEC 与 UDP-FEC 连接只通过各自按 ALPN 选择的连接选项启用 DATAGRAM。运行时接受服务端 `udpFec.enabled=true` 且不要求监听器级 `EnableDatagrams`；运行时拒绝同时启用两个 FEC 配置。服务端校验 `MaxConcurrentSessions * udpFec.connectionWindowBytes <= receiveWindowBudgetBytes`；客户端校验其 UDP-FEC 连接窗口不超过默认接收窗口预算。
- 范围错误、未知字段、JSON 类型错误及未知 mode 字符串都是 `$.quicStream.udpFec.*` 的解析/校验错误（客户端缺少 DATAGRAM 在 `$.quicStream.enableDatagrams` 报 `OutOfRange`）。CLI 失败使用 `cli.udp_fec_config_invalid` 并带相同路径；ServerHost 使用 `host.quic_stream_options_invalid`。CLI 参数语法错误、同一选项重复或冲突会以退出码 2 结束，不打开配置。
- `check-config`、`run` 与 ServerHost 在 carrier/QUIC-FEC 行之后打印一条有效行，double 使用不变区域 `R` 格式，例如：`quic-udp-fec: enabled=false mode=both smallDatagramBytes=128 smallMaxPacketsPerSecond=200 tailMinLoss=0.005 maxBlockK=64 maxParityR=96 maxSymbolBytes=1400 blockFlushMs=5 targetResidual=0.002 maxOverheadRatio=1.25 reportIntervalMs=50 flowWindowBytes=1048576 connectionWindowBytes=8388608 maxBlocksAhead=8 allowPlainFallback=false`。CLI 覆盖会反映在该行，被拒绝的值连同上述诊断一起输出。Desktop 在本代码树不暴露这些参数。
- 配置/CLI 接线仅在 ServerHost 与 CLI。不改变 v1 线格式字段；本配置保持默认关闭，启用后的默认值为 mode=both 与 maxOverheadRatio=1.25。

## 8. 交互、失败模式、限制与安全

- **队头/顺序：** 不引入任何队头阻塞或额外排序；UDP 本就无序且可丢包。tail 交付最先到达的副本并抑制后续副本。block 模式立即交付 DATA，在块期限内保留受限状态恢复缺失 DATA，绝不为等待校验而延迟或重排交付。恢复只对期限内被重建且校验行到达的缺失符号有效；tail 两份副本均丢或块丢符号超出校验能力时，这些载荷仍然丢失。
- **拥塞控制：** 每个 DATA/REPAIR 都是真实 QUIC DATAGRAM 包，经过 MsQuic CC/调度。重复与校验消耗拥塞窗口与带宽，并计入 `PacketsSent`；丢包估计也会观察到包括这些编码数据报在内的连接级丢包。不尝试对 CC 隐藏数据报或替代 QUIC 恢复。持续丢包下编码不能超过信道容量，额外校验还可能增加负载。
- **流控/credit：** DATAGRAM 不受流级流控。接收内存在分配前受硬性约束：每 flow 窗口与一个共享的每连接 `FecReceiveCredit` 账本为每个活跃块预留元数据（`1024` 字节加 `kMax+rMax` 槽的指针数组、`DataLengths` 数组头及其 `kMax` 个 ushort 项）、每个已存数据/校验符号、tail tombstone（每项 `32` 字节，每 flow 最多 `256` 项）及解码 scratch。每个已存数据/校验符号按其 `ArrayPool<byte>.Shared` 桶大小计费（不低于所请求符号宽度的最小 2 的幂，最小 16 字节；例如 1102 字节符号按 2048 字节计费）再加 `32` 字节开销，解码 scratch 也在租用前按其 2 的幂桶大小预留。这些上限约束的是计费字节，而计费字节不小于实际租用的数组字节，因此桶取整不会让存活数组突破每 flow/每连接账本上限。`maxBlocksAhead` 限制活跃块数。关闭块环元数据（每 flow 最多 `1024` 个 id）、隔离表（每连接最多 `4096` 个 tag）与小字典/对象开销在结构上有界，但不计入字节账本。账本耗尽时，新编码状态被丢弃（`MemoryDrops`）或 flow 直接交付 DATA 且不保留解码状态；任何结构都不会无界增长。连接账本大小为 `connectionWindowBytes`，所有挂接接收器共享。发送池耗尽时丢弃尽力而为发送。发送端块状态仅一个可复用缓冲 `effectiveMaxBlockK * effectiveMaxSymbolBytes`，加校验 scratch 与长度表，不保留已关闭块缓冲。
- **畸形输入：** 严格解码与每 flow 状态绝不向 MsQuic pump 抛出异常；畸形、形状冲突、外部、未知 tag 与超额输入都被丢弃/计数并隔离。状态创建前检查内存账本。flow tag 冲突不会别名到活跃 flow；关闭的 tag 在定期清理的有界窗口内保持隔离，隔离表满时拒绝新 tag。TCP open 在出口授权/连接前被拒绝。
- **准入/认证：** 沿用 bearer 与严格 TLS/主机名校验；无 0-RTT。客户端发出 bearer 字节前检查 DATAGRAM 支持。ALPN 回退范围很窄（仅 bearer 前严格 `0x178`），准入后绝不重放。`udpFec.allowPlainFallback` 或启用 FEC 都不会绕过 UDP allowlist。
- **估计/自适应：** 自适应仅限 `tailMinLoss` 阈值、tail 令牌桶、关闭时依据连接级统计选择的自适应校验数量，以及接收端按 RTT 缩放的期限。M2 没有对端报告帧、每块 ACK/HARQ、RTT 探测或重传。0–40% 丢包下为有界尽力而为编码，不是经过上限调优或统计保证的方案；量化性能结论需要单独 benchmark，本文不作声明。
- **CPU/内存：** tail 路径头部使用 stackalloc 与每 flow 小型 scratch。block 模式把每个准入符号复制到受限的每 flow 块缓冲，并用 GF(256) Cauchy 编解码器计算校验；接收端把每个准入符号存入从 ArrayPool 租用的缓冲（在块完成、过期、失败或释放时归还）并计入账本，解码 scratch 同样池化。符号按 2 的幂 ArrayPool 桶大小而非逻辑符号长度计费；归还的数组默认不做清零（`clearArray` 为 false）以避免逐符号开销，因此之前收到的载荷字节可能残留在池化缓冲中直到被覆盖或释放，但接收账本仍约束保留量。发送端每次 250 ms 观察时缓存 Wilson 丢包估计，不再逐数据报重算；适配层每 flow 缓存发送委托；接收端在收包路径上至多每 2 ms 扫描一次过期状态，5 ms 泵仍驱动 Tick 过期清理。本文不作 benchmark、吞吐或 GC 结论。

## 9. 验证与证据边界

本页描述当前分支，不是带标签的发布。M2 的本地 Release 验证覆盖：内核 GF(256)/Cauchy 编解码、UDP 线格式严格解码与 fuzz、tail 与 block 收发确定性测试（丢包恢复、乱序/重复抑制、自适应校验上限、过期/不重传、冲突、随机畸形数据报、共享/每 flow 账本与并发 Dispose、关闭块迟到 DATA 与直接 DATA 溯源）、Config 解析/回读/校验、CLI/ServerHost 参数解析、映射与有效值回显，以及驱动真实 MsQuic DATAGRAM 准入、UDP-only 拒绝、注入丢包下 tail 保护、协商上限下真实适配层 block DATA/REPAIR、原始对端传输负例、严格 ALPN 回退、UDP-FEC 监听器上的按 ALPN DATAGRAM 隔离、畸形 hello 处理与有界隔离 tag 生命周期的原生回环测试。不覆盖对端丢包报告、HARQ/重传、`UDP_FEC_REPORT`、跨平台 ARM64、真实互联网丢包轨迹或性能门禁。原生测试使用固定 MsQuic 2.6.5 DLL，并由 `TSUBASHARP_MSQUIC_INTEGRATION=1` 门控；CI 与最终计数由分支评审记录，本静态页面不作保证。

本 M2 当前评审修复 tip 的本地 Windows x64 Release 快照（非 CI、非六平台资格验证）：QuicFec 内核 **178/178**；Config **332/332**；CLI **135 个测试：125 通过、10 跳过、0 失败**；ServerHost **157 个测试：127 通过、30 跳过、0 失败**；原生 QuicStreams **127/127**，设置 `TSUBASHARP_MSQUIC_INTEGRATION=1` 并使用固定 MsQuic 2.6.5 DLL（含 10 个 UDP-FEC 回环测试）。CLI/ServerHost 跳过项为环境/平台门控测试（原生/HTTP3/L3/ACME/设备路径等），不在本次本地运行范围。本 M2 工作未执行 A1、benchmark、远端节点、TUN、抓包或跨平台运行。
