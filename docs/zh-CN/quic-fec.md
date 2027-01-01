# QUIC-FEC/1 profile（`ts1-quic-fec/1`）

**状态：实验性、默认关闭的 TCP profile。** TCP 编码数据报可靠层（CDRL）已在 `Lingran.QuicFec` 实现，并通过显式配置接入 `Lingran.QuicStreams`、ServerHost 与 CLI（仅 CLI 与 ServerHost；未接入 Desktop）。UDP CDF **未实现**：本 profile 仅支持 TCP，UDP 关联失败关闭。本文记录当前代码实现的线格式契约，不作吞吐声明，也尚未有封存的 A1 基准。

## 1. 范围与不变量

- 真实 QUIC v1 + TLS 1.3，沿用严格证书/主机名校验、Bearer 准入与禁用 0-RTT；ALPN 精确为 `ts1-quic-fec/1`。旧 `ts1-quic-stream/1` 无带内升级路径；线格式变化必须递增后缀。
- 每条 TCP 出口流仍是客户端发起的双向 QUIC stream，使用不变的 `TcpExitProtocol` 打开请求和 2 字节状态。`Success` 之后该 stream **只**承载 FEC 控制帧；应用字节与修复符号走同连接的 RFC 9221 DATAGRAM。
- `ts1-quic-stream/1` 保持不变且仍是默认。QUIC-FEC/1 对端不得在 flow 中混入原始 stream 载荷。
- DATAGRAM 由 QUIC 保证完整性，但 QUIC 不重传、不排序、不去重；可靠、有序、去重、credit 与 FEC 均由 CDRL 负责。
- 接收端绝不跳过缺失字节伪造进展。TCP 数据无法恢复时 flow 失败，绝不表现为干净 EOF。
- 产品逻辑全部为基于 MsQuic 的 C#。UDP 模式 `2`、`fec.udpFec=true` 以及该 profile 下的 UDP 关联均不支持。

## 2. 传输前提、ALPN 与回退

1. 两端必须启用 DATAGRAM；服务端仅在 `quicStream.fec.enabled=true` 时把 `ts1-quic-fec/1` 加入监听 ALPN。
2. TLS 握手后、打开准入流之前，两端立即检查已协商 DATAGRAM 且 `MaxDatagramSendSize - 20 >= 64`。不满足则该连接致命失败（服务端以 `0x1003` 关闭）：不发送 bearer、不打开 flow、不调用出口授权器/连接器。FEC 启用的服务端对所有连接（含纯 v1 会话）使用 `1024` 的 MsQuic 接收 datagram 队列容量；纯 v1 的线格式行为不变。
3. 仅当配置 `fec.allowPlainFallback=true`，且首次严格 ALPN 握手在发送任何 bearer 字节之前因 `no_application_protocol`（`0x178`）失败时，客户端才用 `ts1-quic-stream/1` 重试一次。其他任何失败、以及发送 bearer/准入后的失败，绝不回退或重放 flow。

## 3. 准入流（stream 0）与能力协商

除特别说明外均为大端整数。

1. 客户端打开双向 stream 0，写入不变的 v1 admission 请求前导，紧接 6 字节 `FecHello`，然后 FIN。
2. 服务端读取并校验 admission 前导后**立即认证**，在此之前不读取、不解释 hello。认证失败：回复 1 字节 `0x01`（Rejected）并以 `0x1001` 关闭，不读取 hello。格式错误/提前结束沿用既有准入失败规则。
3. 认证成功后，服务端读到 FIN 之前恰好 6 字节 hello；过短、过长或非法记录按协议违规以 `0x1003` 关闭。认证通过但无共同 TCP FEC 能力时，回复 1 字节 `0x02`（AdmissionCapabilityMismatch）并以 `0x1003` 关闭。
4. 成功响应：1 字节 `0x00`（Accepted）+ 6 字节协商后的 server hello + FIN。server hello 等于协商结果，而非仅是服务端单方能力。
5. 客户端校验响应字节、解码并校验 server hello、再次执行协商，要求结果等于 server hello 且含 TCP 能力；否则按安全/协商失败处理。

### FecHello（6 字节）

| 偏移 | 字段 | 类型 | 规则 |
|---:|---|---|---|
| 0 | version | u8 | 必须为 `1`。 |
| 1 | flags | u8 | bit0=`TCP_FEC`，bit1=`UDP_FEC`，bit2=`FeedbackV2`（要求 SYNC/REPORT_V2 因果反馈语义）；其他保留位必须为 0；零 flags 对协商非法。 |
| 2 | maxBlockK | u8 | 8..64，取双方最小值。 |
| 3 | maxParityR | u8 | 0..96，取双方最小值。 |
| 4..5 | maxSymbolBytes | u16 | 64..1400，取双方最小值。 |

协商要求 version 均为 1、flow 类型位交集不能为空（否则 `NoCommonCapability`）、字段逐项取最小并再次校验。当协商出的 flow 类型位包含 TCP FEC（bit0）时，双方还必须提供 `FeedbackV2`（bit2，否则 `MissingFeedbackV2` 并准入失败关闭），因为 SYNC/REPORT_V2 仅在该能力下有效，未提供 bit2 的对端不得在同一 ALPN 下收到或接受模糊线帧。仅 UDP 的 profile 使用 PLAIN/DATA/REPAIR 帧，无需 `FeedbackV2` 即可协商（其 UDP_FEC_REPORT 仍保留未实现）。

## 4. Flow 呈现

- Accepted 后，后续每条客户端双向 stream 仍以不变的 flow open 开头：TCP `TcpExitProtocol.EncodeRequest`（9 或 21 字节），服务端回复既有 2 字节状态（`[1, status]`）。失败时发送正常失败状态且不创建 FEC flow。
- 成功 TCP flow 的 `flowId = 控制流 QUIC stream ID 低 32 位`。服务端在 FEC profile 下直接以 `InvalidRequest`/不可用拒绝 UDP open，不调用 authorizer 或出口 connector；客户端也拒绝打开 UDP 关联并返回 `Unavailable`，不调用自身 authorizer。
- `flowId` 在单连接内唯一；未知/已关闭/方向不符的 DATAGRAM 丢弃。flow 的配置符号大小在生命周期内固定为 `min(本地 MaxSymbolBytes, 协商 MaxSymbolBytes, MsQuic MaxDatagramSendSize - 20)`，且至少 64 字节。所有 flow 尺寸的块及其 REPAIR 符号使用该 W。唯一例外是单短符号块：计时器触发的纯部分块（只有一个短数据符号、尚无完整符号），或写完成时没有打开块且只剩待发部分字节所形成的单符号末块。该块及其 REPAIR 符号使用等于其数据长度的块内 W（1..flow W），其唯一数据符号长度为完整 W；W 始终在每条 DATAGRAM 头中携带，且同一块内必须一致。

## 5. 线格式

### 5.1 DATAGRAM 头（20 字节，RFC 9221 载荷）

| 偏移 | 字段 | 类型 | 含义 |
|---:|---|---|---|
| 0 | version | u8 | `1`，否则丢弃。 |
| 1 | type | u8 | `1` DATA，`2` REPAIR，否则丢弃。 |
| 2 | mode | u8 | `1` TCP（CDRL），`2` UDP（保留，未实现），否则丢弃。 |
| 3 | blockK | u8 | 0..协商 maxBlockK；DATA 在 k 未定时可填 0；REPAIR 必须填最终 k，且与已学到的 k 一致。 |
| 4..7 | flowId | u32 | 控制流 stream ID 低 32 位。 |
| 8..11 | blockId | u32 | 每 flow 每方向从 0 递增。 |
| 12..13 | symbolIndex | u16 | DATA：0..k-1；REPAIR：`k + paritySeq`，paritySeq 从 0 起且块内唯一。 |
| 14..15 | symbolBytes | u16 | 逻辑符号大小 W，1..协商 maxSymbolBytes，块内固定。 |
| 16..17 | dataLen | u16 | DATA：1..W；REPAIR：0。 |
| 18..19 | reserved | u16 | 必须为 0。 |

- 总长必须等于 `20 + (DATA ? dataLen : symbolBytes)`。
- DATA 参与编码时零填充到 W；在 flow 尺寸的块中，只有发送方向的最后一个符号可短于 W；k 已知时非末尾 DATA 必须 `dataLen == W`。在单短符号块（k=1）中，其唯一数据符号和 REPAIR 符号都使用块内 W，且 `dataLen == W`；因此每个已关闭的 k=1 块都恰好携带一个 W 字节完整符号。完全没有数据的发送方向使用下方空 FIN 哨兵，不产生块。
- REPAIR 载荷为 W 字节奇偶符号。未知/保留字段非零、长度不符、索引/W/blockK 冲突、重复 parity 行、超出 k、块交付后再现状态等，按丢弃计数或 flow 失败处理，不得以异常打崩 MsQuic pump。
- 块 k 由首个非零 DATA blockK 或 BLOCK/REPAIR 元数据确定，之后不得改变；出现 >=k 的 data/parity 位即协议违规。所有块处理均有边界防御，畸形输入不能越界访问分配数组。

### 5.2 控制帧（Success 后的可靠 flow stream）

```text
u16 frameLen   // 前缀后的 payload 字节数，2..4096
u8  type
u8  flags      // 必须为 0
body[frameLen - 2]
```

| type | 名称 | body（大端） | 规则 |
|---:|---|---|---|
| `0x01` | FIN | `u32 lastBlockId; u16 lastSymbolIndex; u16 lastDataLen; u16 reserved`（10 B） | 结束本发送方向；`lastDataLen` 为最后块最后符号长度 1..W；`lastSymbolIndex = k-1`；reserved=0。 |
| `0x02` | ABORT | `u32 errorCode`（4 B） | 对端 flow 中止；适配器送入内核并以该错误码使 flow 失败，返回 IOException 而非干净 EOF。 |
| `0x03` | REPORT | `u64 deliveredBytes; u32 cumBlockId; u16 entryCount; u16 rttMs; entry[entryCount]` | `entryCount <= 64`；每条 16 B：`u32 blockId; u64 dataReceivedMask; u16 parityReceivedCount; u16 reserved(0)`。deliveredBytes 只计算应用已消费字节（不超过已交付），cumBlockId 以下块完成。 |
| `0x04` | UDP_REPORT | `u32 blocksCompleted; u32 blocksFailed; u32 dataRx; u32 parityRx; u16 rttMs; u16 reserved`（20 B） | 预留给 CDF；TCP profile 不发送不接受（在线 flow 上出现即协议错误）。 |
| `0x05` | BLOCK | `u32 blockId; u8 blockK; u8 parityPlanned; u16 reserved`（8 B） | TCP 块关闭时发送；k 在 1..协商 maxBlockK 且须与其他 k 来源一致；parityPlanned <= 协商 maxParityR。 |
| `0x06` | SYNC | `u32 sentAtMs`（4 B） | 发送端因果单调时间戳，编码为 `causalMs + 1`；`0` 为旧版无 echo 哨兵。适配器打开 flow 时立即发送，每个关闭块都会请求关闭后 SYNC（对应其初始输出开始纪元），块打开/未确认期间也周期性发送。延迟编码模式下的关闭后 SYNC 必须等到所有待编码修复任务完成并由发送端确认，且每个已发出的初始/HARQ DATA 与 parity DATAGRAM 都已开始输出（传输层发送调用已返回）；适配器还把 SYNC 控制帧挡在它之前入队的所有 DATAGRAM 的输出屏障之后。接收端保存最新值并设置正常的需要报告标志，因此下一个定时器 tick 会发出 REPORT_V2 回复（即使 live 列表为空且没有任何保留块状态）用于游标保活；live REPORT_V2 回显该值。已完成 raw 样本在样本捕获时记录当时已观察到的最新 SYNC echo；SendReport 按该精确捕获 echo 对 raw 样本分组。主报告携带捕获 echo 等于当前 echo 的样本，其余分组以 raw-only REPORT_V2 帧（live 条目为空）发送，令其顶层 echo 等于该组的捕获 echo，从而较早捕获的样本绝不会被重新标记为更新的 SYNC。捕获时尚未收到任何 SYNC（echo 0）或元数据缺失的样本会被丢弃。 |
| `0x07` | REPORT_V2 | `u64 deliveredBytes; u32 cumBlockId; u16 entryCount; u16 rttMs; u16 rawCount; u16 reserved(0); u32 echoSentAtMs; live[entryCount]; raw[rawCount]` | `entryCount <= 64`、`rawCount <= 64`，reserved 必须为 0。live 条目 16 B：`u32 blockId; u64 decodedDataMask; u16 parityReceivedCount; u8 rawDataReceivedCount; u8 rawParityCount`；`decodedDataMask` 为 live 交付/解码掩码（k>=2 时由 parity 恢复但长度未定的末尾符号会被扣住，见 6.3 节）。已完成 raw 条目 16 B：`u32 blockId; u64 rawDataMask; u16 rawParityCount; u16 reserved(0)`。协商了 `FeedbackV2` 的对端必须用 REPORT_V2 报告反馈与 credit；旧版 REPORT `0x03` 仍保留于编解码/旧路径，但协商 bit2 后不会影响 credit、采样、HARQ 或直重传。 |

**空 FIN 哨兵：** 空发送方向发送 FIN：`lastBlockId=0`、`lastSymbolIndex=0xFFFF`（`EmptyFinSymbolIndex`）、`lastDataLen=0`、`reserved=0`。仅当接收端尚未见到任何块、`nextDeliverBlockId==0` 且尚无 FIN 时接受，否则协议违规；非空 FIN 使用哨兵索引也非法。

控制流读取器支持半帧和粘包。未知类型、保留字段非零、长度错误、冲突/重复 FIN/BLOCK、畸形帧、超长前缀会以 `FlowOpenMalformedCode`（或传输错误的 exit I/O）使 flow 失败；失败 flow 计入 `ExitIoErrors`，销毁出口连接，绝不当作干净 EOF。

## 6. 编码与恢复（TCP CDRL）

### 6.1 编解码

- GF(2^8)，本原多项式 `0x11D`、生成元 `2`，纯 C# `GaloisField256` 实现：256×256 表 + 可用时 AVX2 或 ARM64 AdvSimd nibble 查表，nibble 表按系数缓存（不再逐符号重建）；其他平台标量回退。AdvSimd 路径由 `AdvSimd.Arm64.IsSupported` 守卫；本机 x64 仅实际执行 AVX2/标量，ARM64 运行时验证仍属矩阵后续项。
- 系统化 Cauchy RS（`CauchyReedSolomon`）：数据符号 `D_0..D_{k-1}` 原样发送；修复行 p 的系数 `A[p,i] = inverse((byte)(p XOR (255 - k + i)))`，`0 <= p < r`，`k + r <= 255`，`k <= 64`，`r <= 96`，`W <= 1400`；`P_p = Σ A[p,i] * D_i`（GF(2^8)）。
- 任意 k 个不同方程（DATA 或 parity）可解；缺失 DATA 通过 d×d Cauchy 子矩阵高斯消元原地恢复；d=1 走直接取逆快路。非法掩码（位超出 k）、重复行、方程不足或形状非法会干净失败且不改写已交付数据。
- 编解码不使用任何第三方代码或库。

### 6.2 发送端块与修复

- **P6b 反馈修订（当前运行时）：** 适配器每 250 ms 采样一次 MsQuic SRTT 并动态更新发送/接收端 RTT；`feedbackRoundTrip = max(20 ms, RTT + ReportIntervalMs + 10 ms)`，直重传截止为 `clamp(4 * RTT, 150 ms, 2000 ms)`，RTT 改变时重算尚未到期截止。`SYNC` 时间戳为因果单调值（编码 `causalMs + 1`），`REPORT_V2` 回显最新值。`echoSentAtMs == 0` 按无反馈拒绝并单独计数（`EchoLessReportsRejected`）：只释放 credit/累计确认，绝不触发采样或修复。非零 echo 仅当带回绕的有符号年龄在 0..`max(20 ms, RTT) + 2 * ReportIntervalMs + 40 ms` 内才新鲜（小负年龄夹到 0）；陈旧报告的 live 缺失列表绝不触发 HARQ 或缺席推断，但非零 echo 的已完成 raw 条目是最终计数，仍会处理。live 条目还要求回显的 SYNC 不早于块关闭事件且不早于最近一次 HARQ parity 事件，并且该块已发出的全部初始/HARQ 传输都开始输出，避免早期快照或本地尚在排队的 datagram 触发恢复。缺席推断仅在报告新鲜、回显 SYNC 不早于候选块关闭、已发出的符号均已开始输出、候选块未列出/未确认，且满足以下之一时触发：live 条目中至少有一个更晚块，或候选块本身就是报告的交付游标（`blockId == cumBlockId`，证明新鲜的落定后保活/游标报告完全没有该块状态）；缺席会通过与 live 缺失条目相同的有界 HARQ 辅助路径（以及直重传后备）驱动恢复，但绝不进入估计器采样。接收端有界已落定 raw 环（1024 个 shadow 样本，落定延迟 `clamp(RTT + ReportIntervalMs + 10 ms, 30 ms, 3000 ms)`，最多 512 个 ready 样本，每次报告最多 64 条，跨报告及 EOF 排空）是唯一的权威丢包观测，覆盖干净、修复与已解码块，替代旧版使用 live/缺席缺失采样的偏差。
- 每个方向把 TCP 字节流切为最多 kMax 个数据符号的块（kMax = options 与对端 hello 的较小值，默认 64）。DATA 填满 W 字节即立即发送。块在达到 kMax、`BlockFlushMs`（默认 10 ms，1..50）到期或写完成时关闭；关闭确定 k、发送 BLOCK 并发送 r 个修复行。至少含一个完整符号的块使用 flow 固定的 W；若它仍是发送方向最后一块，写完成时把待发字节追加为末尾 DATA 符号，`dataLen < W`（此时 k>=2），由 FIN.LastDataLen 确认长度。计时器到期时若无打开块且只剩待发部分字节，或写完成时方向没有打开块且只剩待发部分字节，则把这些字节作为自包含的单符号块（k=1）发出：块内 W 等于待发长度且 `dataLen == W`，FIN.LastDataLen 也等于该 W。因此每个已关闭的 k=1 块都有长度为完整 W 的唯一符号，可直接交付或由 parity 恢复，无需等待 FIN 或后续块。完全空的发送方向改发空 FIN 哨兵，不产生块。
- 每块修复数 r 取 `[0, min(maxParityR, floor(maxOverheadRatio*k), 255-k)]` 中满足 `P(Binomial(k+r, p) > r) <= TargetResidual` 的最小值，p 为当前丢包估计。k<4 且 p>0 时上限为 1，依赖 HARQ/重传。默认 `TargetResidual=0.002`、`MaxOverheadRatio=1.25`：k=64、p=5% 时 r=10，p=40% 时 r=70（二项尾概率已包含 parity 自身丢失）。
- 丢包估计（`FecLossEstimator`）：最近至多 64 个块观测，95% Wilson 置信区间上界（z=1.96），以及单块丢包 >=20% 触发、按真实流逝时间衰减的突发保护（`0.85 ** (elapsedMs / 250)`），截断到 0.6；生产初始概率为 0。`Age` 在超过 1000 ms 无观测时清空 Wilson 窗口与 `HasSample`，突发保护继续衰减；之后干净观测可回到零估计。每块最多采样一次，针对初始发送（`k + initialParity`），且仅使用接收端已完成 raw 条目的解码前原始计数：`(k + initialParity - rawData - min(rawInitialParity, initialParity)) / (k + initialParity)`。接收端样本绑定捕获时刻：`CompletedSample.CapturedSyncEcho` 在块交付/样本记录时冻结当时已观察到的最新 SYNC，分组后的 raw-only 帧携带该精确 echo。发送端要求报告到达时全部初始 DATA 与 parity DATAGRAM 已开始输出，并再满足以下之一才接受 raw 条目：(a) 捕获 echo 的 SYNC 因果时间戳不早于该块记录的 post-start 纪元（`InitialOutputsStartedCausalMs`，在最后一个初始输出开始时分配；关闭时已全部开始的块使用关闭因果事件）；或 (b) 样本自身计数已证明暴露：初始 parity > 0 时所有计划初始 parity 行都已按 raw 收到，或初始 parity == 0 时全部 k 个 DATA 都已按 raw 收到。对 (b)，parity 不可能在开始输出前被收到，且初始 DATA 输出先于初始 parity 开始，因此样本计入的符号不可能是本地尚未发送的符号；缺失的 raw 符号属于真实丢包或超时。提前到达以及因控制 HOL/重传延迟到达的较早捕获样本都会被丢弃而不是暂存后再应用，避免把本地尚未发送的符号计为丢包。live 条目和缺席推断绝不消耗估计器样本；raw parity 位即使解码后仍记录，避免早到 parity 虚增丢包。
- REPORT_V2 的 live 缺失位相当于 NACK，但只有新鲜回显反馈可执行动作：完成（`blockId < cumBlockId` 或 live 掩码已解码齐）任何时刻都释放块；k>=2 块的最后一个 DATA 若仅由 parity 恢复且长度仍未确定，live 掩码会故意不报告完成，发送端因此保留该块未确认，并由截止驱动的直重传重发携带长度的原始 DATA 符号（即使 parity 已恢复字节）；HARQ 要求到达落定时刻 `now >= closeTime + feedbackRoundTrip`，回显 SYNC 不早于块关闭事件及最近一次 HARQ parity 事件，并且该块全部已发出的 DATA/parity 符号（含最近一轮 HARQ）都已标记为开始输出。HARQ 一轮后下一轮等待 `now >= NextHarqAtMs = roundTime + feedbackRoundTrip`。每个可执行轮次最多追加 16 个 parity 行；一块全部初始与 HARQ 行共用硬预算 `B(k) = min(rMax, floor(maxOverheadRatio * k), 255 - k)`；若 `k < 4` 且基础值大于 0，则提升为 `min(rMax, max(base, min(8, 255 - k)))`（默认 `B(64) = 80`、`B(1) = 8`）。预算耗尽或关闭 HARQ 后，以截止驱动的缺失 DATA 直重传作为后备：初始截止 `max(close + clamp(4 * RTT, 150 ms, 2000 ms), settledAtMs)`，最多六轮退避，绝不早于落定时刻、HARQ 反馈门控或全部已发出初始符号开始输出之前，且必须已有落定反馈提供缺失掩码。发送 credit 仍受 `sentBytes - REPORT.deliveredBytes <= FlowWindowBytes` 与连接共享 credit 池约束；适配器把 deliveredBytes 改写为应用实际 `ReadAsync` 消费字节，并在消费前进时通过 `SendCreditReport` 发送仅含 credit 的 REPORT_V2。
- 发送端受 `sentBytes - REPORT.deliveredBytes <= FlowWindowBytes` 及连接级共享 credit 池约束。适配器把 REPORT 的 deliveredBytes 改写为应用实际 `ReadAsync` 消费的字节数，并在消费前进且没有待发块报告时合成仅含 credit 的 REPORT。

### 6.3 接收端交付与报告

- 接收窗口内跟踪块：`maxBlocksAhead = min(options.MaxBlocksAhead, FlowWindowBytes / (kMax * maxSymbolBytes) + 2)`。每个接收端在分配前把保留的块缓冲（包括 DATA 数组、长度数组、按需增长的 parity 容量与元数据）同时计入其每 flow 预算 `min(FlowWindowBytes, ConnectionWindowBytes)` 和每连接共享接收账本 `ConnectionWindowBytes`；同一连接全部 flow 的保留总和绝不超过连接窗口。乱序块分配为交付游标处的块保留完整最坏情况分配的余额——`(kMax + rMax) * maxSymbolBytes + kMax * sizeof(ushort) + rMax * sizeof(int)` 字节（覆盖全部 DATA 槽位、完整 parity 容量与元数据）——避免后续块在首块等待恢复时占满整个账本。超限丢弃并计 `MemoryDrops`，不分配；释放或 Dispose flow 时把其保留字节归还账本。窗口内块到达接收端时，即使分配被拒也会更新最高已观察块号，因此后续报告绝不会静默漏报被丢弃的交付游标块。当该游标块没有保留状态时，Tick 按报告间隔持续发送报告，live 列表为游标显式携带一个零符号条目（普通候选达到 64 条上限时替换一个普通候选，确保游标条目始终能放入）；随后由发送端正常的落定/HARQ/直重传门控修复。窗口外/重复符号丢弃计数。
- 收齐全部 k 个 DATA 符号（直接或重建）即可进入交付判定；k>=2 时直接收到的最后数据符号携带自身长度，而由 parity 重建的末尾符号仅在 FIN 命名本块为最终块（用 `FIN.LastDataLen`）或后续块/更大 blockId 的 FIN 证明其非最终（此时长度为 W）后可交付，否则 TryDeliver 等待。长度未定期间（原始末尾 DATA 缺失、无命名本块的 FIN、无更晚块），`GetLiveReportMask` 从 REPORT_V2 live 条目中扣住该末位（即使 `DecodedDataMask` 已齐也抑制该位），令对端保持块未确认并由截止驱动的直重传重发原始 DATA；绝不能仅凭 parity 解码完整就让发送端丢弃该块。每个已关闭的 k=1 块只有一个长度为完整 W 的数据符号，收齐（无论是直接收到还是由 parity 恢复）后即可交付，不等待 FIN 或后续块。非末尾直接符号长度必须为 W；短的非末尾符号绝不被零填充交付。块严格按 blockId 顺序交付，绝不越过缺口交付后续块。数据回调可因临时背压返回 false；接收端此时保留该块、不推进交付游标，并在 `Tick` 中重试，已接受字节绝不重复交付，块在账本中的计费也不释放。最后一帧块 + FIN 后只触发一次 EOF；空方向空 FIN 同样只触发一次。
- 每 `ReportIntervalMs`（默认 20 ms，5..100）、需要报告的路径（最快 5 ms 一次）以及方向内曾存在编码块时的 EOF，接收端发送 REPORT：累计已交付字节/块游标与至多 64 条 entry。当块已交付进适配器队列、没有待报告的候选块且应用消费尚未前进时，也会发送带更新 `cumBlockId` 的 REPORT 向发送端确认交付，使其在应用背压期间停止直接重传。空方向不发最终 REPORT；最终报告最多一次；重复空 FIN 属协议违规。
- **REPORT_V2 线格式/运行时说明：** 运行时报告改用 `0x07`，最多 64 条 live 条目加 64 条已完成 raw 条目；live 的 `decodedDataMask`（解码/交付状态）与原始线上 DATA 掩码分开，后者用于丢包计数；live 掩码会故意省略 k>=2 中长度未定的 parity 重建末位，直到 FIN、更晚块或原始 DATA 提供长度。raw parity 位即使块已解码也继续记录初始 parity 接收，避免先到的 parity 虚增丢包估计。报告回显最近一次 SYNC 时间戳。仅含 credit 的报告走 `SendCreditReport`，适配器仍把 `deliveredBytes` 改写为应用已消费字节。非法计数、长度或非零 reserved 会被校验拒绝，绝不当作丢包解释。
- 报告候选包括游标以上任何已有 data/parity/已学 k 的块。EOF 时若仍有非末尾缺口则失败，绝不交付零填充。EOF 后的数据、重复或冲突元数据拒绝/判致命。

## 7. 流控、内存与生命周期

- 应用 credit：每 flow 每方向 `FlowWindowBytes`（默认 32 MiB，1..64 MiB）；每连接共享 `ConnectionWindowBytes`（默认 64 MiB，>= flow 窗口，<=256 MiB）。任一 credit 耗尽时写入方阻塞，绝不超窗写入；小于一个块的 connection credit 碎片会归还，避免生成过小的块。服务端配置校验要求 `MaxConcurrentSessions * fec.connectionWindowBytes <= ReceiveWindowBudgetBytes`；客户端要求 FEC 连接窗口 <= 256 MiB 接收预算。
- 复制交付 chunk 前，适配器先把载荷加每 chunk 开销（`ReceivedChunkOverheadBytes = 32`）从与保留块共享的 `FecReceiveCredit` 连接账本中预留，并受每 flow 缓冲上限 `FlowWindowBytes + symbolBytes + 64 KiB` 约束。预留随 `ReadAsync` 消费载荷按字节释放，chunk 开销在该 chunk 最后一个字节被消费时释放；flow 失败/完成/Dispose 丢弃未读 chunk 时也一并归还。共享账本当前无法预留时，回调返回 false（交付背压，不分配新内存也不使 flow 失败），接收端保留仍计入账本的块，并在 5 ms tick 中待应用释放 credit 后重试。接收端 Dispose 与 DATAGRAM 摄入在同一锁下串行且幂等，归还全部块与排队 chunk 的 credit。
- 适配器队列有界：一个主 FIFO 最多 2048 个出站 DATAGRAM 缓冲、2048 个控制项、256 个紧急报告项，另有 512 个 MsQuic DATAGRAM permit 与 2048 个控制槽位。溢出时按失败关闭 flow（IOException/FailAsync），绝不无界增长；本地出站队列溢出归类为 `ExitIoErrorCode`（`0x2002`），不会误报成对端畸形（`0x2003`）。内核在 `_sendGate`/`_receiveGate` 下的回调不阻塞也不等待信号量：只按顺序复制/入队已编码输出；独立的 datagram、control、urgent-report 泵在内核锁之外等待 permit/slot 并 await MsQuic 发送。紧急报告绕过 datagram 积压。出站 DATAGRAM 使用池化缓冲，MsQuic 复制后归还。修复 parity 任务在发送锁内快照，适配器在 `_sendGate` 外完成 GF 编码并入队；延迟 SYNC 只在所有待处理修复任务完成且适配器确认此前入队的所有 DATAGRAM 都已开始输出后才进入有序控制队列（已开始输出的 DATAGRAM 水位释放单个待发 SYNC 帧）；发送内核同样要求一个块的全部已发出初始/HARQ DATA 与 parity 符号在适配器于 MsQuic 发送调用返回后标记为已开始输出。部分块定时 flush 按正常 `BlockFlushMs` 节奏运行（不再因流式写入推迟）。`SendAsync`/完成路径在锁内捕获输出序号，仅在 256 个 DATAGRAM 的高水位或完成时 await 输出已开始，绝不在内核锁内等待。控制帧仍走可靠 QUIC 控制流。
- 内核发送端保留未确认块直至报告或中止；credit 限制每 flow 和每连接的保留量。接收侧块与排队 chunk 共享连接账本，因此同一连接上所有 flow 的保留块分配、parity 数组、排队 chunk 载荷再加每 chunk 开销之和绝不超过 `ConnectionWindowBytes`；每 flow 的块预算与排队 chunk 上限是额外的 flow 级封顶。失败路径（对端 ABORT、畸形控制/DATAGRAM、RESET、本地发送错误、接收协议违规）以 IOException 报告，服务端计入 exit I/O 错误并销毁出口连接，绝不转成干净 EOF。
- 优雅关闭：一侧已完成发送、无未确认块、无未完成 datagram、控制队列空、接收端 EOF 且无待发最终报告后，先对控制流 CompleteWrites，再有界等待对端控制流 EOF（默认超时 `clamp(8 * SRT, 1500 ms, 3000 ms)`）再收尾；超时或失败则中止。只要已收到有效的 FIN 帧，对端控制流 EOF 即被接受，即使 DATAGRAM 仍在交付；收尾仍等待接收端 EOF。客户端本地 abort 码 `0x2001`，出口 I/O 失败 `0x2002`，flow 协议畸形 `0x2003`；连接级准入/能力失败沿用 `0x1001`/`0x1003`。

## 8. 配置与 CLI

本 profile **默认关闭**（`quicStream.fec.enabled=false`；代码 `QuicFecOptions.Enabled=false`）。关闭时监听不提供新 ALPN，客户端行为不变。启用 FEC 的客户端在配置加载和运行期都要求 `quicStream.enableDatagrams=true`；启用 FEC 的服务端有效开启 DATAGRAM。`fec.tcpFec` 默认 true、`fec.udpFec` 默认 false：`fec.udpFec=true`（或 `--quic-fec-udp`）以及 `fec.tcpFec=false`（或 `--no-quic-fec-tcp`）都会被识别但在校验时拒绝（`NotSupportedException`；CLI `cli.quic_fec_config_invalid`，ServerHost `host.quic_stream_options_invalid`），因为仅实现 TCP CDRL，UDP CDF 不可用。

最小启用片段（加入已有合法客户端或服务端文档；所有必填字段仍然适用）：

客户端：

```json
"quicStream": {
  "enableDatagrams": true,
  "fec": { "enabled": true }
}
```

服务端（位于已有的 `quicStream` 对象内）：

```json
"fec": { "enabled": true }
```

服务端 schema 没有 `enableDatagrams` 字段：启用 FEC 的服务端会自行对该监听器开启 DATAGRAM。`fec.allowPlainFallback` 仅限客户端。Desktop 未接入 QUIC-FEC/1。

| 配置键（`quicStream.fec.*`） | CLI | 默认 | 范围/备注 |
|---|---|---|---|
| `enabled` | `--quic-fec` / `--no-quic-fec` | false | 显式开启，无带内升级。 |
| `tcpFec` | `--quic-fec-tcp` / `--no-quic-fec-tcp` | true | 必须保持 true；false 在校验时拒绝。 |
| `udpFec` | `--quic-fec-udp` / `--no-quic-fec-udp` | false | 必须保持 false；true 因 UDP CDF 未实现而拒绝。 |
| `maxBlockK` | `--quic-fec-block-k` | 64 | 8..64 |
| `maxParityR` | `--quic-fec-parity-r` | 96 | 0..96 |
| `maxSymbolBytes` | `--quic-fec-symbol-bytes` | 1400 | 64..1400 |
| `blockFlushMs` | `--quic-fec-block-flush-ms` | 10 | 1..50 |
| `targetResidual` | `--quic-fec-target-residual` | 0.002 | 0.0001..0.05 |
| `maxOverheadRatio` | `--quic-fec-max-overhead-ratio` | 1.25 | 0..1.5 |
| `reportIntervalMs` | `--quic-fec-report-interval-ms` | 20 | 5..100 |
| `harqEnabled` | `--quic-fec-harq` / `--no-quic-fec-harq` | true | 反馈补发 parity。 |
| `directRetransmitEnabled` | `--quic-fec-direct-retransmit` / `--no-quic-fec-direct-retransmit` | true | 截止后直重传 DATA。 |
| `flowWindowBytes` | `--quic-fec-flow-window-bytes` | 33554432 | 1..64 MiB |
| `connectionWindowBytes` | `--quic-fec-connection-window-bytes` | 67108864 | >= flow 窗口且 <=256 MiB；服务端 sessions×window 须符合接收预算。 |
| `maxBlocksAhead` | `--quic-fec-max-blocks-ahead` | 512 | 1..512 |
| `allowPlainFallback` | `--quic-fec-allow-plain-fallback` / `--no-quic-fec-allow-plain-fallback` | false | 仅在发送 bearer 前的 ALPN `0x178` 回退。 |

`check-config` 与 `run` 在 carrier 行后打印完整有效 `quic-fec: ...` 行（含 CLI 覆盖）。冲突/重复的调优参数或越界值导致 CLI 用法错误；非法配置或不支持的 TCP/UDP 开关在 `$.quicStream.fec` 输出 `cli.quic_fec_config_invalid`。

## 9. 失败模式与安全限制

- 畸形 DATAGRAM 头、blockK 超过协商上限、短的非末尾 DATA、掩码位超出 k、k 冲突、重复 FIN/BLOCK、错误控制帧长度/类型、超长控制前缀、非法 REPORT 结构均被防御性拒绝，不会越界或打崩 pump。协议违规则使相关 flow 失败；flow 适配器让待决/后续读取返回 IOException。
- 发送端在块无法恢复时中止，而不是静默丢字节；收到 ABORT 或 stream reset 的对端同样失败。连接级失败丢弃所有 flow，不在新连接重放应用字节。
- FEC/ARQ 符号仍走 QUIC DATAGRAM，会触发 QUIC 丢包检测与拥塞响应（ACK-eliciting）。FEC 修复接收端丢包，但不会让 MsQuic 拥塞控制看不见丢包；基于丢包的 CUBIC 塌缩仍是吞吐风险，因此 LegacyV0/FEC 的 MsQuic 路径现在默认 BBR，并保留显式 `cubic` opt-out。BBR/CUBIC 在 A1/WAN 上的交互仍未验证。本 profile 不包含 Brutal/固定速率绕过。
- 符号载荷与控制帧只在通过认证、严格证书、ALPN 匹配的 TLS 1.3 连接内接受；flow ID 与块状态按连接隔离。内存受协商上限、接收窗口和队列约束；CPU 受 k/r/W 上限与队列容量约束。恶意对端仍可在上述边界内迫使自身 flow 中止/超时；除 QUIC 准入与既有配置预算外，不作防放大保证。

## 10. 验证证据与未完成工作

- 评审 tip `7a688e67` 的当前验证（第 6 轮通过，合并入 main `e4ee22e6` 之前；未封存 A1 基准）：目标构建 0 警告/0 错误；`QuicStreams.Tests` 98/98 连续 3/3 次通过；`QuicFec.Tests` 67/67；`QuicFecControlQueueTests` 4/4；`Config.Tests` 314/314；`QuicLook.Tests` 58/58。评审指出一个过滤后的 10 次慢消费者压力批次中出现过罕见的负载敏感失败，属于遗留测试稳定性跟进项。纯内核测试覆盖 GF/Cauchy 编解码、线格式、hello 协商、冗余表、CDRL/HARQ 回环与恶意接收端用例；真实 MsQuic FEC 回环覆盖干净 echo、空半关闭、慢消费者背压、非对称能力最小值、3 MiB 跨窗口 echo、共享连接 credit、单向丢包恢复、原始错误 bearer 顺序、能力不匹配、UDP 失败关闭、对端 ABORT/畸形控制帧 I/O 失败、早期 DATAGRAM 协商拒绝，以及取消后的 FIN 重试。原生测试需要应用本地 MsQuic 2.6.5 运行时。该证据为合并前快照，不是合并后代码树的本地完整运行。平台合并之后，main `fb2a1bd` 的 CI 运行 `52694720319` 通过了 10 个任务中的 9 个，但 macOS 原生 `osx-x64` leg 的 `QuicStreams.Tests` 98 项中有 2 项失败（`Fec_recovers_bulk_echo_under_real_directional_packet_loss` 与 `Fec_bulk_echo_larger_than_flow_window_waits_for_reports_and_preserves_bytes`）。在当前 main `650bcc98` 上，CI 运行 `52740443952` 全部 11 个任务通过；其 `osx-x64` leg 的 `QuicStreams.Tests` 104/104 通过（包括此前失败的 2 项 FEC 测试），`CLI.Tests` 134/134 与选中的 ServerHost 原生组 4/4 通过且无跳过。不声明合并后代码树的本地完整套件快照；见[状态与限制](status.md)。**P6 HARQ 后继（2026-12-30，分支 `v1/agent/p6-fec-harq`，不作基准声明）：** 在证明 5 ms 陈旧报告会触发无界 parity 后，发送端改为仅对落定反馈响应、按往返门控、按块硬预算约束的 HARQ，并同步推迟直接重传、避免污染的丢包采样。本地证据：`QuicFec.Tests` 79/79（72 项既有 + 7 项新确定性测试，含 6000 ms SRTT 直重传门控回归与无落定掩码不直重传回归）、原生 `QuicFecLoopbackTests` 18/18、Release 解决方案构建 0 警告/0 错误。120 ms RTT、5% 丢包、120 块的确定性虚拟 RTT 回环内核诊断（非主机 A1）把修复符号从 11,226（8,640 初始 + 2,586 HARQ，单块最高 96 行）降至 1,326（1,283 初始 + 43 HARQ，单块最高 26 行），编码 DATAGRAM 线载荷/应用字节从 2.497x 降至 1.189x，发出 DATAGRAM 从 18,906 降至 9,006，同时仍精确交付相同的 10,752,000 字节。范围与限制见 P6 HARQ 根因报告。
- P6b 候选证据（分支 `v1/agent/p6b-fec`，待负责人评审，未跑 A1 基准）：Release `QuicFec.Tests` 103/103 通过（持续 160 块的 0/5/10% 丢包、RTT 60/120/230 ms、0/5% 控制丢包确定性反馈模拟、echo-zero 拒绝、关闭前 SYNC 因果拒绝、EOF 超过 64 条 raw 样本跨报告排空、shadow 队列清理、Wilson 窗口老化、显式 target-miss、发送端锁外延迟修复编码、旧能力拒绝、延迟 SYNC/live HARQ/直重传/raw 样本的输出开始门控、已完成 raw 计数覆盖部分 live 样本、累计报告在初始 parity 开始前移除未确认块后延迟 SYNC 仍等待剩余初始输出开始才分配并应用 post-start 纪元（Probe I）、真实接收端捕获 echo 回归（R6-1：开始前捕获的 8/0 raw 样本在 post-start SYNC 到达后才结算时，只以 pre-start 捕获 echo 发出并被拒绝；观察到 post-start SYNC 后才捕获的样本则正常应用），以及全 DATA 已开始但初始 parity 未开始时的 raw 提前到达回归：早到的 8/0 raw 计数被丢弃，parity 开始后估计器样本/窗口保持不变，而开始输出后的 raw 计数仍会应用；并加入延迟到达的 Probe-J 场景：捕获于开始前、按墙钟仍新鲜的 8/0 raw 报告在 parity 开始后才到达，被其 pre-start SYNC echo 拒绝，随后 post-start raw 计数才应用）；原生 `QuicStreams.Tests` 108/108 在本地 MsQuic 2.6.5 OpenSSL 运行时通过，含暂停 datagram 泵时有界输出队列与控制/报告独立排空的测试、在恰好 3 次发送开始后确定性暂停且证明未开始输出期间零丢包采样/HARQ/直重传、恢复后字节精确一致并得到干净 raw 样本的测试、真实收发两端在非零初始 parity 下于 DATA 全部开始后暂停的回归（早到 raw 报告被丢弃、不产生估计器样本、SYNC 保持到 parity 开始后才发出；恢复后，后续正常开始的块其 post-start raw 样本会被应用）、运行期拒绝无 `FeedbackV2` 的旧 hello，以及 UDP-FEC/TCP-FEC 套件；`Config.Tests` 329/329、`Cli.Tests` 124 通过/10 跳过（共134）与 `ServerHost.Tests` 126 通过/29 跳过（共155）通过。这些是回环/单元证据，不是主机吞吐声明；A1/基准评估待负责人评审确切候选提交后进行。
- 尚未完成/限制：ARM64 AdvSimd 运行时/硬件验证（路径已编译，本机 x64 仅执行 AVX2/标量）、跨平台矩阵运行、M1 丢包吞吐证明（含 BBR/CUBIC 交互）、P6b 基准及与上游 Tsubasa/VLESS/Hysteria2 的 A1 公平对比，以及包含 UDP CDF 的分支上的后续跟进。回环测试不能推导任何性能结论。
