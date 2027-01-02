# 抗检测矩阵与对齐差距报告 — 基线 0

性质：仅 **离线回环/静态基线**，测于 `e6f613a6`（anti-streamcore / anti-front 新实现尚未合入）。不是公网红队结果，不是长时被动采集，不是 3×3 冻结样本包，不声称通过 C1。

- 测量时间：UTC `2027-01-02T20:18:15Z`；工具 `Lingran.AntiDetection.Harness` 1.0.0.0。
- 环境：Microsoft Windows 10.0.19045 x64，.NET 11.0.1；未使用公网，未使用原始抓包设备。
- 证据 manifest：[docs/evidence/anti-detection-baseline.json](../evidence/anti-detection-baseline.json)（39 项：**31 通过 / 7 失败 / 1 未知**；安全门 17 项、失败 0；cover 一致性 10 项、匹配 2、差距 7、未知 1；观测 12 项）。
- Harness 说明：[tests/Lingran.AntiDetection.Harness/README.md](../../tests/Lingran.AntiDetection.Harness/README.md)。运行：`C:/Users/Aloento/.dotnet/dotnet.exe run --project tests/Lingran.AntiDetection.Harness -- --out docs/evidence/anti-detection-baseline.json`。
- Win10 限制：Schannel 无原生 TLS 1.3 客户端，因此 `PAR-TLS-01`（对端证书 SHA 一致性）为 **unknown**，不记为通过。测试用 Kestrel 夹具在该主机启用 TLS 1.2+1.3 且 `AntiDetectionEligible=false` 以便真实 cover 可访问；这是主机限制，不是 Lingran 的兼容策略。产品目标是仅 TLS 1.3。

## 待验证的当前设计契约（lead 决定）

新设计没有历史版本兼容：不留 legacy/LRAQ/LRUD/v1/旧握手分支，不做旧配置迁移或别名。

- **StreamCore**：v3 datagram kind `0x27`，同 socket / 五元组，控制面 v2；无 LRUD、无 v1 兼容，旧请求明确拒绝。
- **TLS-TCP**：未认证与普通 HTTP 探针透明回源真实 Kestrel cover；ALPN 对齐 `[h2, http/1.1]` 与无 ALPN 行为；仅 TLS 1.3。
- **FastTCP**：外观/cover 一致性，只验证当前设计（legacy SYN-token/kind-253 与盲 raw profile 已删除）。

生成本基线时 anti 分支尚未推送新实现，因此这里是诚实的“修复前”状态，rebase 后重新生成。

## 被动 DPI 与主动探测矩阵

### 承载传输外观

| 探测面 | StreamCore | TLS-TCP | FastTCP | 基线证据 |
| --- | --- | --- | --- | --- |
| 原生传输 | UDP（共享 socket 还有原生数据报） | TCP | 用户态伪 TCP 数据包 | STAT-01/03/05/07 |
| 真实 TLS1.3 / 证书 / SNI / ALPN | 明文准入发生在 TLS **之前**；目标 v3 需改变 | 仅 TLS1.3、今日仅 ALPN `h2`；配置同一测试证书；Win10 无法观测对端叶证书 | 隧道无原生 TLS；未认证流由真实 Kestrel cover 承接 | INFRA-COVER-01、PAR-TLS-01 unknown、PAR-ALPN-01 fail、OBS-TLS-01 |
| 未认证 HTTP/2 GET `/` | 不提供 HTTP（不是 QUIC/HTTP3） | **直接关闭，无 cover 响应**（cover 为 HTTP/2 200、4931 B、marker=true） | **通过**：经外观引擎的 TLS1.3/HTTP2 返回 cover 200，响应体哈希一致，已接受隧道会话 0 | PAR-H2-01 fail、PAR-FTCP-01 pass |
| 未知路径/明文/畸形探针 | UDP 丢弃坏 magic/version/kind/cookie/HTTP，无响应 | 未知路径：cover 404 而隧道 EOF；明文 HTTP：两边均静默；任意 TLS 后字节：cover 17 字节 GOAWAY 而隧道 0 字节 | 错误密钥的 TLS-record 形状载荷转到 cover 后端，接受会话 0 | PAR-H2-02、PAR-PLAIN-01、PAR-H1-01、PAR-POST-TLS-01 fail；SEC-COVER-01 pass；SEC-FTCP-02 pass |
| 认证是否在 TLS 之后 | 否：TLS 前已有 56 字节 Retry 与 88 字节 Accept 明文 UDP 控制帧 | 今日 TLS 后读 LRAQ 帧并以单字节 `0x01` 拒绝（正在清理）；目标不得暴露协议 oracle | 公开 profile 对未认证无额外准入；错误密钥走 cover | OBS-UDP-01/02；SEC-TCP-01..08；STAT-06 |
| 重放/错误 token/并发 | 伪造 cookie 静默丢弃；有效 cookie 建一会话；原生 LRUD 未知关联无响应 | 错误 token 回一个拒绝字节；畸形无响应；有效 token 被接受；mux 内重放触发协议违规；8 并发错误 token 全部拒绝 8/8、errors 0 | 未知流 ACK+payload 得 RST；无会话 | SEC-TCP-04..08、SEC-UDP-03/04、SEC-FTCP-01 |
| 共享/独立端口可区分性 | UDP 监听独立端口；原生 raw 数据报需不同端口；TLS-TCP fallback 与 StreamCore UDP 共享数字端口 | 独立 TCP 端口；cover 端口独立 | raw FastTCP 要求独立 TCP 端口（默认 `port+1`）与自己的 TUN/WinDivert 设备 | STAT-07、STAT-08（源码审计与已有文档） |
| FastTCP TCP 外观字段/时序 | 不适用 | 不适用 | Linux/Windows SYN-ACK 模板：TTL64、IPv4 ID0、DF 置位、标准选项（MSS/WS/SACK/TS）、ack=ISN+1；用户态合成，未测时序 | OBS-FTCP-01 pass、SEC-FTCP-01 pass、STAT-05 |

### 3×3 隧道载荷覆盖（承载 × TCP/UDP/PING）

本基线**尚未**对每种承载 × 隧道载荷跑通并冻结已认证流；空单元格表示未测，不代表通过。

| 承载 | 隧道内 TCP | 隧道内 UDP | 隧道内 PING/ICMP |
| --- | --- | --- | --- |
| StreamCore | 基线未测 | 未测；原生 UDP 数据报在 TLS 外有明文 `LRUD`（STAT-03、SEC-UDP-04），握手为 TLS 前明文 `TS` | 未作为隧道流实测；源码有共享 UDP 原生 ICMP 路径，但未采集 ICMP 样本 |
| TLS-TCP | 未作为已认证流实测；未认证 cover 一致性失败 | 未测（存在 UDP association 代码，未加探针） | 未测 |
| FastTCP | 未作为已认证流实测；未认证 cover 一致性通过 | 未测 | 未测 |

下一步：anti-streamcore/anti-front 落地后，在本 harness 增加全部 9 格（承载支持者）已认证流的离线确定性字节/哈希采集；公网红队与长时采集仍明确不在离线声明范围内。

## 缺口登记（当前基线 → 目标）

| 优先级 | 缺口 | 证据 | 目标/责任 |
| --- | --- | --- | --- |
| P0 | TLS-TCP 独立端口对未认证 HTTP/2 或未知路径不透明回源 cover；TLS 握手成功后连接关闭 | PAR-H2-01、PAR-H2-02 fail（cover 200/404 对隧道 EOF）；`src/Lingran.TlsTcp/TlsTcpServer.cs:249-273`；`docs/en/protocols.md:62-64` | anti-front：未认证/普通 HTTP 探针转发真实 Kestrel cover，响应一致 |
| P0 | ALPN 不一致：cover 接受 `http/1.1`，隧道拒绝；目标对齐 `[h2,http/1.1]` 与无 ALPN 行为 | PAR-ALPN-01 fail；STAT-04 观测；`src/Lingran.TlsTcp/TlsTcpProtocol.cs:22-28` | anti-front |
| P0 | TLS 后/HTTP2 后发 HTTP1.1/任意字节可凭响应字节区分隧道与 cover | PAR-H1-01（17 对 0 字节）、PAR-POST-TLS-01（17 对 0 字节）、PAR-H2-01 fail | anti-front |
| P0 | StreamCore UDP 在 TLS 前有明文 `TS` magic + 56 字节 Retry + 88 字节 Accept；非 QUIC/HTTP3 形状；UDP 上 TLS ClientHello 无响应 | OBS-UDP-01/02/03、PAR-UDP-01/02 fail；`src/Lingran.StreamCore/HandshakePublicTypes.cs:118-157`；`docs/en/protocols.md:26,52,62-64` | anti-streamcore：v3 datagram kind `0x27`、同 socket/五元组、控制 v2、无 legacy |
| P0 | StreamCore 原生 UDP 数据报在 TLS 外暴露明文 `LRUD` magic+头部（AEAD 仅把头部作为 AAD） | STAT-03 观测、SEC-UDP-04（真实 matcher 识别 LRUD；未知关联无响应）；`src/Lingran.Exit/UdpAssociationProtocol.cs:100-110,379` | anti-streamcore：删除 LRUD/legacy，向 HY2/VLESS 加密传输外观对齐 |
| P1 | FastTCP TCP 外观是用户态合成：TTL64、IPv4 ID0、固定 OS 模板、无内核时序/拥塞；record-look 只是 `17 03 03` 前缀并掩码前 27 字节，无额外 AEAD | OBS-FTCP-01 pass、SEC-FTCP-01 pass、STAT-05 观测；`src/Lingran.FastTcp/FastTcpPacketCodec.cs:620-647`；`src/Lingran.FastTcp/Appearance/FastTcpTlsRecordLook.cs:20-43` | anti-front：加强外观/cover 一致性；不得声称等价内核 TCP |
| P1 | Win10 无法观测对端证书一致性（portable 客户端只暴露协商版本/ALPN，不暴露叶证书；Schannel 无 TLS1.3 客户端） | PAR-TLS-01 unknown；OBS-TLS-01 pass | 证据：在支持 TLS1.3 的主机重跑；绝不把 unknown 改写成 pass |
| P1 | 未独立验证清理后 FastTCP 公开 profile 已关闭 legacy SYN-token/kind-253 路径 | STAT-06 当前检查 profile 标志；基线 profile 为 `RequireAdmission=false`、真实 cover 后端与密钥化 record-look | anti-front + rebase 后重跑 |
| P2 | 无公网红队、无长时采集、无已认证 3×3 冻结样本；基线按设计未下载 Hysteria2 / Xray VLESS+REALITY / Tsubasa 对照二进制 | manifest 的 scope；未提交外部二进制 | 后续授权测试；离线结果不得冒充 C1 |
| P2 | TLS-TCP 隧道内 UDP/ICMP association 未被探针覆盖 | 仅源码（`TlsTcpServerOptions` 的 UDP/ICMP authorizer）；manifest 无检查 | 新设计落地后扩展 harness |

## 与 Hysteria2 / VLESS+REALITY 的差距（诚实结论）

本基线不支持“已与 Hysteria2 或 VLESS/REALITY 对齐”的结论。当前实现仍有：独立隧道 TCP 端口在 HTTP/2、ALPN、TLS 后探针上与 cover 端口可区分；StreamCore 有 TLS 前明文 UDP magic/握手；原生数据报有明文 `LRUD`；FastTCP 是用户态合成外观。离线安全负控全部通过（17/17），但那只是安全/回归底线，不是抗审查统计优势。不声称 C1。

anti-streamcore 与 anti-front 推送新实现后：rebase 本分支，把仅基线探针替换为新契约探针（v3 kind `0x27`/控制 v2；TLS-TCP cover 回退+ALPN 对齐；FastTCP 外观），重新生成 manifest 并更新本矩阵；任何残余缺口继续如实列出。
