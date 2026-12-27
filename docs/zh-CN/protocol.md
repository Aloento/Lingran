# 协议

**简体中文** | [English](../en/protocol.md) · [项目 README](../../README.zh-CN.md)

v0.7.0 实现本文所述的**经认证的上游风格 v2 线格式**。兼容参考固定在 upstream `tsubasa` `14fe23b6` / `yamabiko` `f1d997d`（v313.05）；这是独立实现，本发布未内嵌上游源码。固定版本只标识参考目标，**不**表示所有可选功能都已完成真实二进制互操作验证。

<p align="center"><img src="../../assets/diagrams/architecture.svg" alt="Tsubasa-Sharp v0.7.0 数据路径：桌面、移动与命令行客户端经认证的 Transport 连接统一服务端" width="900" /></p>

## 分层数据路径

1. **本地入口。** 桌面/CLI 的 `tun` 与移动客户端从操作系统 TUN 设备读取完整 IPv4/IPv6 包；`socks5`/`http` 在本机终止 SOCKS5/HTTP 代理请求，把 TCP 或 UDP 目标映射到上游流层。桌面应用提供同样的三种捕获方式，没有规则引擎。
2. **认证的 Transport 会话。** 客户端用公开能力建立 v2 认证会话：raw-IP 会话以 DATA/FRAG 载荷交换原始数据包，代理会话协商 CapStream 并在其上运行上游流数据包。两者共用同一套准入、密钥与载体。
3. **恢复与整形。** 外层 Transport 可启用 FEC、NACK 驱动的 HARQ、接收重排、PMTU 校准、多路径与可选的逐路径拥塞控制/整形；流流量由自己的可靠流层负责，不受外层 FEC/重排设置支配。
4. **载体与外层伪装。** 会话只使用 UDP 或不可靠的、看起来像原始 TCP 的 fake-TCP；可选 PSK 混淆或 Look 只改变单个数据报/握手的形状。载体按会话选定，不保证会话中途从 UDP 迁移到 TCP 或反向迁移。

## 认证的 v2 会话

- **口令到密钥。** 连接口令是 UTF-8，经 Argon2id v1.3（3 次迭代、64 MiB 内存、并行度 4、输出 32 字节、固定盐 `tsubasa-psk-v1\0\0`）派生为预共享密钥（PSK）。两端口令/命名对端凭据必须匹配，每个命名对端有自己的口令。
- **握手与过渡。** 两端协商包含能力在内的 transcript，在 PSK 认证下交换临时 X25519 材料；随后在阶段 0 执行 ML-KEM-768 混合公钥交换，成功前不释放应用流量。会话密钥用带角色与 transcript 上下文的 HKDF-SHA256 派生。后量子混合交换是强制要求。
- **数据包与短帧。** 阶段 1 流量由 AES-256-GCM（16 字节认证标签）保护，使用逐方向密钥、nonce 与重放窗口。Cap312 协商成功后，在允许处切换到 8 字节短头与短 DATA/FEC 帧。CapPq（0x1）与 Cap312（0x8000）是所有当前会话的强制基线。
- **载荷。** raw-IP 会话把通过校验的 IPv4/IPv6 数据报作为不透明的应用 DATA/FRAG 帧传递。流会话在 CapStream 控制的 STREAM 帧里携带不透明上游流层数据包，Transport 不检查其内容。

## 能力协商

| 能力 | 位 | v0.7.0 中的用途 |
| --- | --- | --- |
| CapPq | 0x1 | 当前每个会话强制使用 ML-KEM-768 混合交换 |
| CapStream | 0x8 | 在 STREAM 帧内承载上游可靠流层数据包 |
| CapDatagram | 0x10 | 与 CapStream 一起提供流 UDP 数据报服务；CapDatagramPacket 的前提，也是流层 DATAGRAM 回退的基础 |
| CapCarry | 0x20 | `relay --carry-listen` 的外层携带会话服务，由 `--via` 使用 |
| CapHops | 0x40 | `relay --next` 与 `socks5/http --hops` 的逐跳测量报告 |
| Cap310 | 0x180 | 上游 TALLY/AGAIN 流反馈（第 7、8 位），随 CapStream 一起提供 |
| CapWaits | 0x40000 | 与 CapStream 一起：空闲会话进入静默等待而非超时，保留流直到休眠对端返回；认证数据包唤醒同一会话 |
| CapBack | 0x1000 | Look 拥有的休息/恢复生命周期；额外 Look 路径作为 Back 流加入；普通 Transport 从不宣告它 |
| Cap312 | 0x8000 | 短头与短帧形式，与 CapPq 同为强制基线 |
| CapTwoKeys | 0x10000 | Look 客户端首次接触使用混合重复份额 hello，从经认证的回复了解此位，之后的 hello 在混合份额之外另带独立的 X25519 份额 |
| CapAlong | 0x20000 | 外层 FEC 启用时提供：跨包编号的源/修复符号、came 报告与有界修复请求；两端协商后取代按代 FEC |
| CapDatagramPacket | 0x80000 | 与 CapStream、CapDatagram 一起：流 UDP 数据报作为普通外层 DATA/FRAG 传输；未协商时回退到流层 DATAGRAM |
| CapAnyCut | 0x100000 | TLS 记录 Look 按 TCP 序列顺序重组按对端 MSS 任意切分的回复记录；未协商该位的对端仍收到完整首个 1400 字节回复；QUIC Look 不受影响 |
| CapProbed | 0x200000 | PMTU PROBE 报告携带 128 位 came 位图，驱动探测重试与发送尺寸上限；默认提供 |

已实现的上游公开能力掩码为 `0x248199`（CapPq、CapStream、CapDatagram、Cap310、Cap312、CapWaits、CapProbed）；upstream v313.05 的能力位均已实现。宣告掩码取决于启用的功能。统一服务端默认设置下，普通流出口和其内部携带的代理会话宣告 `0x2c8199`：公开掩码加 CapDatagramPacket。默认中间节点宣告 `0x2c81f9`，再加上 CapHops 与 CapCarry。外层 CapCarry 会话的基础能力为 `0x8021`（CapPq、CapCarry、Cap312），默认探测时宣告 `0x28021`；被携带的内层会话使用自身端到端的流能力。Look 的已实现能力配置为 `0x359199`，在公开掩码上加 CapBack、CapTwoKeys 与 CapAnyCut。启用休息时，首次接触的 Look 会话协商 `0x3c9199`（流基线加上 CapBack 与 CapAnyCut；CapTwoKeys 从经认证的回复中学习），之后的接触协商 `0x3d9199`；未启用 CapBack 时其他 Look 能力位仍独立协商。关闭 CapWaits 会省略 `0x40000`；FEC 加上 CapAlong；启用探测会在尚未包含时加上 `0x200000`。CapAnyCut 只影响 TLS 记录 Look；QUIC Look 不使用 MSS 分段。

`CapMesh` 是单独的 TsubasaSharp 本地私有位（第 37 位，`0x2000000000`），用于可选的 MAP/VIA mesh 交换。upstream v313.05 没有定义 mesh 会话能力。服务端仅对 `serve --mesh DIR` 启用它；只有两端都协商该位时才交换 mesh 帧与 held/seen-from 字段，离线 `mesh` 命令从不打开网络连接。

## 载体

### UDP

UDP 是基础载体，也是不支持 fake-TCP 的平台唯一可用的载体。UDP 监听器按共享或命名凭据自动识别明文协议数据包、PSK 混淆数据报与 QUIC Look 握手；服务端用凭据/密钥环选出匹配的解码路径。`--paths` 在额外 UDP socket/端口上重复同一认证会话。

### fake-TCP（不可靠）

fake-TCP 发送 TCP 形状的 IPv4 数据包，用用户态序列/确认状态机携带**不可靠**数据报载荷，不提供 TCP 可靠性；它承载同样的认证会话。

- **Linux x64/arm64：** 使用原始套接字与限定范围的 RST 抑制；进程需要 `CAP_NET_RAW` 和 `CAP_NET_ADMIN`（或 root），载体用 iptables 或 nftables 表抑制重置。打包的 systemd 单元还授予 `AF_NETLINK`。探测失败会报告缺少的前置条件。
- **Windows x64：** 需要管理员权限和随附的 WinDivert 2.2.2（可执行文件旁的 `WinDivert.dll` 与驱动），用于拦截/注入 TCP 形状 IPv4 包及其重置。其他 RID 不附带它。
- **不支持：** Windows arm64 与 macOS 在显式选择 fake-TCP 时返回 `E_TRANSPORT_UNSUPPORTED`，`auto` 留在 UDP。fake-TCP 不支持 IPv6 端点。

代理命令的 `--carrier auto`（默认）先启动 UDP，在平台支持时附加经过测量的 fake-TCP 选项，并按载体判断切换/回退；`tun --transport auto` 类似地先尝试 UDP，必要时在前半个连接超时预算后把 fake-TCP 升为主载体并继续探测。混淆会话保持 UDP；Look 会话保持 UDP，除非显式指定 `fake-tcp`。`serve` 的 `transport: auto` 总是监听 UDP，并在 IPv4 监听、平台与权限允许时于同一端口附加 fake-TCP；可选附加失败时 UDP 继续服务，而显式不支持的选择会失败。这只是握手/载体测量，不保证绕过所有中间盒：fake-TCP 既不是 TLS，也不是 HTTP upgrade，且没有回退协议。

### 混淆（obfs）

`--obfs` 用一个 17 字节外层前缀/nonce 加 PSK 密钥的 AES-256-CTR 加密包住每个 UDP 数据报：`prefix[5] | nonce[12] | body`，固定增加 17 字节。5 字节前缀只是装饰。`random` 随机填充，但若开头会构成 TLS application-data-record 头（`17 03 03`）就重新采样前缀；`auto` 在 UDP 上解析为该 wire-safe 随机样式（TLS 记录 Look 则解析为 TLS 记录样式）；`tls` 写出 TLS application-data-record 形状与长度；`none` 为中性。接收方剥掉 17 字节、忽略前缀样式并解密 body；内层认证会话自己的会话密钥与重放保护仍在。

**混淆包装没有认证标签，不是 AEAD 加密，也不是 TLS。** 它只隐藏数据包内容、装饰头部，不隐藏大小与时间；两端需有相同共享密钥且接收不依赖前缀类型匹配。它只作用于 UDP，不能与 Look 同用。它只能作为认证会话之上的可选包装，绝不能替代会话自身的认证加密。

### Look 与 CapBack

`--look quic` 选择 Look 握手：客户端用 `--look-name NAME` 提供 Host 名（合成 ClientHello 中的站点/SNI）；relay 用 `--look-site HOST:PORT` 指定真实 HTTP/3 站点，用于转交不携带本 relay Look 握手的 UDP 数据报。服务端的 Listen 前端区分 Look 与普通流量；真实站点转发不是失败 TLS/TCP 会话的回退。

- **QUIC Look** 走 UDP：合成浏览器/QUIC 风格 ClientHello/flight，采用 X25519 + ML-KEM-768 混合交换、QUIC 形状的数据包与流量整形。它不是真正的 QUIC/TLS 服务器。
- **TLS 记录 Look** 走显式 fake-TCP：在该载体上使用 TLS 记录形状的前端。混淆与两种 Look 都冲突。`--look quic` 配 `auto` 时留在 UDP。
- **形状文件。** `relay --look quic --look-shape PATH` 接受 schemaVersion 1 的校准 JSON。首个有效样本决定服务端首次 flight 的数据报大小、包类别与填充；`afterMs` 会校验但不会作为发送延迟生效。没有形状文件时，服务端首次 flight 是两个 1250 字节数据报（Initial 携带 ACK + ServerHello，Handshake 携带混合回复）。没有自动站点形状探测。
- **CapTwoKeys 密钥份额。** QUIC Look 与 TLS 记录 Look 都实现 CapTwoKeys。首次接触使用混合重复份额 hello；客户端从经认证的服务端回复了解此位。之后发往该服务端的 hello 在混合份额之外携带独立的 X25519 份额。这与 CapBack 休息相互独立。
- **CapAnyCut TLS 记录 Look 分段。** Look 宣告 CapAnyCut（`0x100000`）。当服务端握手 flight 的 TCP 分段按对端 MSS 任意切分或乱序到达时，按 TCP 序列顺序重组。已有的 Finished 记录保持完整。对未协商 CapAnyCut 的对端，响应方将回复前缀的前 1400 字节保持在同一完整分段中（flight 更短时则保持整个 flight），之后才可按对端 MSS 切分其余记录；协商该位的对端则从一开始就可收到按该 MSS 切分的回复记录。QUIC Look 不使用这种分段。
- **CapBack 休息/恢复。** Look 会话默认宣告 CapBack 0x1000。连续 29 秒没有打开的流/UDP 应用活动后，它可进入休息，保留已认证阶段一会话密钥、计数器、重放状态与路径测量。下一个流/UDP 流会打开新的 Back look flow，在不重新进行应用握手的情况下恢复同一会话。明文与混淆会话从不休息，也不宣告 CapBack；休息状态关闭或过期后会话结束。

Look、形状校准与休息都是可选功能，不等同于生产级规避保证；也没有 TLS/TCP Listen 回退。

## 可选的传输机制

- **CapWaits 与会话保留。** CapWaits 默认随 CapStream 一起宣告。超过普通空闲间隔（默认 120 秒）没有收到对端数据包后，两端进入静默等待，不重置流；等待在最后一次收到对端认证数据包后持续一天。等待期间本端不发送数据，认证数据包无需重新握手即可恢复同一会话、密钥与流。`KEEPALIVE 2|anew` 优雅结束会话。这段等待与 Look CapBack 休息、服务端载体丢失后的 rest 使用不同保留期（`tuning.restRetentionSeconds` 默认 86400、`restOnCarrierLoss` 与 `maxRetainedSessions` 默认 64）。
- **FEC。** 外层 FEC 协商 CapAlong 后使用跨包编号的源与修复符号：线性码修复组合让接收方求解缺失符号，came 报告说明收到的编号计数，修复请求有界；长期无丢包会减少修复流量并淘汰旧帧。启用 FEC 但未协商 CapAlong 时使用按代 FEC：发送方在 `fecGeneration` 个源单元（1–256）中加入至多 `fecRepairs` 个修复符号（0–64），编码基于 GF(256)，未满一代的包在配置的 flush 定时器到期时刷新。FEC 消耗带宽并增加编解码状态，不是吞吐保证。`--fec auto` 使用档案策略，`--fec off` 关闭；`--fec-repairs`、`--fec-generation`、`--fec-flush-ms` 覆盖。HARQ 要求修复数大于零。
- **HARQ 与重排。** HARQ 为丢失的源包发送认证 NACK，并可从保留的代里再产生修复。重排把 FEC/丢包恢复后的包放入有界环（默认深度 256、保持 40 ms；`tun` 上为 `--reorder-hold-ms`/`--reorder-depth`）。两者是 raw-IP/Transport 流量的选项，独立于流层自己的可靠性；在代理流命令上，档案里的 FEC/HARQ/重排字段会被忽略并给出警告。
- **多路径。** `--paths N`（1–16）为同一服务端端点打开额外本地路径；明文/混淆 UDP、QUIC Look、fake-TCP 上的 TLS 记录 Look 以及自动模式的明文 fake-TCP 影子路径各遵其规则。代理流命令支持多条 Look 路径：额外 QUIC 或 TLS 记录 Look 路径在协商 CapBack 后作为 Look Back flow 加入。raw-IP `tun` 只接受一条 Look 路径。各路径作为同一会话认证并按路径调度，不是匿名或链路聚合。代理命令的 `--hops` 向 `relay --next` 中间节点请求 CapHops 报告；`--next` 把流、UDP 目标与 raw-IP 转发到下一跳。
- **Carry 链。** `relay --carry-listen HOST:FIRST-LAST --carry-password PW` 保留 `--listen` 上的普通出口，同时在 UDP 端口范围上打开外层 CapCarry 监听器。外层会话用 carry 口令（不同于出口口令）认证，宣告 CapPq+CapCarry+Cap312（默认探测时还有 CapProbed），并把内层流会话（默认宣告掩码 `0x2c8199`）端到端携带到出口凭据。`socks5/http --via HOST:PORT --via-password PW` 用这个外层跳替代 `--server`，内层连接口令仍是出口凭据。当前外层跳只接通明文或混淆 UDP：没有 Look、hops 或 fake-TCP 外层链；`--carry-listen` 不能与 `--look` 或 `--next` 同时使用。
- **PMTU 校准与探测。** 路径 MTU 校准与发现默认启用（raw-IP Transport 的内部 MTU 基线为 1380，TUN MTU 可配置到该值以内）。协商 CapProbed 时，最大数据报丢失的发送方可发起非请求 PROBE 轮次（`0xffffffff`），包含 8 个从最大失败尺寸一半升至该尺寸的 wire 大小。报告以 128 位 came 位图携带最新 128 个探测计数。跟踪器每条路径最多 3 轮，活动超时与冷却为 2 秒；最长到达的探测会限制后续发送，无到达则尺寸不变。未协商 CapProbed 时报告不含位图，三次同尺寸报告消失会把上限降至 1220 字节。`tun`、`socks5` 与 `http` 的 `--report` 打印实测路径记分卡（RTT、队列、抖动、修复前丢失、投递/重组计数与速率；不可用测量显示为空缺）。跟踪器与回环测试不保证在所有丢包网络上恢复，记分卡仅用于诊断，不是吞吐保证。
- **拥塞控制（可选）。** 在 `tun`、`serve`、`socks5` 或 `http` 上设 `--cc on|off` 可选地启用上游风格逐路径拥塞控制器与整形器，用于应用数据报：投递率、RTT、排队延迟与丢失估计驱动 pacing 和有界队列（256 个数据报、1 MiB、最长等待 50 ms；队列满时丢弃）。可靠流绕过应用整形器。被携带的会话在内层 Transport 上 pacing。**默认关闭**，两端都必须开启，且用命令参数而非配置设置，更改需重启。它是可选机制，不构成实测性能对等声明。

## raw-IP 三层 TUN

raw-IP 客户端复用与服务端流客户端相同的 v2 Transport 与会话准入，但不开流。操作系统 TUN 适配器提供完整 IPv4/IPv6 包；IPv4/IPv6 TCP、UDP、ICMP 包作为原始应用数据报原样承载（DATA/FRAG），不是由用户态 TCP 栈代理。服务端网关校验包长度/版本、源归属与已声明客户端前缀、目的允许网表、TTL 与上限。

在服务端，网关按认证凭据准入，映射其声明的 `/32` 或 `/128` 源地址，转发允许的 TCP/UDP 流（用户态 NAT），按配置的上游解析本地 DNS，并且只为自己的 `localAddresses` 应答 ICMP echo。其他 ICMP、不支持的协议、伪造源、不允许的目的与超限包被丢弃。客户端 IPv6 的 `auto` 会先做网关本地 ICMPv6 echo 探测再使用 IPv6；失败则回滚到拦截路由，IPv4 继续。客户端 `--ipv6 off` 和/或服务端 `enableIpv6: false` 支持纯 IPv4 运行。

移动应用通过 raw-IP 客户端经 UDP Transport 连接；当前没有实体硬件验证。桌面 TUN 与服务端网关独立于 `socks5`/`http` 使用的流中继；流开启时同一统一服务端同时承载两者。

## 流中继、SOCKS5 与 HTTP

`socks5` 与 `http` 向上游流层提供 CapStream、CapDatagram、Cap310，以及默认的 CapDatagramPacket。TCP 目标使用流连接。协商 CapDatagramPacket 后，`udp:` 流数据报作为普通外层 Transport DATA/FRAG 传输，使用选定载体与可选的外层拥塞控制整形器；未协商时使用流层 DATAGRAM 帧。relay 解析目标主机名并打开出站 TCP/UDP 流，本地代理客户端不解析目标。流数据包已经位于认证且 AEAD 保护的 Transport 之内。可靠流层自带可靠性、流控、流 FEC/尾部修复与拥塞行为；外层档案里的 FEC/HARQ/重排字段不应用于流，可靠流绕过外层应用数据报整形器。

本地协议处理与线格式分离：实现 SOCKS5 CONNECT 与 UDP ASSOCIATE、HTTP CONNECT/absolute-form 转发、分块请求体与 Upgrade/101；不拦截 TLS，所以 TLS 的安全性仍在目标应用与目的地之间端到端有效。HTTP 代理请求不受 SOCKS5 用户名/口令认证覆盖。本地监听器按设计不认证，只应绑定回环。

## 兼容性与验证边界

- **上游目标。** 能力值与命名跟随钉住的上游世代。`scripts/interop` 下的可复现工具集是开发工具，不是对每种 Look、obfs、fake-TCP、多路径、carry、CC 或 TUN 组合的 CI 保证。
- **性能验证。** v0.7.0 不作实测性能对等声明。功能正确性测试不能替代吞吐、延迟、CPU 开销或投递保证的测量；可选载体、拥塞控制与 pacing 仍是可选或诊断性机制。
- **硬件与部署。** 真实机器 Linux 实验在隔离网络命名空间、真实主机上运行打包的用户态客户端与服务端，并记录终端与 DNS-sink 检查。其覆盖并不普遍：内核网关激活由规划器与单元测试覆盖，而非该实验；Windows/macOS TUN、所有真实网络上的 fake-TCP、全部 IPv6 组合、客户端到客户端路由、移动实体硬件与 iOS 授权签名在此未做实体验证。服务端/管理生命周期只有静态与夹具测试，依赖前请在你的环境验证。

安全保证与机密处理见[安全与隐私](security.md)，诊断见[运维与故障排查](operations.md)。
