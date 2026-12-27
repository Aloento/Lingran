# 协议

**简体中文** | [English](../en/protocol.md) · [项目 README](../../README.zh-CN.md)

v0.5.0 只实现**最新的上游风格 v2 线格式世代**，不再兼容本项目早期的 TSMS/1、TSLV/1 与私有能力协议。当前目标固定为上游 `tsubasa` `0fcb1e0` / `yamabiko` `f1d997d`（v312.25 世代）；这是独立实现，发布内容未内嵌上游源码。版本钉住只说明目标，**不**表示所有可选功能都已完成真实二进制互操作验证，也不把历史版本宣称为净室实现。

<p align="center"><img src="../../assets/diagrams/architecture.svg" alt="Tsubasa-Sharp v0.5.0 数据路径：桌面、移动与命令行客户端经最新 Transport 连接统一服务端" width="900" /></p>

## 分层数据路径

1. **本地入口。** 桌面/CLI 的 `tun` 与移动客户端从操作系统 TUN 设备读取完整 IPv4/IPv6 包；`socks5`/`http` 在本机终止 SOCKS5/HTTP 代理请求，把 TCP 或 UDP 目标映射到上游流层。桌面应用提供同样的三种捕获方式，没有规则引擎。
2. **最新 Transport 会话。** 客户端用公开能力建立 v2 认证会话：raw-IP 会话以 DATA/FRAG 载荷交换原始数据包，代理会话协商 CapStream 并在其上运行上游流数据包。两者共用同一套准入、密钥与载体。
3. **恢复与整形。** 外层 Transport 可启用 FEC、NACK 驱动的 HARQ、接收重排、PMTU 校准、多路径与实验性逐路径拥塞控制/整形；流流量由自己的可靠流层负责，不受外层 FEC/重排设置支配。
4. **载体与外层伪装。** 会话只使用 UDP 或不可靠的、看起来像原始 TCP 的 fake-TCP；可选 PSK 混淆或 Look 只改变单个数据报/握手的形状。载体按会话选定，不保证会话中途从 UDP 迁移到 TCP 或反向迁移。

## 最新 v2 会话

- **口令到密钥。** 连接口令是 UTF-8，经 Argon2id v1.3（3 次迭代、64 MiB 内存、并行度 4、输出 32 字节、固定盐 `tsubasa-psk-v1\0\0`）派生为预共享密钥（PSK）。两端口令/命名对端凭据必须匹配，每个命名对端有自己的口令。
- **握手与过渡。** 两端协商包含能力在内的 transcript，在 PSK 认证下交换临时 X25519 材料；随后在阶段 0 执行 ML-KEM-768 混合公钥交换，成功前不释放应用流量。会话密钥用带角色与 transcript 上下文的 HKDF-SHA256 派生。没有非后量子模式：`--pq off` 被拒绝，旧的 `postQuantum` 配置字段已删除。
- **数据包与短帧。** 阶段 1 流量由 AES-256-GCM（16 字节认证标签）保护，使用逐方向密钥、nonce 与重放窗口。Cap312 协商成功后，在允许处切换到 8 字节短头与短 DATA/FEC 帧。CapPq（0x1）与 Cap312（0x8000）是所有当前会话的强制基线。
- **载荷。** raw-IP 会话把通过校验的 IPv4/IPv6 数据报作为不透明的应用 DATA/FRAG 帧传递。流会话在 CapStream 控制的 STREAM 帧里携带不透明上游流层数据包，Transport 不检查其内容。旧的私有能力位、TSMS/1 magic、TSLV/1 网关帧、0x100 中继数据报扩展与旧托管 TUN 流水线都不再属于当前线格式或 CLI。

## 能力协商

| 能力 | 位 | v0.5.0 中的用途 |
| --- | --- | --- |
| CapPq | 0x1 | 当前每个会话强制使用 ML-KEM-768 混合交换 |
| CapStream | 0x8 | 在 STREAM 帧内承载上游可靠流层数据包 |
| CapDatagram | 0x10 | 与 CapStream 一起提供流层 UDP 数据报连接（如 `udp:` 目标） |
| CapCarry | 0x20 | `relay --carry-listen` 的外层携带会话服务，由 `--via` 使用 |
| CapHops | 0x40 | `relay --next` 与 `socks5/http --hops` 的逐跳测量报告 |
| Cap310 | 0x180 | 上游 TALLY/AGAIN 流反馈（第 7、8 位），随 CapStream 一起提供 |
| CapBack | 0x1000 | Look 拥有的休息/恢复生命周期；普通 Transport 从不宣告它 |
| Cap312 | 0x8000 | 短头与短帧形式，与 CapPq 同为强制基线 |

普通出口及其内部携带会话宣告 `0x8199`（CapPq、CapStream、CapDatagram、Cap310、Cap312）；中间节点宣告 `0x81f9`（再加上 CapHops 与 CapCarry）；外层 CapCarry 会话宣告 `0x8021`（CapPq、CapCarry、Cap312），而被携带的内层会话仍是端到端 `0x8199`。CapBack 只由 Look 前端协商。以往 Tsubasa-Sharp 的私有能力位已移除。

## 载体

### UDP

UDP 是基础载体，也是不支持 fake-TCP 的平台唯一可用的载体。UDP 监听器按共享或命名凭据自动识别明文最新数据包、PSK 混淆数据报与 QUIC Look 握手；服务端用凭据/密钥环选出匹配的解码路径。`--paths` 在额外 UDP socket/端口上重复同一认证会话。

### fake-TCP（不可靠）

fake-TCP 发送 TCP 形状的 IPv4 数据包，用用户态序列/确认状态机携带**不可靠**数据报载荷，不提供 TCP 可靠性；它承载同样的认证会话。

- **Linux x64/arm64：** 使用原始套接字与限定范围的 RST 抑制；进程需要 `CAP_NET_RAW` 和 `CAP_NET_ADMIN`（或 root），载体用 iptables 或 nftables 表抑制重置。打包的 systemd 单元还授予 `AF_NETLINK`。探测失败会报告缺少的前置条件。
- **Windows x64：** 需要管理员权限和随附的 WinDivert 2.2.2（可执行文件旁的 `WinDivert.dll` 与驱动），用于拦截/注入 TCP 形状 IPv4 包及其重置。其他 RID 不附带它。
- **不支持：** Windows arm64 与 macOS 在显式选择 fake-TCP 时返回 `E_TRANSPORT_UNSUPPORTED`，`auto` 留在 UDP。fake-TCP 不支持 IPv6 端点。

代理命令的 `--carrier auto`（默认）先启动 UDP，在平台支持时附加经过测量的 fake-TCP 选项，并按载体判断切换/回退；`tun --transport auto` 类似地先尝试 UDP，必要时在前半个连接超时预算后把 fake-TCP 升为主载体并继续探测。混淆会话保持 UDP；Look 会话保持 UDP，除非显式指定 `fake-tcp`。`serve` 的 `transport: auto` 总是监听 UDP，并在 IPv4 监听、平台与权限允许时于同一端口附加 fake-TCP；可选附加失败时 UDP 继续服务，而显式不支持的选择会失败。这只是握手/载体测量，不保证绕过所有中间盒：fake-TCP 既不是 TLS，也不是 HTTP upgrade，且没有回退协议。

### 混淆（obfs）

`--obfs` 用一个 17 字节外层前缀/nonce 加 PSK 密钥的 AES-256-CTR 加密包住每个 UDP 数据报：`prefix[5] | nonce[12] | body`，固定增加 17 字节。5 字节前缀只是装饰：默认随机，`tls` 使用 TLS application-data-record 形状 `17 03 03` 加长度，`none` 为中性/零。接收方剥掉头部并按密码学方式还原 body；内层最新会话自己的会话密钥与重放保护仍在。

**混淆包装没有认证标签，不是 AEAD 加密，也不是 TLS。** 它只隐藏数据包内容、装饰头部，不隐藏大小与时间；两端需有相同共享密钥且接收不依赖前缀类型匹配。它只作用于 UDP，不能与 Look 同用。它只能作为认证会话之上的可选包装，绝不能替代会话自身的认证加密。

### Look 与 CapBack

`--look quic` 选择 Look 握手：客户端用 `--look-name NAME` 提供 Host 名（合成 ClientHello 中的站点/SNI）；relay 用 `--look-site HOST:PORT` 指定真实 HTTP/3 站点，用于转交不携带本 relay Look 握手的 UDP 数据报。服务端的 Listen 前端区分 Look 与普通流量；真实站点转发不是失败 TLS/TCP 会话的回退。

- **QUIC Look** 走 UDP：合成浏览器/QUIC 风格 ClientHello/flight，采用 X25519 + ML-KEM-768 混合交换、QUIC 形状的数据包与流量整形。它不是真正的 QUIC/TLS 服务器。
- **TLS 记录 Look** 走显式 fake-TCP：在该载体上使用 TLS 记录形状的前端。混淆与两种 Look 都冲突。`--look quic` 配 `auto` 时留在 UDP。
- **形状文件。** `relay --look quic --look-shape PATH` 接受 schemaVersion 1 的校准 JSON。首个有效样本决定服务端首次 flight 的数据报大小、包类别与填充；`afterMs` 会校验但不会作为发送延迟生效。没有形状文件时，服务端首次 flight 是两个 1250 字节数据报（Initial 携带 ACK + ServerHello，Handshake 携带混合回复）。没有自动站点形状探测。
- **CapBack 休息/恢复。** Look 会话默认宣告 CapBack 0x1000。连续 29 秒没有打开的流/UDP 应用活动后，它可进入休息，保留已认证阶段一会话密钥、计数器、重放状态与路径测量。下一个流/UDP 流会打开新的 Back look flow，在不重新进行应用握手的情况下恢复同一会话。明文与混淆会话从不休息，也不宣告 CapBack；休息状态关闭或过期后会话结束。

Look、形状校准与休息都是预览功能，不等同于生产级规避保证；也没有 TLS/TCP Listen 回退。

## 可选的传输机制

- **FEC。** 外层 FEC 按代组织会话包：发送方在 `fecGeneration` 个源单元（1–256）中加入至多 `fecRepairs` 个修复符号（0–64），编码基于 GF(256)。未满一代的包在配置的 flush 定时器到期时刷新。FEC 消耗带宽并增加编解码状态，不是吞吐保证。`--fec auto` 使用档案策略，`--fec off` 关闭；`--fec-repairs`、`--fec-generation`、`--fec-flush-ms` 可覆盖。HARQ 要求修复数大于零。
- **HARQ 与重排。** HARQ 为丢失的源包发送认证 NACK，并可从保留的代里再产生修复。重排把 FEC/丢包恢复后的包放入有界环（默认深度 256、保持 40 ms；`tun` 上为 `--reorder-hold-ms`/`--reorder-depth`）。两者是 raw-IP/Transport 流量的选项，独立于流层自己的可靠性；在代理流命令上，档案里的 FEC/HARQ/重排字段会被忽略并给出警告。
- **多路径。** `--paths N`（1–16）为同一服务端端点打开额外本地路径；明文/混淆 UDP、QUIC Look、fake-TCP 上的 TLS 记录 Look 以及自动模式的明文 fake-TCP 影子路径各遵其规则，Look 拒绝多于一条路径。各路径作为同一会话认证并按路径调度，不是匿名或链路聚合。代理命令的 `--hops` 向 `relay --next` 中间节点请求 CapHops 报告；`--next` 把流、UDP 目标与 raw-IP 转发到下一跳。
- **Carry 链。** `relay --carry-listen HOST:FIRST-LAST --carry-password PW` 保留 `--listen` 上的普通出口，同时在 UDP 端口范围上打开外层 CapCarry 监听器。外层会话用 carry 口令（不同于出口口令）认证，宣告 CapPq+CapCarry+Cap312，并把内层 `0x8199` 会话端到端携带到出口凭据。`socks5/http --via HOST:PORT --via-password PW` 用这个外层跳替代 `--server`，内层连接口令仍是出口凭据。当前外层跳只接通明文或混淆 UDP：没有 Look、hops 或 fake-TCP 外层链；`--carry-listen` 不能与 `--look` 或 `--next` 同时使用。
- **PMTU 校准。** 传输选项默认启用路径 MTU 校准与发现（raw-IP Transport 的内部 MTU 基线为 1380，TUN MTU 可配置到该值以内）；探测与诊断计数会进入路径记分卡（`tun --report`）。这是预览机制，不保证每条路径都能达到标称 MTU。
- **拥塞控制（实验性）。** 在 `tun` 或 `serve` 上设 `--cc on` 会为该会话启用上游风格逐路径拥塞控制器与整形器：投递率、RTT、排队延迟与丢失估计驱动有界队列和 pacing。**默认关闭**，两端都必须开启，且用命令参数而非配置设置，更改需重启。它不是 v1.0.0 性能门槛未通过的补救。

## raw-IP 三层 TUN

raw-IP 客户端复用与服务端流客户端相同的最新 v2 Transport 与会话准入，但不开流。操作系统 TUN 适配器提供完整 IPv4/IPv6 包；IPv4/IPv6 TCP、UDP、ICMP 包作为原始应用数据报原样承载（DATA/FRAG），不是由用户态 TCP 栈代理。服务端网关校验包长度/版本、源归属与已声明客户端前缀、目的允许网表、TTL 与上限。

在服务端，网关按认证凭据准入，映射其声明的 `/32` 或 `/128` 源地址，转发允许的 TCP/UDP 流（用户态 NAT），按配置的上游解析本地 DNS，并且只为自己的 `localAddresses` 应答 ICMP echo。其他 ICMP、不支持的协议、伪造源、不允许的目的与超限包被丢弃。客户端 IPv6 的 `auto` 会先做网关本地 ICMPv6 echo 探测再使用 IPv6；失败则回滚到拦截路由，IPv4 继续。客户端 `--ipv6 off` 和/或服务端 `enableIpv6: false` 支持纯 IPv4 运行。

移动应用通过只走 UDP/仅 UDP Transport 的最新 raw-IP 客户端连接，不再用旧的托管协议栈；当前没有实体硬件验证。桌面 TUN 与服务端网关独立于 `socks5`/`http` 使用的流中继；流开启时同一统一服务端同时承载两者。

## 流中继、SOCKS5 与 HTTP

`socks5` 与 `http` 向上游流层提供 CapStream、CapDatagram 与 Cap310。TCP 目标使用流连接；`udp:` 目标在服务端提供 CapDatagram 时使用流数据报。relay 解析目标主机名并打开出站 TCP/UDP 流，本地代理客户端不解析目标。流数据包已经位于认证且 AEAD 保护的 Transport 之内；流层自带可靠性、流控、FEC/修复、pacing 与拥塞行为，不使用外层档案里的 FEC/HARQ/重排字段，不过承载流的 Transport 包仍可使用外层载体与 FEC 帧。

本地协议处理与线格式分离：实现 SOCKS5 CONNECT 与 UDP ASSOCIATE、HTTP CONNECT/absolute-form 转发、分块请求体与 Upgrade/101；不拦截 TLS，所以 TLS 的安全性仍在目标应用与目的地之间端到端有效。HTTP 代理请求不受 SOCKS5 用户名/口令认证覆盖。本地监听器按设计不认证，只应绑定回环。

## 兼容性与验证边界

- **线版本。** 早期 Tsubasa-Sharp 发布/文档面向不同协议栈（TSMS/1、TSLV/1、CapTsm 与私有能力、可靠 fake-TCP、旧普通 TUN/gVisor）。这些对端、配置、档案与命令都不兼容 v0.5.0，且没有迁移垫片。
- **上游目标。** 能力值与命名跟随钉住的上游世代。本发布不沿袭旧版的互操作测量数字；`scripts/interop` 下的可复现工具集是开发工具，不是对每种 Look、obfs、fake-TCP、多路径、carry、CC 或 TUN 组合的 CI 保证。
- **实测性能门槛。** v0.5.0 是预览版，**v1.0.0 实测性能门槛未通过**：残留 fake-TCP/自动模式 CPU 约为 1.3 倍，自动投递 94 对 96，干净基线的吞吐与尾延迟测量仍未达到目标。功能正确性测试不能替代这些测量。
- **硬件与部署。** 路由/DNS 修改、带权限的桌面 TUN、真实网络上的 fake-TCP、移动实体硬件以及 iOS 授权签名在此未做实体验证；服务端/管理生命周期只有静态与夹具测试，依赖前请在你的环境验证。

安全保证与机密处理见[安全与隐私](security.md)，诊断见[运维与故障排查](operations.md)。
