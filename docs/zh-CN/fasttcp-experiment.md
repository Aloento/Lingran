# FastTCP 实验载体（T2）：可行性与原型

[English](../en/fasttcp-experiment.md) | **简体中文** · [文档索引](index.md)

> [!WARNING]
> 仅限研究原型。`Lingran.FastTcp` 未被任何产品宿主引用，不是产品配置档，也没有接入 UDP 到 TCP 的自动回退。本页没有任何速度胜出的证明：v1 硬门槛（相同环境下可复现地严格快于 Hysteria2 与 VLESS/REALITY，并使用真实标准协议栈）尚未执行。模拟器、回环垫片、WinDivert 预检、单元测试与隔离 Linux TUN 实验台只是正确性/风险证据，不是生产传输、TLS/封面、抗检测或公网资格验证。
>
> T2 v2 改变了设计边界：载体不可靠，恢复与拥塞控制交给共享 StreamCore，且只允许 Fate/Bbr。审计、退出路径与公平弱网验证计划见 [FastTcp v2：共享 StreamCore 之上的不可靠外观载体](fasttcp-streamcore-v2.md)。本页记录的是已退役的 v1 原型。

## 范围与可行性结论

T1（内核 TCP + 平台 `SslStream` TLS 1.3 + TLS 内的多路复用器）仍是向标准客户端真实呈现 TCP/TLS/HTTP 的首选路径。T2 现已在 Linux 上通过 TUN 设备终结真实内核 TCP 流：两台测试主机让标准 `curl` 与真实 .NET `TcpClient` 经过用户态 FastTCP 引擎完成 HTTP/1.1 交换，且目标端口上没有内核 TCP 监听器。这验证的是 C# 透明接管机制，不是 FastTCP 作为合格产品传输。该 TUN 实验台是原始 TCP 加回环 HTTP/1.1 后端中继：不呈现 TLS、证书、认证或封面流量，该实验台本身也没有接入任何产品宿主或回退。当前 main 另有显式 opt-in 的 raw FastTCP 载体与三级路径（默认关闭且未过门），见 [FastTCP bootstrap 接线](fasttcp-bootstrap-wiring.md)。

- **C# 已实现：** 用户态类 TCP 引擎（`src/Lingran.FastTcp`）；加固后的 WinDivert 前端与供给校验；`WindowsTokenInfo` 令牌/提权探针；Windows `elevated` curl/基准命令；Linux TUN 通道与 `tun` 实验命令；`TcpDestinationPortPacketChannel` 端口过滤；`LinuxTunPreflight` 配置校验。未新增驱动、内核模块、eBPF/XDP 程序或其他语言辅助组件，也未提交上游二进制。
- **已证明：** (a) 回环垫片承载过真实 `SslStream`/`curl` TLS+HTTP 交换，包含证书与负向探测（协商为 TLS 1.2；记录于早前里程碑）；(b) 在两台 x86_64 Linux 主机上，`tun` 命令在专用 TUN/网络命名空间内捕获原型端口的真实内核 TCP 流量，为 `curl` `/health` 与 `/bytes/N` 探测返回精确正文模式，并通过回环后端完成并发 HTTP/1.1 基准；(c) 同一 TUN 上的其他端口 curl 探测超时，引擎计数并丢弃其报文；(d) FastTcp Release 套件 66/66 通过，0 警告。
- **未证明：** Windows 真实抓包（本工作站未提权，WinDivertOpen 仍以 Win32 错误 5 失败）；局域网/公网或有损伤网络上的捕获；机器之间的自有流载体或客户端 FastTCP 发送端；纯 TLS 1.3 协商；TUN 路径上的证书/准入/封面/主动探测抵抗；T2 与 T1/VLESS/REALITY/Hysteria2 的同环境速度对比；瓶颈公平性（TUN 实验台未注入丢包或队列延迟）。回环 TUN 有效吞吐约为同机内核回环基线的 1.5%，不是速度优势。

## 原型架构

| 层次 | 本原型的做法 | 产品级 T2 的缺口 |
| :--- | :--- | :--- |
| 面向客户端的套接字 | 三条实验路径：(a) `127.0.0.1` 内核 TCP 监听器加 `ShimPeer` 与内进程链路；(b) `FastTcpTransparentTerminator` + `TransparentTcpFrontEnd` 经 WinDivert 2.2.2（过滤条件 `tcp and tcp.DstPort == <port>`）；(c) 同一前端经 Linux `/dev/net/tun`，由 `TcpDestinationPortPacketChannel` 过滤目标 TCP 目的端口。 | Windows 真实抓包等待提权主机或获批实验台。Linux 实验台依赖隔离网络命名空间与运维方路由；非隔离部署的共享主机策略路由以及抑制内核 RST/SYN-ACK 尚未实现。接受的流被转发到内核 TCP 回环后端，不是自有流载体。 |
| FastTCP 引擎 | `FastTcpStack` 收发报文段缓冲，协商 MSS/窗口缩放/SACK，有界重组乱序数据，并以 Reno、CUBIC 或门控 Unbounded 负控执行 RTO 退避/快速重传。 | Pacing、时间戳、SYN cookies、PRR/RACK 及其他 RFC 边界，内核级缓冲/卸载与生产遥测。 |
| 安全与应用 | 回环垫片使用标准 .NET `SslStream` 与本地生成的 RSA-2048 测试 CA/叶证书；透明 `elevated` 与 `tun` 命令转发到明文 HTTP/1.1 回环后端，便于先探测传输行为。 | 捕获套接字上的 TLS 呈现/终结、真实证书生命周期、双向认证/准入、封面站点与主动探测加固。测试 CA 绝不能在测试之外被信任。 |
| 链路与计数 | 内进程通道注入带种子丢包/时延/抖动；WinDivert 与 TUN 通道搬运真实原始 IP 报文；前端捕获/注入/失败/端口丢弃计数、终结器统计与逐流基准结果以 JSON 证据输出到版本控制之外。 | 真实跨机 FastTCP 载体与客户端发送端；在受控有损/排队路径上的隔离测量；产品接入与自动回退设计。 |

在本地构建并复现（Windows PowerShell；项目目标为 `net11.0`）。`elevated` 命令需要提权管理员令牌与版本控制之外由运维方提供的官方 WinDivert 2.2.2 x64 目录。`tun` 命令仅支持 Linux；可将实验程序自包含发布或使用 Linux .NET SDK：

```powershell
dotnet build tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release --blame-hang-timeout 90s
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- sim --scenario all --warmup 750 --measure 2500
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- loopback --body 262144 --loss 10 --delay 20 --jitter 5 --algo cubic --seed 7 --cert-dir tmp/fasttcp-certs
dotnet publish tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -o tmp/t2-publish/linux-x64
```

## 确定性包级模拟

`FastTcpBottleneckSimulator` 在单条 drop-tail FIFO 瓶颈上复用真实引擎发送端并对接最小模拟接收端：500 包/秒（模拟 MSS 为 1400 字节时约 5.6 Mbps）、20 ms 单向传播时延、40 包队列、750 ms 预热与 2500 ms 测量窗口、无限数据源、反向路径无丢包。相同选项总是产生相同结果（有单元测试覆盖）。这些是模型输出，不是主机测量。

| 场景（除非注明，均为 3 条流） | Jain 公平性 | 总有效吞吐（Mbps） | 链路利用率 | 队列丢包率 | 重传（快速/超时） | 观察到的共享情况 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Cubic ×3 | 0.990 | 2.148 | 0.384 | 11.54% | 656 (28/0) | 每条流 0.801 / 0.625 / 0.722 Mbps |
| Reno ×3 | 0.993 | 2.014 | 0.360 | 8.79% | 515 (26/0) | 每条流 0.702 / 0.717 / 0.594 Mbps |
| Unbounded ×3（负控） | 0.335 | 4.507 | 0.805 | 63.87% | 1093 (2/4) | 4.498 / 0.004 / 0.004 Mbps；队列崩溃 |
| 2 条 Cubic + 2 条 Unbounded | 0.566 | 2.949 | 0.527 | 50.45% | 823 (15/2) | Cubic 0.472 / 0.706；Unbounded 1.766 / 0.004 Mbps |

受拥塞控制的流以较高公平性共享模型瓶颈，但让链路空闲了 62–64%；这是简化恢复/ACK 路径的局限，不是性能优势。`Unbounded` 只作为显式负控存在：它从不减小在途数据（最终 cwnd 为 2,097,152 字节），占满队列、饿死竞争流并产生超时。除非设置 `AllowUnboundedNegativeControl`，否则不可用，也绝不能当作可用传输。

## 现有 VpnHood 适配器负控

`Lingran.TcpStack` 封装 `VpnHood.Net.TcpStack`；其自身 README 说明没有拥塞控制、没有接收窗口缩放（窗口上限 64 KiB）、没有乱序重组/SACK，也没有 `TIME_WAIT`。测试 `VpnHoodNoCongestionNegativeControlTests` 完成窗口缩放为 `-1` 的三次握手，从上游处理器写入 512 KiB，并故意在 600 ms 内不再发送任何 ACK。真实适配器在该窗口内发出了 **65,535 字节载荷**（完整的未缩放 16 位窗口）且没有拥塞响应，而 FastTcp 原型发出了 **14,600 字节**（10 × MSS 初始 cwnd）。这说明该适配器不能直接复用为公平的 FastTCP 前端；没有复制或修改任何 VpnHood 源码。

## 标准 curl/SslStream 回环检查

`loopback` 启动内核 `127.0.0.1` 监听器，用标准 .NET `SslStream` 终结每个 TLS 连接（服务端证书由临时测试 CA 签发，启用 TLS 1.2 或 1.3，ALPN 为 `http/1.1`），提供最小 HTTP/1.1 服务，并通过 `ShimPeer` 与内进程有损链路让套接字字节经过 FastTcp 引擎。下表是早前回环里程碑的记录（未在实验主机重跑）；当前透明命令使用明文 HTTP/1.1，以便把原始 TCP 接管与 TLS 分开探测。

| 运行（下载正文） | curl/TLS 结果 | 服务端发出/收到报文 | 模拟链路丢包 | 服务端重传（快速/超时） | 自测 |
| :--- | :--- | ---: | ---: | ---: | :--- |
| Cubic，65,536 字节，无损伤 | 退出码 0；HTTP/1.1 200；`ssl_verify_result=0`；正文字节模式完全一致 | 84 / 89 | 0 | 0 (0/0) | PASS |
| Cubic，262,144 字节，10% 丢包，20 ms 时延，0–5 ms 抖动 | 退出码 0；HTTP/1.1 200；正文字节模式完全一致 | 409 / 348 | 66 | 108 (13/9) | PASS |
| Reno，65,536 字节，2% 丢包，不增加时延/抖动 | 退出码 0；HTTP/1.1 200；正文字节模式完全一致 | 143 / 143 | 7 | 33 (6/0) | PASS |

在这些记录运行中，受信任的 `/health` 返回 200 且正文为 `ok`；同一 URL 不带 `--cacert` 时以 curl 退出码 60 失败（`SEC_E_UNTRUSTED_ROOT`）；对 TLS 端口发送明文 `http://` 以退出码 52 失败（`Empty reply from server`）；原始 TCP `PROBE / HTTP/1.0` 请求被关闭且没有明文 HTTP。尽管服务端启用了 TLS 1.3，Schannel 协商出的仍是 `Tls12`，因此不作纯 TLS 1.3 声明。

## 提权透明接管：WinDivert 原型与 Windows 证据

- **C# 适配器与加固：** `WinDivertDivertChannel` 加载运维方提供的 `WinDivert.dll` 并使用 `tcp and tcp.DstPort == <port>`；若内核 TCP 监听器已占用该端口则拒绝启动。`WinDivertHandle` 跟踪活动调用，串行化 send/shutdown/dispose，在释放 DLL 前等待调用排空；5 s 超时后若有活动调用则宁可泄漏句柄/库也不在调用期间卸载。注入回复清除校验和标志由驱动计算校验和（有单元测试覆盖）；`Sniffed` 与 loopback/outbound 提示分开暴露。`TransparentTcpFrontEnd` 强制每个实例只运行一次 `RunAsync`，拒绝释放后使用，并在关闭通道前排空出站泵。`TcpDestinationPortPacketChannel` 是 WinDivert 过滤在 Linux 侧的对应物。
- **令牌探针与命令：** `WindowsTokenInfo.Probe()` 读取真实进程令牌（提权类型、完整性级别、Administrators 组成员并处理仅拒绝情形）。在本机输出 `user=SOAR-ECS\Aloento x64=True admin_member=False elevated=False elevation_type=Limited integrity=Medium(0x2000)`。`elevated --dll-dir <dir>` 打印该探针、校验供给、打开过滤器，且仅当打开成功后才运行 curl `/health` + `/bytes/N` 与并发真实 TCP HTTP 基准并写 JSON 证据。退出码：3 供给/主机不适用，4 预检阻塞（不写证据），1 自测/基准失败。`--algo unbounded` 除非显式传入 `--allow-unbounded-negative-control` 否则抛出错误。
- **本机实际结果与已知限制（Windows 无管理员）：** 供给校验通过，但 `WinDivertOpen(filter='tcp and tcp.DstPort == 18080', layer=0)` 以 Win32 错误 5（`拒绝访问。`）失败，退出码 4；没有捕获任何报文、没有证据文件、没有 PASS。这是已记录的主机权限限制，不是传输通过。按更新后的计划，此处不再继续尝试 UAC 提权；Windows 运行时路径在本工作站仍未执行。运维方可在提权管理员主机上按下方运行手册执行。
- **官方供给与许可证：** 运维方提供的 `WinDivert-2.2.2-A.zip`（405,137 字节，SHA-256 `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`），x64 `WinDivert.dll` SHA-256 `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2`，`WinDivert64.sys` SHA-256 `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2`；签名者 `CN=成都密思听科技有限公司`；LGPLv3/GPLv2 双许可，选择 LGPLv3，仅动态加载，不附带、不提交、不打包，`WinDivertNativeSupply.json` 中 `releaseApproved=false`。未找到官方 NuGet 包；未使用第三方 `Native.WinDivert`。
- **提权运行手册（本机未执行）：** 在提权的管理员 PowerShell 中，从仓库根目录运行下方命令（官方 x64 目录保持在版本控制之外）。成功时预期输出：`admin_member=True`、`elevated=True`、`WinDivert supply verified`、`capture filter: tcp and tcp.DstPort == 18080`、curl `/health` HTTP 200 `ok`、curl `/bytes/N` 模式 PASS、基准报告、`evidence written: tmp/t2-elevated-evidence.json`，以及 `ELEVATED SELFTEST+BENCHMARK PASS`（退出 0）。可改为 `--algo reno` 重复；Unbounded 只能作为负控并带 `--allow-unbounded-negative-control`。清理：停止进程、检查 `tmp/t2-elevated-evidence.json`，仅按策略移除运维方创建的自测文件/端口；不提交二进制或证据。

```powershell
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- elevated --dll-dir tmp/windivert-2.2.2/x64/WinDivert-2.2.2-A/x64 --port 18080 --body 65536 --bench-body 262144 --flows 3 --requests 10 --algo cubic --baseline --evidence tmp/t2-elevated-evidence.json
```

## Linux TUN 透明接管：真实实验台证据

- **机制：** `LinuxTunDevice`/`LinuxTunPacketChannel` 仅使用 C# libc P/Invoke（`open("/dev/net/tun")`、带 `IFF_TUN | IFF_NO_PI` 的 `ioctl(TUNSETIFF)`、`poll`、`read`、`write`）。`tun` 命令（别名 `linux-tun`）从不创建接口或路由：它检查命名接口存在且拥有本地地址，然后附加到该接口。`TcpDestinationPortPacketChannel` 解析报文并只把 TCP 目的端口等于目标端口的报文段交给引擎；其他/畸形报文在引擎前计数并丢弃。`LinuxTunPreflight` 校验接口名字节数与 IPv4 单播地址。
- **隔离实验台配置：** 运维方创建全新网络命名空间与专用 TUN（`ip netns add <ns>`、`ip netns exec <ns> ip link set lo up`、`ip tuntap add dev <if> mode tun`、`ip link set <if> up`、`ip addr add 198.18.0.1/30 dev <if>`）。命名空间内的内核 TCP 客户端连接 `198.18.0.2:<port>`；其 SYN 与数据经 TUN 离开，FastTcp 引擎应答并通过 TUN 注入原始回复，作为入站报文送达本地内核套接字，已接受的流转发到回环 HTTP/1.1 后端。没有触碰宿主 `wg0`/`CloudflareWARP`/其他既有接口或路由。清理只删除专用命名空间，从而删除其 TUN 与路由：`ip netns del <ns>`。
- **E2 运行（2027-01-01，Ubuntu 26.04 x86_64，2 vCPU，951 MiB 内存 + 2 GiB swap）：** 自包含 linux-x64 二进制；隔离 netns `t2eval01`、TUN `lingran-t2`、地址 `198.18.0.1/30` → 虚拟目标 `198.18.0.2`。E2 上的二进制早于目的端口过滤（范围仅靠专用 netns 与路由限定）；过滤在下方通用服务器上加入并验证。每次 curl 探测均通过：`/health` HTTP 200 正文 `ok`（3 字节）与 `/bytes/65536` HTTP 200 精确模式。并发基准使用 3 条流 × 6 个请求 × 262,144 字节正文。同基准的内核回环基线在各次运行中为 365.6–1,379.8 Mbps；这些短运行不是速度对比。

| E2 运行（3 流 × 6 × 262,144 B） | 完成 | 有效吞吐（Mbps） | Jain | 时延 p50/p95/p99（ms） | 重传（快速/超时） | 捕获/注入 | 中继 started/completed；后端请求 |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | :--- |
| Cubic | 18/18 | 4.501 | 1.000 | 1182.43 / 2884.94 / 2884.94 | 4 (0/4) | 4004 / 4143 | 20/20；38 |
| Reno | 18/18 | 4.019 | 0.992 | 1203.15 / 2802.39 / 2802.39 | 6 (0/6) | 4198 / 4309 | 20/20；38 |
| Unbounded（负控） | 18/18 | 4.347 | 1.000 | 1395.35 / 1806.16 / 1806.16 | 7 (0/7) | 3860 / 3982 | 20/20；38 |

- **通用测试服务器运行（2027-01-01，Ubuntu 24.04.5 x86_64，内核 6.8.0-155-generic，4 vCPU，3.78 GiB 内存，无 swap）：** 已带过滤的二进制；隔离 netns `t2new01`、TUN `lingran-t2`、相同 `/30` 地址；curl `/health` 与 `/bytes/131072` 精确模式通过。基准使用 4 条流 × 8 个请求 × 1,048,576 字节正文（每次运行 32 MiB），外加 8 条流、每流 4 个请求的 Cubic 运行。CPU/RSS 由 `/usr/bin/time -v` 统计整个进程（含 curl 自测）；CPU 百分比相对单核。同 4 流基准的内核回环基线为 5,150.5–5,267.2 Mbps（32/32 完成；耗时 51–52 ms）；8 流基线为 4,685.4 Mbps。因此用户态 TUN 中继在这里只达到内核回环基线的约 1.5%，不是速度胜出。

| 通用服务器运行（1 MiB 正文） | 完成 | 有效吞吐（Mbps） | Jain | 时延 p50/p95/p99（ms） | 重传（快速/超时） | 捕获/注入 | CPU 用户/系统；耗时；最大 RSS |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | :--- |
| Cubic，4 流 × 8 | 32/32 | 76.965 | 0.999 | 436.18 / 469.78 / 472.02 | 0 (0/0) | 23004 / 23599 | 6.17 s / 2.40 s；4.04 s；151,480 KiB |
| Reno，4 流 × 8 | 32/32 | 77.635 | 1.000 | 426.59 / 462.83 / 462.98 | 0 (0/0) | 23005 / 23616 | 6.04 s / 2.40 s；4.01 s；176,340 KiB |
| Unbounded（负控），4 流 × 8 | 32/32 | 69.041 | 0.999 | 473.20 / 558.82 / 561.21 | 1 (0/1) | 27315 / 28354 | 6.96 s / 2.84 s；4.44 s；156,880 KiB |
| Cubic，8 流 × 4 | 32/32 | 65.955 | 0.992 | 859.58 / 1322.70 / 1954.12 | 9 (0/9) | 27962 / 29019 | 7.17 s / 2.91 s；4.62 s；175,796 KiB |

- **端口范围负控：** 在 4 流 Cubic 运行期间，并发执行 `curl --noproxy '*'` 访问 `http://198.18.0.2:18081/health`（同一 TUN 目标 IP、其他端口），4,002 ms 后以 curl 退出码 28 失败且 `http_code=000`；引擎过滤器计数并丢弃 3 个报文（`droppedByPortFilter=3`），同时 18080 端口继续完成 34/34 个中继连接（32 个基准 + 2 个自测）与 66 次后端请求。没有其他目的端口的报文到达 FastTcp 引擎。
- **解释与限制：** 这里接近 1.0 的 Jain 值反映的是相同 RTT 的流对 CPU 受限、无丢包、无排队的回环 TUN 中继的均分，不是瓶颈处的拥塞公平性。Unbounded（负控）在这个无丢包回环中没有崩溃，实际还慢于 Cubic/Reno；它绝不是产品模式。4 vCPU 主机上 CPU 使用为单核的 211–220%（2.1–2.2 核），最大 RSS 为 151–176 MiB；E2 完成了同样的 32 连接运行，但有效吞吐约低 5.6 倍，与其受限的 2 vCPU/951 MiB 环境一致。没有注入丢包、时延、抖动、队列限制或跨机载体，因此这些点不能证明受损条件下的吞吐、长期稳定性或相对内核 TCP/T1/VLESS 的公平性。本里程碑没有运行 T1/VLESS 并排测量。原始 JSON/日志与前态/后态记录已取回到被忽略的运维报告目录（构建主机上的 `C:/Codes/Lingran/tmp/v1.0.0-run/reports/`），未提交。

## Windows 与 Linux 的边界

| 平台 | 透明拦截真实 TCP 所需机制 | 录制主机上的可用性与证据 |
| :--- | :--- | :--- |
| Windows | 内核报文重定向组件，例如 WinDivert（运维方提供驱动外加提权管理员令牌）、WFP callout，或带路由的 Wintun/TUN 适配器；随后用户态 TCP 终结器收发原始 IP 报文。 | C# WinDivert 2.2.2 前端、供给校验与提权基准命令已实现并测试。在本非提权主机上，供给校验通过但 `WinDivertOpen` 以 Win32 错误 5 失败；没有运行真实抓包/HTTP 接管。记录为已知主机权限限制，不再尝试 UAC 提权。Wintun/TUN 与 WFP 未接入 FastTcp。 |
| Linux | 隔离命名空间内的专用 TUN 加运维方路由（此处已验证），或用于共享主机拦截的策略路由/nftables/TPROXY/NFQUEUE/eBPF/XDP。 | 已在两台测试主机执行：隔离 netns 内专用 TUN、原始 TCP 接管、标准 curl 与 .NET 内核 TCP 基准、端口过滤负控。非隔离部署的共享主机引导与抑制内核 RST/SYN-ACK 尚未实现；未新增 eBPF/XDP/其他语言辅助组件或驱动。 |
| 任何生产载体 | 捕获报文后，FastTCP 仍需要真实的自有流载体、客户端发送端、pacing/等价于卸载的批处理、TLS/证书/认证/封面行为、相对内核 TCP/T1 的拥塞控制证据，以及路径上的回退设计。 | `elevated`/`windivert`/`tun` 实验把已接受的 FastTCP 流转发到回环内核 TCP HTTP/1.1 后端，作为显式替身边界。未改变或声称任何自有载体、客户端发送端、产品接入、回退或安全封面。 |

现有组件也作为潜在构建块接受审查：`Lingran.TcpStack` / `VpnHood.Net.TcpStack`（纯 C#、仅 LGPL-2.1、被动打开、无拥塞控制/窗口缩放/SACK——见上方负控）；带 Wintun 的 `Lingran.Tun.Host`（Windows L3 适配器与路由管线，需要提升权限，只提供 IP 报文且未接入 FastTCP）；`Lingran.L3.Hosts` 的 WinDivert 后端（运维方提供的 WinDivert 2.2.2 驱动、模型 R2 网关，需要提升权限并做许可证审查；未接入 FastTCP）；以及 MsQuic（原生 QUIC/TLS 库，不提供 TCP 栈或 TCP 呈现能力）。`Lingran.FastTcp` 仅针对现有操作系统接口使用 C# P/Invoke：通过 `NativeLibrary.Load` 加载运维方提供的 WinDivert DLL、Linux 上的 libc TUN 调用，以及用于探针的 Windows 令牌 API。它不附带原生代码、不新增驱动，也不新增其他语言辅助组件。

## 可反馈给 T1 的结论

- 保留 T1 的内核 TCP + 平台 `SslStream` TLS 1.3 作为标准呈现基线；C# TUN 路径只达到内核回环有效吞吐的约 1.5%，没有强实测证据前不得用它替换 T1。
- 不要把 `Lingran.TcpStack` 原样用于 TCP 入口数据面：负控表明它没有拥塞响应，且窗口上限只有 64 KiB。
- 对 T1 有用的检查项：协商大窗口；使用会退让的拥塞控制（CUBIC 或 Reno，绝不用无上界/Brutal 模式）；限制缓冲；批处理 TLS 记录但不要掩盖队头阻塞；在受控有损路径上测量有效吞吐、CPU、尾延迟与公平性。
- 剩余 T2 工作：在管理员 Windows 主机运行 `elevated` 并保存真实抓包证据；加入受控丢包/时延/队列或跨机测试以评估 CUBIC/Reno 公平性与尾延迟；完成真实 TLS 1.3+TS1Q/封面与损伤资格；在同一环境与内核 TCP/T1 以及 Hysteria2/VLESS/REALITY 对比；任何分发前完成 LGPL 许可证审查。当前诚实状态是：**隔离实验台已证明 C# Linux TUN 透明 TCP 接管、按目的端口过滤与标准客户端 HTTP/1.1 交换；当前 main 仅将 raw FastTCP 载体与可选三级回退作为显式 opt-in 接入，默认关闭，T2 仍不是门槛合格的 FastTCP 传输或产品默认**。

## 相关页面

[文档索引](index.md) · [开发与测试](development.md) · [状态与限制](status.md) · [协议与模式](protocols.md)

---

[English](../en/fasttcp-experiment.md) | **简体中文**
