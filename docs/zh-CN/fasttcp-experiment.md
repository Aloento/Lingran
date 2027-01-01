# FastTCP 实验载体（T2）：可行性与原型

[English](../en/fasttcp-experiment.md) | **简体中文** · [文档索引](index.md)

> [!WARNING]
> 仅限研究原型。`Lingran.FastTcp` 未被任何产品宿主引用，不是产品配置档，也没有接入 UDP 到 TCP 的自动回退。本页没有任何一项内容证明速度胜出。v1 硬门槛（相同环境下可复现地严格快于 Hysteria2 与 VLESS/REALITY，且使用真实标准协议栈）尚未执行，也未达成。回环垫片、模拟器、WinDivert 预检与单元测试只是本地的正确性/风险证据，不是真实网络、生产安全、抗检测或提权抓包的资格验证。

## 范围与可行性结论

T1（内核 TCP + 平台 `SslStream` TLS 1.3 + TLS 内的多路复用器）仍是当前向标准客户端真实呈现 TCP/TLS/HTTP 的首选产品路径。T2 必须在真实提权/驱动的透明接管下证明自己严格快于内核 TCP+TLS，且不破坏标准 TCP 语义、公平性或安全性；目前尚无此类证据。本里程碑撤销此前“主机非管理员，因此 T2 透明接管在结构上不可行”的否决：T2 可以使用管理员/系统服务权限，并通过 C# P/Invoke 借用现有且通过许可证审查的驱动或内核接口（Windows 上的 WinDivert/Wintun/WFP、Linux 上的 TUN/tproxy/nftables、macOS 上的 Network Extension）。WSL 只是测试环境，不是产品前提。没有新增 C/内核驱动或其他语言辅助组件。

- **已实现：** 一个 C# 用户态类 TCP 引擎（`src/Lingran.FastTcp`），包含 IPv4/IPv6 首部与校验和、被动打开、MSS/窗口缩放/SACK 协商、有界乱序重组、RTO 退避、快速重传/NewReno 风格恢复，以及可替换的 Reno、CUBIC 与需显式启用的 `Unbounded` 负控拥塞控制。本里程碑新增 C# WinDivert 2.2.2 P/Invoke 透明前端、运维方提供驱动的供给校验，以及预备好的 C# Linux TUN 通道（见下文）。
- **已证明：** 该引擎可以承载标准 `SslStream` 服务端与 `curl.exe` 之间的一次真实 TLS/HTTP 交换，字节在内进程有损链路上被转换为 TCP 报文段；证书、TLS 握手、HTTP 响应、半关闭以及不提供明文 HTTP 的行为均通过引擎的流语义得到了检验。提权前端通过了单元测试；在本机上，供给校验通过，但真实预检在 `WinDivertOpen` 处以 Win32 错误 5 失败关闭，因为进程未提权。
- **未证明：** 在本机上成功透明拦截真实操作系统 TCP 流、在真实 Linux 主机上运行原始报文/TUN、完整 RFC 9293 一致性（没有时间戳、SYN cookies、pacing、PRR/RACK 或同时打开）、录制回环运行中的纯 TLS 1.3 协商（Schannel 选择了 TLS 1.2）、认证、封面流量/主动探测抵抗、公网性能，或相对于内核 TCP 栈的公平性。没有实测证据前，纯 C# 用户态栈不太可能超过内核成熟的 TCP/TLS 路径；WinDivert 预检阻塞如实记录，不视为传输通过。

## 原型架构

| 层次 | 本原型的做法 | 产品级 T2 的缺口 |
| :--- | :--- | :--- |
| 面向客户端的套接字 | 两条实验路径：(a) `127.0.0.1` 上的普通内核 TCP 监听器接受 `curl.exe`，`ShimPeer` 把有序字节流转换为在内进程链路上传输的合成 TCP 报文段；(b) `FastTcpTransparentTerminator` + `TransparentTcpFrontEnd` 从 `IPacketChannel` 接收捕获的原始报文段（Windows 上为 WinDivert 2.2.2，Linux 上为预备的 TUN）并注入引擎回复。 | 本机上 WinDivert 运行时路径在捕获任何报文前即被阻塞（错误 5）；回环自测与局域网路径均未执行。后端中继只是内核 TCP 替身，不是自有流载体。 |
| FastTCP 引擎 | `FastTcpStack` 收发报文段缓冲，协商窗口缩放与 SACK，重组乱序数据，并以 Reno 或 CUBIC 执行 RTO/快速重传。 | 线速 pacing、时间戳、稳健的 RFC 边界情况、SYN 洪泛防护、内核级缓冲/卸载与生产遥测。 |
| 安全与应用 | 标准 .NET `SslStream`，使用本地生成的 RSA-2048 测试 CA/叶证书（`localhost`、`127.0.0.1`）与 ALPN `http/1.1`；最小 HTTP/1.1 GET/HEAD 响应。提权原型的 HTTP 后端为明文 HTTP/1.1，便于先探测透明传输本身，再叠加 TLS。 | 真实证书生命周期、双向认证/准入、封面站点与主动探测加固；实验 CA 绝不能在测试之外被信任。 |
| 链路与计数 | 内进程通道做保序的带种子丢包、单向时延与抖动；报文按带校验和的 IPv4 TCP 报文段解析/构造。`WindivertDivertChannel` 用按端口限域的 WinDivert 捕获/注入通道取代该链路。 | 机器之间的真实载体和任何客户端侧的 FastTCP 发送端；这只是测试台，不是已部署传输。 |

在本地构建并复现（Windows PowerShell；实验与测试目标为 `net11.0`）。`windivert` 命令需要提权的管理员令牌，以及版本控制之外由运维方提供的官方 WinDivert 2.2.2 x64 目录（哈希固定值与供给记录位于 `src/Lingran.FastTcp/WinDivert`）：

```powershell
dotnet build tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release --blame-hang-timeout 90s
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- sim --scenario all --warmup 750 --measure 2500
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- loopback --body 262144 --loss 10 --delay 20 --jitter 5 --algo cubic --seed 7 --cert-dir tmp/fasttcp-certs
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- windivert --dll-dir tmp/windivert-2.2.2/x64/WinDivert-2.2.2-A/x64 --port 18080 --body 32768
```

## 确定性包级模拟

`FastTcpBottleneckSimulator` 在单条 drop-tail FIFO 瓶颈上复用真实引擎发送端并对接一个最小模拟接收端：500 包/秒（在模拟 MSS 为 1400 字节时约 5.6 Mbps）、20 ms 单向传播时延、40 包队列、750 ms 预热与 2500 ms 测量窗口、无限数据源、反向路径无丢包。相同选项总是产生相同结果（有单元测试覆盖）。

| 场景（除非注明，均为 3 条流） | Jain 公平性 | 总有效吞吐（Mbps） | 链路利用率 | 队列丢包率 | 重传（快速/超时） | 观察到的共享情况 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Cubic ×3 | 0.990 | 2.148 | 0.384 | 11.54% | 656 (28/0) | 每条流 0.801 / 0.625 / 0.722 Mbps |
| Reno ×3 | 0.993 | 2.014 | 0.360 | 8.79% | 515 (26/0) | 每条流 0.702 / 0.717 / 0.594 Mbps |
| Unbounded ×3（负控） | 0.335 | 4.507 | 0.805 | 63.87% | 1093 (2/4) | 4.498 / 0.004 / 0.004 Mbps；队列崩溃 |
| 2 条 Cubic + 2 条 Unbounded | 0.566 | 2.949 | 0.527 | 50.45% | 823 (15/2) | Cubic 0.472 / 0.706；Unbounded 1.766 / 0.004 Mbps |

受拥塞控制的流以较高 Jain 公平性共享瓶颈，但该原型让模型链路空闲了 62–64%；这是简化恢复/ACK 路径的局限，不是性能优势。`Unbounded` 只作为显式的负控存在：它从不减小在途数据（最终 cwnd 为 2,097,152 字节），占满队列、饿死竞争流并产生超时。除非设置 `AllowUnboundedNegativeControl`，否则它不可用，也绝不能当作可用传输。这些数字是模型输出的应用载荷 Mbps，不是在本机或任何真实网络上测得的吞吐。

## 现有 VpnHood 适配器负控

`Lingran.TcpStack` 封装 `VpnHood.Net.TcpStack`；其自身 README 说明没有拥塞控制、没有接收窗口缩放（窗口上限 64 KiB）、没有乱序重组/SACK，也没有 `TIME_WAIT`。测试 `VpnHoodNoCongestionNegativeControlTests` 完成窗口缩放为 `-1` 的三次握手，从上游处理器写入 512 KiB，并故意在 600 ms 内不再发送任何 ACK。真实适配器在该窗口内发出了 **65,535 字节载荷**（完整的未缩放 16 位窗口）且没有拥塞响应，而 FastTcp 原型发出了 **14,600 字节**（10 × MSS 初始 cwnd）。这说明该适配器不能直接复用为公平的 FastTCP 前端；没有复制或修改任何 VpnHood 源码。

## 标准 curl/SslStream 回环检查

`loopback` 启动内核 `127.0.0.1` 监听器，用标准 .NET `SslStream` 终结每个 TLS 连接（服务端证书由临时测试 CA 签发，启用 TLS 1.2 或 1.3，ALPN 为 `http/1.1`），提供最小 HTTP/1.1 服务，并通过 `ShimPeer` 与内进程有损链路让套接字字节经过 FastTcp 引擎。默认自测调用 `curl.exe`（8.13.0，Schannel），带 `--cacert` 与 `--ssl-no-revoke`（一次性测试 CA 不发布吊销数据）。

| 运行（下载正文） | curl/TLS 结果 | 服务端发出/收到报文 | 模拟链路丢包 | 服务端重传（快速/超时） | 自测 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Cubic，65,536 字节，无损伤 | 退出码 0；HTTP/1.1 200；`ssl_verify_result=0`；正文字节模式完全一致 | 84 / 89 | 0 | 0 (0/0) | PASS |
| Cubic，262,144 字节，10% 丢包，20 ms 时延，0–5 ms 抖动 | 退出码 0；HTTP/1.1 200；正文字节模式完全一致 | 409 / 348 | 66 | 108 (13/9) | PASS |
| Reno，65,536 字节，2% 丢包，不增加时延/抖动 | 退出码 0；HTTP/1.1 200；正文字节模式完全一致 | 143 / 143 | 7 | 33 (6/0) | PASS |

每次运行的附加探测均符合预期：受信任的 `/health` 返回 200 且正文为 `ok`；同一 URL 不带 `--cacert` 时以 curl 退出码 60 失败（`SEC_E_UNTRUSTED_ROOT`）；对 TLS 端口发送明文 `http://` 以退出码 52 失败（`Empty reply from server`）；原始 TCP `PROBE / HTTP/1.0` 请求被关闭且没有明文 HTTP。尽管服务端启用了 TLS 1.3，这些 Schannel 运行协商出的协议都是 `Tls12`；因此不作纯 TLS 1.3 声明。命令耗时分别约 1.4 s、7.7 s 和 21.4 s；Reno 运行的空闲等待被一个探测连接拖长，因此这些是自测耗时，不是传输基准。这些回环结果早于提权里程碑；当前 Release 套件有 37 项测试通过（此前 29 项加 8 项透明前端/WinDivert/TUN 测试）。

## 提权透明接管：WinDivert 原型与主机证据

- **C# 适配器设计：** `WinDivertDivertChannel` 从运维方提供的目录加载 `WinDivert.dll`，使用窄网络层过滤条件 `tcp and tcp.DstPort == <port>`，仅限原型自己的目标端口（若内核 TCP 监听器已占用该端口则拒绝启动）。捕获的报文不会重新注入，因此内核 TCP 栈从不应答该流；`TransparentTcpFrontEnd` 把原始报文段送入 `FastTcpStack` 并注入回复。回复始终标记为出站；当目的地址是本地地址时额外设置 `Loopback` 标志。WinDivert 文档与上游 issue 说明回环报文只有出站方向，入站回环注入不受支持，因此 127.0.0.1 自测只是预检；有意义的验证是局域网客户端或经批准的实验台。录制运行中没有捕获任何报文。
- **官方供给与许可证：** 运维方候选供给是官方 GitHub release `WinDivert-2.2.2-A.zip`（发布于 2022-09-21，405,137 字节，SHA-256 `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`），下载到被忽略的 `tmp/` 目录。其 x64 `WinDivert.dll` SHA-256 `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2` 与 `WinDivert64.sys` SHA-256 `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` 与固定哈希一致；驱动的 Authenticode 签名验证通过（签名者 subject `CN=成都密思听科技有限公司`、`O=成都密思听科技有限公司`、`S=四川省`、`C=CN`，序列号 `91510107MA7E8Y2876`）。WinDivert 采用 LGPLv3/GPLv2 双许可证；本原型选择 LGPLv3，仅动态加载，不附带、不提交也不打包 DLL/SYS 二进制。任何分发都需要许可证文本/声明、对应源码提供方式以及法务/许可证批准（在 `WinDivertNativeSupply.json` 中记录为 `releaseApproved=false`）。没有找到官方 NuGet 包；未使用第三方重新打包的 `Native.WinDivert`。
- **本机实际结果（2027-01-01）：** 进程运行在中等完整性级别；`whoami /groups` 将 Administrators `S-1-5-32-544` 与本地管理员组 `S-1-5-114` 标为仅拒绝（deny-only），`WindowsPrincipal.IsInRole(Administrator)` 为 false，`net session` 返回拒绝访问，UAC 为 `EnableLUA=1`、`ConsentPromptBehaviorAdmin=5`、`PromptOnSecureDesktop=1`，且未安装 WinDivert 服务/驱动。`windivert --dll-dir ... --port 18080 --body 32768` 校验供给通过并打印 `capture filter: tcp and tcp.DstPort == 18080`，随后打印 `WINDIVERT PREFLIGHT BLOCKED: WinDivertOpen(filter='tcp and tcp.DstPort == 18080', layer=0) failed with Win32 error 5 (拒绝访问。).` 并以退出码 4 结束。没有捕获或注入任何报文，没有完成 HTTP 请求，也没有产生自测 PASS。
- **管理员运行手册（未在此执行）：** 使用支持交互式 UAC 同意的提权管理员终端；把官方 x64 目录放在仓库之外；运行上方 `windivert` 命令，使供给校验、`WinDivertOpen`、捕获过滤、FastTCP 终结器与 curl `/health` + `/bytes/N` 探测真正执行。只有完整出现 `WINDIVERT TRANSPARENT SELFTEST PASS` 且正文与计数精确匹配，才说明回环行为通过。随后用 `--serve` 并从另一台局域网主机探测 `http://<host-lan-ip>:<port>/health` 与 `/bytes/N`；这仍属于内核 TCP 后端中继的边界，不是自有载体。过滤条件/端口必须始终限定在原型范围内，并按 WinDivert 卸载说明清理服务/驱动。
- **测试覆盖：** `TransparentFrontEndTests`（8 项测试）覆盖 `FastTcpTransparentTerminator` 上的原始 SYN → SYN-ACK → 接受流数据；伪通道回环回复标志、捕获/注入计数与字节交换；注入失败计数；80 字节 WinDivert 地址布局与出站回复标志；端口过滤边界；供给缺文件与哈希不匹配拒绝；缺少 DLL 时以错误 2 失败关闭；以及非 Linux 上 Linux TUN 的 `PlatformNotSupportedException`。完整 FastTcp Release 套件 37/37 通过，构建 0 警告；这些是单元/预检测试，不是真实抓包运行。
- **预备的 Linux 路径：** `LinuxTunDevice` / `LinuxTunPacketChannel` 在同一 `IPacketChannel` 后面使用 libc P/Invoke（`open("/dev/net/tun")`、`ioctl(TUNSETIFF)` 带 `IFF_TUN | IFF_NO_PI`、`poll`、`read`、`write`）。它们需要 root 或 `CAP_NET_ADMIN` 以及由运维方配置的 TUN 路由/引导；本代码不安装路由、nftables、TPROXY 或 eBPF。TPROXY 把报文交给内核 TCP 套接字（T1 模式），而不是把原始报文段交给 FastTcp，因此 FastTcp 需要 TUN/策略路由引导。该 C# 代码在 Windows 上编译通过，但本里程碑未在 Linux 上运行；不作任何 Linux 已运行声明。

## Windows 与 Linux 的边界

| 平台 | 透明拦截真实 TCP 所需机制 | 录制主机上的可用性与证据 |
| :--- | :--- | :--- |
| Windows | 内核报文重定向组件，例如 WinDivert（运维方提供驱动外加提权管理员令牌）、WFP callout，或带路由的 Wintun/TUN 适配器；随后用户态 TCP 终结器才能收发原始 IP 报文。 | 已实现 C# WinDivert 2.2.2 透明前端与供给校验。录制主机为中等完整性、Administrators 仅拒绝，且未安装驱动；供给校验通过，但 `WinDivertOpen` 以 Win32 错误 5 失败，因此没有运行真实抓包、HTTP 接管或公平性测量。Wintun/TUN 与 WFP 未接入 FastTcp；没有提交驱动或二进制。 |
| Linux | TUN 加策略路由与 nftables/NFQUEUE，或带 `CAP_NET_RAW`/`CAP_NET_ADMIN` 的 AF_PACKET/eBPF/XDP；产品版本还需要在捕获流上抑制内核 TCP RST/SYN-ACK 行为。 | 未执行：没有 root Linux 主机或 WSL 发行版。预备的 `LinuxTunDevice`/`LinuxTunPacketChannel` 仅使用 C# libc P/Invoke 并在 Windows 上编译通过；需要运维方配置 iproute2 路由。没有新增 C/内核/eBPF/其他语言辅助组件。 |
| 任何生产载体 | 捕获报文后，FastTCP 仍需要真实的自有流载体、客户端发送端、pacing/等价于卸载的批处理、相对内核 TCP/T1 的拥塞控制证据，以及路径上的回退设计。 | `windivert` 实验把已接受的 FastTCP 流转发到回环内核 TCP HTTP 后端，作为显式替身边界。没有改变自有载体、客户端发送端、产品接入或 UDP/TCP 自动回退。 |

现有组件也作为潜在构建块接受审查：`Lingran.TcpStack` / `VpnHood.Net.TcpStack`（纯 C#、仅 LGPL-2.1、被动打开、无拥塞控制/窗口缩放/SACK——见上方负控）；带 Wintun 的 `Lingran.Tun.Host`（Windows L3 适配器与路由管线，需要提升权限，只提供 IP 报文且未接入 FastTCP；此处未测试）；`Lingran.L3.Hosts` 的 WinDivert 后端（运维方提供的 WinDivert 2.2.2 驱动、模型 R2 网关，需要提升权限并做许可证审查；未接入 FastTCP）；以及 MsQuic（原生 QUIC/TLS 库，不提供 TCP 栈或 TCP 呈现能力）。`Lingran.FastTcp` 现在仅针对现有操作系统接口使用 C# P/Invoke：通过 `NativeLibrary.Load` 加载运维方提供的 WinDivert DLL，以及潜在的 Linux libc TUN 调用。它不附带原生代码、不新增驱动，也不新增其他语言辅助组件。

本里程碑撤销的是此前“本工作站缺少管理员权限，因此 T2 在结构上不可行”的说法：C# 适配器与供给校验已经存在，可以在具备提权/驱动的 Windows 主机或 Linux TUN 实验台上执行。它没有证明的是透明接管已通过：本机预检被 Win32 错误 5 阻塞，也没有可用的 Linux 实验台。没有实测的真实抓包、标准客户端行为、公平性以及同环境速度门槛，T2 就不能取得产品资格。

## 可反馈给 T1 的结论

- 保留 T1 的内核 TCP + 平台 `SslStream` TLS 1.3 作为标准呈现基线；没有实测证据前，不要用用户态 TCP 路径替换它。
- 不要把 `Lingran.TcpStack` 原样用于 TCP 入口数据面：负控表明它没有拥塞响应，且窗口上限只有 64 KiB。
- 对 T1 有用的检查项：协商大窗口；使用会退让的拥塞控制（CUBIC 或 Reno，绝不用无上界/Brutal 模式）；限制缓冲；批处理 TLS 记录但不要掩盖队头阻塞；在受控有损路径上测量有效吞吐、CPU、尾延迟与公平性。
- 下一步 T2 工作：在提权 Windows 主机运行 `windivert` 自测与局域网 curl 探测（或把预备路径接入路由后在 root Linux TUN 实验台执行），记录真实捕获/注入计数；接入真实自有流载体与客户端发送端；在同一环境用 Reno/CUBIC（绝不把 Unbounded 当产品模式）与内核 TCP/T1 以及 Hysteria2/VLESS/REALITY 对比测量；任何分发前完成 LGPL 许可证审查。在此之前，诚实的状态是：**实验性 C# 原型、已验证的供给/预检边界与负向证据——不是合格的 FastTCP 实现**。

## 相关页面

[文档索引](index.md) · [开发与测试](development.md) · [状态与限制](status.md) · [协议与模式](protocols.md)

---

[English](../en/fasttcp-experiment.md) | **简体中文**
