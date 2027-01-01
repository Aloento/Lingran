# FastTCP 实验载体（T2）：可行性与原型

[English](../en/fasttcp-experiment.md) | **简体中文** · [文档索引](index.md)

> [!WARNING]
> 仅限研究原型。`Lingran.FastTcp` 未被任何产品宿主引用，不是产品配置档，也没有接入 UDP 到 TCP 的自动回退。本页没有任何一项内容证明速度胜出。v1 硬门槛（相同环境下可复现地严格快于 Hysteria2 与 VLESS/REALITY，且使用真实标准协议栈）尚未执行，也未达成。回环垫片与模拟器只是本地的正确性/风险证据，不是真实网络、生产安全或抗检测资格验证。

## 范围与可行性结论

T1（内核 TCP + 平台 `SslStream` TLS 1.3 + TLS 内的多路复用器）仍是向标准客户端真实呈现 TCP/TLS/HTTP 的当前首选候选。T2 仍是实验性的 C# 用户态类 TCP 原型与评估候选：它可以以管理员/系统服务权限运行，并通过 C# P/Invoke 使用已有且许可证兼容的驱动/内核接口（例如 Windows WinDivert/Wintun/WFP、Linux TUN/tproxy/nftables、macOS Network Extension）；WSL 仅可作为测试环境，不是产品前提。到目前为止交付了独立原型、确定性包级模拟器与可复现的负向对照，但透明接管 OS TCP 的路径尚未接线或实测。

- **已实现：** 一个 C# 用户态类 TCP 引擎（`src/Lingran.FastTcp`），包含 IPv4/IPv6 首部与校验和、被动打开、MSS/窗口缩放/SACK 协商、有界乱序重组、RTO 退避、快速重传/NewReno 风格恢复，以及可替换的 Reno、CUBIC 与需显式启用的 `Unbounded` 负控拥塞控制。
- **已证明：** 标准 `SslStream` 服务端与 `curl.exe` 之间的一次真实 TLS/HTTP 交换可以由该引擎承载，字节在内进程有损链路上被转换为 TCP 报文段。证书、TLS 握手、HTTP 响应、半关闭以及不提供明文 HTTP 的行为均通过引擎的流语义得到了检验。
- **未证明：** 对任意操作系统 TCP 流的透明拦截、原始报文/TUN 运行、完整 RFC 9293 一致性（没有时间戳、SYN cookies、pacing、PRR/RACK 或同时打开）、录制运行中的纯 TLS 1.3 协商（Schannel 选择了 TLS 1.2）、认证、封面流量/主动探测抵抗、公网性能，或相对于内核 TCP 栈的公平性。真实提权/系统服务权限下的透明接管、公平性、吞吐、尾延迟与稳定性仍未实测。已有驱动需要许可证与供应链审核；除非另行获批，不得编写新的 C/内核驱动或 eBPF/XDP 程序。这些是需要补齐的评估缺口，而不是否决 T2。

## 原型架构

| 层次 | 本原型的做法 | 产品级 T2 的缺口 |
| :--- | :--- | :--- |
| 面向客户端的套接字 | `127.0.0.1` 上的普通内核 TCP 监听器接受 `curl.exe`；`ShimPeer` 把有序字节流转换为在内进程链路上传输的合成 TCP 报文段。 | 尚未实现真实操作系统拦截路径（TUN/WinDivert/WFP 或服务端入口）；`curl` 通过内核而不是线上 FastTCP 建立 TCP。 |
| FastTCP 引擎 | `FastTcpStack` 收发报文段缓冲，协商窗口缩放与 SACK，重组乱序数据，并以 Reno 或 CUBIC 执行 RTO/快速重传。 | 线速 pacing、时间戳、稳健的 RFC 边界情况、SYN 洪泛防护、内核级缓冲/卸载与生产遥测。 |
| 安全与应用 | 标准 .NET `SslStream`，使用本地生成的 RSA-2048 测试 CA/叶证书（`localhost`、`127.0.0.1`）与 ALPN `http/1.1`；最小 HTTP/1.1 GET/HEAD 响应。 | 真实证书生命周期、双向认证/准入、封面站点与主动探测加固；实验 CA 绝不能在测试之外被信任。 |
| 链路与计数 | 内进程通道做保序的带种子丢包、单向时延与抖动；报文按带校验和的 IPv4 TCP 报文段解析/构造。 | 机器之间的真实载体和任何客户端侧的 FastTCP 发送端；这只是测试台，不是已部署传输。 |

在本地构建并复现（Windows PowerShell；实验与测试目标为 `net11.0`）：

```powershell
dotnet build tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj -c Release --blame-hang-timeout 90s
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- sim --scenario all --warmup 750 --measure 2500
dotnet run --project tests/Lingran.FastTcp.Experiment/Lingran.FastTcp.Experiment.csproj -c Release -- loopback --body 262144 --loss 10 --delay 20 --jitter 5 --algo cubic --seed 7 --cert-dir tmp/fasttcp-certs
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
| :--- | :--- | ---: | ---: | ---: | :--- |
| Cubic，65,536 字节，无损伤 | 退出码 0；HTTP/1.1 200；`ssl_verify_result=0`；正文字节模式完全一致 | 84 / 89 | 0 | 0 (0/0) | PASS |
| Cubic，262,144 字节，10% 丢包，20 ms 时延，0–5 ms 抖动 | 退出码 0；HTTP/1.1 200；正文字节模式完全一致 | 409 / 348 | 66 | 108 (13/9) | PASS |
| Reno，65,536 字节，2% 丢包，不增加时延/抖动 | 退出码 0；HTTP/1.1 200；正文字节模式完全一致 | 143 / 143 | 7 | 33 (6/0) | PASS |

每次运行的附加探测均符合预期：受信任的 `/health` 返回 200 且正文为 `ok`；同一 URL 不带 `--cacert` 时以 curl 退出码 60 失败（`SEC_E_UNTRUSTED_ROOT`）；对 TLS 端口发送明文 `http://` 以退出码 52 失败（`Empty reply from server`）；原始 TCP `PROBE / HTTP/1.0` 请求被关闭且没有明文 HTTP。尽管服务端启用了 TLS 1.3，这些 Schannel 运行协商出的协议都是 `Tls12`；因此不作纯 TLS 1.3 声明。命令耗时分别约 1.4 s、7.7 s 和 21.4 s；Reno 运行的空闲等待被一个探测连接拖长，因此这些是自测耗时，不是传输基准。29 项 Release 测试全部通过（编解码、握手/数据、可靠性、拥塞控制、模拟与负控测试）。

## Windows 与 Linux 的边界

| 平台 | 透明拦截真实 TCP 所需机制 | 录制主机上的可用性 |
| :--- | :--- | :--- |
| Windows | 基于已有且许可证兼容的 WFP 或 WinDivert 的报文重定向机制（配合提升权限/系统服务权限），或带路由的 Wintun/TUN 适配器；随后用户态 TCP 终结器通过 C# P/Invoke 收发原始 IP 报文。 | FastTCP 尚未测试：已记录运行均为非提权回环，尚无 WFP/WinDivert/Wintun 接管路径接线。已有驱动需经许可证/供应链审核；不得编写新的 C/内核驱动。缺少提权/驱动测试台是尚未验证的边界，不是设计否决。 |
| Linux | TUN 加策略路由与 nftables/tproxy（通过已有内核接口使用 `CAP_NET_RAW`/`CAP_NET_ADMIN`），并在捕获流上抑制内核 TCP RST/SYN-ACK 行为；允许通过 C# P/Invoke 调用已有兼容接口，但不得编写新的 C/内核驱动或 eBPF/XDP 程序。 | 尚未测试：已记录运行没有提权 Linux 实验台，也没有 WSL 发行版；WSL 仅作为测试环境，不是产品前提。提权/驱动接管路径仍属未实测，而非已排除。 |
| 任何生产载体 | 捕获报文后，FastTCP 仍需要真实的自有流载体、客户端发送端、pacing/等价于卸载的批处理，以及路径上的回退设计。 | 尚未实现；没有改变任何 UDP/TCP 自动回退或产品默认配置。这是 T2 必须补齐的工程，而不是否决该方向的理由。 |

现有组件也作为潜在构建块接受审查：`Lingran.TcpStack` / `VpnHood.Net.TcpStack`（纯 C#、仅 LGPL-2.1、被动打开、无拥塞控制/窗口缩放/SACK——见上方负控）；带 Wintun 的 `Lingran.Tun.Host`（Windows L3 适配器与路由管线，需要提升权限，只提供 IP 报文且未接入 FastTCP；此处未测试）；`Lingran.L3.Hosts` 的 WinDivert 后端（运维方提供的 WinDivert 2.2.2 驱动、模型 R2 网关，需要提升权限并做许可证审查；未接入 FastTCP）；以及 MsQuic（原生 QUIC/TLS 库，不提供 TCP 栈或 TCP 呈现能力）。`Lingran.FastTcp` 自身不新增 P/Invoke 或原生依赖。

T2 可以以管理员/系统服务权限运行，并通过 C# P/Invoke 使用已有且许可证兼容的驱动/内核接口；除非用户另行批准，不得编写新的 C/内核驱动或 eBPF/XDP 程序。已有驱动需要许可证与供应链审核，WSL 只是测试环境而非产品前提。当前原型未新增 P/Invoke 或原生依赖，也尚未接线透明 TCP 前端；补齐该路径是 T2 的下一步评估工作，T1 仍是当前首选候选。

## 可反馈给 T1 的结论

- 保留 T1 的内核 TCP + 平台 `SslStream` TLS 1.3 作为标准呈现基线；没有实测证据前，不要用用户态 TCP 路径替换它。
- 不要把 `Lingran.TcpStack` 原样用于 TCP 入口数据面：负控表明它没有拥塞响应，且窗口上限只有 64 KiB。
- 对 T1 有用的检查项：协商大窗口；使用会退让的拥塞控制（CUBIC 或 Reno，绝不用无上界/Brutal 模式）；限制缓冲；批处理 TLS 记录但不要掩盖队头阻塞；在受控有损路径上测量有效吞吐、CPU、尾延迟与公平性。
- 下一步 T2 评估使用提权/系统服务测试台，并通过 C# P/Invoke 使用已有且许可证兼容的接管路径（Windows WinDivert/WFP 或 Wintun/TUN；Linux TUN/tproxy/nftables；适用时 macOS Network Extension；WSL 仅作测试环境，不是产品前提），除非另行获批不编写新的 C/内核驱动。在受控同环境测试台上按需补齐 RFC 9293 加固，并测量真实透明接管 OS TCP、公平拥塞控制、吞吐、尾延迟与稳定性，对照内核 T1 与 Hysteria2/VLESS/REALITY。在实测之前，诚实状态是：**实验性 C# 原型与负向证据；T1 是当前首选候选，T2 尚未取得资格**。

## 相关页面

[文档索引](index.md) · [开发与测试](development.md) · [状态与限制](status.md) · [协议与模式](protocols.md)

---

[English](../en/fasttcp-experiment.md) | **简体中文**
