# 泠然 Lingran

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

### 网络不好，也能快到没感觉。

**泠然是一套为高丢包、高延迟线路打造的新一代隧道。** 用现代 C# 写成，目标很简单：即使线路不完美，通话依然清楚、网页照样秒开、下载持续向前。

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [快速开始](docs/zh-CN/quick-start.md) · [实验室备注](#实验室备注)

> [!IMPORTANT]
> v1.0.0 正在密集验证中。下方速度数据来自 v1 候选构建，完整测法、逐次数据、CPU 与限制见[实验室备注](#实验室备注)，各平台已验证状态见[发布说明](docs/zh-CN/release-notes.md)。

## 先看速度

三大承载，三场正面对决。头条这一轮，泠然全赢。

### 01 · UDP——StreamCore 对 Tsubasa UDP 与 Hysteria2

**对 Tsubasa 的 UDP 承载：四格全胜。** 四个实测格官方吞吐全部更高，**p95 延迟低 59–62%**。代表性 120ms 格：**71.3 Mbps 对 60.0 Mbps**（约 +19%）。

**120ms 重度丢包下对 Hysteria2：**

| 丢包率 | 泠然 StreamCore | Hysteria2 |
| :--- | ---: | ---: |
| 10% | **71.0 Mbps** | 57.8 Mbps |
| 15% | **68.3 Mbps** | 51.9 Mbps |
| 20% | **63.7 Mbps** | 45.8 Mbps |

**吞吐最高领先 39%，p95 延迟更低。** 网络越糟，StreamCore 越能让画面继续流畅。

### 02 · FastTCP——FastTCP 对 Tsubasa fakeTCP

**四格全胜，没有平分秋色。**

```text
泠然 FastTCP       ████████████████████  69.6 Mbps
Tsubasa fakeTCP    █████████████████     58.7 Mbps
```

| RTT / 丢包 | 泠然 FastTCP | Tsubasa fakeTCP | FastTCP 领先 | p95：泠然 / Tsubasa |
| :--- | ---: | ---: | ---: | ---: |
| 20ms / 1% | **74.4 Mbps** | 69.4 Mbps | +7% | **469 ms** / 1116 ms |
| 20ms / 5% | **72.7 Mbps** | 67.5 Mbps | +8% | **487 ms** / 1165 ms |
| 120ms / 1% | **71.0 Mbps** | 61.9 Mbps | +15% | **689 ms** / 1613 ms |
| 120ms / 5% | **69.6 Mbps** | 58.7 Mbps | +19% | **620 ms** / 1716 ms |

**吞吐最高领先 19%，p95 延迟低 57–64%。** 对 Tsubasa 的 TCP 模式承载四格全胜。最新 v13 候选还把 CPU 降到约 **168 s/GiB**（较默认下降约 38%），同时保持领先——详见[实验室备注](#实验室备注)。

### 03 · TCP——TLS-TCP 对 VLESS/REALITY

**真实 TCP，真实 TLS 1.3，实验室里最高约快 2 倍。**

- 100Mbps 五个实验室格 **15/15 配对胜出**，最高领先 27%，这些格中 p95 也更低。
- 500Mbps、120ms、1% 丢包最高 **1.7 倍**；1Gbps、120ms、1% 丢包在 v1 候选构建中最高约 **1.96 倍**。

以上头条数字全部来自 A1 实验室；完整测法、CPU、逐次数据与如实限制见[实验室备注](#实验室备注)。实验室胜利不保证每条线路，但这是我们有信心的原因。

## 三种穿网方式，一种顺滑体验

- **StreamCore（UDP）**——主力的抗丢包载体。智能 FEC/修复、公平拥塞控制与节奏控制一起工作，把丢包藏起来，让流量继续往前走。
- **FastTCP（TCP 外观的不可靠载体）**——为限速或阻断 UDP 的网络准备。它沿用 StreamCore 的恢复与调度核心，只保留必要而真实的 TCP 外观，不再叠一层与网络打架的可靠传输。
- **TLS-TCP（真实 TCP + TLS 1.3）**——看起来、跑起来都像普通 HTTPS，而且快到可以主动使用。

Lingran 会为新流按 **StreamCore → FastTCP → TLS-TCP** 的顺序自动选择可用路径；当前路径被阻断或不健康时，下一条接上。已建立的流不会迁移；三条都不可用时会明确失败关闭，而不是让流量泄漏直连。

**三种承载，全协议覆盖：** StreamCore、FastTCP raw 与 TLS-TCP 均可承载 TCP、UDP 与 ICMP/ICMPv6 ping；Windows、Linux、macOS、Android 与 iOS 客户端均提供全局 TUN/VPN 模式。FastTCP raw 与 StreamCore 使用原生不可靠数据报承载 UDP 与 ping；TLS-TCP 使用有界可靠流作为兼容回退。已验证范围与限制见 [TUN 与 VPN](docs/zh-CN/tun.md) 和[发布说明](docs/zh-CN/release-notes.md)。

## 为什么泠然不一样

- **真安全，不靠伪装。** 真实 TLS 1.3、真实证书、真实 cover 站点；认证发生在 TLS 之后，不把假握手当卖点。
- **一套策略管所有连接。** 有序规则、池、DNS 选项、允许列表与失败关闭默认值，在三种承载之间保持一致。
- **为差网络而生。** 丢包严重的移动网络、横跨长距离的 Wi-Fi、晚高峰拥堵链路，从一开始就是设计目标。
- **是一个产品，而不只是一份配置。** Fluent 桌面应用、清晰 CLI、双语文档，以及有证据支撑的发布门。

## 快速开始

1. 下载对应平台的便携归档并校验 `SHA256SUMS`（或[从源码构建](docs/zh-CN/install.md)）。
2. 在服务端 PKI 目录放入证书文件，创建 bearer 令牌并修改 `server.json`。
3. 用 `lingran check-config` 校验，启动 `ServerHost serve`，再启动 `lingran run --config client.json --trust-root pki/ca.pem`。
4. 把浏览器或应用指向本地代理，或启用 TUN 接管整机流量。

完整步骤见[快速开始](docs/zh-CN/quick-start.md)。

## 文档

| 页面 | 内容 |
| :--- | :--- |
| [实验室备注](#实验室备注) | 这些数字怎么测、逐次偏离与 CPU |
| [快速开始](docs/zh-CN/quick-start.md) | 证书、令牌与第一次请求 |
| [协议与模式](docs/zh-CN/protocols.md) | StreamCore、FastTCP、TLS-TCP 与 v1 方向 |
| [TUN 与 VPN](docs/zh-CN/tun.md) | 各客户端平台上的系统级 TCP、UDP 与 ping |
| [客户端配置](docs/zh-CN/client.md) | 代理、池、策略、DNS、TUN 与调优 |
| [服务器配置](docs/zh-CN/server.md) | 证书、cover、允许列表、令牌与服务管理 |
| [安装](docs/zh-CN/install.md) · [CLI 参考](docs/zh-CN/cli.md) · [安全与信任](docs/zh-CN/security.md) | 平台要求、命令与信任边界 |
| [发布说明](docs/zh-CN/release-notes.md) | v1.0.0 范围、已验证状态与已知限制 |

## 实验室备注

- **环境：** A1，Ubuntu 26.04 ARM64，4 vCPU，24 GiB 内存，.NET 11.0.101；100 Mbps `tc netem`、1024 KiB 队列、RTT 20 或 120ms、单向丢包如表；单流 32 MiB 计量 + 8 MiB 预热，64 KiB 块，seeds 1–3；表中所有运行均通过 valid / 字节精确 / SHA-256 校验。
- **StreamCore 对 Tsubasa UDP：** 同窗 A1 24/24 valid/exact/SHA（Lingran a736 对官方 Tsubasa v314.72 完整栈）。U1/U4/U5/U6 四格官方吞吐全胜，p95 低 59–62%（一个 120ms 格：71.27 Mbps / 646ms 对 60.01 Mbps / 1869ms；一个长丢包格：22.76 Mbps / 1691ms 对 20.11 Mbps / 4083ms）。StreamCore CPU 约为 Tsubasa 的 1.5–1.9 倍，长丢包格接近持平；wire/pps 未采。这是 A1 整形实验室结果，不是 WAN 硬门。
- **StreamCore 对 Hysteria2：** 10%/15%/20% iid 丢包表是 120ms 高丢包压力诊断，不是标准 1%/5% 发布门。该窗口 StreamCore 实际解析到两个端点，Hysteria2 一个；Hysteria2 有低值离群与队列丢包。标准 StreamCore 1%/5% 门槛尚未全胜，启动排空与剩余 20ms 格仍在优化。
- **FastTCP 测法与限制：** raw FastTCP 使用泠然产品 CLI 与 ServerHost 经 Linux TUN（两 netns）；Tsubasa TCP 模式（fakeTCP）、VLESS/REALITY 与 TLS-TCP 在同一窗口使用 FairBench 隔离 netns runner；本地入口路径不同，这是完整产品 raw TUN 的对照，不是纯进程内基准。120ms 行来自窗口 13，20ms 行来自窗口 14，均为 3 次重复中位数。raw 1%/120ms 中位数**包含首跑冷启动离群样本**（50.24 Mbps / p95 1752ms；窗口 14 首跑复现 49.62 Mbps，重复恢复 68–73 Mbps）。这些短跑 total CPU 为 253.9–296.1 s/GiB，同一短跑口径 Tsubasa TCP 模式约 41–64 s/GiB、VLESS/REALITY 约 12–25 s/GiB。v13 候选的发布 runtimeconfig 设置 System.Runtime.TieredPGO=false：warm 1%/120 实测 72.40 Mbps / 628.4ms / 168.2 CPU s/GiB，默认 72.13 / 617.1 / 270.3；cold-first 72.66 / 593.4 / 159.0。CPU 降低约 38% 且首跑尾部消失，但窗口 16 的 p95 改善未在窗口 17 复现。CPU 与启动优化仍在继续。
- **TLS-TCP 限制：** 100 Mbps 15/15 配对胜出、500 Mbps 1%/120ms 的 1.70× 格与 1 Gbps 约 1.96× 格来自 v1 候选构建。500 Mbps 那格 p95 为 Xray 的 1.41×、CPU total 1.62×；1 Gbps 候选格 p95 约 1.40–1.45×、CPU total 约 1.6–2.1×。TLS-TCP 仍是标准回退通道，高丢包调优继续。
- **公平性：** FastTCP 与 StreamCore 使用公平拥塞控制（Fate/BBR 类），不使用 Brutal 或无上界固定速率。实验室数字不保证每条线路、每次运行都相同。

## 安全与许可

不要把 bearer 令牌或私钥写进配置 JSON，请使用环境变量或仅属主可读的文件。本地代理只监听回环地址，没有直连回退、开放中继或出口侧 DNS 解析。TUN 与 raw 设备模式需要文档所列的权限。

Lingran 使用 **AGPL-3.0-only** 许可。见 [LICENSE](LICENSE) 与[第三方声明](docs/legal/THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)