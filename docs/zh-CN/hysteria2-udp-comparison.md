# 本机 Windows 回环上的 Hysteria2 UDP 对照

本页记录 2027-01-01 在一台 Windows 10 amd64 主机上完成的可离线复现对照。实测运行使用基线提交 `0744870c`；本页现沿主线整理，主线已包含 C# FairBench 产品 runner 夹具（`8a5d86b6`）与 StreamCore 统一率控 API（`195121f4`/`d2fe45be`）。它在同一个用户态 UDP shaper 下，对比官方预编译 Hysteria2 v2.14.1 黑盒与泠然 thin-QUIC（`LegacyV0`）完整产品栈，并尝试 StreamCoreV1 完整产品栈。证据仅限本机回环：这里没有 A1、公网或 VLESS/REALITY 结果，用户要求的硬门槛（同一设置下可复现地严格快于 Hysteria2 UDP 与 VLESS/REALITY TCP）**未达到**。持平或更慢不算达标。

## 范围、版本与配置

- **Hysteria2 v2.14.1（黑盒）**：官方 `hysteria-windows-amd64.exe`，25,834,496 字节，SHA-256 `e7548e893a8af8e50126595795641201433ba820907ba63e8fd931899b39b84a`，BuildType release，Toolchain go1.27.5，CommitHash `9e099131c474a699d2c310bab676d0d717c497f0`，Libraries quic-go `v0.65.1-0.20261109005002-2895f039137a`。未阅读 Hysteria 源码。runner 使用运行时生成的自签证书、密码认证（`{credential}` 由 FairBench 替换）、客户端 `tls.insecure: true`、SOCKS5 监听，并把 `bandwidth.up`/`bandwidth.down` 均设为 `{mbps} mbps`（各 100Mbps）；禁用更新检查。客户端日志报告 `udpEnabled=true`、`ech=false`、`tx=12500000 bytes/s`。
- **泠然 thin-QUIC / `LegacyV0`（完整产品栈）**：自包含发布的 `Lingran.ServerHost` 与 `Lingran.Cli`，配固定版 MsQuic 2.6.5 原生 DLL（`msquic.dll`，4,196,136 字节，SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`）。仅发布仍会在输出目录放入 540,456 字节的运行时 DLL（框架依赖解析会先选它，服务端报 `host.quic_stream_runtime_unavailable`），因此发布后把固定 DLL 覆盖到两个发布目录。服务端使用合成 `localhost` 证书的 `manualPem` 模式、显式 TCP 允许规则、token store 与 `QUIC-STREAM/1` TLS 1.3；客户端使用 `--trust-root`、bearer 凭证、SOCKS5 与显式路由策略。路径为 CLI SOCKS5 → TLS/QUIC-STREAM/1 → ServerHost TCP exit。记录的矩阵运行在基线 `0744870c`，当时 LegacyV0 默认拥塞控制是 CUBIC；对照配置显式选择了 CUBIC 与 BBR。主线 `8d06f180` 之后把 LegacyV0 默认改为 BBR，因此仓库内 runner 示例显式设置 `congestionControl`。默认调优为流接收窗口 16MiB、流接收缓冲 64KiB、连接流控窗口 64MiB；宽缓冲变体为 16MiB / 256KiB / 64MiB，小窗口变体为 1MiB / 64KiB / 8MiB。实测使用手动合成 PKI 与环境凭证 `LINGRAN_BENCH_TOKEN`；最新 main 的仓库内 C# 示例（`tests/Lingran.FairBench/examples/thin-quic.product.runner.json`）为每次运行生成 PKI 与 bearer token 夹具，并选择非回环 `{exitHost}` 目标，同时保持同一产品路径与显式 CUBIC 设置。
- **泠然 StreamCoreV1（完整产品栈尝试，本机不可测）**：`streamCoreV1` 配置档案、TLS 1.3、ALPN `ts1-streamcore/1`、TS1Q bearer 与逐流 StreamCore。服务端监听器已启动，但客户端每条 TCP 流在尝试 TLS 握手后都报 `IOException: SOCKS5 CONNECT failed, code=3`。由于 StreamCoreV1 为每条 TCP 流新建 UDP 套接字，本地诊断 harness 增加了把不同客户端 UDP 源端点映射到各自服务端侧套接字的支持；即使加了映射，shaper 也只观察到正向 9 包 / 468 字节、反向 16 包 / 844 字节，无随机丢包或队列丢弃。平台 `SslStream` 要求 TLS 1.3，而 Windows 10 Schannel 不提供；现有 TLS 1.3 测试在本机带平台跳过。客户端日志 `exit: edge-a state=Connected carrier=StreamCoreV1 health=Healthy` 对就绪状态有误导：`StreamCoreExitSession.StartAsync` 只做 DNS 解析与凭证校验，第一条流才新建 UDP 套接字与 TLS/StreamCore 会话。该完整产品栈没有 goodput 数据，需要支持 TLS 1.3 的 Linux/A1 主机。仓库内 thin-QUIC 产品 runner 示例只覆盖 thin-QUIC；StreamCoreV1 产品 runner 需要多端点支持与 TLS 1.3 主机。
- **原始 StreamCore 引擎（仅诊断）**：FairBench `--arm streamcore` 直接通过 UDP 运行原始 StreamCore 对端，没有 TLS 1.3、TS1Q、SOCKS5 或 TCP exit。它只用于测试引擎速率控制，不能与完整产品栈对比，也不能用于硬门槛。仓库内 C# arm 提供 `--initial-rate-mbps` 与 `--floor-mbps`；记录的固定速率诊断使用本地未提交 hook 设置固定速率，main 现提供统一 API `RateControlMode`（`Fate` 默认、`Brutal`、`Bbr`）与 `BrutalRateMbps`（Brutal 要求 `(0, 100000]`；`fixedMode` 仅为 Fate 内部测试 seam）。仓库内 raw FairBench 的 `--rate-control`/`--brutal-rate` 选项仍在 backlog。

## 测量方法与计数口径

- 共享 C# FairBench 测试台现位于 main 的 `tests/Lingran.FairBench`（产品 runner 夹具与 thin-QUIC 示例在 `8a5d86b6` 加入）；实测运行使用共享 `speed-fair-matrix` 快照并带两项本地补充：`--target-host` 用于设置非回环 IPv4 出口目标（因为泠然策略拒绝回环出口），`--multi-endpoint` 用于逐流套接字实验。thin-QUIC 只有一个 UDP 端点，不需要 multi-endpoint。最新 main 的 runner 规格增加 `targetHost: "{exitHost}"`、每次运行的合成 PKI 与 30 分钟 bearer token 夹具、以及就绪 `readyLogs`；下面的 Hysteria2 与 thin-QUIC 复现使用这些仓库内 C# 示例以及相同的 shaper、负载与计数口径。
- 每次运行负载：32MiB 应用层载荷、8MiB 预热、64KiB 分块、seed 1、100Mbps shaper 上限、1024KiB 队列。shaper 在两个方向各加所配置 RTT 一半的传播时延、按字节对双向 Mbps 上限限速、施加确定性的正向随机丢包，并把串行化队列限制在 1024KiB。测试台执行 SOCKS5 → 代理 → TCP sink，校验接收载荷的 SHA-256，报告 goodput、p50/p95 分块延迟、每 GiB 的进程 CPU 秒（端点、shaper、测试台与合计）以及 shaper 包/字节计数。
- 条件：

| 编号 | 配置 RTT | 正向随机丢包 | 反向随机丢包 |
| :--- | ---: | ---: | ---: |
| A | 20 ms | 0% | 0% |
| B | 120 ms | 0% | 0% |
| C | 20 ms | 1% | 0% |

- 主矩阵所有运行都有效并通过 SHA-256 校验；每个 arm 与条件重复 3 次。在共享单机上 CPU 数值有噪声，与 goodput、p95 一起报告中位数，不构成受控 CPU 基准。字节计数来自 shaper：正向字节包括协议头、重传、FEC/校验开销与握手流量，反向字节包括 ACK 与控制流量。

## 完整产品栈同条件矩阵（三次重复）

| 条件 | Arm | Goodput Mbps 中位数（r1/r2/r3） | p95 ms 中位数 | 总 CPU s/GiB 中位数 | 端点 CPU s/GiB 中位数 |
| :--- | :--- | :--- | ---: | ---: | ---: |
| A | Hysteria2 | 77.15 (77.15/76.28/77.73) | 780.6 | 50.67 | 30.67 |
| A | thin-QUIC CUBIC | 79.00 (80.61/76.82/79.00) | 995.6 | 29.33 | 12.67 |
| A | thin-QUIC BBR | 80.32 (80.36/80.32/80.15) | 812.6 | 29.33 | 16.00 |
| B | Hysteria2 | 75.11 (75.11/75.31/71.44) | 632.7 | 58.00 | 35.33 |
| B | thin-QUIC CUBIC | 77.60 (77.18/79.60/77.60) | 1247.3 | 32.00 | 19.33 |
| B | thin-QUIC BBR | 54.44 (55.14/54.44/45.68) | 1817.2 | 32.00 | 17.33 |
| C | Hysteria2 | 75.26 (73.40/76.22/75.26) | 611.7 | 46.00 | 32.67 |
| C | thin-QUIC CUBIC | 4.72 (2.93/5.08/4.72) | 13683.1 | 55.33 | 31.33 |
| C | thin-QUIC BBR | 48.64 (48.64/54.16/43.65) | 1390.4 | 21.33 | 15.33 |

shaper 字节计数中位数（正向 / 反向）：A Hysteria2 34,281,596 / 154,571；A thin CUBIC 36,295,266 / 42,622；A thin BBR 34,459,456 / 44,547；B Hysteria2 34,297,016 / 153,518；B thin CUBIC 38,138,086 / 47,415；B thin BBR 49,886,292 / 76,884；C Hysteria2 34,610,533 / 181,509；C thin CUBIC 34,922,246 / 290,446；C thin BBR 34,852,262 / 64,499。

- **门槛结论**：未达到。Hysteria2 在三个条件下的 p95 分块延迟都更低，且丢包下 goodput 接近平稳。thin-QUIC 在 A 的 goodput 略高（CUBIC 约 +2.4%，BBR 约 +4.1%），CUBIC 在 B 约 +3.3%，但这些不是可复现的严格胜出，也未抵消尾延迟或 C 下的崩溃。
- **丢包弱点**：在 1% 正向丢包下，thin-QUIC CUBIC 跌到 2.93–5.08Mbps，p95 为 13–26s；thin-QUIC BBR 保持 43.65–54.16Mbps，但在 B 比 Hysteria2 低约 28%、在 C 低约 35%，p95 约 1.4–1.8s。Hysteria2 在 C 仍有 73.4–76.2Mbps、p95 555–853ms。由于主线 `8d06f180` 现把 LegacyV0 默认设为 BBR，这些显式 CUBIC/BBR 单元说明两种选择都无法弥合丢包/RTT 门槛差距。
- **CPU 观察**：本矩阵中 thin-QUIC 的总 CPU（29.33–32.00 s/GiB）低于 Hysteria2（46.00–58.00 s/GiB），所以 thin-QUIC 的劣势不能用总 CPU 饱和解释。这是共享主机上的观察，不是硬件效率结论。

## 调参扫描（单次重复）

| 变体 | A goodput Mbps / p95 ms | B goodput Mbps / p95 ms | C goodput Mbps / p95 ms |
| :--- | ---: | ---: | ---: |
| wide CUBIC | 77.575 / 996.08 | 79.016 / 1239.86 | 4.838 / 12867.02 |
| wide BBR | 81.184 / 812.04 | 49.908 / 1638.47 | 49.956 / 1356.19 |
| small CUBIC | 76.458 / 1015.92 | 78.038 / 1243.92 | 4.922 / 12700.04 |

调参扫描所有运行都有效。把流接收缓冲提高到 256KiB 或缩小窗口都没有解决丢包崩溃或 p95 差距；wide BBR 在 B 比默认 BBR 还慢，因此不声明配置胜出。StreamCoreV1 没有 `streamBufferSize` 配置面，未通过产品栈继续测试 StreamCore 调参。

## 原始 StreamCore 固定速率诊断与统一率控 API

| 条件 | 自适应原始 goodput / p95 ms | 固定 100 原始 goodput / p95 ms | 固定模式总 CPU s/GiB | Hysteria2 中位 goodput / p95 ms |
| :--- | ---: | ---: | ---: | ---: |
| A | 4.375 / 44533.35 | 75.725 / 454.35 | 127.33 | 77.15 / 780.6 |
| B | 未测 | 75.100 / 500.06 | 126.67 | 75.11 / 632.7 |
| C | 未测 | 75.514 / 444.83 | 137.33 | 75.26 / 611.7 |

- 四次原始运行都有效并通过 SHA-256 校验。固定速率 A 的 shaper 计数为正向 37,102,448 字节 / 26,004 包、反向 17,412 字节 / 242 包，随机丢包与队列丢弃均为零；CPU 分解为客户端 92.00、服务端 13.33、shaper 22.00 s/GiB。自适应 A 报告总 CPU 66.67 s/GiB。
- 该原始诊断支持“固定速率 pacing 是 Hysteria2 丢包稳定性的首要解释”：同一原始泠然引擎在 A 从 4.375Mbps / 44.5s p95（自适应）变为 75.725Mbps / 454ms p95（固定 100Mbps），并在 B/C 保持 75.1–75.5Mbps。但它只是原始引擎（没有 TLS 1.3/TS1Q/SOCKS5/TCP exit），CPU 为 127.33–137.33 s/GiB，而 thin-QUIC 为 29–32 s/GiB、Hysteria2 为 46–58 s/GiB；A 的正向 shaper 字节为 37.1MB，对约 33.55MB 的应用层载荷加预热计数。不能算作产品栈或硬门槛胜出。
- main 上的实现（`195121f4`/`d2fe45be`）：公共率控 API 为 `RateControlMode { Fate（默认）, Brutal, Bbr }`，`ProtocolConfig.BrutalRateMbps` 是唯一固定速率属性（Brutal 要求位于 `(0, 100000]`，其他模式忽略）；`FateRateController` 的 `fixedMode` 仅保留为内部测试 seam。泠然 CLI（`run`/`check-config`）与 ServerHost（`serve`/`check-config`）提供 `--streamcore-rate-control fate|brutal|bbr` 与 `--streamcore-rate-mbps <n>`；Brutal 必须带速率参数，非 Brutal 模式拒绝该参数；它们配置 `streamCoreV1` 会话（客户端 CLI 在配置档案不是 `streamCoreV1` 时会拒绝这些参数）。测试 `RateControlTests` 与 `BrutalSessionRateTests` 覆盖 Fate/Brutal/BBR 校验、反馈行为及 Brutal DuplexSession 保持配置速率；main 上 `Lingran.StreamCore.Tests` 含 82 项测试。记录的固定速率原始运行使用本地临时 hook，该 hook 不在仓库；仓库内 raw FairBench 的 `--rate-control`/`--brutal-rate` 选项仍在 backlog，因此那些历史原始数值仅为诊断，不是产品栈结果。

## Hysteria2 优势分解与公开机制对照

- **速率控制是观测到的主导因素**：Hysteria2 公开文档把 Brutal 拥塞控制描述为面向配置带宽目标、通过补偿丢包来保持配置速率；本次黑盒运行把 `bandwidth.up/down` 设为 100Mbps，客户端日志 `tx=12500000 bytes/s`，goodput 在 0–1% 丢包与 20–120ms RTT 间保持 75.1–77.2Mbps。原始泠然固定速率测试复现了这种 goodput 稳定性，而自适应 StreamCore 与 thin-QUIC CUBIC/BBR 没有。只使用公开文档与可观察的日志/配置；未检查 Hysteria 源码。
- **UDP 与 QUIC 栈成熟度**：Hysteria2 v2.14.1 报告 quic-go v0.65.1 并在 UDP 上使用 QUIC；thin-QUIC 在 UDP 上使用 MsQuic 2.6.5 与 CUBIC/BBR。观察到的 Hysteria 延迟与丢包恢复行为符合成熟连接栈加目标速率控制的组合，但本实验没有隔离 ACK/计时器/重传内部机制，不做源码级归因。
- **认证、加密与开销在此 100Mbps 场景不是限制因素**：两条路径都使用 TLS 1.3；Hysteria2 的正向线上字节更低（中位计数约 34.3–34.6MB）于 thin-QUIC（34.5–49.9MB），反向 ACK/控制字节则多得多（约 153–182KB 对 42–77KB）。巨大的延迟差距与原始固定速率实验说明加密开销不太可能是主要解释；未启用 ECH（`ech=false`）。
- **批量、FEC 与可选特性未隔离**：Hysteria2 runner 仅启用基础 TLS、密码认证、SOCKS5 与带宽上限；未启用或验证混淆/FEC 调参，Hysteria2 v2.14.1 严格作为外部黑盒。公开 Hysteria2 材料描述 UDP 传输与可配置速率控制；可选 FEC 是后续可评估的公开机制，不声称本次已测量。Windows 回环不能把 CPU 差异归因于 GSO/GRO 或 Go runtime helper，本分支也没有添加任何此类 helper。
- **我方栈的证据缺口**：在本 shaper 下 thin-QUIC CUBIC 对 1% 正向丢包脆弱，BBR 在 120ms RTT 下脆弱；统一 API 现已通过 `--streamcore-rate-control`/`--streamcore-rate-mbps` 把 `Fate`/`Brutal`/`Bbr` 暴露给产品 CLI 与 ServerHost，但支持 TLS 1.3 主机上的完整产品栈 Brutal/BBR 验证仍然缺失，且记录的原始固定速率诊断 CPU 高。不声明达到 Tsubasa 水平；用户要求的对 Tsubasa UDP 与 fakeTCP 两种传输尽力对标，仍是符合真实标准协议栈约束下的后续工作。

## 差距待办清单

1. **P0 — 完整 StreamCoreV1 在本机无法测量**：Windows 10 Schannel 没有 TLS 1.3，产品栈在任何数据传输前就失败。需要在支持 TLS 1.3 的 Linux/A1 主机上用同样测试台（并保证 TLS/AEAD 一致性）运行，为 StreamCore 的逐流 UDP 套接字增加多端点支持，并在泠然 CLI 与 ServerHost 两侧验证产品级率控（`--streamcore-rate-control fate|brutal|bbr`，Brutal 带 `--streamcore-rate-mbps <n>` 且位于 `(0, 100000]`；这些参数配置 `streamCoreV1` 会话，Brutal 必须带速率参数）后再声明胜出。队友另一项 A1 原始对端观察（握手完成但服务端读出 0 字节）未在本次任务中复现或验证；其与启动/速率控制的可能关联应在 A1 上检查，这里不当作已确认结论。
2. **P0 — thin-QUIC 丢包与 RTT 鲁棒性**：替换或补充 CUBIC 的丢包响应，并调查 BBR 在 120ms RTT 下为何损失吞吐；证据为 C 下 CUBIC 4.72Mbps 对 BBR 48.64 对 Hysteria2 75.26，以及 B 下 BBR 54.44 对 Hysteria2 75.11。为 1% 正向丢包与 120ms RTT 增加带尾延迟预算的回归场景。
3. **P0 — 产品 Brutal/BBR 验证与 StreamCore CPU/开销**：统一 API 与 CLI/ServerHost 参数已存在，但支持 TLS 1.3 的主机上还没有完整产品栈的 Brutal/BBR A/B/C 单元；原始固定速率模式为 127–137 s/GiB，其中约 92 s/GiB 在客户端进程，并为 A 负载发送 37.1MB 正向字节。验证产品级 Brutal/BBR 率控（`--streamcore-rate-control brutal --streamcore-rate-mbps 100`、`--streamcore-rate-control bbr`），并在考虑默认启用前分析发送 pacing/计时器空转、批量与校验开销；目标是在不损失丢包稳定性的前提下达到 thin-QUIC 级别或更好的 CPU。
4. **P1 — 尾延迟与缓冲**：thin-QUIC 在 A/B 的 p95 为 995.6–1247.3ms（Hysteria2 为 632.7–780.6ms），在 C CUBIC 为 13.7–26.4s；需要降低排队/发送 pacing 与持续队列，而不是靠更大缓冲掩盖。
5. **P1 — 公平性与多流证据**：本矩阵每次运行只有一个大块 TCP 流。增加竞争流公平性测试、不同 seed、多条 TCP 流与双向同时传输；在相同目标速率设置下与 Hysteria2 带宽上限对比，并在真实 Linux 网络命名空间中做 CPU 绑定。
6. **P1 — 可选 FEC 与特性对齐**：公开提到的 Hysteria2 机制（可选 FEC、混淆）与泠然 QUIC-FEC 未在此比较。定义匹配的配置，并测量 FEC 在 1% 丢包下是否在不过度增加字节或尾延迟的前提上有帮助。
7. **P2 — 测试台覆盖与就绪状态诚实性**：C# FairBench 项目与 thin-QUIC runner 夹具现已进入 main；剩余工作是增加逐流/多端点的 StreamCoreV1 产品覆盖与仓库内 raw FairBench `--rate-control`/`--brutal-rate` 选项，并增加传输就绪探测，避免 StreamCoreV1 在真实会话可用前就记录 `Connected`/`Healthy`。
8. **P2 — Windows 主机与复现限制**：单机 Windows 回环让 shaper、端点与测试台共享 CPU 和计时器行为，观测到的 CPU 中位数有波动。公开或门槛声明前需要 Linux A1 上同进程 CPU 计数与保存的原始 JSON。

## 可离线复现的运行步骤

以下命令使用 Windows 测试主机上的 PowerShell 7 与仓库内 C# FairBench 项目；不需要生成脚本。所有二进制、PKI 夹具、token 与结果 JSON 都放在被忽略的 `tmp/` 下；不要提交它们或真实 token。文档地址段与 `{exitHost}` 占位符不是已提交的真实主机数据。

```powershell
$wt = 'C:/work/Lingran-wt/speed-udp-luc'
$dotnet = 'C:/path/to/dotnet.exe'
Set-Location $wt
New-Item -ItemType Directory -Force 'tmp/fair/upstream', 'tmp/fair/product', 'tmp/fair/hysteria-compare' | Out-Null
& $dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release
```

```powershell
# Official Hysteria2 v2.14.1 release asset, ignored tmp only; never commit or package it.
curl.exe -L -o 'tmp/fair/upstream/hysteria-windows-amd64.exe' 'https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.1/hysteria-windows-amd64.exe'
(Get-FileHash 'tmp/fair/upstream/hysteria-windows-amd64.exe' -Algorithm SHA256).Hash
# Expected SHA-256: E7548E893A8AF8E50126595795641201433BA820907BA63E8FD931899B39B84A
```

```powershell
& $dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o tmp/fair/product/cli
& $dotnet publish src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o tmp/fair/product/server
# Stage the official MsQuic 2.6.5 OpenSSL DLL into tmp/msquic-native/msquic.dll first (SHA-256 7AAC9F083547518625A0838A0F6D5D8A5719696D8D0B000B127490EEAECE2CC9), then overwrite the published copy.
Copy-Item -Force tmp/msquic-native/msquic.dll tmp/fair/product/cli/msquic.dll
Copy-Item -Force tmp/msquic-native/msquic.dll tmp/fair/product/server/msquic.dll
```

```powershell
$fair = 'tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll'
$conditions = [ordered]@{ A = @(20, 0); B = @(120, 0); C = @(20, 1) }
$arms = @(
  @{ Name = 'hysteria2'; Runner = 'tests/Lingran.FairBench/examples/hysteria2.runner.json'; Upstream = 'tmp/fair/upstream' },
  @{ Name = 'thin-quic-cubic'; Runner = 'tests/Lingran.FairBench/examples/thin-quic.product.runner.json'; Upstream = 'tmp/fair/product' },
  @{ Name = 'thin-quic-bbr'; Runner = 'tests/Lingran.FairBench/examples/thin-quic.product.bbr.runner.json'; Upstream = 'tmp/fair/product' }
)
foreach ($arm in $arms) {
  foreach ($name in $conditions.Keys) {
    foreach ($rep in 1..3) {
      $rtt, $loss = $conditions[$name]
      $label = "m1-$($arm.Name)-$name-r$rep"
      & $dotnet $fair run --arm proxy --runner $arm.Runner --upstream-dir $arm.Upstream --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms $rtt --loss-pct $loss --mbps 100 --queue-kib 1024 --label $label --out "tmp/fair/hysteria-compare/$label.json" --run-dir "tmp/fair/hysteria-compare/runs/$label"
    }
  }
}
```

```powershell
$tuningRunners = 'thin-quic.product.wide-cubic.runner.json', 'thin-quic.product.wide-bbr.runner.json', 'thin-quic.product.small-cubic.runner.json'
foreach ($runnerName in $tuningRunners) {
  foreach ($name in $conditions.Keys) {
    $rtt, $loss = $conditions[$name]
    $label = "t1-$runnerName-$name-r1"
    & $dotnet $fair run --arm proxy --runner "tests/Lingran.FairBench/examples/$runnerName" --upstream-dir 'tmp/fair/product' --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms $rtt --loss-pct $loss --mbps 100 --queue-kib 1024 --label $label --out "tmp/fair/hysteria-compare/$label.json" --run-dir "tmp/fair/hysteria-compare/runs/$label"
  }
}
```

```powershell
# Adaptive raw StreamCore engine (diagnostic only; no TLS/TS1Q/SOCKS5/TCP exit):
& $dotnet $fair run --arm streamcore --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 --initial-rate-mbps 50 --floor-mbps 1 --label t-sc-adapt-A-r1 --out 'tmp/fair/hysteria-compare/t-sc-adapt-A-r1.json' --run-dir 'tmp/fair/hysteria-compare/runs/t-sc-adapt-A-r1'
# For B/C replace --rtt-ms/--loss-pct with 120/0 and 20/1. The recorded fixed-100 records used a local temporary hook absent from tracked raw FairBench; tracked raw --rate-control/--brutal-rate options remain backlog. The unified public API is RateControlMode=Brutal with BrutalRateMbps in (0, 100000].
```

```powershell
& $dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --nologo -v:minimal
& $dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release --nologo -v:minimal
python scripts/ci/check-docs.py
python scripts/ci/test_check_docs.py
```

复现限制：runner 示例是主线上的 C# FairBench 规格（thin-QUIC CUBIC 使用已有仓库内示例；BBR 与调参变体是 `tests/Lingran.FairBench/examples/` 下已检入的示例 JSON 文件）。实测使用基线 `0744870c`、手动合成 PKI/token 夹具与上述本地 harness 补充，因此用仓库内示例复跑预期可比但不逐字节相同。原始结果 JSON 有意不提交，本次也不发布任何辅助脚本或补丁。仓库内 raw FairBench 的 `--rate-control`/`--brutal-rate` 选项仍在 backlog；当前验证是统一 API 及其 `RateControlTests` 与 `BrutalSessionRateTests` 测试（main 上 `Lingran.StreamCore.Tests` 含 82 项测试），而产品栈 Brutal/BBR 验证仍需要 TLS 1.3 主机与上述 CLI 参数。本页只记录本机诊断证据；完整硬门槛还要求在支持 TLS 1.3 的主机上实测 StreamCoreV1，并对 Hysteria2 UDP 与 VLESS/REALITY TCP 都取得可复现的胜出。
