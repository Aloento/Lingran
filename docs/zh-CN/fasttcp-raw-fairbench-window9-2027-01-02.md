# FastTCP raw FairBench 窗口9结果（2027-01-02）

分支 `v1/agent/fasttcp-a1`（full-v8，commit `17dab220`）。本文只记录真实测量与口径，不把独立口径混算。

## 测量条件
- A1 Ubuntu arm64，4 vCPU；产品 raw runner：FairBench→SOCKS→产品 CLI→TUN/t2tun→raw veth frvc/frvs tc-netem→产品 ServerHost→TcpExit→FairBench host target；自建 lfrawc/lfraws 两命名空间，runner-owned netem，`--transport-shape none`。
- 对比臂：Tsubasa v314.72 fakeTCP、T1main dd2f45c8 默认 TLS-TCP、Xray v26.12.31 VLESS/REALITY，使用 FairBench `--transport-shape tcp-netem` 单命名空间进程内代理口径。
- 同窗 seed-outer：4 cells {1%,5%}×RTT{20,120}ms × 4 arms × seeds1..3（48 runs）+ 1%/120ms seeds4..5（8 runs）=56 runs，全部 valid=true、bytesExact=true、sha256Match=true，received=expected=33,554,432 B。
- 每 run 32 MiB 有效载荷 + 8 MiB warmup，64 KiB chunk，100 Mbps netem rate，queue 1024 KiB（limit 700 包），timeout 100 s。全部 `failed/cookie handshake timeout/TaskCanceledException/StreamCoreTlsException` 日志命中=0。

## 3-rep 中位（seeds1..3；goodput Mbps / p95 ms / total CPU s/GiB）
| Cell | Arm | goodput | p95 | CPU s/GiB |
|---|---|---:|---:|---:|
| 1%/20ms | raw | 64.63 | 566.2 | 286.2 |
| 1%/20ms | Tsubasa fakeTCP | 70.08 | 1116.7 | 64.5 |
| 1%/20ms | T1main | 73.60 | 739.6 | 74.0 |
| 1%/20ms | Xray | 73.30 | 706.1 | 25.1 |
| 5%/20ms | raw | 72.70 | 493.0 | 294.8 |
| 5%/20ms | Tsubasa fakeTCP | 67.16 | 1137.1 | 59.5 |
| 5%/20ms | T1main | 70.25 | 758.1 | 56.0 |
| 5%/20ms | Xray | 71.49 | 738.4 | 18.0 |
| 5%/120ms | raw | 51.58 | 988.5 | 233.2 |
| 5%/120ms | Tsubasa fakeTCP | 59.05 | 2038.7 | 45.1 |
| 5%/120ms | T1main | 49.78 | 1684.0 | 28.0 |
| 5%/120ms | Xray | 56.50 | 1042.0 | 11.9 |
| 1%/120ms | raw | 46.36 | 843.3 | 237.3 |
| 1%/120ms | Tsubasa fakeTCP | 62.01 | 1828.0 | 41.8 |
| 1%/120ms | T1main | 49.90 | 1370.0 | 32.0 |
| 1%/120ms | Xray | 61.84 | 1024.2 | 14.5 |

1%/120ms 追加 seeds4..5 后 5-rep 中位：raw 49.35/810.4/239.1；Tsubasa 62.01/1828.0/42.6；T1main 54.11/1370.0/33.0；Xray 62.45/982.2/14.5。

## raw 会话与流统计
- 14 个 raw runs 逐跑日志：`shared-session carrier-connect`=1、`shared-session ready`=1、`mux-flow open-request`=1、`mux-flow opened attempt=0`=1；server `accept-loop session accepted`=1、`tls-admission ok`=1、`mux handoff`=1、`target-connect ok`=1。即每跑共享会话=1、flowsOpened=1；0 caller-canceled/failed/retry。
- 本 FairBench raw runner 单 run 是 1 条并发流，不是 4 流并发；4 流共享单会话数据来自 window1-v2 的 product-raw-matrix 独立实验（该轮记录 accepted=1/flowsOpened=4/StreamCore 双侧 sessions=1/flowWindowStalls=0，JSON 在实验报告目录，不入库）。
- 本 runner 的 result JSON `streamCore=null`，未采集产品内部 HARQ/flowWindowStalls 计数器；日志也不打印，因此本文不虚报这两个数。若后续需要，应先在 product raw runner 中暴露/采集内部统计。

## 口径差异
1. raw 为独立 CLI/ServerHost 进程 + 真实 TUN/veth 路径；三个对比臂为进程内代理 + FairBench 单 ns tcp-netem。
2. raw 的 netem 只见 raw veth 出向（含测量前 cover bootstrap 流量）；对比臂仅 shape 代理端口。
3. CPU 是 FairBench total_cpu_s_per_gib（raw 含 CLI+ServerHost+bench，kernel netem softirq 排除；对比臂含代理/端点/bench/harness）。因此 CPU 数值不能直接等同协议栈效率。
4. 失败/挂起以 FairBench valid/exact/SHA 为准；原始证据为外部 A1 窗口归档，不将真实主机信息/密钥/证书提交入仓库。

## 窗口9结论
- raw p95 中位四格均最低（493–988 ms vs 对比臂 706–2039 ms），但 CPU s/GiB 最高（233–295 vs 18–74）。
- raw goodput 仅 5%/20ms 高于三臂；5%/120ms 仅高于 T1main；1%/20ms 与 1%/120ms 均低于三臂，尚未达到“1–5% 严格胜 T1/VLESS且不输 Tsubasa fakeTCP”的目标，需要下一任务继续分析单流退化与 CPU 开销。
