# streamcore-gate W3c（120ms routed tcp-netem：官方 Xray VLESS/REALITY）A1 实测结果（2027-01-02）

> GO 13:35:36Z；W3c 子窗：1 个 routed smoke + 9 个计划正式 Xray（3 reps × loss 10/15/20%）；**9/9 已完成 JSON valid、bytesExact、SHA-256 匹配**（smoke + 8 formal），`Topology=routed-veth-nat`、`TeardownError=null`。**第 9 个 formal `W3c_L20_xray_r3` 在 watchdog 截止 13:43:37Z 时仍在运行被终止，未生成结果 JSON**；因此 L20 只有 n=2，L10/L15 各 n=3。无已完成 Xray 失败；0 SKIP_CUTOFF。

## 运行与清理
- 包：`streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`，235896404 bytes，SHA-256 `97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10`；A1 `MANIFEST.sha256` 1706/1706 OK。
- 官方 Xray 注入：单独上传到自有 root `uploads/xray`；A1 实测 bytes **34406524**、SHA-256 **baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673**；`xray version` = `Xray 26.12.31 (Xray, Penetrates Everything.) b1ed35b (go1.27.5 linux/arm64)`；未读取/复制旧 cache v26.12.22。
- 参数：`--arm proxy --transport-shape tcp-netem --netem-routed --netem-resolve-host www.microsoft.com --rtt-ms 120 --loss-pct 10|15|20 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed rep --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`；`--upstream-dir $ROOT/tmp/xray-official`；driver `sudo -n env DOTNET_ROOT=/home/ubuntu/dotnet-sdk11 setsid nohup bash run-W3c.sh`，watchdog 同时武装。
- Smoke（官方 Xray，4/1MiB，0% loss，120ms，seed1，timeout60）：valid=True、exact=True、SHA=True、official 24.394 Mbps、p95 917.8ms、Topology=routed-veth-nat、TeardownError=None；SMOKE_OK 13:37:32Z。
- 时间线：GO 13:35:36Z；上传完成 13:36:34Z；staging/manifest/Xray version 13:37:04Z；driver+watchdog 13:37:24–26Z；smoke OK 13:37:32Z；正式 L10/L15 全部及 L20 r1/r2 完成；`W3c_L20_xray_r3` 于 13:40:32Z 启动后持续运行；13:43:37Z watchdog 触发（CUTOFF_EPOCH=1798897401=13:43:21Z，watchdog=13:43:36Z），13:43:39Z 归档并删除自有 root（result_tar=yes）。13:44:01Z 完成结果下载、远端结果 tar 与 marker 删除及终验。硬窗口 13:44:36Z；清理在截止前 35s 完成。
- 清理终验：`root_gone=yes`、`res_gone=yes`、`mark_gone=yes`、`ip_forward=1`、netns 空、无 lfair/lfh/lfn、无自有 lfair/192.0.2 NAT 规则、无自有进程、无 `/tmp/streamcore-gate-w3c*` 残留；**CLEANUP_OK**。Watchdog 归档在 `/tmp/streamcore-gate-w3c-W3c-20270102-results.tar.gz`，由控制端 scp 下载并复核后删除。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W3c-20270102-results.tar.gz`，62629 bytes，SHA-256 `5db66a282c080b834c392d17dee58bfbe8d334d0f16fd001ef66427fdabcf5e6`；解包于 `w3c-extracted/out/`。日志 10 START / 9 END；`W3c_L20_xray_r3` 未完成（被 watchdog 终止），无其他缺失。

## Xray 分组统计（仅已完成的 valid/exact/SHA 行）

| cell | arm | n/planned | official Mbps（个体） | official 中位数 | post 中位数 | p95 中位数 ms | CPU total s/GiB* | CPU endpoint s/GiB* | wire/app | qDrop |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| L10 iid | xray | 3/3 | 48.345/50.918/16.406 | 48.345 | 63.308 | 1265.2 | 10.86 | 4.27 | N/A | N/A |
| L15 iid | xray | 3/3 | 44.778/19.813/4.686 | 19.813 | 27.646 | 3011.2 | 11.38 | 4.69 | N/A | N/A |
| L20 iid | xray | 2/3 | 21.536/17.569 | 19.553 | 23.846 | 2603.3 | 12.25 | 4.69 | N/A | N/A |

\* routed tcp-netem 行 CPU 只统计用户态 endpoint + bench 进程，不含内核 softirq/tc-netem 与 netfilter/NAT CPU；transportMetrics 为空，wire/app 与 qDrop 未暴露，记 N/A，不伪造。routed 拓扑只整形 loopback 代理端口 payload，veth 上的 REALITY 外部握手不经 tc 整形，不能与 T1/Tsubasa 内核全路径 netem 直接混比。

## 观察与限制
- 官方 Xray 26.12.31 routed-veth-nat 冒烟与 8 个完成 formal 均 valid/exact/SHA，`Topology=routed-veth-nat`、`TeardownError=null`；证明官方二进制、routed netns/veth/NAT/DNS 路径及清理正常。watchdog 在截止时成功终止慢 run、保留归档并清净自有 root，验证了硬截止兜底。
- 120ms 下 Xray 已完成样本：L10 official 48.345/50.918/16.406（中位数 48.345，p95 中位数 1265.2ms）；L15 44.778/19.813/4.686（中位数 19.813，p95 3011.2ms）；L20 r1/r2 21.536/17.569（中位数 19.553，p95 1680.7/3525.8ms），**L20 r3 缺测**。随着丢包升高，Xray official 与尾部波动明显恶化。
- 本窗只做 Xray routed（runbook W3c 设计）；没有同窗 T1/Tsubasa 行。T1/Tsubasa 的 120ms 隔离 tcp-netem 3-rep 对照来自独立窗口 W3b，不能把 W3b 与本窗直接混为同窗结果。
- W3c 计划 9 formal 中只有 8 完成（1 个 watchdog 超时终止）；不得声称完整 3-rep L20，也不得把未完成 run 计入 median 或当作失败率。逐行：`W3c-rows.csv`；分组/缺测说明：`W3c-groups.json`；原始 JSON/日志/pre-state/readiness SHA 在 `w3c-extracted/out/`。
