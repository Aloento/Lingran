# streamcore-gate W2b（20ms 内核 tcp-netem：T1 / Tsubasa）A1 实测结果（2027-01-02）

> GO 12:41:48Z；仅 W2b 子窗 27/27 valid、bytesExact、SHA-256 匹配；无 skipped、无失败/超时。未执行 W2c/W3/Xray。

## 运行与清理
- 包：`streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`（235896404 bytes，SHA-256 `97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10`）；A1 解包 `MANIFEST.sha256` 1706 行全部 OK。
- 参数：`--arm proxy --transport-shape tcp-netem --netem-address 198.51.100.1 --rtt-ms 20 --loss-pct 10|15|20 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed rep --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`；每格 3 reps，臂顺序按 runbook 轮换（rep1 t1→tsubasa_udp→tsubasa_faketcp；rep2 tsubasa_udp→tsubasa_faketcp→t1；rep3 tsubasa_faketcp→t1→tsubasa_udp）。T1 使用包内 `cab62/product` 基线；Tsubasa 使用包内 `upstream/tsubasa-v314.72` 与 `upstream/yamabiko-v314.72`。
- 配置核对：27 个 JSON 均为 rtt=20、forward loss 10/15/20% iid、targetHost=198.51.100.1、netem.Mode=tcp-netem、netem.Topology=isolated-loopback、device=lo、TeardownError=null；runnerName 分别为 lingran-t1-product-linux-arm64、tsubasa-yamabiko-v314.72-linux-arm64-full-stack-udp、...-faketcp。
- 驱动：`sudo -n env DOTNET_ROOT=/home/ubuntu/dotnet-sdk11 setsid nohup bash run-W2b.sh`；CUTOFF_EPOCH=1798894140（12:49:00Z）；12:43:28Z 首个 run 开始，12:46:46Z 全部完成（27 START / 27 END rc=0 / 0 SKIP_CUTOFF）。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W2b-20270102-results.tar.gz`，195797 bytes，SHA-256 `7d51ee6082aa74be4bb3c624e8ae29b11f4ecc47545ff2fbebe820309378804a`；解包于 `w2b-extracted/out/`。
- 清理：12:47:37Z 归档并回传校验；12:48:01Z 删除自有 root 与远端结果 tar（`ROOT_GONE=yes`、`RESULT_GONE=yes`、`ip_forward=1`、netns 空、无 lfair/lfh/lfn、无自有 lfair NAT、无自有进程）；12:48:06Z 删除最后自有临时文件并复核 `NO_OWN_TMP_LEFT`。硬窗口 12:51:48Z；清理完成于 GO+6m18s。**CLEANUP_OK**。

## 分组中位数（每组 n=3，均 valid/exact/SHA）

| cell | arm | n | official Mbps | post Mbps | p95 ms | CPU total s/GiB* | CPU endpoint s/GiB* | wire/app | qDrop |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| L10 iid | t1 | 3 | 67.108 | 85.984 | 794.7 | 35.37 | 29.44 | N/A | N/A |
| L10 iid | tsubasa_udp | 3 | 64.787 | 88.872 | 1189.6 | 57.45 | 51.20 | N/A | N/A |
| L10 iid | tsubasa_faketcp | 3 | 65.033 | 88.725 | 1218.3 | 59.61 | 53.33 | N/A | N/A |
| L15 iid | t1 | 3 | 53.236 | 67.596 | 1117.7 | 33.18 | 27.73 | N/A | N/A |
| L15 iid | tsubasa_udp | 3 | 63.510 | 87.563 | 1215.3 | 63.50 | 57.60 | N/A | N/A |
| L15 iid | tsubasa_faketcp | 3 | 63.629 | 86.881 | 1291.4 | 61.52 | 56.32 | N/A | N/A |
| L20 iid | t1 | 3 | 33.539 | 38.569 | 2149.7 | 35.89 | 29.87 | N/A | N/A |
| L20 iid | tsubasa_udp | 3 | 61.361 | 83.818 | 1338.0 | 68.46 | 62.72 | N/A | N/A |
| L20 iid | tsubasa_faketcp | 3 | 60.461 | 83.213 | 1264.6 | 68.59 | 63.15 | N/A | N/A |

\* tcp-netem 的 CPU 只统计用户态 endpoint + bench 进程，**不包含内核 softirq/tc-netem CPU**；transportMetrics 为空，FairBench 未提供 kernel 路径的 wire/app 或队列丢包计数（故为 N/A，不计算也不伪造）。

## 观察（仅本窗）
- 27/27 valid/exact/SHA；T1 在 10% loss 时 official 67.108 Mbps，接近 Tsubasa（64.787/65.033），但 15% 降到 53.236（Tsubasa 63.510/63.629），20% 降到 33.539（Tsubasa 61.361/60.461），p95 从 794.7ms 升到 2149.7ms（Tsubasa udp 1189.6→1338.0ms、faketcp 1218.3→1264.6ms）。
- T1/tsubasa_udp official 比值：L10 1.0358×、L15 0.8382×、L20 0.5466×；Tsubasa UDP 与 fakeTCP 在 10/15% 很接近（ratio 0.9962× / 0.9981×），20% 时 UDP 1.0149× 略高。Tsubasa 两臂 CPU total 约 57.45–68.59 s/GiB，显著高于 T1 33.18–35.89 s/GiB；但 T1 CPU 只计用户态，内核恢复/重传成本未计入。
- 本窗只覆盖 20ms 内核 tcp-netem T1/Tsubasa，不含 StreamCore/HY UDP，不含 Xray routed，不得与 W2a 的 UDP shaper 或 W3 的 120ms 行直接混比；高丢包 T1 崩塌与 p95 退化仅为本窗 3-rep 观察。
- 逐行：`W2b-rows.csv`；分组：`W2b-groups.json`；原始 27 JSON/日志/pre-state/post-state 在归档与报告目录。
