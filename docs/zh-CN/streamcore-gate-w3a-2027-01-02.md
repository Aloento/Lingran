# streamcore-gate W3a（120ms 高丢包 UDP shaper）A1 实测结果（2027-01-02）

> GO 13:11:33Z；W3a 单子窗：1 smoke + 36 formal（candidate42/cab62/hy_multi × iid10/15/20 + GE5b4 × 3 reps）；37/37 valid、bytesExact、SHA-256 匹配；37 START / 37 END rc=0 / 0 SKIP_CUTOFF，无失败/超时。未执行 W3b/W3c。

## 运行与清理
- 包：`streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`，235896404 bytes，SHA-256 `97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10`；A1 `MANIFEST.sha256` 1706/1706 OK。
- Readiness SHA 核对：HY pinned copy `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`；tsubasa-tun `d152a1ef6a03a7a13586abdb8585fde0bfbbb346cb9e46aecf2c2a31abfc0543`；yamabiko `14b10627dd8cdd8913a6aac0c664cff4047ec507a9db9785189a60ed152625c7`；官方 Xray 同字节副本 `baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673`（本 UDP 窗未上传/未使用）。
- 公共参数：`--arm proxy --transport-shape udp --rtt-ms 120 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed rep --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`；candidate42/cab62 传 `--streamcore-rate-control fate`，HY 为 fair-BBR multi runner（无 bandwidth 块）；仅前向丢包，L10/L15/L20 iid10/15/20%，GE5b4 为 5%/burst4。轮换顺序：rep1 candidate42→cab62→hy_multi；rep2 cab62→hy_multi→candidate42；rep3 hy_multi→candidate42→cab62。
- Smoke（candidate42，4/1MiB，0% loss，120ms，seed1，timeout60）：valid=True、exact=True、SHA=True、official 51.014 Mbps、p95 482.1ms；SMOKE_OK 13:13:11Z。
- driver：`sudo -n env DOTNET_ROOT=/home/ubuntu/dotnet-sdk11 setsid nohup bash run-W3a.sh`，watchdog 同时武装；CUTOFF_EPOCH=1798895943（13:19:03Z）。首 run 13:13:06Z；36 formal 于 13:18:32Z 完成。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W3a-20270102-results.tar.gz`，330388 bytes，SHA-256 `c27d2408d6c87984ce4a367e0ec4626e56770833d0606e0605e42a45dea634fe`；解包于 `w3a-extracted/out/`。
- 清理：GO 13:11:33Z；上传完成 13:12:28Z；staging/readiness 13:12:42Z；driver 13:13:06Z；归档 13:18:49Z；自有 root/结果 tar/watchdog 标记与进程删除并终验 13:19:45Z；硬窗口 13:20:33Z，清理 GO+8m12s（余 48s）。终验 `root_gone=yes`、`res_gone=yes`、`ip_forward=1`、netns 空、无 lfair/lfh/lfn、无自有 NAT、无自有进程、无 `/tmp/streamcore-gate-w3a*` 残留；**CLEANUP_OK**。Watchdog 截止 13:19:33Z，driver 在截止前写出完成标记，watchdog 正常退出未触发强杀。

## 分组中位数（每组 n=3，全部 valid/exact/SHA）

| cell | arm | official Mbps（个体） | official 中位数 | post 中位数 | p95 中位数 ms | CPU total s/GiB | CPU endpoint s/GiB | wire/app | qDrop | endpoints |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L10 | candidate42 | 69.367/69.638/72.040 | 69.638 | 88.692 | 658.1 | 167.02 | 69.55 | 1.1863 | 0 | 2 |
| L10 | cab62 | 71.011/71.142/70.542 | 71.011 | 89.222 | 672.4 | 163.05 | 67.84 | 1.1862 | 0 | 2 |
| L10 | hy_multi | 60.538/22.600/57.795 | 57.795 | 71.123 | 917.0 | 224.25 | 111.36 | 1.1894 | 246 | 1 |
| L15 | candidate42 | 63.405/67.455/68.014 | 67.455 | 85.597 | 693.5 | 169.82 | 66.56 | 1.2685 | 0 | 2 |
| L15 | cab62 | 69.173/68.259/67.495 | 68.259 | 86.749 | 685.0 | 157.34 | 59.31 | 1.2690 | 0 | 2 |
| L15 | hy_multi | 54.781/14.241/51.865 | 51.865 | 64.869 | 1200.5 | 224.95 | 113.07 | 1.2526 | 73 | 1 |
| L20 | candidate42 | 57.358/65.486/63.554 | 63.554 | 84.427 | 745.3 | 167.50 | 67.84 | 1.3653 | 0 | 2 |
| L20 | cab62 | 62.290/64.042/63.675 | 63.675 | 79.823 | 718.3 | 168.61 | 67.41 | 1.3676 | 0 | 2 |
| L20 | hy_multi | 45.811/6.545/49.851 | 45.811 | 54.556 | 1228.4 | 247.24 | 119.89 | 1.3286 | 0 | 1 |
| GE5b4 | candidate42 | 71.159/70.676/72.853 | 71.159 | 90.268 | 662.0 | 164.53 | 69.55 | 1.1238 | 0 | 2 |
| GE5b4 | cab62 | 71.990/74.453/72.663 | 72.663 | 89.734 | 690.8 | 163.99 | 72.53 | 1.1250 | 0 | 2 |
| GE5b4 | hy_multi | 72.010/75.116/71.502 | 72.010 | 95.267 | 746.9 | 196.21 | 105.39 | 1.1038 | 879 | 1 |

## 观察（仅本窗）
- 36/36 valid/exact/SHA；candidate42/cab62 实际 endpoints=2、HY 1；所有 candidate42/cab62 行 queueDrops=0，HY qDrop 合计 L10=246、L15=73、L20=0、GE5b4=879。HY 的 L10/L15/L20 三次代表中存在明显低值（22.600 / 14.241 / 6.545 Mbps），拉低中位数且离散大；这些行均 valid/exact/SHA，原样保留未剔除。
- candidate42/hy_multi official 中位数比：L10 **1.2049×**、L15 **1.3006×**、L20 **1.3873×**、GE5b4 **0.9882×**；cab62/HY：1.2287×、1.3161×、1.3899×、1.0091×；candidate42/cab62：0.9807×、0.9882×、0.9981×、0.9793×（本窗仍未见 32KiB candidate 稳定优于 cab62 基线）。
- iid 10/15/20% 下 StreamCore 两臂 official/p95/CPU/wire 均较大幅度领先本窗 HY（HY 高 RTT 高丢包明显退化并有 qDrop/低值尾）；GE5b4 下 HY official 与 candidate42 接近（cab62 略高）且 p95 更高，HY CPU total 196.21 vs StreamCore 163.99–164.53，wire 1.1038 略低，但 qDrop 879 表明其队列出现丢包。
- 本窗 HW 为 UDP shaper 测量（用户态 shaper/endpoint/bench CPU 计入），不是内核 tcp-netem；仅 120ms、仅 W3a；W2a 的 20ms 行是独立窗口，不能冒充同窗对照；高丢包探索不替代 1%/5% 硬门。
- 逐行：`W3a-rows.csv`；分组/冒烟：`W3a-groups.json`；原始 37 JSON、日志、pre-state、manifest、staged/readiness SHA 在 `w3a-extracted/out/`。
