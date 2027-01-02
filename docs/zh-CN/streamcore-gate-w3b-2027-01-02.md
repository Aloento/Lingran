# streamcore-gate W3b（120ms 内核隔离 tcp-netem：T1 / Tsubasa）A1 实测结果（2027-01-02）

> GO 13:23:01Z；W3b 单子窗：1 smoke + 27 formal（T1/tsubasa_udp/tsubasa_faketcp × iid10/15/20% × 3 reps）；28/28 valid、bytesExact、SHA-256 匹配；28 START / 28 END rc=0 / 0 SKIP_CUTOFF，无失败/超时。只执行 W3b，W3c 未执行。

## 运行与清理
- 包：`streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`，235896404 bytes，SHA-256 `97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10`；A1 `MANIFEST.sha256` 1706/1706 OK。
- Readiness SHA 核对：t1 runner `2e1448d4e75d673b040e94abc44fd27762aa71443ab25010f561a062ca03f556`；tsubasa udp `5a1f366d...7cdcbfe`、faketcp `245b80e1...a1dcb7c9`；cab62 ServerHost `362c1f34...a0c39035f`；tsubasa-tun `d152a1ef6a03a7a13586abdb8585fde0bfbbb346cb9e46aecf2c2a31abfc0543`；yamabiko `14b10627dd8cdd8913a6aac0c664cff4047ec507a9db9785189a60ed152625c7`；官方 Xray 同字节副本 SHA `baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673`（本窗未上传/未使用）。
- 参数：`--arm proxy --transport-shape tcp-netem --netem-address 198.51.100.1 --rtt-ms 120 --loss-pct 10|15|20 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed rep --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`；T1 使用 `cab62/product` 基线，Tsubasa 使用包内 `upstream/tsubasa-v314.72` 与 `upstream/yamabiko-v314.72`。臂顺序：rep1 t1→tsubasa_udp→tsubasa_faketcp；rep2 tsubasa_udp→tsubasa_faketcp→t1；rep3 tsubasa_faketcp→t1→tsubasa_udp。
- Smoke（T1，4/1MiB，0% loss，120ms，seed1，timeout60）：valid=True、exact=True、SHA=True、official 23.559 Mbps、p95 936.5ms、Topology=isolated-loopback、TeardownError=None；SMOKE_OK 13:24:41Z。
- driver：`sudo -n env DOTNET_ROOT=/home/ubuntu/dotnet-sdk11 setsid nohup bash run-W3b.sh`，watchdog 同时武装；CUTOFF_EPOCH=1798896646（13:30:46Z）；首 run 13:24:37Z，27 formal 于 13:28:15Z 完成。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W3b-20270102-results.tar.gz`，197590 bytes，SHA-256 `662e79991ad442ea1c01b4fd27e5e6852183e18a65f671e1c53e7679e45fafec`；解包于 `w3b-extracted/out/`。
- 清理：GO 13:23:01Z；上传 13:24:02Z；manifest/readiness 13:24:16Z；driver/watchdog 13:24:37Z；归档 13:28:48Z；自有 root/结果 tar/watchdog 标记与进程删除并终验 13:28:59Z；硬窗口 13:32:01Z（GO+540s），清理 GO+5m58s，余 3m02s。终验 `root_gone=yes`、`res_gone=yes`、`ip_forward=1`、netns 空、无 lfair/lfh/lfn、无自有 NAT、无自有进程、无 `/tmp/streamcore-gate-w3b*` 残留；**CLEANUP_OK**。Watchdog 截止 13:31:11Z，因 driver 提前写出完成标记而正常退出，未触发强杀。

## 分组中位数（每组 n=3，全部 valid/exact/SHA）

| cell | arm | official Mbps（个体） | official 中位数 | post 中位数 | p95 中位数 ms | CPU total s/GiB* | CPU endpoint s/GiB* | wire/app | qDrop |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| L10 iid | t1 | 48.488/47.571/41.979 | 47.571 | 66.708 | 1262.1 | 23.10 | 18.35 | N/A | N/A |
| L10 iid | tsubasa_udp | 55.961/56.329/54.848 | 55.961 | 96.937 | 1742.5 | 52.96 | 49.49 | N/A | N/A |
| L10 iid | tsubasa_faketcp | 56.951/56.672/54.453 | 56.672 | 101.416 | 2034.4 | 48.87 | 46.08 | N/A | N/A |
| L15 iid | t1 | 9.435/40.195/28.553 | 28.553 | 41.148 | 2159.0 | 22.78 | 17.92 | N/A | N/A |
| L15 iid | tsubasa_udp | 53.322/53.607/46.173 | 53.322 | 103.783 | 2211.1 | 56.41 | 52.05 | N/A | N/A |
| L15 iid | tsubasa_faketcp | 54.225/52.730/52.999 | 52.999 | 89.895 | 1966.7 | 62.93 | 59.31 | N/A | N/A |
| L20 iid | t1 | 34.615/32.027/39.202 | 34.615 | 48.498 | 1513.9 | 21.42 | 16.64 | N/A | N/A |
| L20 iid | tsubasa_udp | 47.915/52.986/52.752 | 52.752 | 101.651 | 1936.0 | 64.67 | 60.16 | N/A | N/A |
| L20 iid | tsubasa_faketcp | 49.268/52.347/50.702 | 50.702 | 89.987 | 2001.3 | 64.41 | 60.59 | N/A | N/A |

\* tcp-netem 行 CPU 只统计用户态 endpoint + bench 进程，**不包含内核 softirq/tc-netem CPU**；transportMetrics 为空，FairBench 未暴露 kernel 路径的 wire/app 或队列丢包计数（N/A，未伪造）。

## 观察与限制
- 27/27 formal valid/exact/SHA；配置核对 27 个 JSON 均为 rtt=120、目标 198.51.100.1、forward loss 10/15/20% iid、netem.Mode=tcp-netem、Topology=isolated-loopback、device=lo、TeardownError=null；seed=rep；T1 使用 cab62 product 基线。
- T1/tsubasa_udp official 比值：L10 **0.8501×**（47.571/55.961）、L15 **0.5355×**（28.553/53.322）、L20 **0.6562×**（34.615/52.752）；T1/tsubasa_faketcp：0.8394×、0.5387×、0.6827×；Tsubasa UDP/fakeTCP：0.9874×、1.0061×、1.0404×。T1 在 120ms 高丢包下全面落后，L15 三次离散很大（9.435/40.195/28.553 Mbps），p95 1262–2159ms。
- Tsubasa 两臂 official 中位数约 50.7–56.7 Mbps，较稳定；CPU total 48.87–64.67 s/GiB，高于 T1 21.42–23.10 s/GiB（T1 内核重传/softirq 成本未计入，不能把该差值当作全栈 CPU 优劣）。
- 本窗仅 120ms 隔离 tcp-netem T1/Tsubasa，不含 StreamCore/HY，不含 Xray routed；W3c 未执行。与 W2b（20ms 独立窗口）不可混为同窗对照；高丢包探索不替代 1%/5% 硬门。
- 逐行：`W3b-rows.csv`；分组/冒烟：`W3b-groups.json`；原始 28 JSON、日志、pre-state、manifest、readiness SHA 在 `w3b-extracted/out/`。
