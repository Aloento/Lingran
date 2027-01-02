# streamcore-gate W2c（20ms routed tcp-netem：官方 Xray VLESS/REALITY）A1 实测结果（2027-01-02）

> GO 12:59:09Z；W2c 子窗：1 个 routed smoke + 9 个正式 Xray runs（3 reps × loss 10/15/20%），**10/10 valid、bytesExact、SHA-256 匹配**；smoke 通过后才跑矩阵，无 Xray 失败/超时。内核 T1/Tsubasa 同窗对照在 cutoff 被跳过，未执行。

## 运行与清理
- 包：`streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`，235896404 bytes，SHA-256 `97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10`；A1 `MANIFEST.sha256` 1706/1706 OK。
- 官方 Xray 注入：单独上传到自有 root `uploads/xray`，A1 实测 bytes **34406524**、SHA-256 **baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673**；`xray version` 输出 `Xray 26.12.31 (Xray, Penetrates Everything.) b1ed35b (go1.27.5 linux/arm64)`；未读取/复制旧 cache v26.12.22。
- 参数：`--arm proxy --transport-shape tcp-netem --netem-routed --netem-resolve-host www.microsoft.com --rtt-ms 20 --loss-pct 10|15|20 --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed rep --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`，runner 为包内 `runners/xray-vless-reality.linux-arm64.runner.json`（SHA 078287...），`--upstream-dir $ROOT/tmp/xray-official`。driver 以 `sudo -n env DOTNET_ROOT=/home/ubuntu/dotnet-sdk11 setsid nohup bash run-W2c.sh` 运行。
- Smoke（4/1MiB，0% loss，seed1）：valid=True、exact=True、SHA=True、goodput 63.035 Mbps、p95 342.7ms、Topology=routed-veth-nat、TeardownError=None。
- 时间线：GO 12:59:09Z；上传完成 13:01:42Z；staging/manifest 13:01:55Z；driver 13:02:31Z；smoke 13:02:38Z SMOKE_OK；正式 Xray runs 13:02:38–13:05:49Z；cutoff 13:05:49Z；归档 13:06:08Z；清理并复核 13:06:21Z。硬窗口 GO+480s=13:07:09Z；清理于 GO+7m12s 完成，余 48s。
- 清理：自有 root、上传包、官方 Xray 副本、结果 tar、watchdog 临时标记/进程全部清理；`root_gone=yes`、`res_gone=yes`、`ip_forward=1`、netns 空、无 lfair/lfh/lfn、无自有 NAT 规则、无自有进程、无自有 `/tmp/streamcore-gate-w2c*` 残留；**CLEANUP_OK**。Watchdog 13:02:56Z 武装（截止 13:06:19Z），因 driver 已完成并写完成标记而正常退出，未触发强制终止。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W2c-20270102-results.tar.gz`，64289 bytes，SHA-256 `7ec38b96d1efc3a40aa98f8f61985fc89ab16aaa62e1c94a51b51442c984ccd7`；解包于 `w2c-extracted/out/`。日志 10 START / 10 END rc=0；仅 3 条 `SKIP_CUTOFF`（L10 内核 T1/Tsubasa-UDP/Tsubasa-fakeTCP），其余 6 个内核对照也未运行（循环在 cutoff 后终止）。

## Xray 正式分组中位数（n=3，全部 valid/exact/SHA）

| cell | arm | official Mbps (individual) | median | post median | p95 median ms | CPU total s/GiB* | CPU endpoint s/GiB* | wire/app | qDrop |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| L10 iid | xray | 58.953 / 71.004 / 65.341 | 65.341 | 86.327 | 809.7 | 12.90 | 5.12 | N/A | N/A |
| L15 iid | xray | 53.949 / 29.457 / 57.862 | 53.949 | 70.080 | 995.8 | 13.23 | 4.69 | N/A | N/A |
| L20 iid | xray | 5.703 / 3.721 / 28.765 | 5.703 | 6.069 | 13460.0 | 28.80 | 12.37 | N/A | N/A |

\* routed tcp-netem 行的 CPU 只统计用户态 endpoint + bench 进程，不含内核 softirq/tc-netem 与 netfilter/NAT CPU；transportMetrics 为空，wire/app 与 qDrop 未暴露，记 N/A，不伪造。routed 拓扑只整形 loopback 代理端口的 payload，veth 上的 REALITY 外部握手流量不经 tc 整形；本结果不能与 T1/Tsubasa 内核全路径 netem 直接混比。

## 观察与限制
- 官方 Xray 26.12.31 routed-veth-nat 冒烟与全部 9 个正式 run 均 valid/exact/SHA，`Topology=routed-veth-nat`、`TeardownError=null`；说明官方二进制、routed netns/veth/NAT/DNS 路径与清理在本机 A1 可工作。
- Xray 在 10% iid 下 official 58.953–71.004 Mbps（中位数 65.341），15% 降到 29.457–57.862（中位数 53.949，且离散很大），20% 严重崩塌到 3.721–28.765（中位数 5.703），p95 中位数约 13.46s。该结果仅反映 Xray VLESS/REALITY 在 tc-netem routed 路径上的高丢包表现，不是协议优劣定论。
- **同窗内核 T1/Tsubasa 对照未执行**：cutoff 在 9 个 Xray 后到达，L10 的 3 个内核臂被 SKIP，其余 6 个内核 run 也未启动。绝不能把 W2b（前一个独立窗口）的 T1/Tsubasa 数字作为本窗同条件对照混报；本窗只能作 Xray 独立观测。
- 本窗未执行 W3（120ms）任何 cell；未执行 W2b 复测；未对 W2b 数据做新统计。逐行数据：`W2c-rows.csv`；分组/冒烟 JSON：`W2c-groups.json`；原始 10 JSON 与日志在 `w2c-extracted/out/`。
