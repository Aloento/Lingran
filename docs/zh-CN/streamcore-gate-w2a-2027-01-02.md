# streamcore-gate W2a（20ms 高丢包 UDP shaper）A1 实测结果（2027-01-02）

> GO 12:23:07Z；W2a 单子窗 36/36 valid、bytesExact、SHA-256 匹配；无 skipped、无失败重试。未执行 W2b/W2c/W3/W3c。

## 运行与清理
- 包：`streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`，235896404 bytes，SHA-256 `97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10`；A1 解包 `MANIFEST.sha256` 1706 行全部 OK。
- 参数：100Mbps、20ms RTT、32/8MiB、64KiB chunk、1024KiB queue、timeout180、`--steady-state --steady-state-skip-percent 10`、仅前向丢包、seed=rep=1/2/3；36 个 JSON 全部 config 核对为 rtt=20，L10/L15/L20 为 iid 10/15/20%，GE5b4 为 GE5%/burst4；candidate42/cab62 记录 `--streamcore-rate-control fate`，HY 为 fair-BBR multi runner（无 bandwidth 块）。
- 驱动：`sudo env DOTNET_ROOT=/home/ubuntu/dotnet-sdk11 nohup bash run-W2a.sh`；CUTOFF_EPOCH=1798893037（GO+450s）；12:24:49Z 起跑，12:28:14Z 全部 36 run 完成（36 START / 36 END rc=0 / 0 SKIP_CUTOFF）。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W2a-20270102-results.tar.gz`，326362 bytes，SHA-256 `e6f48dc5c376daf6a4e9b4e7e7d09d5fcbca9ecf4e35f56ad7e8b83f07765918`；解包于 `w2a-extracted/out/`。
- 清理：12:28:59Z 归档并回传校验；12:29:50Z 删除自有 root 与远端结果 tar，`ROOT_GONE=yes`、`RESULT_GONE=yes`、`ip_forward=1`、netns 空、无 lfair/lfh/lfn、无自有进程；12:30:12Z 删除最后自有 post-state 临时文件并复核 `NO_OWN_TMP_LEFT`；硬窗口截止 GO+540s=12:32:07Z，清理完成于 GO+7m05s。**CLEANUP_OK**。

## 分组中位数（每组 n=3，均 valid/exact/SHA）

| cell | arm | n | valid | official Mbps | post Mbps | p95 ms | CPU total s/GiB | CPU endpoint s/GiB | wire/app | qDrop sum | endpoints |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L10 | candidate42 | 3 | 3 | 78.583 | 93.868 | 453.2 | 194.21 | 99.84 | 1.1755 | 0 | 2 |
| L10 | cab62 | 3 | 3 | 79.027 | 93.996 | 465.4 | 193.08 | 98.56 | 1.1765 | 0 | 2 |
| L10 | hy_multi | 3 | 3 | 78.870 | 89.278 | 429.2 | 214.86 | 111.79 | 1.1581 | 0 | 1 |
| L15 | candidate42 | 3 | 3 | 74.937 | 90.702 | 464.3 | 194.61 | 100.69 | 1.2525 | 0 | 2 |
| L15 | cab62 | 3 | 3 | 78.757 | 92.695 | 481.7 | 195.28 | 100.27 | 1.2528 | 0 | 2 |
| L15 | hy_multi | 3 | 3 | 71.667 | 81.805 | 478.2 | 211.51 | 106.24 | 1.2280 | 0 | 1 |
| L20 | candidate42 | 3 | 3 | 72.862 | 88.891 | 520.7 | 197.96 | 102.40 | 1.3380 | 0 | 2 |
| L20 | cab62 | 3 | 3 | 76.650 | 89.807 | 480.8 | 196.58 | 97.28 | 1.3388 | 0 | 2 |
| L20 | hy_multi | 3 | 3 | 63.292 | 71.971 | 543.0 | 242.02 | 118.61 | 1.3123 | 0 | 1 |
| GE5b4 | candidate42 | 3 | 3 | 77.675 | 95.191 | 470.5 | 192.63 | 97.28 | 1.1139 | 0 | 2 |
| GE5b4 | cab62 | 3 | 3 | 78.155 | 94.186 | 475.5 | 190.71 | 96.00 | 1.1125 | 0 | 2 |
| GE5b4 | hy_multi | 3 | 3 | 85.142 | 95.785 | 383.5 | 201.43 | 102.40 | 1.0819 | 0 | 1 |

## 观察（仅本窗、不可外推）
- 36/36 valid/exact/SHA；candidate42/cab62 实际 endpoints=2，HY 实际 endpoints=1；所有组 qDrop=0，HY 在 GE5-b4 的 official 85.142 Mbps 明显高于 StreamCore 两臂（candidate42 77.675、cab62 78.155），p95 383.5ms 也更低；HY 的 GE5-b4 wire/app 1.0819 低于 StreamCore 1.1139/1.1125。
- candidate42 相对 hy_multi official 中位数：L10 0.9964×、L15 1.0456×、L20 1.1512×、GE5b4 0.9123×；cab62 相对 HY：1.0020×、1.0989×、1.2111×、0.9179×。candidate42 相对 cab62：0.9944×、0.9515×、0.9506×、0.9939×（本窗未见 32KiB candidate 稳定优于基线）。
- iid 15/20% 下 StreamCore 两臂的 official/p95/CPU 相对 HY fair-BBR 呈优势，但 GE5-b4 下 HY 领先；这只是高丢包探索子窗，不替代 1%/5% 硬门。W2b/W2c/W3a/W3b/W3c 未执行。
- 逐行数据：`W2a-rows.csv`；分组 JSON：`W2a-groups.json`；原始 36 JSON、runs 日志、run-order.log、manifest-check.log、staged-sha256.txt、pre-state、post-state 均在归档/extracted 与报告目录。
