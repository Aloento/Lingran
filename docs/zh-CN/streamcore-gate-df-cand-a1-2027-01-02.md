# StreamCoreV1 gate-df A1 入口候选短窗结果（2027-01-02，部分矩阵）

> 状态：**NO-GO，不升默认；A1 已归还，CLEANUP_OK。** 本次短窗在 GO 后 8 分钟内因硬截止只完成 11 个 formal run + 1 个 smoke（计划 18 formal + 1 smoke），**缺少 D_base_r2 与全部 rep3 共 7 个 formal run**。不补跑、不伪报，也不据不完整矩阵作任何 gate 通过声明。

## 1. 包与执行

- 源码：`v1/agent/streamcore-gate` commit `4a0041d7`（自包含 `linux-arm64`，`PublishReadyToRun=false`、`PublishSingleFile=false`）。
- 包：`streamcore-gate-df-cand-4a0041d7-linux-arm64.tar.gz`，**110001748 B**，SHA-256 `5226eaad4922711e82c5ce013d1b5f98fb87973f9702bf85c97463e2fec6920a`；MANIFEST **860/860 OK**。
- 包内：`product/{cli,server}`（新源码）、旧包原样 `fairbench/` 与 `runners/`；另加 `runners/platform-cand-relay64-socket64.runner.json`（SHA-256 `1b9915e9d9c33c6747ad751407093083759caa30a4a3b0bbeda843d9d34119e0`）；platform runner `9a2c07a9...0f70`、HY fair-BBR runner `f631af31...81a4`。关键 DLL SHA：`Lingran.StreamCore.dll` `8fd7d56651d62ef39280aa188b28f19cba0da7bc0128bae00f88fd7246658b30`。
- HY pinned cache 复制后校验 SHA-256 `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`；探针环境变量全程未设置（默认 probe-off）。
- 入口生效值：base 使用 `platform.runner.json`（无 ingress env，代码默认 relay=256 KiB / socket=128 KiB）；cand 使用 runner 中显式 `LINGRAN_STREAMCORE_INGRESS_RELAY_KIB=64`、`LINGRAN_STREAMCORE_INGRESS_SOCKET_KIB=64`，由 `ResolveStreamCoreIngressKib` 校验后生效（64 KiB / 64 KiB）。未做运行时 socket 选项回读，报告的是 runner 环境与服务端/客户端配置路径的确定性生效值。
- 时间线（UTC）：GO 约 17:52:39Z；上传/解包/smoke 后 driver 起于 17:59:33Z；硬截止终止 driver 于 18:00:38Z（GO+约 7m59s）；orchestrate EXIT trap 完成归档与 root 清理（DONE 记录 TIME=18:00:38Z，root_gone=yes、res_exists=yes）；结果拉回并删除远端自有 result tar/DONE/killer 日志后，18:02:14Z 终验 `CLEANUP_FINAL_OK ip_forward=1 netns=0 lfair=0`、无自有进程。watchdog 未触发；无 netns/NAT/DNS 自建。

## 2. 结果（正式 run，n 为已完成数）

| 格 | 臂 | n | official Mbps | post Mbps | tail Mbps | warmupDrain ms | p95 ms | CPU total s/GiB | CPU endpoint s/GiB | wire/app | qDrop |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D 20ms/1% | base (256/128) | 1 | 82.543 | 97.037 | 96.812 | 364.3 | 440.0 | 185.36 | 92.16 | 1.0448 | 0 |
| D 20ms/1% | cand (64/64) | 2 | 82.298 | 97.207 | 97.210 | 375.0 | 434.2 | 191.20 | 97.92 | 1.0453 | 0 |
| D 20ms/1% | HY fair-BBR | 2 | 86.798 | 97.754 | 97.918 | 260.0 | 398.0 | 201.06 | 104.53 | 1.0428 | 0 |
| F 20ms/5% | base (256/128) | 2 | 81.306 | 96.620 | 96.152 | 392.5 | 452.0 | 193.50 | 100.91 | 1.0961 | 0 |
| F 20ms/5% | cand (64/64) | 2 | 78.799 | 93.616 | 94.292 | 404.8 | 450.2 | 196.26 | 101.76 | 1.0962 | 0 |
| F 20ms/5% | HY fair-BBR | 2 | 83.752 | 95.284 | 95.152 | 290.9 | 386.5 | 207.78 | 110.72 | 1.0918 | 0 |

均值由上表内已完成 run 直接平均（D base 仅 r1，统计不可比）；全部 11 formal + 1 smoke 均 `valid=true / bytesExact=true / sha256Match=true`，smoke `cand_smoke_base0` official 64.461 Mbps、p95 379.5 ms。

逐 run 明细：

| run | official | post | tail | drain ms | p95 ms | CPU total | CPU endpoint | wire/app |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| D_base_r1 | 82.543 | 97.037 | 96.812 | 364.3 | 440.0 | 185.36 | 92.16 | 1.0448 |
| D_cand_r1 | 81.963 | 96.120 | 95.871 | 361.8 | 429.9 | 193.92 | 99.41 | 1.0449 |
| D_cand_r2 | 82.632 | 98.294 | 98.549 | 388.2 | 438.4 | 188.48 | 96.43 | 1.0457 |
| D_hy_r1 | 86.974 | 97.457 | 97.674 | 249.0 | 402.1 | 205.58 | 107.09 | 1.0427 |
| D_hy_r2 | 86.623 | 98.052 | 98.163 | 270.9 | 393.8 | 196.53 | 101.97 | 1.0429 |
| F_base_r1 | 80.706 | 96.175 | 96.167 | 401.2 | 448.8 | 194.90 | 101.12 | 1.0953 |
| F_base_r2 | 81.907 | 97.066 | 96.136 | 383.9 | 455.3 | 192.11 | 100.69 | 1.0969 |
| F_cand_r1 | 76.750 | 91.344 | 91.430 | 419.1 | 448.5 | 196.65 | 100.69 | 1.0956 |
| F_cand_r2 | 80.848 | 95.889 | 97.153 | 390.6 | 452.0 | 195.87 | 102.83 | 1.0969 |
| F_hy_r1 | 83.464 | 94.683 | 94.296 | 285.8 | 385.9 | 207.60 | 110.08 | 1.0911 |
| F_hy_r2 | 84.039 | 95.885 | 96.008 | 296.0 | 387.2 | 207.97 | 111.36 | 1.0926 |

未完成：`cand_D_base_r2`（已 START 后被硬截止终止，无 JSON）与 rep3 的 6 个 formal（D/F × base/cand/hy）；运行顺序见归档 `out/logs/run-order.log`。

## 3. 判定

- **候选 NO-GO**：D 无稳定 official/drain 改善（cand 相对唯一 base 的 official 低 0.245 Mbps，drain 均值高约 10.7 ms，且 r1/r2 方向不一致）；F official/post/tail/drain 全部相对 base 回退（official −2.507 Mbps、post −3.004、tail −1.860、drain +12.3 ms，p95 仅约 −1.8 ms）。
- HY 在本窗仍领先 base：D official 86.798 vs 82.543、drain 260.0 vs 364.3 ms；F official 83.752 vs 81.306、drain 290.9 vs 392.5 ms。D/F hard gate 未过；本次因截止缺少完整 3-rep 和 rep3，不能把任何数字当作最终统计结论，但已足以拒绝升默认并停止该入口扫参。
- 结合前文诊断（warmupDrain 主要来自 generator 侧预提交积压），下一步应转向更靠近应用的背压/本地 TCP 容积机制，而不是继续在 relay/socket KiB 上扫参。

## 4. 证据与清理

- 共享归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-df-cand-20270102/`，含候选包、结果 tar（SHA-256 `588c26b30deec8ebc487f9c4c0341d1f71b45cc411040e577139b52defa73bd5`）、解包 `out/`（12 个 matrix JSON、runs、logs）与 `a1-cand-rows.csv`。
- 远端：root 已删除；结果 tar、DONE、killer 日志均已删除；`ip_forward=1`、`netns=0`、`lfair=0`、无自有进程；**CLEANUP_OK**。本分支只改文档，未改产品默认。
