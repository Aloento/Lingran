# StreamCoreV1 Entry 有界上传读批背压：本地结果与 NO-GO（2027-01-02）

> 状态：**NO-GO；不改默认、不申请 A1；opt-in 产品代码已回退移除。** 按 [机制假设与收敛门](streamcore-gate-entry-batch-hypothesis-20270102.md) 只测试一个 32 KiB 上传读批候选，一轮 D/F×base/cand×3 seeds 共12个 formal run；未达通过门，按收敛时限立即停止，未尝试其他批大小，不保留死开关。

## 1. 候选实现（历史记录，已回退）

- 临时 opt-in env：`LINGRAN_STREAMCORE_INGRESS_UPLOAD_BATCH=1`；开启时 CLI 对 StreamCoreV1 设置 Entry `UploadBatchBytes=32 KiB`，`PumpClientToFlowAsync` 的单次 socket `ReadAsync` 上限从 `RelayBufferSize=256 KiB` 收紧到32 KiB，读完一批并等待 `flow.WriteAsync` 完成后才读下一批。无额外用户态队列、无 live socket 缓冲修改、下载方向与 WAN/评分不变。
- 当次调用路径曾临时含 EntryServerOptions/ClientHostOptions 字段与透传及对应测试；因本轮 NO-GO，本提交已把这些产品代码/环境开关/字段与测试全部恢复到 `3a9ca593` 状态，只保留本报告、假设文档、共享归档证据；**仓库不再存在该开关**。

## 2. 本地 probe-off 结果（Windows，100 Mbps/20 ms/32+8 MiB，Fate，seed1..3）

每格为 3 seeds 中位数；12/12 formal 全部 `valid=true / bytesExact=true / sha256Match=true`，qDrop=0。`subOff=submit128−comp0`、`drain=warmupDone−submit128`（state.bin，QPC 10 MHz）。

| 格/臂 | official Mbps | post | tail | p95 ms | subOff ms | drain ms | CPU total s/GiB | CPU endpoint s/GiB | wire/app |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D base | 77.109 | 97.622 | 98.531 | 874.4 | 209.8 | 552.3 | 72.00 | 64.67 | 1.0450 |
| D batch32KiB | 76.892 | 96.643 | 96.528 | 883.9 | 199.4 | 554.3 | 58.67 | 50.67 | 1.0460 |
| F base | 76.212 | 96.628 | 96.756 | 888.0 | 209.4 | 569.3 | 68.00 | 57.33 | 1.0960 |
| F batch32KiB | 74.864 | 93.971 | 95.344 | 868.3 | 184.1 | 601.2 | 64.00 | 52.00 | 1.0960 |

逐 run 关键值（official/post/tail Mbps，p95/subOff/drain ms）：

| run | official | post | tail | p95 | subOff | drain | CPU total |
|---|---:|---:|---:|---:|---:|---:|---:|
| D_base_s1 | 79.777 | 93.096 | 92.942 | 897.1 | 401.5 | 361.0 | 51.33 |
| D_base_s2 | 77.109 | 98.404 | 98.531 | 870.6 | 209.8 | 565.0 | 72.00 |
| D_base_s3 | 77.001 | 97.622 | 99.423 | 874.4 | 192.3 | 552.3 | 78.67 |
| D_batch_s1 | 76.892 | 97.542 | 96.528 | 883.9 | 199.4 | 554.3 | 88.67 |
| D_batch_s2 | 57.353 | 82.299 | 86.028 | 1236.1 | 435.9 | 1064.0 | 46.67 |
| D_batch_s3 | 77.012 | 96.643 | 99.132 | 837.8 | 191.0 | 531.0 | 58.67 |
| F_base_s1 | 71.758 | 92.709 | 94.505 | 919.6 | 195.7 | 634.0 | 68.00 |
| F_base_s2 | 79.305 | 96.628 | 96.756 | 884.5 | 343.9 | 455.1 | 87.33 |
| F_base_s3 | 76.212 | 97.146 | 97.260 | 888.0 | 209.4 | 569.3 | 56.67 |
| F_batch_s1 | 75.016 | 93.971 | 95.344 | 868.3 | 184.1 | 541.3 | 57.33 |
| F_batch_s2 | 71.686 | 92.151 | 92.384 | 887.8 | 141.6 | 623.7 | 64.00 |
| F_batch_s3 | 74.864 | 96.420 | 97.220 | 858.6 | 195.5 | 601.2 | 65.33 |

## 3. 判定与机制结论

- **未达通过门，NO-GO**：D 中位 official −0.22、post −0.98、tail −2.00 Mbps，p95 +9.5 ms，drain +2.0 ms；F 中位 official −1.35、post −2.66、tail −1.41 Mbps，drain +31.9 ms（p95 −19.7 ms）。D seed2 出现严重慢 run（57.35 Mbps、p95 1236 ms、drain 1064 ms），F 三 seed 中两 seed drain 变差。
- 更关键的是两个格的中位 `submit128` 偏移都**没有增大反而减小**（D 209.8→199.4 ms、F 209.4→184.1 ms），与“32 KiB 小批读取抑制 sender sndbuf 膨胀、延后 submit128”的假设相反；它没有削减 generator→Entry 的本地预提交积压，还增加续体/调度压力并诱发慢 run。CPU 数值下降伴随吞吐/尾部回退，不能算 CPU 收益。
- 结论：在不改 live socket 缓冲与发送端行为的前提下，仅调整 Entry 上传读循环批次大小不能稳定缩短 submit128/drain，且伤害吞吐/尾部；该方向按收敛门停止，不再测试其他读批参数或换名旋钮。

## 4. 测试与清理

- 候选期测试：Entry 聚焦 21/21、ClientHost composer 29/29、CLI ingress 19/19（包含新增批边界逐字节回归）。回退后复测：Entry 全量 **120/120**、ClientHost composer **29/29**、CLI ingress **14/14** 通过，worktree clean。
- 证据归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-entry-batch-20270102/`（12 个 JSON、runs 的 state.bin/log、`rows.csv`、candidate runner）；本 worktree 临时目录/构建缓存清理，磁盘充足。
- 没有新的 A1 请求或运行；D/F hard gate 未过。
