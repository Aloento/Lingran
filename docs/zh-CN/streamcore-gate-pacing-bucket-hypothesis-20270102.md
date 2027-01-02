# StreamCoreV1 发送端机制假设：按 pacing quantum 限制令牌桶积压突发（2027-01-02）

> 结论：**NO-GO，候选已回退移除**；实测 D official 83.000→20.314 Mbps、F 75.570→13.052 Mbps，p95/drain 大幅回退。结果与原始数据见 `streamcore-gate-pacing-bucket-20270102.md`。本文保留为事前假设记录。

## 问题与观察

- D/F local/A1 的 official 与 warmupDrain/p95 仍落后 HY；`PGO=false` 已解决 CPU，Fate 优于 BBR，Entry 缓冲/读批、端点拓扑和全局 flow-window factor 已分别被否决或证明回退（见 `streamcore-gate-audit-2027-01-02.md`、`streamcore-gate-followup-local-2027-01-02.md`）。
- 发送端当前把 pacing token 桶容量设为固定 `BurstPackets=128` 个 wire packet（`StreamSender.cs` `_tokensBytes = BurstPackets * PacketWireBytes`，每次 refill 也 clamp 到该容量；`GetPacingWaitMs` 的唤醒目标是 4 ms quantum 但被 128-packet 容量覆盖）。默认 `PacketWireBytes≈1439 B`（`SymbolBytes=1412 + HeaderBytes`），故**空闲/阻塞后桶可积满约 184 KB，即 100 Mbps 下约 14.7 ms 的突发**。业务暂停（flow-window/报告等待/应用空闲）后第一次恢复会先发最多 128 包，再进入 4 ms 节奏；初始启动同样以满桶开始。
- 这把“平滑 pacing”在 idle→busy 边界退化为周期性的 128 包突发；突发在瓶颈 shaper 队列制造瞬时占用/高 p95，并使 warmup 早期队列/排空更慢。它不是 flow-window 大小问题（窗口仍保持 `FlowWindowRttFactor=3.0`，不改变 credit/admission），也不是 report interval 或 FEC/HARQ 预算问题。

## 单一候选机制

只改一个机制：**让 pacing token bucket 的容量受当前 pacing quantum（默认 4 ms）约束**，即 `capacity(rate) = max(one packet, min(BurstPackets*PacketWireBytes, rate*4ms/8))`；空闲后最多积满一个 quantum 的字节，而不是 128 包。平均 pacing rate、4 ms quantum、`BurstPackets` 的批次上限、初始/巡航速率、flow window、报告间隔、FEC/HARQ 与 Entry/socket 全部保持不变。实现准备为显式 opt-in 配置 `ProtocolConfig.CapPacingTokensToQuantum`（默认 false；本地通过 `LINGRAN_STREAMCORE_DIAG_PACING_CAP_QUANTUM=1` 在 CLI/ServerHost 的既有诊断入口开启），未开启时逐行保持旧行为；这是临时候选开关，若本地未过门将回退移除。

## 预期改善与判据

- **主要预期**：p95 与 warmupDrain 下降（消除 idle 后 128 包/≈15 ms 突发，尤其 flow credit/报告暂停后恢复时）；shaper queue drop 不应增加，official/post 应保持或小幅改善；`subOff` 可能因更平滑背压略变，但不作为单独胜负指标。
- **代价/风险**：唤醒次数增加（4 ms 而非 15 ms 级突发），CPU 可能小幅上升；若每 quantum 不足以填满 100 Mbps（4 ms×100Mbps=50 KB≈35 包，仍远大于 MTU），吞吐不应下降；若 pacing 实际被唤醒抖动拖慢，official/post 会下降，按收敛门直接否决。
- **不重复旧失败**：不改 `FlowWindowRttFactor/FlowWindowMinBytes`（factor2/1.5 旧实验已回退），不改 report cadence/FEC/HARQ，不改 Entry socket/读批/accept buffer，不改 `PGO=false`，也不更换 Fate/BBR；单变量仅 token 桶容量。
- **严格本地对照**：Windows 同一发布（当前 main + 本候选 opt-in 关闭/开启两臂，同一二进制），probe-off、100 Mbps/20 ms、32+8 MiB、64 KiB chunk、Fate 默认、D(loss1%)/F(loss5%) × seed1..3，交替顺序，共 12 formal；每 run 校验 valid/exact/SHA、qDrop，采集 official/post/tail、p95、state.bin drain/subOff、CPU total/endpoint/harness、wire/app。
- **收敛门**：只有 D/F 两格 `official/post/p95/drain` 均稳定改善（中位数方向一致且关键指标不回退、无慢 run 破坏）才值得申请一次 ≤8min A1 同窗 HY；否则直接输出 NO-GO 文档并停止该方向，不扫 quantum/其他参数，不申请 A1。

## 预期产物

- 单测：token 桶容量辅助函数（默认关闭保持 `BurstPackets*PacketWireBytes`；开启按 quantum 上限且至少 1 包）；首轮 idle 后采集批大小的 default-vs-cap 对照回归。
- 本地 probe-off 原始 JSON/state/log/CSV 与报告（后续提交）；若 NO-GO 则回退 opt-in 产品代码/配置/env/单测，只保留假设与本报告文档，保持 worktree clean。
