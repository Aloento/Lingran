# streamcore-gate-fair：同窗矩阵、HY 拓扑对照、路由 netem 与高丢包准备（2027-01-02）

> 状态：**仅本地准备与验证，未运行 A1，等待 lead GO。** 本文件不含任何伪造的 A1 或高丢包结果；所有数字均为 Windows 本地小烟雾/单测，不可当作门槛数据。

## 1. 审计发现：HY 拓扑不对称与可验证的修复

- 上一轮 A1（candidate `42e16792` 对 HY fair-BBR）报告：StreamCore `multiEndpoint=true` 实际 `clientEndpointCount=2`，HY `multiEndpoint=false` 实际 1。源码核对：`Shaper.cs` 的 `TryGetOrCreateRelay` 在 `--multi-endpoint` 关闭时拒绝第二个客户端端点；该标志只放宽 shaper，不会让 HY 额外打开 socket。HY 架构上只有一条 QUIC UDP socket；StreamCoreV1 每个被代理 TCP 流一个 UDP socket。
- 本地 Windows 实测（同一 pinned HY 二进制与同一无 bandwidth 的 fair-BBR 配置）：multiEndpoint=true 与 false 的 `config.multiEndpoint` 分别为 true/false，但 `shaperStats.clientEndpoints` 都只有一个元素、`valid=true`、精确字节与 SHA 匹配。因此不能声称“HY 实际 2 端点”。
- 已提交两个 fair-BBR HY runner：
  - 主臂 `tests/Lingran.FairBench/examples/hysteria2-v2.14.1-bbr.linux-arm64.runner.json`：`multiEndpoint=true`（让 shaper 的多端点策略与 StreamCore 对等；无 `bandwidth:` 块，BBR/公平率控形态）；SHA-256 `f631af31ef8f08a11de7d121d9e4938a854e81707463a5947ba85bf562f781a4`。
  - 拓扑对照臂 `tests/Lingran.FairBench/examples/hysteria2-v2.14.1-bbr-single.linux-arm64.runner.json`：`multiEndpoint=false`；SHA-256 `244a26b3f15dce30e0b8dacfd43ccd455f6966a07e22ab16787e37d99cf802e0`。
- W1 同窗把 `hy_multi` 与 `hy_single` 都作为独立臂（seed、cell 相同，轮换顺序），并记录二者原始 JSON 的 `config.multiEndpoint`、`shaperStats.clientEndpoints` 实际数量，用实测回答拓扑标志敏感性而不是假设。公平门槛仍以 `candidate42` 对 `hy_multi`（HY fair-BBR）为准；`hy_single` 是拓扑对照，不能事后挑选更有利的 HY 臂来宣称胜负。
- `Path.Combine("linux-arm64", ...)` 一类路径断言已从测试移除，避免 Windows/Linux 路径分隔符差异造成伪失败。

## 2. C# 改动：routed veth+NAT tc-netem 选项（Xray REALITY 等外部握手）

改动文件：

- `tests/Lingran.FairBench/NetemShaping.cs`：`NetemInfo.Topology`（默认 `isolated-loopback`）；`NetemShaping.RunInNetnsAsync(args, exitAddress, routed=false, resolveHost="")` 新增 `routed` 路径。
- `tests/Lingran.FairBench/RunCommand.cs`：接受 `--netem-routed`（布尔 flag，必须放入 `OptionBag` flag 列表）与 `--netem-resolve-host HOST`；两者都要求 `--transport-shape tcp-netem`，`--netem-resolve-host` 还要求 `--netem-routed`。
- `tests/Lingran.FairBench.Tests/FairBenchTests.cs`：新增 routed setup/NAT/hosts 纯函数测试与 fair-BBR runner 装载测试。
- `tests/Lingran.FairBench/examples/hysteria2-v2.14.1-bbr*.linux-arm64.runner.json` 与 `tests/Lingran.FairBench/examples/streamcore-gate-fair.matrix-recipe.json`（见第 4 节）。

### 2.1 routed 拓扑实际行为

1. Linux root 下新建独立 netns `lfair-<id>`，保留原 loopback tc netem（`lo` MTU 1500，只整形代理端口）。
2. `--netem-routed`：建 host veth `lfh<id>` 与 netns veth `lfn<id>`，使用 RFC5737 占位网段 host `192.0.2.1/30`、netns `192.0.2.2/30`、网关 `192.0.2.1`；读取 `/proc/net/route` 找到 host 默认 IPv4 上行网卡。
3. 临时写 `/proc/sys/net/ipv4/ip_forward=1`（记录旧值并在 `finally` 恢复）；在 PATH 加 `/usr/sbin:/sbin:/usr/bin:/bin` 查找 `iptables` 或 `nft`。若两者都无则明确失败，不静默退回隔离 netns。
4. 以 `iptables` 添加 `nat POSTROUTING MASQUERADE` 与 `FORWARD` 放行（或 `nft` 独立 `inet lfair_<id>` 表 + postrouting/forward 链）；清理时删除同一组规则/表。`finally` 无论成功失败都尝试清理 NAT、DNS 目录、恢复 `ip_forward`、删除自己的 netns 与 host veth；失败打印到 stderr。
5. `--netem-resolve-host HOST`：host 侧 `Dns.GetHostAddressesAsync` 解析 IPv4，写入 `/etc/netns/<netns>/hosts`（只允许 hostname 字符 `[A-Za-z0-9.-]`），并复制 resolv.conf（优先 `/run/systemd/resolve/resolv.conf`，避免把 host 的 `127.0.0.53` stub 复制进 netns）；解析不到 IPv4 明确抛异常。
6. 子进程环境新增 `LINGRAN_FAIRBENCH_NETEM_TOPOLOGY=routed-veth-nat|isolated-loopback`；`ApplyAsync` 写入 `netem.topology`，routed 时在 `netem.limitation` 记录边界：**veth+NAT 仅用于外部握手/目标解析；被测量的代理负载仍在 loopback，由 tc 只整形匹配代理 loopback 端口的包，veth 流量不受整形。**

边界：`REALITY` 的公网 dest 握手走 veth 未整形（辅助握手，不属于 payload goodput 窗口），payload 仍在被 tc 整形的 loopback 代理端口上；不得把 routed 行与 T1/Tsubasa 的 kernel netem 全路径混为同一 CPU/netem 口径。

### 2.2 本地验证证据

- FairBench 构建：`dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release` → 0 warnings / 0 errors。
- 聚焦单测：`dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release --filter "FullyQualifiedName~NetemShaping|FullyQualifiedName~CommittedHysteria|FullyQualifiedName~CommittedProduct|FullyQualifiedName~CommittedStreamCore"` → **7 passed / 0 failed / 0 skipped**；随后全量 `dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release --no-restore` → **27 passed / 0 failed / 0 skipped**（约 15 s）。
- CLI 负例（Windows）：缺 `tcp-netem` 给 `--netem-resolve-host` → `fairbench: --netem-routed/--netem-resolve-host require --transport-shape tcp-netem`（exit 2）；缺 `--netem-routed` → `--netem-resolve-host requires --netem-routed`（exit 2）；三者齐备在 Windows → `PlatformNotSupportedException: --transport-shape tcp-netem requires Linux with ip/tc (netem, prio, u32) and root privileges.`（exit 1）。
- 本地环境无 WSL/Linux netns，**无法在 Windows 上运行 routed veth+iptables/nft 的分支**；其运行时正确性需 lead GO 后在 A1 单变量冒烟验证（建议先用 `--transport-shape tcp-netem --netem-routed --netem-resolve-host www.microsoft.com` 跑一次非 Xray runner 或 Xray 最小 16/4 MiB，核验 `netem.topology`、NAT 与清理）。

本地 Windows 小烟雾（同一 pinned official HY `hysteria-windows-amd64.exe`，SHA-256 `E7548E893A8AF8E50126595795641201433BA820907BA63E8FD931899B39B84A`，8 MiB 总量 / 2 MiB 预热，64 KiB，seed 1，100 Mbps，1024 KiB 队列；仅验证 runner/GE/拓扑字段）：

| runner / 场景 | valid | 精确字节/SHA | 官方 goodput Mbps | p95 ms | CPU-s/GiB | config.multiEndpoint | 实际 clientEndpoints |
| --- | :---: | :---: | ---: | ---: | ---: | :---: | ---: |
| HY fair-BBR multi，20 ms / 1% iid | true | 通过 | 65.378 | 534.21 | 53.33 | true | 1（127.0.0.1 单端点） |
| HY fair-BBR single，20 ms / 1% iid | true | 通过 | 65.161 | 518.89 | 98.67 | false | 1（127.0.0.1 单端点） |
| HY fair-BBR multi，20 ms / GE 5%、burst 4，`--steady-state --steady-state-skip-percent 10` | true | 通过 | 65.349（post 100.179 / tail 98.339） | 559.98 | 37.33 | true | 1（127.0.0.1 单端点） |

这些 3 行仅各 1 个 seed、8/2 MiB 的 Windows 烟雾，噪声大，不能与 A1 32/8 MiB 正式矩阵直接比较，也不是硬门槛证据；原始 JSON 保留在共享报告目录的 `local-smoke/`。

## 3. Linux arm64 候选包（本地构建，等待 GO 上传）

- tar：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-fair-20270102/streamcore-gate-fair-cab62-candidate42-linux-arm64.tar.gz`，bytes **226155498**，SHA-256 **7c81849ea001a11c9f425a1868c7e327db1e9a494f79805c8de658c60273819f**，含 `MANIFEST.sha256` 1703 个条目（含 manifest 本身）。
- `candidate42`：产品来自 commit `42e16792805eb41afc72703cac564c73423de251`（Linux arm64 自包含 CLI/ServerHost；与上一轮相同）。`lingran.dll` `6488c45a...`，`Lingran.StreamCore.dll` `a61a73ea...`，`Lingran.ServerHost.dll` `64641b88...`；CLI 默认 `RelayReceiveSocketBufferBytes=32KiB` 仍为上一轮候选配置，仅候选臂使用，**不合并 main，不宣称已成为默认**。
- `cab62`：从 `cab62dd791a598b4128017c6e07108576e99c2e6` 的 `git archive` 源码快照新发布 Linux arm64 自包含 CLI/ServerHost（仅落在本 worktree ignored `tmp/scgate/`），未修改源码。`lingran.dll` `d506a376...`，`Lingran.StreamCore.dll` `d875fc93...`，`Lingran.ServerHost.dll` `71d3cdc5...`。
- `fairbench/`：当前分支 `v1/agent/streamcore-gate`（含上述 C# routed-netem 改动）发布为 Linux arm64 框架依赖版；`Lingran.FairBench.dll` `6700f80c8408f395483170a4b196a18cee2a59f7b1a0129450621af59080a296`，`Lingran.StreamCore.dll` `28a370323ccfb30db2670d8c0b8f25c5d6f26f0085807624c50b0a39283b1813`。所有臂共用同一 FairBench DLL。
- `runners/platform.runner.json`：`9a2c07a9f9a7c007ae5b203d91527596aae36ab949b796cf9f4a0763cc970f70`（与上一轮一致；`multiEndpoint=true`）。fair-BBR HY 两 runner SHA 见第 1 节。
- HY Linux arm64 二进制不放入 tar、不提交：需 A1 从 pinned cache `/tmp/perf-fair-r5-final-20270101/benchroot/vendor/hysteria/hysteria-linux-arm64` 复制并校验 SHA-256 `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`。

## 4. A1 正式矩阵（recipe：`tests/Lingran.FairBench/examples/streamcore-gate-fair.matrix-recipe.json`）

公共口径：`--arm proxy --transport-shape udp --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`；仅前向丢包（不传 `--reverse-loss-pct`）；每个 cell 3 次重复，`--seed` = 1/2/3；顺序按重复轮换并原样记录。StreamCore 两臂固定传 `--streamcore-rate-control fate`（默认 Fate，不使用 Brutal/fixed-rate 作为门槛证据）；HY 两 runner 无 bandwidth 块（fair BBR 形态），不传 StreamCore 参数。

### W1：B/D/E/F 同窗门槛 + cab62 基线 + HY 拓扑对照（48 runs）

| cell | RTT ms | 前向丢包 | 模型 |
| --- | ---: | ---: | --- |
| B | 120 | 0% | iid |
| D | 20 | 1% | iid |
| E | 120 | 5% | iid |
| F | 20 | 5% | iid |

臂：`candidate42`（`candidate42/product` + `platform.runner.json` + Fate）、`cab62`（`cab62/product` + `platform.runner.json` + Fate）、`hy_multi`（HY fair-BBR multi runner）、`hy_single`（HY fair-BBR single runner，拓扑对照）。

臂轮换顺序（每个 cell、每个 rep 内按此顺序）：

- rep1 seed1：`candidate42 → cab62 → hy_multi → hy_single`
- rep2 seed2：`cab62 → hy_multi → hy_single → candidate42`
- rep3 seed3：`hy_multi → hy_single → candidate42 → cab62`

共 4 cells × 3 reps × 4 arms = **48 runs**。预计含上传/解压/校验/清理 **6–9 分钟**（上传约 1.5–2 分钟；运行时间按上轮 24 runs 4m37s 外推，高丢包/失败会变慢）；这不是实测窗口，建议 GO 后设置 `CUTOFF_EPOCH=GO+480s` 闸门，到点不再启动新 run。门槛判断使用 `candidate42` vs `hy_multi` 的 D/E/F 3-rep 中位数与离散度，且必须全部 `valid=true`、精确字节/SHA；`hy_single` 仅检验拓扑标志敏感性，`cab62` 是同窗基线。

### W2/W3：高丢包正式 3-rep 矩阵（已升级为三分窗方案，见新 runbook）

W2/W3 的正式设计已迁移到 `docs/zh-CN/streamcore-gate-highloss-runbook-2027-01-02.md`，执行清单为 `tests/Lingran.FairBench/examples/streamcore-gate-highloss.matrix-recipe.json`。每个 RTT 现在拆为 3 个子窗：UDP shaper（candidate42/cab62/hy_multi × 10/15/20% iid + GE5-burst4，36 runs）、T1/Tsubasa 隔离 tcp-netem（iid 10/15/20%，27 runs）、官方 Xray v26.12.31 路由 veth+NAT（iid 10/15/20%，9 runs + smoke）；每个 RTT 72 runs，W2+W3 合计 144 runs + 2 个 Xray smoke。旧版“每窗 36 runs”的草案被此方案取代，不再执行。

**Xray 只允许 lead 提供的官方 v26.12.31 文件**（SHA-256 `baa3c108...`，单独上传并在 A1 校验；不得提交/打包，不得读取或使用旧 pinned cache 的 v26.12.22）。W2/W3 仍是待 lead GO 的本地准备，未执行任何 A1 新矩阵；包哈希、命令、清理与估计窗口见新 runbook。

### 运行命令模板（等 GO 后在 A1 自己的 root 下执行）

```bash
# 示例 cell/arm；完整组合见 recipe JSON
$DOT <ROOT>/fairbench/Lingran.FairBench.dll run --arm proxy --transport-shape udp \
  --runner <arm-runner> --upstream-dir <arm-product-or-upstream> \
  [--streamcore-rate-control fate] \
  --rtt-ms <20|120> --loss-pct <1|5|10|15|20> [--loss-ge-burst-mean 4] \
  --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 \
  --seed <rep> --timeout-seconds 180 --steady-state --steady-state-skip-percent 10 \
  --label <W>_<cell>_<arm>_r<rep> --out <ROOT>/out/matrix/<label>.json \
  --run-dir <ROOT>/out/runs/<label>
```

对 `candidate42`/`cab62`：`--runner <arm>/runners/platform.runner.json --upstream-dir <arm>/product --streamcore-rate-control fate`；对 `hy_multi`：`--runner runners/hysteria2-v2.14.1-bbr.linux-arm64.runner.json --upstream-dir tmp/fair/upstream`；对 `hy_single`：`--runner runners/hysteria2-v2.14.1-bbr-single.linux-arm64.runner.json --upstream-dir tmp/fair/upstream`。采集每行 `valid`、`result.bytesExact`、`result.sha256Match`、官方 goodput、post/tail、p95、`cpu`（含 total/endpoint）、`transportMetrics`（wire/app、pps、queue drops）、`config.multiEndpoint`、`shaperStats.clientEndpoints.length`、runner/binary SHA，保留原始 JSON 与日志；失败行也要保留并计入，不能只挑 valid 行。

## 5. A1 暂存/清理预案（仅预案，未登录 A1）

收到 lead GO 后：

1. 记录 pre-state（空闲/进程/netns/磁盘）；上传 tar 到自己的唯一 root，校验 tar SHA-256 `7c81849e...`；解压并核对 `MANIFEST.sha256`（`sha256sum -c`）。
2. `chmod +x candidate42/product/cli/lingran candidate42/product/server/Lingran.ServerHost cab62/product/cli/lingran cab62/product/server/Lingran.ServerHost`；设置 `DOTNET_ROOT=/home/ubuntu/dotnet-sdk11`、`DOT=/home/ubuntu/dotnet-sdk11/dotnet`；从 pinned cache 复制 HY 二进制到自己的 `tmp/fair/upstream/hysteria-linux-arm64` 与各 arm 需要位置，验证 SHA-256 `01dc94...`；记录 `runners/*.runner.json` SHA。
3. 所有运行在自有 root 下，开始前 `LINGRAN_FAIR_COMMIT=<本分支最终 commit>`（仅信息记录）。单次运行失败不自动重试，保留失败 JSON/log，按约定报告。
4. 清理仅删除自己的 root/tar/进程；不得删除或修改 `/tmp/perf-fair-r5-final-20270101` 共享 cache、其他 agent 目录或系统 netns。检查自己的 netns/veth 已由 `NetemShaping` 清理，记录 post-state 与 `CLEANUP_OK`。

## 6. 未测边界

- 未运行任何 A1 矩阵（W1/W2/W3 均未执行）；没有新候选相对 HY 的胜负声明，硬门仍以已记录的上一轮 A1 结果为准（D 94.29%、F 95.91%，C/E 胜，p95 D/F 退化）。
- routed veth+NAT 的 Linux 运行时未在 Windows 本地验证（无 WSL）；仅纯函数单测、Windows CLI 负例和编译验证。首次 A1 使用前必须做最小冒烟并验证 `netem.topology=routed-veth-nat` 及清理。
- Xray VLESS/REALITY 的隔离 netns 超时阻塞未在本轮本地重跑（未暂存 Xray Windows/Linux 二进制）；修复选项已实现，待 A1 验证 routed 拓扑后的 Xray 冒烟与正式 T1/Xray 行；不要将旧隔离 netns 超时当作 Xray 协议吞吐结论。
- 高丢包 W2/W3 尚未执行；15% iid、20% iid、GE5/b4 的正式重复样本与置信区间待 GO；本地 8/2MiB 烟雾不是这些结果。
- HY 实际只有 1 个客户端 UDP 端点，`multiEndpoint=true` 仅放开 shaper 接收更多端点，不能把两端点架构差异伪装成完全相同的内部拓扑；W1 以同窗 `hy_multi` + `hy_single` 对照记录敏感性，结论中必须保留该限制。
- 32KiB accepted SO_RCVBUF 仍是 candidate42 的候选配置，未合入 main/未默认化；cab62 使用默认缓冲。

## 7. W1 A1 实测结果（2027-01-02，GO 11:15:28Z）

> 状态：**W1 已执行，44/48 runs 有效且全部 exact/SHA；F 的第 3 次重复 4 runs 因 cutoff 跳过。** 未运行 W2/W3。routed netem 冒烟因未加 sudo 未实际执行（详见 7.5）。

### 7.1 原始结果与清理

- 本地结果归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-fair-20270102/streamcore-gate-fair-w1-20270102-results.tar.gz`，363499 bytes，SHA-256 `46381FDE7B983B4D76CB3CEB4797D97C02FE9B4568F261CA82D6946B6239416D`；解压于同目录 `w1-extracted/out/`（44 个 `matrix/*.json`、各 run 日志、`run-order.log`、`run-stdout.log`、`smoke-xray-routed.stdout`、`routed-smoke-check.txt`、`staged-sha256.txt`、`manifest-check.log`）。
- 同目录 `W1-rows.csv`（逐行全指标）与 `W1-groups.json`（分组中位数/计数）由原始 JSON 生成。
- 清理：自有 root 于 2027-01-02T11:24:42Z 删除（`ROOT_GONE`）；结果归档回传后于 11:25:31Z 删除远端结果 tar 与脚本/runner（`NO_OWN_REMOTE_FILES`、`ip_forward=1`、`ip netns list` 空、无自有进程、C: 盘剩余 68GB）。**CLEANUP_OK**。
- 时间线：GO 11:15:28Z（本地 12:15:28）；tar 上传校验完成 11:16:17Z；W1 首个 run 开始 11:19:06Z、最后有效 run 结束 11:23:21Z；cutoff=1798888999（11:23:19Z）后 4 个 F r3 全部 `SKIP_CUTOFF`；手工归档并删 root 11:24:42Z。**硬窗口 GO+540s=11:24:28Z，root 清理晚 14s（9m14s）**；原因是 120s 工具超时中断 SSH 调用后远端脚本跑完矩阵但未执行自身归档/清理尾部，由手工归档清理补做；结果归档 tar 删除/最终核验到 11:25:31Z。此为流程合规偏差，如实记录。

### 7.2 有效性与配置核对

- **44/44 JSON valid=true、bytesExact=true、sha256Match=true**，无失败行；B/D/E 各 3 代表性，F 仅 r1/r2（每臂 n=2，缺 r3）。`START=44, END=44, SKIP_CUTOFF=4`。
- candidate42/cab62 全部记录 `--streamcore-rate-control fate`；runner 为 `lingran-streamcore-v1-product-linux-arm64`，`config.multiEndpoint=true`，每行实际 `clientEndpoints=2`。
- HY 两种 runner 均无 bandwidth 块、无 streamcore rate 参数：runner 名分别为 `hysteria2-v2.14.1-linux-arm64-bbr-multi` / `...-bbr-single`；`config.multiEndpoint` 分别 true/false，**每行实际 `clientEndpoints=1`**。
- 所有 44 行 `config.mbpsBidirectional=100`、`queueKiB=1024`、`rttMs`/`lossPctForward`/`seed` 与 recipe 一致；SC 全部 `QueueDropPackets=0`、`SendErrors=0`；HY B/E 出现队列丢包（见分组 qDrop 合计），D/F 为 0。

### 7.3 分组中位数（official / post / tail Mbps；p95/drain ms/s；CPU total/endpoint s/GiB；wire/app；qDrop 为组内合计；n 为有效 run 数）

| cell | arm | n | valid | official | post | tail | p95 ms | drain s | CPU total | CPU endpoint | wire/app | qDrop | endpoints |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B 120/0 | candidate42 | 3 | 3 | 81.312 | 97.352 | 97.904 | 465.7 | 0.411 | 162.76 | 64.43 | 1.0284 | 0 | 2 |
| B 120/0 | cab62 | 3 | 3 | 81.444 | 97.597 | 97.647 | 484.3 | 0.398 | 152.78 | 59.73 | 1.0282 | 0 | 2 |
| B 120/0 | hy_multi | 3 | 3 | 82.279 | 112.782 | 102.275 | 668.3 | 0.664 | 199.81 | 87.04 | 1.0645 | 2023 | 1 |
| B 120/0 | hy_single | 3 | 3 | 82.287 | 108.980 | 101.852 | 602.0 | 0.598 | 202.94 | 87.47 | 1.0647 | 2095 | 1 |
| D 20/1 | candidate42 | 3 | 3 | 82.753 | 97.458 | 97.998 | 429.1 | 0.364 | 188.51 | 96.43 | 1.0460 | 0 | 2 |
| D 20/1 | cab62 | 3 | 3 | 82.257 | 97.207 | 97.310 | 436.5 | 0.367 | 188.76 | 96.00 | 1.0456 | 0 | 2 |
| D 20/1 | hy_multi | 3 | 3 | 86.449 | 98.014 | 98.648 | 414.1 | 0.275 | 188.93 | 95.15 | 1.0429 | 0 | 1 |
| D 20/1 | hy_single | 3 | 3 | 86.325 | 98.542 | 98.968 | 405.2 | 0.289 | 186.96 | 93.87 | 1.0430 | 0 | 1 |
| E 120/5 | candidate42 | 3 | 3 | 74.684 | 95.304 | 97.025 | 655.9 | 0.572 | 159.96 | 69.97 | 1.0999 | 0 | 2 |
| E 120/5 | cab62 | 3 | 3 | 76.403 | 96.891 | 97.795 | 631.8 | 0.561 | 152.25 | 62.72 | 1.0997 | 0 | 2 |
| E 120/5 | hy_multi | 3 | 3 | 62.800 | 77.413 | 79.944 | 803.7 | 0.605 | 208.90 | 106.24 | 1.1263 | 683 | 1 |
| E 120/5 | hy_single | 3 | 3 | 62.402 | 79.719 | 80.054 | 863.6 | 0.711 | 200.47 | 102.40 | 1.1317 | 888 | 1 |
| F 20/5 | candidate42 | 2 | 2 | 80.815 | 96.143 | 97.152 | 443.0 | 0.396 | 194.09 | 98.77 | 1.0965 | 0 | 2 |
| F 20/5 | cab62 | 2 | 2 | 81.246 | 96.461 | 95.541 | 453.0 | 0.391 | 188.11 | 96.43 | 1.0960 | 0 | 2 |
| F 20/5 | hy_multi | 2 | 2 | 84.537 | 96.166 | 95.618 | 392.2 | 0.288 | 193.26 | 97.07 | 1.0910 | 0 | 1 |
| F 20/5 | hy_single | 2 | 2 | 83.900 | 95.372 | 95.066 | 397.7 | 0.288 | 190.87 | 95.15 | 1.0914 | 0 | 1 |

### 7.4 观察（W1，仅本窗数据）

- **硬门仍未关闭**：candidate42/hy_multi 官方中位数 D=82.753/86.449=**95.72%**，p95 429.1 vs414.1ms（+3.6%）且无优势；F=80.815/84.537=**95.60%**，p95 443.0 vs392.2ms（+12.9%）更差；两者 official 落后且 p95 退化。E=74.684/62.800=**118.92%**，p95 655.9 vs803.7ms、CPU total 159.96 vs208.90s/GiB 均更好；B（0% 参考）official 81.312/82.279=**98.82%**，p95/CPU 更好；B/F 的 post/tail 与 HY 接近（B post 低于 HY 因 HY 预热后冲高；D post/tail 基本持平）。
- **candidate42 vs cab62 基线**：official 中位数比值 B 0.9984、D 1.0060、E 0.9775、F 0.9947；32KiB candidate 在本窗没有稳定优势，E/F官方略低于 cab62（差异需结合方差判断），不能宣称替代基线；与上一轮 A1（candidate42 vs HY D 94.29%、F 95.91%）结论一致：D/F 不过门。
- **HY 拓扑对照**：hy_multi 相对 hy_single official 中位数变化 B -0.009%、D +0.144%、E +0.638%、F +0.759%，方向不一致、量级小；两者所有行实际都只有 1 个客户端端点，`multiEndpoint` 仅放开 shaper；将两者均列入 W1 后未发现 multi 系统性优于 single 的证据，硬门判定用主臂 hy_multi 并保留 single 对照。
- **wire/app 与 qDrop**：SC 四格 wire/app 中位数 1.0284/1.0460/1.0999/1.0965，HY multi 1.0645/1.0429/1.1263/1.0910；B/E 格 SC wire 低于 HY（约 3.4%/2.3%），D/F 格 SC 略高于 HY（约 0.3%/0.5%）；仅 E 的吞吐/CPU/p95 同时胜出；HY 的 B/E qDrop 合计分别 2023/683（multi），说明其受队列溢出影响，但本窗仍主要领先 D/F official。

### 7.5 routed netem 冒烟失败与后续

- 计划先跑 Xray `--transport-shape tcp-netem --netem-routed --netem-resolve-host www.microsoft.com` 4/1MiB 最小冒烟，但脚本以 `ubuntu` 用户直接运行 FairBench，未加 `sudo`；输出 `fairbench fatal: System.UnauthorizedAccessException: --transport-shape tcp-netem requires root privileges (effective uid is not 0) ...`，`SMOKE_RC=1`，未生成 `smoke-xray-routed.json`。失败前后 `ip_forward=1`、`ip netns list` 空、无自有 veth，说明未发生配置残留，但**routed veth+NAT 路径在 A1 上未被实际执行/验证**，`netem.topology` 字段也尚未取得 A1 证据。
- 另核对 pinned cache 的 `/tmp/perf-fair-r5-final-20270101/benchroot/vendor/xray/linux-arm64/xray` SHA-256 为 `8c93d7893cbd54510232fa30c3e0a53282b1b531bc949f077976f86ee473bd42`，与 README 记录 `baa3c108...` 不一致；正式 Xray 冒烟前需先确认该缓存二进制来源/哈希并修正，不能用它声明 Xray 结果。
- 下一步需另开 A1 窗口：用 `sudo` 重跑 routed netem 最小冒烟（校验 `netem.topology=routed-veth-nat`、NAT/DNS 生效与 netns/veth/iptables/nft 清理），再决定 Xray/T1 行；W2/W3 需单独窗口；本轮未自动继续，已释放 A1。

### 7.6 与前版准备文档的差异

- 准备阶段 §6 的“未运行任何 A1 矩阵”在本节执行后更新为：W1 已执行 44 runs（F r3 因 cutoff 缺失），W2/W3 仍未执行；硬门结论仍按 W1 实测：E 胜、D/F 未胜，B 为 0% 参考。
- 未修改产品代码或 FairBench 评分逻辑；仅新增本次实测记录、逐行 CSV/分组 JSON 与归档。


## 8. 收尾短窗（2027-01-02，GO 11:31:58Z）：Xray 阻塞、routed 冒烟、W1 F r3 补齐

> 状态：**短窗 11:34:58Z 清理核验完成（3m00s，≤6min）；W1 48/48 runs 完整有效 exact/SHA；routed 冒烟已成功并清理；Xray 因 pinned cache 版本/哈希不匹配明确 BLOCKED，未执行。** 远端用 nohup 后台执行并轮询，未再发生工具超时打断清理。

### 8.1 Xray pinned cache 核实（BLOCKED）

- /tmp/perf-fair-r5-final-20270101/benchroot/vendor/xray/linux-arm64/xray：size 34,144,380，SHA-256 8c93d7893cbd54510232fa30c3e0a53282b1b531bc949f077976f86ee473bd42，xray version = Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e (go1.27.5 linux/arm64)。
- 备用 cache /tmp/perf-fair-r5-cand-20270101/benchroot/vendor/xray/linux-arm64/xray 同为上述 SHA（v26.12.22）；pinned archive .../vendor/xray/archives/Xray-linux-arm64-v8a.zip SHA-256 8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6，不同于 README 期望的 v26.12.31 linux-arm64 二进制 SHA baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673（34,406,524 bytes）。
- 结论：pinned cache 实际是旧版本 **v26.12.22**，不是文档期望的 v26.12.31；**Xray 被禁止且未执行，记录为 BLOCKED_SKIPPED**。证据在 w1fix-extracted/out/xray-provenance.txt。

### 8.2 routed tc-netem + veth/NAT/hosts 最小 smoke（成功）

- 使用 sudo -n 运行 candidate42 platform runner，参数 --transport-shape tcp-netem --netem-routed --netem-resolve-host www.microsoft.com --bytes-mib 4 --warmup-mib 1 --seed 1 --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 --timeout-seconds 30（不涉及 Xray 二进制）。
- 结果：SMOKE_RC=0，JSON valid=true、result.bytesExact=true、sha256Match=true，官方 goodput 56.630Mbps、p95 349.01ms、CPU total 122.28s/GiB；原始 JSON netem.Topology = routed-veth-nat（注意 JSON 字段为 PascalCase：Topology/Netns/Limitation），Netns=lfair-09ce9645，TeardownError=null，QdiscShowAfterTeardown=qdisc noqueue 0: root refcnt 2；Limitation 明确记录 veth 外部握手不经 tc 整形，只有 loopback 代理端口 payload 被整形。
- 清理核验：smoke 后 ip_forward=1、ip netns list 空、无 lfh*/lfair* veth、iptables -t nat -S POSTROUTING 无 192.0.2.2/lfh 残留；netem.log 显示 tc qdisc del dev lo root 后恢复 qdisc noqueue。证据：w1fix-extracted/out/routed-smoke-check.txt、smoke-routed-platform.stdout、routed-platform.json、runs/smoke-routed-platform/netem.log。
- 说明：脚本内检查用的小写 d.netem.topology 打印成 None 是检查脚本字段大小写错误；原始 JSON 实际为 netem.Topology=routed-veth-nat（已复核 raw/上述字段）。外部公网 NAT/DNS 路径本身仍仅由 veth+NAT+hosts 配置成功与 runner 正常完成间接验证，未运行 Xray REALITY 验证外部握手。

### 8.3 W1 F(20ms/5%) r3 补齐（4 runs）

| label | official Mbps | post | tail | p95 ms | drain s | CPU total s/GiB | CPU endpoint | wire/app | qDrop | endpoints | valid/exact/SHA |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| W1_F_hy_multi_r3 | 84.305 | 96.286 | 95.543 | 391.1 | 0.297 | 188.65 | 92.16 | 1.0898 | 0 | 1 | 通过 |
| W1_F_hy_single_r3 | 81.088 | 91.229 | 203.617 | 1586.7 | 0.276 | 78.44 | 38.83 | 1.0904 | 0 | 1 | 通过 |
| W1_F_candidate42_r3 | 80.793 | 97.409 | 98.345 | 449.3 | 0.425 | 195.03 | 101.55 | 1.0971 | 0 | 2 | 通过 |
| W1_F_cab62_r3 | 82.103 | 97.156 | 97.583 | 456.9 | 0.380 | 186.50 | 90.03 | 1.0967 | 0 | 2 | 通过 |

- **异常记录**：W1_F_hy_single_r3 虽 valid/exact/SHA 全通过，但 tail=203.617Mbps（>100Mbps 线速）、p95=1586.7ms、CPU total=78.44s/GiB，明显偏离同臂 r1/r2（official 82.656/85.144、p95 389.4/405.9、CPU 202.50/179.24）；保留原始行不剔除，不能拿该行 tail/CPU 作正常性能证据；可能为瞬时系统停顿/测量伪影，原因未确定。

### 8.4 W1 最终结果（48/48 valid/exact/SHA；B/D/E 各臂 n=3、F 补齐后各臂 n=3）

- 原始合并指标：W1-final-rows.csv（48 行）、W1-final-groups.json；原始 JSON 分两包：主包 streamcore-gate-fair-w1-20270102-results.tar.gz（44 runs）+ 本窗 streamcore-gate-fair-w1fix-20270102-results.tar.gz（4 runs）。
- B/D/E 各格中位数与 §7.3 完全一致（无新变化）；F（n=3）更新如下：

| F 20/5 arm | official Mbps | post | tail | p95 ms | drain s | CPU total s/GiB | CPU endpoint | wire/app | qDrop | endpoints |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| candidate42 | 80.793 | 97.409 | 98.345 | 444.0 | 0.415 | 195.03 | 100.69 | 1.0968 | 0 | 2 |
| cab62 | 81.287 | 96.540 | 95.584 | 454.2 | 0.388 | 186.90 | 95.57 | 1.0962 | 0 | 2 |
| hy_multi | 84.305 | 96.286 | 95.543 | 391.9 | 0.297 | 188.65 | 92.16 | 1.0908 | 0 | 1 |
| hy_single | 82.656 | 93.441 | 96.934 | 405.9 | 0.281 | 179.24 | 87.47 | 1.0907 | 0 | 1 |

- 最终 candidate42 / hy_multi 官方中位数比：B 0.9882、D **0.9572 (95.72%)**、E **1.1892 (118.92%)**、F **0.9583 (95.83%)**；F p95 444.0 vs 391.9ms（+13.3%）、CPU total 195.03 vs188.65（+3.4%）、wire 1.0968 vs1.0908；D p95 +3.6%；E 胜；B 为 0% 参考。candidate42 / cab62 官方比 B 0.9984 / D 1.0060 / E 0.9775 / F 0.9939。硬门结论仍：**D/F 未过，E 胜，B 参考**。
- HY multi/single 官方中位数差 B -0.009%、D +0.144%、E +0.638%、F +1.994%（F 受 hy_single r3 异常值影响；两侧实际仍均只有 1 个端点，basic multiEndpoint 只控制 shaper 策略）。

### 8.5 短窗归档与清理

- 本窗归档：streamcore-gate-fair-w1fix-20270102-results.tar.gz，52804 bytes，SHA-256 12DC54AF1CB3BFE3C47AC21CEB1DF6D01C8B285D7F634C7F756E9973B3A3D0E9；解压 w1fix-extracted/out/。
- 时间线：GO 11:31:58Z；脚本 nohup 启动 11:33:37Z；smoke 11:33:45Z；F r3 运行 11:33:45–11:34:08Z；脚本自身归档 11:34:08Z（因 smoke 产生 root 所有文件，非 sudo 的 rm -rf 失败，root 仍存在）；手工 sudo rm -rf 自有 root 并最终核验 11:34:58Z（3m00s，≤6min）：NO_OWN_REMOTE_FILES、ROOT_GONE、ip_forward=1、netns/veth/NAT 全空、无自有进程、根盘68GB。**CLEANUP_OK**；工具未超时打断。
- 下一窗仍需：确认/获取官方 v26.12.31 Xray 二进制后再跑 Xray（当前 blocked）；W2/W3 长窗需 lead GO；本轮未改代码/评分逻辑，只补结果与记录。

## 9. W2/W3 准备更新（2027-01-02，仅本地准备，未登录 A1）

- lead 已提供官方 Xray v26.12.31（34,406,524 bytes，SHA-256 `baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673`）；原件路径在未授权清理中丢失，当前保留同字节副本 `C:/Codes/Lingran/tmp/v1.0.0-run/reports/fasttcp-a1-20270102/pkg2-assets/upstream/linux-arm64/xray`，本轮本地核对通过。旧 pinned cache 的 v26.12.22 仍为 BLOCKED，不得读取/复制/使用；官方 Xray 不提交、不打包，仅在 GO 后单独上传到 A1 自有 root 并远端校验后运行。
- 新增 W2/W3 高丢包运行手册：`docs/zh-CN/streamcore-gate-highloss-runbook-2027-01-02.md`；执行清单：`tests/Lingran.FairBench/examples/streamcore-gate-highloss.matrix-recipe.json`。每个 RTT 分 3 个子窗：W2a/W3a UDP shaper 36 runs（candidate42/cab62/hy_multi × 10/15/20% iid + GE5/burst4）、W2b/W3b 隔离 tcp-netem 27 runs（t1 用 cab62 product、tsubasa_udp、tsubasa_faketcp × iid 10/15/20%）、W2c/W3c routed Xray 9 runs + 1 routed smoke；每 RTT 72 formal runs，合计 144 formal runs + 2 smoke。
- 共享包（重建后的 r2；仅 Linux arm64 运行资产，不含 Xray/HY 二进制）：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`，**235896404 bytes**，SHA-256 **97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10**；`MANIFEST.sha256` 1706 条目已逐文件复核（0 mismatch），归档 1725 条目，归档内 xray/hysteria 二进制计数 0。旧包 `891d2c0d...` 因未授权清理丢失并作废。r2 由保留的提交对象重新发布（candidate42=`42e16792`、cab62=`cab62dd79`、FairBench=恢复分支 `1b92d272`），产品/FairBench DLL 哈希因重新构建与 W1 不同，源码与功能未变；新哈希与 runner 字节校验见高丢包 runbook §3。
- 窗口估计（非实测）：W2a 6–9、W2b 7–10、W2c 5–10（+1 smoke）；W3a 6–9、W3b 7–10、W3c 5–12（+1 smoke）；每 RTT 含 1 smoke 合计 W2 19–30 min、W3 19–32 min，另加首次上传/解压/校验与最终归档清理约 3–5 min。建议拆成六个子窗并由 lead 分别给 GO/cutoff；若窗口硬限制 ≤9 min，Xray 上界需拆 smoke/formal 或按 rep 再拆。
- W2/W3 本轮**未执行**、未新增 A1 数值；等待 lead GO。runbook 中 9 个 bash 代码块已通过 `bash -n` 语法检查；recipe JSON 已解析验证；包已解包逐文件校验通过。

## 10. W2a A1 实测结果（2027-01-02，GO 12:23:07Z）

- lead GO 后仅执行 W2a（20ms 高丢包 UDP shaper，36 runs）；**36/36 valid、bytesExact、SHA-256 匹配**，无失败、无超时、无 SKIP_CUTOFF。完整逐格中位数与观察见 `docs/zh-CN/streamcore-gate-w2a-2027-01-02.md`。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W2a-20270102-results.tar.gz`，326362 bytes，SHA-256 `e6f48dc5c376daf6a4e9b4e7e7d09d5fcbca9ecf4e35f56ad7e8b83f07765918`。
- 清理：12:29:50Z 删除自有 root 与远端结果 tar；12:30:12Z 删除最后自有临时文件并完成 post-state 核验（`ROOT_GONE=yes`、`NO_OWN_TMP_LEFT`、`ip_forward=1`、netns/NAT/veth 空、无自有进程），GO+7m05s 完成，早于 9min 硬窗口；**CLEANUP_OK**。W2b/W2c/W3 子窗本轮未执行。

## 11. W2b A1 实测结果（2027-01-02，GO 12:41:48Z）

- lead GO 后仅执行 W2b（20ms 内核 tcp-netem T1/Tsubasa，27 runs）；**27/27 valid、bytesExact、SHA-256 匹配**，无失败、无超时、无 SKIP_CUTOFF。逐格中位数与限制见 `docs/zh-CN/streamcore-gate-w2b-2027-01-02.md`。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W2b-20270102-results.tar.gz`，195797 bytes，SHA-256 `7d51ee6082aa74be4bb3c624e8ae29b11f4ecc47545ff2fbebe820309378804a`。
- 清理：12:48:01Z 删除自有 root 与远端结果 tar，12:48:06Z 删除最后自有临时文件并核验 `ROOT_GONE=yes`、`NO_OWN_TMP_LEFT`、`ip_forward=1`、netns/NAT/veth 空、无自有进程；GO+6m18s 完成，早于 10min 硬窗口；**CLEANUP_OK**。W2c 与 W3 未执行。

## 12. W2c A1 实测结果（2027-01-02，GO 12:59:09Z）

- lead GO 后仅执行 W2c：官方 Xray v26.12.31（同字节副本，A1 核对 bytes 34406524 / SHA-256 `baa3c108...` / `xray version` 26.12.31 b1ed35b）routed-veth-nat 冒烟 + 20ms iid 10/15/20% × 3 reps；**10/10 JSON valid、bytesExact、SHA-256 匹配**（1 smoke + 9 formal），`Topology=routed-veth-nat`、`TeardownError=null`。逐格中位数、CPU 口径与限制见 `docs/zh-CN/streamcore-gate-w2c-2027-01-02.md`。
- Xray official 中位数：L10 65.341 Mbps / p95 809.7ms；L15 53.949 / 995.8ms；L20 5.703 / 13460ms（个体 5.703/3.721/28.765，离散与尾部严重崩塌）；CPU 只计用户态 endpoint+bench（total 12.90/13.23/28.80 s/GiB），wire/app 与 qDrop N/A。
- **同窗 T1/Tsubasa 内核对照未执行**：9 个 Xray 完成后到达 cutoff 13:05:49Z，L10 三臂 SKIP_CUTOFF，其余 6 个内核 run 未启动；不得用 W2b 的独立窗口数字冒充同窗对照。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W2c-20270102-results.tar.gz`，64289 bytes，SHA-256 `7ec38b96d1efc3a40aa98f8f61985fc89ab16aaa62e1c94a51b51442c984ccd7`。
- 清理：自有 root/上传包/官方 Xray 副本/结果 tar/watchdog 标记与进程全部删除；`root_gone=yes`、`res_gone=yes`、`ip_forward=1`、netns/NAT/veth 空、无自有进程/临时文件；GO+7m12s 完成，早于 8min 硬窗口；**CLEANUP_OK**。W3 未执行。

## 13. W3a A1 实测结果（2027-01-02，GO 13:11:33Z）

- lead GO 后仅执行 W3a（120ms 高丢包 UDP shaper，1 smoke + 36 formal）；**37/37 valid、bytesExact、SHA-256 匹配**，37 START / 37 END rc=0，0 SKIP_CUTOFF，无失败/超时。逐格中位数与限制见 `docs/zh-CN/streamcore-gate-w3a-2027-01-02.md`。
- Smoke：120ms UDP 4/1MiB 0% candidate42 valid/exact/SHA，official 51.014 Mbps，p95 482.1ms，SMOKE_OK 13:13:11Z。
- candidate42/hy_multi official 中位数比：L10 1.2049×、L15 1.3006×、L20 1.3873×、GE5b4 0.9882×；cab62/HY 1.2287×、1.3161×、1.3899×、1.0091×；candidate42/cab62 0.9807×、0.9882×、0.9981×、0.9793×。StreamCore 两臂全行 qDrop=0、endpoints=2，HY endpoints=1 且 L10/L15/GE5b4 qDrop 分别为 246/73/879，HY 高 RTT 下 L10/L15/L20 各有明显低值尾部。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W3a-20270102-results.tar.gz`，330388 bytes，SHA-256 `c27d2408d6c87984ce4a367e0ec4626e56770833d0606e0605e42a45dea634fe`。
- 清理：自有 root/结果 tar/watchdog 标记与进程删除，13:19:45Z 终验 `root_gone=yes`、`res_gone=yes`、`ip_forward=1`、netns/NAT/veth 空、无自有进程/临时文件；GO+8m12s 完成，早于 9min 硬窗口；**CLEANUP_OK**。W3b/W3c 未执行。

## 14. W3b A1 实测结果（2027-01-02，GO 13:23:01Z）

- lead GO 后仅执行 W3b（120ms 隔离 tcp-netem T1/Tsubasa，1 smoke + 27 formal）；**28/28 valid、bytesExact、SHA-256 匹配**，28 START / 28 END rc=0，0 SKIP_CUTOFF，无失败/超时。逐格中位数与限制见 `docs/zh-CN/streamcore-gate-w3b-2027-01-02.md`。
- Smoke：120ms tcp-netem 4/1MiB 0% T1 valid/exact/SHA，official 23.559 Mbps，p95 936.5ms，Topology=isolated-loopback，TeardownError=null，SMOKE_OK 13:24:41Z。
- T1/tsubasa_udp official 中位数比：L10 0.8501×、L15 0.5355×、L20 0.6562×；T1/tsubasa_faketcp：0.8394×、0.5387×、0.6827×；Tsubasa UDP/fakeTCP：0.9874×、1.0061×、1.0404×。T1 official 47.571 / 28.553 / 34.615 Mbps，Tsubasa-UDP 55.961 / 53.322 / 52.752 Mbps，Tsubasa-fakeTCP 56.672 / 52.999 / 50.702 Mbps；T1 L15 三次高度离散（9.435/40.195/28.553）。
- CPU total：T1 21.42–23.10 s/GiB，Tsubasa 48.87–64.67 s/GiB（均为用户态 endpoint+bench，不含内核 softirq/tc-netem）；wire/app 与 qDrop N/A。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W3b-20270102-results.tar.gz`，197590 bytes，SHA-256 `662e79991ad442ea1c01b4fd27e5e6852183e18a65f671e1c53e7679e45fafec`。
- 清理：13:28:59Z 终验 `root_gone=yes`、`res_gone=yes`、`ip_forward=1`、netns/NAT/veth 空、无自有进程/临时文件；GO+5m58s 完成，早于 9min 硬窗口（余 3m02s）；**CLEANUP_OK**。W3c（Xray routed 120ms）未执行。

## 15. W3c A1 实测结果（2027-01-02，GO 13:35:36Z）

- lead GO 后仅执行 W3c：官方 Xray v26.12.31（A1 核验 bytes 34406524 / SHA-256 `baa3c108...` / version 26.12.31 b1ed35b）routed-veth-nat tc-netem 120ms 冒烟 + iid 10/15/20% × 3 reps；**9/9 已完成 JSON valid、bytesExact、SHA-256 匹配**（1 smoke + 8 formal），`Topology=routed-veth-nat`、`TeardownError=null`。计划 9 个 formal 中第 9 个 `W3c_L20_xray_r3` 在 13:43:37Z watchdog 截止时仍在运行被终止、未生成 JSON，故 L10/L15 各 n=3、**L20 仅 n=2**；无已完成 Xray 失败，0 SKIP_CUTOFF。
- Smoke：4/1MiB、0%、120ms official 24.394 Mbps，p95 917.8ms，SMOKE_OK 13:37:32Z。
- 已完成样本 official：L10 48.345/50.918/16.406（中位数 48.345），post 63.308，p95 1265.2ms，CPU total 10.86 s/GiB；L15 44.778/19.813/4.686（中位数 19.813），post 27.646，p95 3011.2ms，CPU 11.38；L20 r1/r2 21.536/17.569（中位数 19.553），post 23.846，p95 2603.3ms，CPU 12.25。CPU 只计用户态 endpoint+bench，不含内核 softirq/tc-netem/netfilter；wire/app 与 qDrop N/A。
- 本窗只跑 Xray routed，没有同窗 T1/Tsubasa 对照；T1/Tsubasa 的 120ms 对照见 W3b 独立窗口，不得与本窗混作同窗结果。逐行数据见 `docs/zh-CN/streamcore-gate-w3c-2027-01-02.md`。
- 归档：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-W3c-20270102-results.tar.gz`，62629 bytes，SHA-256 `5db66a282c080b834c392d17dee58bfbe8d334d0f16fd001ef66427fdabcf5e6`。
- 清理：watchdog 13:43:37Z 触发，13:43:39Z 归档并删除自有 root；控制端 13:44:01Z 下载并复核归档 SHA、删除远端结果 tar/watchdog 标记，终验 `root_gone=yes`、`res_gone=yes`、`mark_gone=yes`、`ip_forward=1`、netns 空、无 lfair/lfh/lfn、无自有 NAT/进程/临时文件；GO+8m25s 完成，硬窗口 13:44:36Z 前 35s；**CLEANUP_OK**。

## 16. D/F 启动排空本地修复与下一短窗准备（2027-01-02，未登录 A1）

- W1 的 D/F 差距主要落在 warmup 起点与 drain：StreamCore 启动前约 200 ms pacing 低，warmup 起点更晚；post steady-state 已接近 HY。已定位 Fate 的 application-limited 提示粘滞：旧代码忽略 `OnApplicationLimited(false)`，握手/启动空队列后两个 round 继续清历史并抑制 delivery 样本，低 RTT 冷启动 boost 被推迟。
- 提交 `3fd95bc2950e48f8728bc078b834b8aec06f1ee1` 最小修复：Fate 收到 false 时立即清除 application-limited 时间戳；`StreamSender` 仅对真正 app-limited 或发送了数据且非限流的 batch 发送提示，零包 pacing wait 保持中立。BBR 语义不变；新增 2 个回归测试，RateControlTests 53/53、完整 StreamCore.Tests 182/182 通过。
- 本地 6 配对 seed（Windows）：D drain 中位 552.6→453.8 ms、official 77.09→78.67 Mbps、post 94.95→96.49；F post 93.82→96.31、tail 94.82→96.80、p95 902.8→884.9 ms，但 F official 仅 74.91→75.16、drain 未改善（579.96 vs 541.87 ms，含 1 个慢 seed）。host 噪声大，**不构成硬门结论**。
- 证据基线选择：W2a candidate42 vs cab62 四项均略低（L15/L20 official 74.937/72.862 vs 78.757/76.650），W3a 四项也略低；candidate42 的 32 KiB accept-buffer 默认未证明收益，因此后续无修复基线采用 cab62。候选包在 cab62 源码上只加本提交两文件补丁：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-df-local-20270102/streamcore-gate-df-cab62fix-3fd95bc2-linux-arm64.tar.gz`，222360667 bytes，SHA-256 `71a114f7d129e687d577f5c9fac56bb4b40a5e61fd15fb5a5b89b477a6b2f167`，MANIFEST 1700 条（不含 HY/Xray/Tsubasa 二进制）。
- 下一短窗（等待 lead GO，未执行）：20ms D(1%)/F(5%) × fix/cab62/hy_multi/hy_single × 3 reps = 24 formal + 1 smoke；同窗核对 valid/exact/SHA、official/post/tail、drain、p95、CPU、wire/app、实际 endpoints，清理回报 `CLEANUP_OK`。详细根因、WeakNet 诊断、原始本地数字、包/runner SHA 与命令模板见 `docs/zh-CN/streamcore-gate-df-2027-01-02.md`；W2/W3 六个子窗与逐行归档索引见该文 §5。

## 17. gate-df A1 短窗执行结果（2027-01-02，T0 15:47:40Z）

- 包 `71a114f7...f167`（cab62fix，222360667 bytes）SHA/manifest 1700/1700 校验通过；smoke + 24 formal 共 **25/25 valid/exact/SHA**，run 日志 25 START/25 END rc=0，0 SKIP/FAIL；结果 tar SHA-256 `13bdf674f336ded4a9f2d822f985230203ced029190fe1ce7915f0f942befb10`（208080 bytes）。15:49:45Z 运行完成，15:53:24Z `CLEANUP_OK`（watchdog 未触发，早于 T0+480s=15:55:40Z）。
- 分组中位数（official/post/tail Mbps；drain/p95 ms；n=3）：D(1%) fix 82.779/97.605/98.649、374.5/444.1；cab62 82.258/96.970/97.172、361.6/448.1；hy_multi 86.433/97.652/98.113、267.6/384.0；hy_single 86.380/97.671/98.131、279.4/394.0。F(5%) fix 81.389/96.573/96.611、378.9/453.2；cab62 81.130/95.870/95.556、386.3/453.0；hy_multi 83.137/94.428/94.025、278.6/391.4；hy_single 83.369/94.163/94.160、277.1/388.4。
- fix 相对 cab62：D official +0.52 Mbps/post +0.64/tail +1.48/p95 −4.0ms，但 drain +12.9ms；F official +0.26/post +0.70/tail +1.06/drain −7.4ms/p95 +0.2ms。相对 HY multi：D official 0.9577×、F 0.9790×，p95 与 drain 均更差；**hard gate 未过线，不宣称达标**。HY multi/single 实际 endpoints=1，StreamCore=2；所有组 qDrop=0。详见 `docs/zh-CN/streamcore-gate-df-a1-2027-01-02.md`。
