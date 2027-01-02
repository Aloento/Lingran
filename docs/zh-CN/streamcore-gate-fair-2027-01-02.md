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

### W2/W3：高丢包正式 3-rep 矩阵（每窗 36 runs）

| 窗口 | RTT ms | cell | 前向丢包 | GE burst |
| --- | ---: | --- | ---: | ---: |
| W2-highloss-20ms | 20 | L10-20 | 10% | iid |
| W2-highloss-20ms | 20 | L15-20 | 15% | iid |
| W2-highloss-20ms | 20 | L20-20 | 20% | iid |
| W2-highloss-20ms | 20 | GE5-b4-20 | 5% | 4（GE） |
| W3-highloss-120ms | 120 | L10-120 | 10% | iid |
| W3-highloss-120ms | 120 | L15-120 | 15% | iid |
| W3-highloss-120ms | 120 | L20-120 | 20% | iid |
| W3-highloss-120ms | 120 | GE5-b4-120 | 5% | 4（GE） |

臂：`candidate42`（Fate）、`cab62`（Fate）、`hy_multi`（HY fair-BBR multi）；3 臂轮换顺序：rep1 `candidate42→cab62→hy_multi`，rep2 `cab62→hy_multi→candidate42`，rep3 `hy_multi→candidate42→cab62`。GE 行额外传 `--loss-pct 5 --loss-ge-burst-mean 4`（仅前向有丢包；reverse 默认 0，shaper 只对启用正丢包的方向配置 GE）。每窗 4 cells × 3 reps × 3 arms = **36 runs**；W2 预计含暂存/清理 **7–10 分钟**，W3 **8–12 分钟**（高丢包+高 RTT 更慢，均非实测 A1 时长）。正式窗口建议先做 W1；W2/W3 独立窗口由 lead 按 A1 队列安排，不能把高丢包探索结果冒充 1%/5% 晋级门槛，也不以 15% 新数据替换原硬门。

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
