# streamcore-gate W2/W3 高丢包正式矩阵：A1 运行手册（2027-01-02）

> 状态：**仅本地准备与校验，尚未登录 A1，未执行 W2/W3。** 本文中的窗口时长都是估计，不是实测；A1 结果回传前不得把本文件当作吞吐或胜负证据。W1 与收尾短窗的实测结果见 `docs/zh-CN/streamcore-gate-fair-2027-01-02.md`：W1 最终 48/48 valid/exact/SHA，硬门 D/F 仍未关闭，B 为 0% 参考，E 已胜。

## 1. 目标与范围

- 响应 lead 任务 m05448：为 W2（20 ms RTT）与 W3（120 ms RTT）正式高丢包 3-rep 矩阵准备可复现命令、Linux arm64 共享包和清理方案。
- **不修改 FairBench 评分/valid 口径**；本轮只提交文档与 recipe JSON（此前 routed netem C# 代码已在 `a4ed8ef7` 及之前提交）。
- Xray **只允许**使用 lead 提供的官方 v26.12.31 二进制；旧 pinned cache 的 v26.12.22 明确 **BLOCKED**，不得读取、复制或用于任何 Xray 测量。
- 本文件在仓库：`docs/zh-CN/streamcore-gate-highloss-runbook-2027-01-02.md`；执行清单：`tests/Lingran.FairBench/examples/streamcore-gate-highloss.matrix-recipe.json`；共享报告目录：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/`。

## 2. 矩阵设计

### 2.1 子窗口

| 子窗口 | RTT ms | 臂（runner） | cells | reps | formal runs | 估计耗时（运行，不含上传/归档） |
| --- | ---: | --- | --- | ---: | ---: | --- |
| W2a | 20 | candidate42(Fate), cab62(Fate), hy_multi(fair BBR) | L10/L15/L20 iid + GE5-b4 | 3 | 36 | 6–9 min |
| W2b | 20 | t1(cab62 product), tsubasa_udp, tsubasa_faketcp | L10/L15/L20 iid | 3 | 27 | 7–10 min |
| W2c | 20 | xray routed official-only | L10/L15/L20 iid | 3 | 9 + 1 smoke | 5–10 min + 1 min smoke |
| W3a | 120 | candidate42(Fate), cab62(Fate), hy_multi(fair BBR) | L10/L15/L20 iid + GE5-b4 | 3 | 36 | 6–9 min |
| W3b | 120 | t1(cab62 product), tsubasa_udp, tsubasa_faketcp | L10/L15/L20 iid | 3 | 27 | 7–10 min |
| W3c | 120 | xray routed official-only | L10/L15/L20 iid | 3 | 9 + 1 smoke | 5–12 min + 1 min smoke |

- 每个 RTT 有 72 个 formal runs；W2+W3 合计 **144 个 formal runs + 2 个 Xray routed smoke**。W2c/W3c 的 smoke 是执行前置条件，不计入正式 9 runs，也不得当作正式吞吐。
- 估计来自 W1 实测吞吐/运行节奏的外推，**未在本轮实测**；高丢包或高 RTT 可能更慢。含各自一个 smoke 的子窗合计估计：W2 **19–30 min**，W3 **19–32 min**；另加首次上传/解压/校验与最终归档清理约 3–5 min。建议拆成六个独立子窗口，由 lead 分别给 GO 和 cutoff；若 A1 硬限制 ≤9 min，W2c/W3c 的上界会超过，应把 smoke 与 formal 拆开或按 rep 再拆，并严格用 cutoff 截断，不能把多次窗口伪装成单次窗口。

### 2.2 cells、参数与顺序

- 公共口径：`--arm proxy --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --timeout-seconds 180 --steady-state --steady-state-skip-percent 10`；仅前向配置丢包，不传 `--reverse-loss-pct`。
- `L10/L15/L20`：`--loss-pct 10|15|20`，iid。`GE5-b4`：`--loss-pct 5 --loss-ge-burst-mean 4`，只用于 UDP shaper 的 candidate42/cab62/hy_multi；tc-netem 不支持该参数，T1/Tsubasa/Xray 只跑三个 iid cells。
- `seed` 恒等于 rep（1/2/3）；每个 cell/rep 内按固定轮换顺序执行，失败行也保留，不自动重试：
  - W2a/W3a：rep1 `candidate42→cab62→hy_multi`；rep2 `cab62→hy_multi→candidate42`；rep3 `hy_multi→candidate42→cab62`。
  - W2b/W3b：rep1 `t1→tsubasa_udp→tsubasa_faketcp`；rep2 `tsubasa_udp→tsubasa_faketcp→t1`；rep3 `tsubasa_faketcp→t1→tsubasa_udp`。
  - W2c/W3c：唯一 xray 臂，rep1/2/3 顺序执行，每个 rep 内 loss 10/15/20。
- candidate42/cab62 显式传 `--streamcore-rate-control fate`，不使用 Brutal/fixed-rate；HY 使用无 bandwidth 块的 fair-BBR multi runner；所有 StreamCore 行保持 `multiEndpoint=true`。

## 3. 包、runner 与二进制校验

### 3.1 W2/W3 Linux arm64 共享包

- 文件（重建后的 r2 包；旧包 `891d2c0d...` 已因未授权清理丢失并作废）：`C:/Codes/Lingran/tmp/v1.0.0-run/reports/streamcore-gate-w23-20270102/streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz`
- 大小：**235896404 bytes**；SHA-256：**97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10**
- `MANIFEST.sha256`：**1706** 个文件条目（不含 manifest 自身），重建后已用本地 Python 逐文件复核通过（1706/1706，0 mismatch）；tar 条目 1725（含目录），解包磁盘文件 1707（含 manifest）。
- 包内目录：`candidate42/product/`、`cab62/product/`、`fairbench/`、`runners/`、`upstream/{tsubasa-v314.72,yamabiko-v314.72}/...`。
- **不包含** Xray 二进制、HY 二进制或其他外部运行时二进制；`xray`/`hysteria-linux-arm64` 归档条目计数为 0。
- 包在 Windows 上打 tar，保存的文件 mode 是 0666；A1 暂存时必须按 §4 执行 `chmod +x`（产品 CLI/ServerHost、Tsubasa/Yamabiko、fairbench 可执行文件），否则会 permission denied。

关键文件 SHA-256（最终包解包后本地复核）：

| 路径 | SHA-256 |
| --- | --- |
| `fairbench/Lingran.FairBench.dll` | `de8595adcfe24d957644c44a2b58f2b6504303de9d2d179c186bbc3199dd89c2` |
| `fairbench/Lingran.StreamCore.dll` | `926e39b4ca578e05bc45821139b548aa2e75a7c2b62b9c94f6d24d29462fcc2c` |
| `candidate42/product/cli/lingran.dll` | `0a7ba80fc8bbbbc476d9eca732a8a557ca5a81309ee6fc552c7c3b34f3e39090` |
| `candidate42/product/server/Lingran.StreamCore.dll` | `2a43d1d8997e01ef46da320555fcc2853c07b24b401451b0fe1574e7edcf00fd` |
| `candidate42/product/server/Lingran.ServerHost.dll` | `c0d0ada975f9ce81a0581e20df74f970f4913532b91270d0c6dcf39b0b3e696d` |
| `cab62/product/cli/lingran.dll` | `24f1029dbccdd3fa8a3e09e54f3dcb04df4e5831d0869cfca9e55259b1242fca` |
| `cab62/product/server/Lingran.StreamCore.dll` | `7985abd39a1a0b5d95b63a3c61640f11a43611dcefa1a6caddb05154a66b6fa8` |
| `cab62/product/server/Lingran.ServerHost.dll` | `362c1f34d796da35fe02182026a9fb5940a9ef15442d55f6eec5f78a0c39035f` |
| `upstream/tsubasa-v314.72/linux-arm64/tsubasa-314.72-linux-arm64/tsubasa-tun` | `d152a1ef6a03a7a13586abdb8585fde0bfbbb346cb9e46aecf2c2a31abfc0543` |
| `upstream/yamabiko-v314.72/linux-arm64/yamabiko-314.72-linux-arm64/yamabiko` | `14b10627dd8cdd8913a6aac0c664cff4047ec507a9db9785189a60ed152625c7` |

### 3.2 包内 runner 文件

| 臂 | 包内路径 | SHA-256 |
| --- | --- | --- |
| candidate42/cab62 | `runners/platform.runner.json` | `9a2c07a9f9a7c007ae5b203d91527596aae36ab949b796cf9f4a0763cc970f70` |
| hy_multi | `runners/hysteria2-v2.14.1-bbr.linux-arm64.runner.json` | `f631af31ef8f08a11de7d121d9e4938a854e81707463a5947ba85bf562f781a4` |
| t1 | `runners/t1.product.linux-arm64.runner.json` | `2e1448d4e75d673b040e94abc44fd27762aa71443ab25010f561a062ca03f556` |
| tsubasa_udp | `runners/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json` | `5a1f366dc0a6495bedf87f3bbfe8d8f2428b451349fd048cc8711a57e7cdcbfe` |
| tsubasa_faketcp | `runners/tsubasa-yamabiko-full-stack.linux-arm64.faketcp.runner.json` | `245b80e152971eb68a51d80ba39ef827ce3b5a3e8d8260d2025aefbba1dcb7c9` |
| xray | `runners/xray-vless-reality.linux-arm64.runner.json` | `078287ab8bbecb3ae4cbebe5fb930d7319359d54da38fa62d8e171a4b15db95e` |

`runners/platform.runner.json` 使用与 W1 完全同字节的 product auto runner（runnerName `lingran-streamcore-v1-product-linux-arm64`，Linux 自动解析 platform TLS backend；SHA 9a2c... 未变）；W1 实测 runnerName 也是该值。

`hy_multi` 的 runner 无 `bandwidth:` 块；HY 架构只有一个 UDP socket，`multiEndpoint=true` 仅放宽 shaper，W1 已实测实际 `clientEndpoints=1`。本包还保留 `hysteria2-v2.14.1-bbr-single.linux-arm64.runner.json` 作为可选拓扑对照，W2/W3 主矩阵不包含该额外臂。

### 3.3 包外二进制（A1 上校验后暂存）

- **HY**：从 A1 共享 pinned cache 复制（不要修改源）：`/tmp/perf-fair-r5-final-20270101/benchroot/vendor/hysteria/hysteria-linux-arm64`，SHA-256 **01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18**，目的地 `$ROOT/tmp/fair/upstream/hysteria-linux-arm64`（HY runner 的 `exe` 名）。
- **Xray 官方 v26.12.31（仅此文件）**：
  - 本地来源：lead 提供的官方文件 `C:/Codes/Lingran/tmp/xray-official-v26.12.31/extract/xray`（原件路径在未授权清理中丢失）；当前已核对的同字节副本为 `C:/Codes/Lingran/tmp/v1.0.0-run/reports/fasttcp-a1-20270102/pkg2-assets/upstream/linux-arm64/xray`，bytes **34406524**，SHA-256 **baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673**（本轮本地核对通过）。原官方目录还包含 `geoip.dat`、`geosite.dat`、`LICENSE`、`README.md`，zip SHA-256 `4ec39fc76592cc756f213157852600e2b973721367f84cae63015ddffa8b3b03`。
  - A1 目标：`$ROOT/tmp/xray-official/linux-arm64/xray`，对应 runner 的 `exe=linux-arm64/xray`、`--upstream-dir $ROOT/tmp/xray-official`。
  - **禁止**进入 git、禁止打进共享包；GO 后单独上传到自己的 root，远端先验证 size/hash 再移动到目标路径并 `chmod +x`。若 hash/size 不匹配，Xray 子窗记 **BLOCKED**，不要尝试旧 cache，也不要拿别的二进制替代来宣称 Xray 数据。
  - 旧 pinned cache `/tmp/perf-fair-r5-final-20270101/benchroot/vendor/xray/linux-arm64/xray` SHA-256 `8c93d7893cbd54510232fa30c3e0a53282b1b531bc949f077976f86ee473bd42` 是 v26.12.22，**禁止读取/复制/使用**。

## 4. A1 暂存与 pre-state（收到 GO 后）

所有远端文件只放在自己的唯一 root 下，例如 `/tmp/streamcore-gate-w23-<GO时间戳>`；不得改共享 pinned cache、其他 agent 目录、系统 netns。先从控制端把自己的 tar 与**仅官方 Xray**上传到该 root 的 `uploads/`；不要上传旧 cache Xray，也不要把任何外部二进制提交或打包。

记录 pre-state（在任何运行前）：

```bash
ROOT=/tmp/streamcore-gate-w23-<STAMP>   # 替换为真实唯一路径
mkdir -p "$ROOT/uploads" "$ROOT/out/matrix" "$ROOT/out/runs" "$ROOT/out/logs"
{ date -u; uname -a; nproc; free -m; df -BG /tmp; echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"; ip netns list; ip -o link show | grep -E "lfair|lfh|lfn" || true; ip -4 rule show; ps -eo pid,user,args | grep -E "Lingran.FairBench|lingran|Lingran.ServerHost|tsubasa-tun|yamabiko|hysteria-linux-arm64|xray" | grep -v grep || true; } | tee "$ROOT/out/logs/pre-state.txt"
```

上传到 `$ROOT/uploads/streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz` 和 `$ROOT/uploads/xray` 后，远端校验并解包（以下为 ubuntu 用户执行）：

```bash
set -euo pipefail
ROOT=/tmp/streamcore-gate-w23-<STAMP>
cd "$ROOT"
printf "%s  %s\n" 97a34055b23bee0544b9681fa8fdd73446d3c5afbb50b40ea0781966866b1f10 uploads/streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz | sha256sum -c -
printf "%s  %s\n" baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673 uploads/xray | sha256sum -c -
tar -xzf uploads/streamcore-gate-w23-20270102-r2-linux-arm64.tar.gz -C "$ROOT"
(cd "$ROOT" && sha256sum -c MANIFEST.sha256) > "$ROOT/out/logs/manifest-check.log"
tail -n 3 "$ROOT/out/logs/manifest-check.log"
mkdir -p "$ROOT/tmp/fair/upstream" "$ROOT/tmp/xray-official/linux-arm64"
cp "$ROOT/uploads/xray" "$ROOT/tmp/xray-official/linux-arm64/xray"
chmod +x \
  "$ROOT/candidate42/product/cli/lingran" "$ROOT/candidate42/product/server/Lingran.ServerHost" \
  "$ROOT/cab62/product/cli/lingran" "$ROOT/cab62/product/server/Lingran.ServerHost" \
  "$ROOT/fairbench/Lingran.FairBench" \
  "$ROOT/upstream/tsubasa-v314.72/linux-arm64/tsubasa-314.72-linux-arm64/tsubasa-tun" \
  "$ROOT/upstream/yamabiko-v314.72/linux-arm64/yamabiko-314.72-linux-arm64/yamabiko" \
  "$ROOT/tmp/xray-official/linux-arm64/xray"
HY_SRC=/tmp/perf-fair-r5-final-20270101/benchroot/vendor/hysteria/hysteria-linux-arm64
cp "$HY_SRC" "$ROOT/tmp/fair/upstream/hysteria-linux-arm64"
printf "%s  %s\n" 01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18 "$ROOT/tmp/fair/upstream/hysteria-linux-arm64" | sha256sum -c -
chmod +x "$ROOT/tmp/fair/upstream/hysteria-linux-arm64"
sha256sum "$ROOT/fairbench/Lingran.FairBench.dll" "$ROOT"/runners/*.runner.json "$ROOT/tmp/fair/upstream/hysteria-linux-arm64" "$ROOT/tmp/xray-official/linux-arm64/xray" | tee "$ROOT/out/logs/staged-sha256.txt"
```

注意：`manifest-check.log` 应有 1706 行 OK；`staged-sha256.txt` 中的 runner/二进制值应与 §3 一致。解包后不要修改 FairBench DLL（评分必须保持同一版本）。

## 5. 运行命令（GO 后在自己的 root 内执行）

### 5.1 公共 preamble 与函数

在自有 root 下为当前子窗口创建临时脚本（例如 `$ROOT/run-W2a.sh`），把下面公共段放在顶部、对应子窗循环放在末尾；先 `bash -n` 检查，再用 `nohup` 后台运行并轮询，避免 SSH 前台 120 秒超时截断清理。脚本只用临时运维，不提交仓库。

```bash
set -uo pipefail
ROOT=/tmp/streamcore-gate-w23-<STAMP>   # 替换为真实 root
OUT="$ROOT/out"
export DOTNET_ROOT=/home/ubuntu/dotnet-sdk11
DOT="$DOTNET_ROOT/dotnet"
DLL="$ROOT/fairbench/Lingran.FairBench.dll"
CUTOFF_EPOCH=9999999999   # 替换为 GO+分配秒数；到点不再启动新 run
mkdir -p "$OUT/matrix" "$OUT/runs" "$OUT/logs"
fb() { "$DOT" "$DLL" "$@"; }
cutoff_hit() {
  local label="$1"
  if [ "$(date +%s)" -ge "$CUTOFF_EPOCH" ]; then
    echo "SKIP_CUTOFF $(date -u +%FT%TZ) $label" >> "$OUT/logs/run-order.log"
    return 0
  fi
  return 1
}
run_udp() {
  local label="$1" runner="$2" upstream="$3" seed="$4" loss="$5" ge="${6:-}" fate="${7:-0}"
  if cutoff_hit "$label"; then return 0; fi
  local extra=()
  if [ -n "$ge" ]; then extra+=(--loss-ge-burst-mean "$ge"); fi
  if [ "$fate" = 1 ]; then extra+=(--streamcore-rate-control fate); fi
  echo "START $(date -u +%FT%TZ) $label" >> "$OUT/logs/run-order.log"
  fb run --arm proxy --transport-shape udp --runner "$runner" --upstream-dir "$upstream" \
    --rtt-ms "$RTT" --loss-pct "$loss" "${extra[@]}" \
    --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 \
    --seed "$seed" --timeout-seconds 180 --steady-state --steady-state-skip-percent 10 \
    --label "$label" --out "$OUT/matrix/$label.json" --run-dir "$OUT/runs/$label" \
    > "$OUT/logs/$label.stdout" 2>&1
  local rc=$?
  echo "END $(date -u +%FT%TZ) rc=$rc $label" >> "$OUT/logs/run-order.log"
}
run_kernel() {
  local label="$1" runner="$2" upstream="$3" seed="$4" loss="$5"
  if cutoff_hit "$label"; then return 0; fi
  echo "START $(date -u +%FT%TZ) $label" >> "$OUT/logs/run-order.log"
  sudo env DOTNET_ROOT="$DOTNET_ROOT" "$DOT" "$DLL" run --arm proxy \
    --transport-shape tcp-netem --netem-address 198.51.100.1 \
    --runner "$runner" --upstream-dir "$upstream" \
    --rtt-ms "$RTT" --loss-pct "$loss" \
    --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 \
    --seed "$seed" --timeout-seconds 180 --steady-state --steady-state-skip-percent 10 \
    --label "$label" --out "$OUT/matrix/$label.json" --run-dir "$OUT/runs/$label" \
    > "$OUT/logs/$label.stdout" 2>&1
  local rc=$?
  echo "END $(date -u +%FT%TZ) rc=$rc $label" >> "$OUT/logs/run-order.log"
}
run_xray() {
  local label="$1" seed="$2" loss="$3"
  if cutoff_hit "$label"; then return 0; fi
  echo "START $(date -u +%FT%TZ) $label" >> "$OUT/logs/run-order.log"
  sudo env DOTNET_ROOT="$DOTNET_ROOT" "$DOT" "$DLL" run --arm proxy \
    --transport-shape tcp-netem --netem-routed --netem-resolve-host www.microsoft.com \
    --runner "$ROOT/runners/xray-vless-reality.linux-arm64.runner.json" --upstream-dir "$ROOT/tmp/xray-official" \
    --rtt-ms "$RTT" --loss-pct "$loss" \
    --mbps 100 --queue-kib 1024 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 \
    --seed "$seed" --timeout-seconds 180 --steady-state --steady-state-skip-percent 10 \
    --label "$label" --out "$OUT/matrix/$label.json" --run-dir "$OUT/runs/$label" \
    > "$OUT/logs/$label.stdout" 2>&1
  local rc=$?
  echo "END $(date -u +%FT%TZ) rc=$rc $label" >> "$OUT/logs/run-order.log"
}
```

说明：三个 `run_*` 都不因单次失败退出脚本，rc 写入 `run-order.log`；失败行和日志必须保留。`--out` 的 Matrix JSON 与 run-dir 日志由 FairBench 生成；`run_kernel`/`run_xray` 在 `sudo` 下写出的文件属 root，归档前按 §7 `chown`。tc-netem 全部经过 `sudo env` 保留 `DOTNET_ROOT`，不要只对 `dotnet` 加 sudo 而丢掉环境；本轮 W1 的未加 sudo 失败就是反例。

### 5.2 UDP：W2a（20 ms）与 W3a（120 ms）

W2a 循环（把 `RTT=20` 改为 `RTT=120`、`WIN=W2a` 改为 `WIN=W3a` 即 W3a，其余不变）：

```bash
RTT=20
WIN=W2a
for rep in 1 2 3; do
  case "$rep" in
    1) order=(candidate42 cab62 hy_multi);;
    2) order=(cab62 hy_multi candidate42);;
    3) order=(hy_multi candidate42 cab62);;
  esac
  for cell in L10 L15 L20 GE5b4; do
    case "$cell" in
      L10) loss=10; ge="";;
      L15) loss=15; ge="";;
      L20) loss=20; ge="";;
      GE5b4) loss=5; ge=4;;
    esac
    for arm in "${order[@]}"; do
      runner="$ROOT/runners/platform.runner.json"
      fate=1
      case "$arm" in
        candidate42) upstream="$ROOT/candidate42/product";;
        cab62) upstream="$ROOT/cab62/product";;
        hy_multi) upstream="$ROOT/tmp/fair/upstream"; runner="$ROOT/runners/hysteria2-v2.14.1-bbr.linux-arm64.runner.json"; fate=0;;
      esac
      run_udp "${WIN}_${cell}_${arm}_r${rep}" "$runner" "$upstream" "$rep" "$loss" "$ge" "$fate"
    done
  done
done
```

### 5.3 内核 netem：W2b（20 ms）与 W3b（120 ms）

W2b 循环（改为 `RTT=120`、`WIN=W3b` 即 W3b）：

```bash
RTT=20
WIN=W2b
for rep in 1 2 3; do
  case "$rep" in
    1) order=(t1 tsubasa_udp tsubasa_faketcp);;
    2) order=(tsubasa_udp tsubasa_faketcp t1);;
    3) order=(tsubasa_faketcp t1 tsubasa_udp);;
  esac
  for loss in 10 15 20; do
    for arm in "${order[@]}"; do
      case "$arm" in
        t1) runner="$ROOT/runners/t1.product.linux-arm64.runner.json"; upstream="$ROOT/cab62/product";;
        tsubasa_udp) runner="$ROOT/runners/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json"; upstream="$ROOT/upstream";;
        tsubasa_faketcp) runner="$ROOT/runners/tsubasa-yamabiko-full-stack.linux-arm64.faketcp.runner.json"; upstream="$ROOT/upstream";;
      esac
      run_kernel "${WIN}_L${loss}_${arm}_r${rep}" "$runner" "$upstream" "$rep" "$loss"
    done
  done
done
```

T1 使用 `cab62/product` 基线，避免 candidate42 的 32KiB accepted buffer 参数混入非 StreamCore 内核对照；Tsubasa 使用包内 `upstream/` 的 `tsubasa-v314.72` 与 `yamabiko-v314.72` 二进制（SHA 见 §3.1）。隔离 netem 只造 `lo` + 占位 `lfair0`（`198.51.100.1`），不会访问外网/DNS；这正是 Xray 不能走隔离模式、必须 routed 的原因。若本包首次运行需要，可先用 4/1 MiB、0% 做一条 T1/Tsubasa 暂存冒烟，但它不是 formal 行，额外耗时不计入上表。

### 5.4 Xray routed：W2c（20 ms）与 W3c（120 ms）

**执行前置条件**：先做 routed smoke（4/1 MiB、0% loss、seed1，`--timeout-seconds 90`），并验证 valid、精确字节/SHA、`netem.Topology == "routed-veth-nat"` 与 TeardownError 为空。只有 smoke 通过且官方 Xray 已在 §4 完成 SHA 校验，才允许继续 formal Xray 行；失败则 Xray 子窗整体记 BLOCKED/SKIPPED，不要把 smoke 失败冒充 Xray 吞吐。原始 JSON 的 netem 字段是 PascalCase `Topology`（W1 曾因脚本查小写 key 误打印 None），下面校验兼容两种拼写：

```bash
RTT=20
SMOKE_LABEL=W2c_smoke_routed_r1
sudo env DOTNET_ROOT="$DOTNET_ROOT" "$DOT" "$DLL" run --arm proxy \
  --transport-shape tcp-netem --netem-routed --netem-resolve-host www.microsoft.com \
  --runner "$ROOT/runners/xray-vless-reality.linux-arm64.runner.json" --upstream-dir "$ROOT/tmp/xray-official" \
  --rtt-ms "$RTT" --loss-pct 0 --mbps 100 --queue-kib 1024 --bytes-mib 4 --warmup-mib 1 --chunk-kib 64 \
  --seed 1 --timeout-seconds 90 --label "$SMOKE_LABEL" \
  --out "$OUT/matrix/$SMOKE_LABEL.json" --run-dir "$OUT/runs/$SMOKE_LABEL" \
  > "$OUT/logs/$SMOKE_LABEL.stdout" 2>&1
SMOKE_RC=$?
echo "SMOKE_RC=$SMOKE_RC" | tee -a "$OUT/logs/xray-gate.txt"
python3 - "$OUT/matrix/$SMOKE_LABEL.json" <<PY
import json, sys
p = sys.argv[1]
d = json.load(open(p))
netem = d.get("netem") or {}
topo = netem.get("topology") or netem.get("Topology")
valid = d.get("valid", d.get("Valid"))
ok = bool(valid) and topo == "routed-veth-nat"
print("SMOKE_OK" if ok else "SMOKE_FAIL", "valid=", valid, "topology=", topo)
raise SystemExit(0 if ok else 1)
PY
echo "SMOKE_CHECK_RC=$?" | tee -a "$OUT/logs/xray-gate.txt"
```

仅当上面打印 `SMOKE_OK` 且 `SMOKE_CHECK_RC=0` 才执行 formal 循环。W2c 循环（W3c 改 `RTT=120`、`WIN=W3c`），每 rep 的 loss 顺序 10/15/20：

```bash
RTT=20
WIN=W2c
for rep in 1 2 3; do
  for loss in 10 15 20; do
    run_xray "${WIN}_L${loss}_xray_r${rep}" "$rep" "$loss"
  done
done
```

边界：routed veth+NAT 只用于 REALITY 外部握手与目标解析，payload 仍经 loopback 代理端口由 tc 整形；veth 上的外部握手流量不受整形。Xray 行不能与 T1/Tsubasa 的内核全路径 netem 混为同一 CPU/netem 口径。上一 W1 收尾窗口已用 candidate42 platform runner 对非 Xray runner 验证过 routed netem 冒烟（SMOKE_RC=0，JSON netem.Topology=routed-veth-nat，清理后无残留），但 **Xray REALITY 的实际 routed smoke 尚未执行**，官方 Xray 文件也仅完成本地 hash 校验。

## 6. 执行节奏与切窗

- 每个窗口只开自己 root；一次 A1 只允许一个性能任务占用机器。GO 后先记录 pre-state、暂存并核对 hash，再 `nohup bash "$ROOT/run-<subwindow>.sh" > "$ROOT/out/logs/<subwindow>.nohup" 2>&1 < /dev/null &`，用 `tail`/轮询读取；不要用会触发 120s SSH 超时的前台命令。
- 每个子窗都有 `CUTOFF_EPOCH`：到点不再启动新 run，记录 `SKIP_CUTOFF`，保留此前结果；不要把未运行的行算成失败或重试补造。若硬窗口到点仍有未跑组合，立刻归档并报部分完成，等下一个 GO。
- 单次 run 的失败不自动重试，保留 JSON/stdout/run-dir；`valid=false`、超时、runner 启动失败都按原样计入。若整窗因环境/二进制失败，报告 BLOCKED，不伪造 formal 数值。
- 建议顺序：W2a→W2b→W2c（smoke 先）→W3a→W3b→W3c；lead 可按 A1 队列调整顺序，但每窗都需要独立 GO；本准备阶段不登录 A1。

## 7. 清理与回传（CLEANUP_OK）

子窗结束或被 cutoff 截断后，归档输出并回传；sudo 运行的 JSON/run-dir 可能属 root，先改回自己的 uid 再打包：

```bash
sudo chown -R "$(id -u):$(id -g)" "$OUT"
RESULT_TAR="/tmp/streamcore-gate-w23-results-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
tar -czf "$RESULT_TAR" -C "$ROOT" out
sha256sum "$RESULT_TAR" | tee /tmp/streamcore-gate-w23-result.sha256
# 从控制端 scp 回传并核对 sha256；确认回传成功后再删除远端结果 tar 与 root
case "$ROOT" in /tmp/streamcore-gate-w23-*) ;; *) echo "refuse unexpected ROOT"; exit 1;; esac
sudo rm -rf -- "$ROOT" "$RESULT_TAR"
```

删除前确认 `$ROOT` 是自己的唯一路径；共享 pinned cache（尤其 HY 源与旧的 Xray cache）、其他 agent 的 root 和 netns 绝不删除。自己的 `uploads/xray` 位于 `$ROOT` 内，随 root 一并删除；Xray 二进制未提交/未打包，远端也不得留下副本。

清理后记录 post-state，并在所有检查通过后才写 `CLEANUP_OK`：

```bash
ROOT=/tmp/streamcore-gate-w23-<STAMP>
POST=/tmp/streamcore-gate-w23-post-state-$(date -u +%H%M%SZ).txt
{ date -u; echo "ROOT_GONE=$([ ! -e "$ROOT" ] && echo yes || echo no)"; echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"; echo "netns_begin"; ip netns list; echo "netns_end"; ip -o link show | grep -E "lfair|lfh|lfn" || true; (sudo iptables -t nat -S 2>/dev/null | grep -i lfair || true); (sudo nft list tables 2>/dev/null | grep -i lfair || true); ps -eo pid,user,args | grep -E "Lingran.FairBench|tsubasa-tun|yamabiko|hysteria-linux-arm64|xray" | grep -v grep || true; df -BG /; } | tee "$POST"
```

（`POST` 必须落在 `/tmp` 下并使用自己的唯一名字，不能写进已删除的 `$ROOT`；回传该文件作为 post-state。检查项：`ROOT_GONE=yes`、`ip_forward` 回到 pre-state（通常 1）、`ip netns list` 无自有 `lfair-*`、无自有 `lfair/lfh/lfn` link、无自有 NAT 规则、无自有进程、磁盘正常。）

回传证据应包含：`out/matrix/*.json`、`out/runs/` 日志、`run-order.log`、`manifest-check.log`、`staged-sha256.txt`、pre/post-state、result tar 的 SHA；再生成逐行 CSV/分组中位数并明确有效/失败/跳过数量。

## 8. 本轮本地验证与未测边界

- 本地已做（重建后 r2）：未授权清理后，根据保留的提交对象重新发布：candidate42 来自 `42e16792805eb41afc72703cac564c73423de251`，cab62 来自 `cab62dd791a598b4128017c6e07108576e99c2e6`，均为 `dotnet publish -c Release -r linux-arm64 --self-contained true -p:NuGetAudit=false -p:PublishReadyToRun=false` 的 CLI+ServerHost；FairBench 来自恢复后的分支提交 `1b92d272`（framework-dependent linux-arm64 publish）。Tsubasa/Yamabiko 仅从保留的 `pkg2-assets/upstream` 复制两个已核对二进制（该目录虽含官方 Xray，但未复制进包；最终 tar 内 xray/HY 二进制计数 0）。生成 LF manifest 并逐文件校验 **1706/1706**；归档条目 1725；官方 Xray 副本 size/hash 复核通过；recipe JSON 通过解析；runbook 的 9 个 bash 代码块通过 `bash -n`。产品与 FairBench DLL 的 SHA-256 因清理后重新发布而不同于 W1 记录（commit 源码与功能未变，文件大小一致），本文件 §3.1 已改为 r2 实测值，W1 原始结果不改写。
- 本地未做/不能做：W2/W3 的任何 A1 运行；Xray REALITY routed 冒烟；Tsubasa/T1 在最终包上的新运行；Linux netns/iptables/nft 运行时（本机 Windows）。本文件命令通过 `bash -n` 静态语法检查，但未在 A1 执行；窗口时间为外推/估计，不是 A1 实测。
- Xray 的实际 REALITY 吞吐与路由行为、T1/Tsubasa 高丢包正式结果均待 lead GO 后获取；W1 收尾窗口只验证了 routed netem 的非 Xray 路径，不等于 Xray 已通过。
- 本地与归档原始结果保持在共享报告目录，不提交 A1 原始 JSON（除非 lead 要求）；提交仓库仅包含 C#/JSON/文档，无外部二进制、无真实 IP/密钥/token。

## 9. 下一步

1. 等 lead 给 W2/W3 的独立 GO、允许窗口和 cutoff；本轮不登录 A1。
2. GO 后上传并核对包与官方 Xray SHA，记录 pre-state，按 §4/§5 执行 Xray routed smoke，再按子窗顺序运行；每窗用 nohup/poll 和 cutoff。
3. 每窗归档回传并核验清理（CLEANUP_OK），把实际有效运行数、失败/跳过数、原始文件 SHA 和窗口耗时报给 lead；不伪造任何 A1 数字。

