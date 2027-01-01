# C1 发布门禁 Linux x86_64 主机运行手册（最小可执行运行包；非门禁结论声明）

状态：仅离线准备（2027-01-01，分支 `v1/agent/anti-detect-r3`，基线 `fe27e207`）。没有 manifest 获批，没有 custodian/R1/R2，也没有执行过任何 C1 捕获。提供给 C1 的 E2 主机经实测不满足代码硬门禁（2 vCPU、951 MiB 内存）；见第 2 节。本文件及英文对应文件是供人类 lead 在一台合规、已授权、独占的 Linux x86_64 主机上执行的要求与命令；它绝不生成批准或结论。English: [HOST-RUNBOOK-LINUX-X64.md](HOST-RUNBOOK-LINUX-X64.md).

## 1. 当前 harness 强制的主机硬门禁

| 门禁 | 精确要求（源码位置） | E2 实测（2027-01-01 16:25 UTC） |
| --- | --- | --- |
| 操作系统 / 架构 | Linux x86_64（`gate.py:196,1783,1920`；`x86_64`/`amd64` 规范化） | Ubuntu 26.04.1 LTS，内核 `7.0.0-1015-oracle`，x86_64：通过 |
| CPU | `platform.cpu_count` 必须为整数且 `>= 4`（`gate.py:61,198-199`），并且必须等于宿主真实 `os.cpu_count()`（`pilot.py:651-654`，在 `gate.py:1927-1928,1788` 校验）。严禁伪造该字段。 | 2 vCPU AMD EPYC：**不通过**（`platform.cpu_count must be an integer >= 4`）。 |
| 可用内存 | 基线及负载期间 `MemAvailable >= 4 * 1024^3` 字节（`pilot.py:434,575,593-597`；smoke 在 `gate.py:1929-1930` 之前校验）。失败类型为 `low_mem_available`。README 资源计划建议捕获主机配置 16–32 GB 内存。 | `MemTotal` 951 MiB、`MemAvailable` 约 243 MiB、`SwapTotal` 2047 MiB（已用约 1006 MiB）：**不通过**，物理上不可能达到 4 GiB。 |
| 磁盘 | 根盘可用空间必须至少为 `budget.hard_disk_cap_bytes + budget.disk_reserve_bytes`（`gate.py:1792-1794`）；保留常量为 25 GiB（`pilot.py:99`）。smoke 还要求根盘可用 `>= 4 GiB`（`gate.py:71,1932`）。`runtime.deploy_root` 和 `output_root` 必须是绝对路径且不以 `/tmp` 开头（`gate.py:230-234`）。 | 根盘可用 39 GiB（满足 25 GiB 保留）；`/tmp` 是 476 MiB tmpfs（不可用于 deploy/output）。 |
| 安静宿主 / 负载策略 | 基线 loadavg1 `<= max(1.5, 0.5*ncpu)`，PSI some avg10 CPU/IO/memory `<= 5/10/5`；负载期间 loadavg1 `<= max(2.0, 0.75*ncpu)`、PSI `<= 10/20/10`、CPU busy `< 85%`、无 bench-lab 进程、swap free 不得下降；任何异常都失败关闭（`pilot.py:561-577,588-633,657-694`）。`runtime.host_load_policy` 必须与 `host_load_limits(cpu_count)` 完全相等（`gate.py:235-236`）。 | `warp-svc`（约占 37% 内存）、`cloudflared`、`s-ui` 等服务在运行；swap 已用约 1 GiB；可用内存远低于 4 GiB：**不能作为安静捕获主机**。 |
| 权限与工具 | gate 捕获/smoke 必须以 root 运行（euid 0；CAP_NET_ADMIN 与 CAP_NET_RAW；`gate.py:1784,1919`）。`ip`、`tcpdump`、`openssl` 必须在 PATH 中；`capture.tcpdump_bin` 必须是存在的文件；`/var/run/netns` 必须存在；`/sys/class/net/<platform.ns_uplink>` 必须存在（`gate.py:1795-1801`）。Python 依赖见 `requirements.txt`（numpy、scipy、lightgbm、cryptography、scikit-learn；在批准环境中用 `pip freeze` 固定精确版本）。 | 缺失：.NET SDK、`tcpdump`、`conntrack`、`pip3`、numpy、scipy、lightgbm、scikit-learn。已有：Python 3.14.4、`cryptography`、`ip`、`tc`、`openssl`、`nft`、`iptables`、`unshare`、`nsenter`、`ss`、curl/wget。 |
| 路由拓扑 | `path.kind = routed_external_peer`；`path.peer_host == path.target_host` 必须为非回环 IPv4；目标 TCP 与 UDP 端口必须不同（`gate.py:239-255`）。`platform.gateway_ip` 必须为 `prefix_len` 子网内的非回环 IPv4（`1..30`）；`platform.ipv4_pool` 必须包含至少 `normal.slots` 个该子网内唯一、非回环且不等于网关的地址（`gate.py:200-224,328-329`）。`peer.namespace` 为 `null` 或已预先创建、且不以 `c1g-` 开头的 netns 名称；为 `null` 时 `peer_host` 必须是宿主本地 IPv4（`gate.py:490-505,1804-1810`）。S2/U2/target 的监听端口必须互不冲突。 | 单 VM 网络接口，已有 WireGuard 与 Cloudflare WARP 服务；未创建也未测试隔离对端拓扑。本审计不修改现有宿主网络。 |

下文的 `gate.py` 位于 `eng/anti-detect-c1/c1/gate.py`；`pilot.py` 位于 `eng/anti-detect-c1/c1/pilot.py`。

## 2. E2 前态与结论（通过 SSH 记录，未执行捕获）

2027-01-01 16:25 UTC 通过 SSH 以一个具备 sudo 权限的普通用户记录（`sudo -n true` 通过；端点和实测 hostname 不提交入库）：Ubuntu 26.04.1 LTS，x86_64，2 vCPU，load average 约 1.07/0.86/0.74，`MemTotal` 951 MiB，`MemAvailable` 约 243 MiB，swap 2047 MiB 且已用约 1006 MiB；根文件系统总计 48 GiB / 可用 39 GiB；`/tmp` tmpfs 476 MiB；`/home/ubuntu` 下已有 root 所有、名称含字面反斜杠的目录未被触碰；没有 git 检出。`warp-svc`（约占 37% 内存）、`cloudflared`、`s-ui`、snapd 等服务在运行。harness 会在任何 peer 或捕获开始前拒绝该主机：CPU 数量低于硬下限 4，且总内存低于 4 GiB `MemAvailable` 下限。把 manifest 改成声称 4 核或 4 GiB 属于伪造，禁止。因此 E2 仅在资源和 T2 协调允许时用于轻量现有 Python harness 单测/证据核对，它不是 C1 捕获主机。已将准确代码行和数值报告给 lead。

## 3. 人类 lead 在 smoke 或捕获前必须提供的输入

| 输入 | 必需内容与校验 |
| --- | --- |
| 治理哈希 | `governing.plan_v1_2_sha256` 与 `governing.c1_design_sha256` 必须等于 `c1/common.py`/`c1/gate.py` 中的冻结常量；`governing.preregistration_path` 是非占位符路径，`governing.preregistration_sha256` 是 `RELEASE-GATE-PREREGISTRATION.md` 冻结内容的 64 位十六进制 SHA-256。冻结副本与哈希由 lead 拥有。 |
| Evaluator 冻结 | `evaluator.commit` 是精确 git SHA；`evaluator.files` 冻结全部 `c1/**/*.py`（哈希 + 字节数），包括 `gate.py:72-76` 列出的全部 15 个关键文件。`verify_gate_code_freeze` 拒绝缺失、多余或被修改的文件。`--code-root` 必须指向一个 LF 精确、根目录含 `c1/` 的目录（此处为 `eng/anti-detect-c1`）。未来任何 harness Python 编辑都必须重新冻结。 |
| S2 候选产物 | 由发布流水线/lead 从精确 Lingran 提交在 Linux x86_64 上构建，并置于 `runtime.deploy_root` 下（示例 `/home/ubuntu/c1-release/`）。manifest 需要 `artifacts.candidates.S2.commit`、归档 SHA-256，以及非空 `binaries` 表（相对路径 -> `{sha256, bytes}`），覆盖所有使用的可执行文件/库，至少包括客户端入口和 `peer.s2.server_binary`。本代码树示例启动命令：`/home/ubuntu/c1-release/bin/lingran run --config /home/ubuntu/c1-release/config/s2-client.json --trust-root /home/ubuntu/c1-release/config/root.pem`；服务端二进制由 harness 按 `Lingran.ServerHost serve --config <deploy>/<server_config> --allow-external-certificate-files` 调用，token 签发按 `Lingran.ServerHost token issue --store <token_store_dir> --label <token_label> --lifetime-days <n>` 调用（`gate.py:1118,1290`）。 |
| U2 上游产物 | 由 lead 提供官方上游 `tsubasa-tun`/`yamabiko` Linux x64 二进制到 `deploy_root`；本仓库不提交上游或驱动二进制，也不复制上游源码。manifest 需要 `artifacts.candidates.U2`（commit、归档 SHA-256、binaries）和 `artifacts.upstream`（version、归档 SHA-256、binaries，包括 `peer.u2.server_binary` 及任何原生库）。客户端启动命令必须引用生成的 `config/u2-yamabiko.toml` 并使用环境引用 `TSUBASA_PASSWORD: ENV:TSUBASA_PASSWORD`；服务端按 `-mode server -listen ... -tun ... -tun-addr ... -fec -streams -transport udp` 调用（`gate.py:1303-1304`）。冻结前需核验实际上游资产 CLI 参数。 |
| 全新 deploy 布局 | 使用全新目录，例如 `/home/ubuntu/c1-release/`（不能位于 `/tmp`），位于持久文件系统，`results/` 尚不存在，且 harness 生成路径均不存在：`peer.s2.server_config`、`client_config`、`root_cert`、`pki_dir`、`token_store_dir`、`peer.u2.client_config`。harness 以独占创建写入这些路径并拒绝复用。建议：`bin/` 放冻结二进制，`lib/` 放原生库，`config/` 与 `runtime/` 作为生成路径父目录。 |
| 角色 / 独立性 | `custodian`：非占位符的 `name`、`key_delivery`（带外交付）、`holds_labels_until_adjudication: true`；custodian 必须独立于 S2 作者和红队，保管 Fernet 密钥（32 字节十六进制，仅通过 `C1_CUSTODIAN_KEY_HEX` 注入）与密封标签直至所有提交锁定。`red_team`：互不相同的非占位符 `r1_name`、`r2_name`，`protocol_document_sha256`（冻结红队协议文档的 64 位十六进制 SHA-256），`independent_of_candidate_authors: true`，`blind_before_unblinding_attested: true`。R1 复现 evaluator 的 holdout 分数、校准分数、阈值与指标；R2 仅在 D 上训练自己的盲检测器，在揭盲前冻结并签署 B 上的分数与校准分数。`validate_gate_manifest` 不接受占位符或虚构身份（`gate.py:452-468`）。 |
| 时间窗与批准 | `window_request` 包含 `earliest_start_utc`、`latest_end_utc`、`max_duration_hours <= 168`；`approval_request` 只是四字段模板（`schema=c1-release-gate-approval-v1`、`decision=APPROVE_C1_GATE_CAPTURE`、`gate_status=C1_GATE_CANDIDATE`、非占位符 `scope`），绝不是批准本身。发布 lead 之后另发独立的精确哈希批准 JSON：`approved_manifest_sha256`、`granted_by`、`granted_at_utc`、完全一致的 `scope`、五个标志全为 true（`host_exclusive_confirmed`、`no_gate_verdict_claim_acknowledged`、`frozen_artifacts_accepted`、`custodian_and_redteam_assignments_accepted`、`exact_manifest_only`），且 `granted_window_utc` 位于请求范围内并包含当前时间（`gate.py:663-694`）。harness 代码绝不写批准文件。 |

### Manifest 字段清单（失败关闭取值）

- `platform`：`os: "linux"`、`arch: "x86_64"`、真实 `hostname`、真实 `cpu_count >= 4`、实际 `ns_uplink`、`prefix_len` 1..30、非回环 `gateway_ip`、`ipv4_pool` 长度 >= `normal.slots`。
- `runtime`：绝对且非 `/tmp` 的 `deploy_root`；`output_root` 必须等于 `<deploy_root>/results`；`host_load_policy` 必须精确等于 `host_load_limits(cpu_count)` 返回的 JSON。
- `path`：`kind: "routed_external_peer"`、`peer_host == target_host` 非回环 IPv4、互不相同的 `target_tcp_port` 和 `target_udp_port`（1..65535）。
- `candidates`：恰好 `S2` 和 `U2`；绝对路径 `launch_cmd[0]` 位于 `deploy_root` 下并列入该候选冻结 binaries；`proxy_host: "127.0.0.1"`；`proxy_port` 互不相同；`ready_timeout_s` 5..120；env 值为非占位符字面量或 `ENV:NAME` 引用。S2 env 必须通过 `ENV:<token_env>` 引用签发的 token；U2 env 必须引用 `ENV:<password_env>`。
- `capture`：`isolation: "per_session_netns"`、`vantage: "client_edge_macvlan"`、`snaplen: 96`、`orig_len_preserved: true`、`keep_audit_pcap: false`、`buffer_kib >= 4096`、`post_worker_drain_s: 0.5`、`bpf_template: "ip and host {client_ip} and host {peer_host}"`、`fresh_candidate_process_per_session: true`、`require_kernel_drops_zero: true`、`tail_gap_gate_condition: false`、`max_block_attempts` 2..5、绝对路径 `tcpdump_bin`。
- `peer`：恰好包含 `bind_host`、`namespace`、`s2`、`u2`；`bind_host` 为 `0.0.0.0` 或非回环 IPv4。`s2` 恰好包含 `server_binary`、`listener_port`、`server_config`、`client_config`、`root_cert`、`pki_dir`、`token_store_dir`、`token_label`、`token_lifetime_days`、`token_env`、`ready_timeout_s`；`u2` 恰好包含 `server_binary`、`listener_port`、`client_config`、`password_env`、`tun_name`、`tun_addr`、`ready_timeout_s`。所有生成路径为全新相对路径，互不相同且不得与冻结产物冲突；所有监听端口互不相同。`gate.py:490-570`。
- `tunnel`：`candidates: ["S2","U2"]`、`workloads: ["W1",...,"W6"]`、`rounds: 15`、`per_cell_per_round` 为 4（最低档）或 8（目标档）、整数 `seed`。
- `normal`：`total` 为 30000 或 50000、`rounds: 15`、`observation_s: 30.0`、冻结的五个 profile 及其顺序、`slots` 1..64、整数 `seed`、`rate_cap_version: "normal-shared-bucket-v2"`、精确冻结速率上限（web 0.35、streaming 0.45、bulk 0.40、conferencing 0.25、api 0.40 Mbit/s）、`udp_port` 等于生成配置所用目标 UDP 端口。
- `budget`：五个 profile 的 `measured_profile_bytes`（均 > 0）、W1..W6 的 `measured_tunnel_bytes`（>= 0）、实测的 `smoke_sessions_per_profile >= 3`（不得猜测）、`wire_overhead_factor` 1.0..1.25、`safety_headroom_fraction` 0.10..0.50、正的 `hard_transfer_cap_bytes` 与 `hard_disk_cap_bytes`（测试 fixture 使用 128 GiB 策略上限；需选真实上限）、`disk_reserve_bytes`、`projected_disk_bytes_target >= 0`；目标投影和所需余量必须满足。实测字节数必须来自 smoke 输出，不能编造。
- `artifacts`：恰好包含 `candidates`（`S2`/`U2`）和 `upstream`；每项按适用情况提供 commit/version、64 位十六进制归档 SHA-256、非空 binaries 表（每个二进制含 64 位十六进制 SHA-256 与非负整数字节数）。
- `custodian`、`red_team`、`window_request`、`approval_request` 如上述。未知顶层键与占位符值会被递归拒绝。

## 4. 合规且已授权主机上的顺序命令

请从精确提交的检出运行，并确保 LF 精确的 evaluator 目录可用。在隔离环境安装 Python 依赖，并把 `pip freeze` 记入运行记录。本任务不编辑 harness Python；若 harness 不支持收敛后的传输，见第 6 节。

```bash
cd /home/ubuntu/lingran/eng/anti-detect-c1
python3 -m venv /home/ubuntu/c1-venv
/home/ubuntu/c1-venv/bin/pip install -r requirements.txt
/home/ubuntu/c1-venv/bin/pip freeze > /home/ubuntu/c1-work/pip-freeze.txt
/home/ubuntu/c1-venv/bin/python -m unittest discover -s tests -v
```

1. **Smoke 测量（NOT_A_GATE，冻结前）。** 草稿必须包含有效的运行字段（`schema`、`mode`、`gate_status`、`run_id`、`governing`、`platform`、`runtime`、`path`、`candidates`、`capture`、`tunnel`、`normal`、`peer`、`evaluator`、`artifacts`）；budget/角色/window/approval 在 smoke 中故意不要求，若包含则不得为占位符。它仍会校验 evaluator 冻结、产物、宿主 CPU/内存/负载以及真实 peer 进程。请在独占主机上以 root 运行，并在 `deploy_root` 下使用不同于 `results/` 的全新输出目录：

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate smoke \
  --manifest-draft /home/ubuntu/c1-work/manifest.smoke-draft.json \
  --deploy-root /home/ubuntu/c1-release \
  --out /home/ubuntu/c1-release/smoke-20270101-a \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --sessions-per-profile 3
```

Smoke 通过真实路由/tcpdump 路径运行 15 个 normal 会话（5 个 profile x 3）和 12 个 tunnel 会话（S2/U2 x W1..W6 x 1）。成功写入 `gate-smoke-measurements.json`，状态为 `C1_GATE_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`；任何失败写入 `gate-smoke-error.json`（`final=false`）并退出 2。Smoke 不是门禁，不能满足 H1–H6/C1，输出目录不得复用或放在 `runtime.output_root`。

2. **补全并冻结完整 manifest。** 使用 smoke 的 `recommended_manifest_fields`（`measured_profile_bytes`、`measured_tunnel_bytes`、`smoke_sessions_per_profile`），加上选定的 wire factor/余量、真实上限、真实角色、独立性声明、时间窗请求、批准请求模板与真实产物。重新计算覆盖所有 `c1/**/*.py` 的 evaluator 冻结。然后校验并计算哈希：

```bash
sha256sum /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate validate --manifest /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate plan --manifest /home/ubuntu/c1-work/manifest.json --out /home/ubuntu/c1-work/plan-<run_id>
```

`validate` 输出确定性投影（会话数、线字节、预计纯观测小时）；`plan` 在全新 plan 目录写入带哈希的 schedule。不要复用 plan 目录或 output root。

3. **Lead 签发批准。** 发布 lead 审核精确 manifest SHA-256 后，按第 3 节签发独立批准 JSON。该文件不能由 agent 或 harness 生成。

4. **宿主 preflight**（root，当前时间在批准的窗口内）：

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate preflight \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

Preflight 校验批准哈希/scope/标志/窗口、evaluator 冻结、产物哈希、真实 hostname/架构/CPU 数、root 权限、基线负载/内存/磁盘、必需工具、`/var/run/netns`、uplink、peer namespace/宿主 IP，以及生成路径不存在。任一检查失败即失败关闭。

5. **捕获候选**（root、独占主机、在批准窗口内；不得同时运行其他测试或 TUN/基准工作）：

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate run \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --plan-dir /home/ubuntu/c1-work/plan-<run_id> \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

退出码 0 写出捕获候选（`capture-summary.json`、`capture-ledger.json`、`features/all.jsonl`），状态为 `C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT`。任何异常/失败写入 `final=false` 的 summary 并以 2 退出。原始结果应保留在 `tmp/` 之外，且绝不编辑冻结证据。

6. **托管包与红队交接。** Custodian 带外提供 `C1_CUSTODIAN_KEY_HEX`（绝不写入 argv/日志/仓库）；evaluator 构建并校验加密的 D/B/custodian 包，然后准备交接输出：

```bash
sudo env C1_CUSTODIAN_KEY_HEX="<injected out of band>" /home/ubuntu/c1-venv/bin/python -m c1.package build \
  --manifest /home/ubuntu/c1-work/manifest.json --approval /home/ubuntu/c1-work/approval.json \
  --capture-dir /home/ubuntu/c1-release/results/<capture-dir> --out /home/ubuntu/c1-work/package \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 --deploy-root /home/ubuntu/c1-release
/home/ubuntu/c1-venv/bin/python -m c1.package verify --package-dir /home/ubuntu/c1-work/package \
  --manifest /home/ubuntu/c1-work/manifest.json --approval /home/ubuntu/c1-work/approval.json \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 --deploy-root /home/ubuntu/c1-release
/home/ubuntu/c1-venv/bin/python -m c1.package handoff --package-dir /home/ubuntu/c1-work/package --out /home/ubuntu/c1-work/handoff
```

包状态只由已校验的捕获 ledger/schedule/manifest/approval/代码/产物推导，并始终为 `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM`，绝不构成结论。Evaluator 用 `python -m c1.cli train --dev D/features.jsonl --out <model-dir>` 训练，并用 `python -m c1.cli evaluate ... --enforce-minima --gate-requested` 对盲 B 评分一次；R1/R2 独立提交与裁决使用冻结交接协议（`HANDOFF-REDTEAM.md`、`python -m c1.cli adjudicate ...`）。Custodian 标签、校准分数、独立 R1 复现、揭盲前盲 R2 评分/签署以及独立评审仍全部必需；本运行手册不提供其中任何一项。

## 5. 时间与资源计划（诚实说明）

- 目标档：50,000 个 normal 会话和 1,440 个 tunnel 会话；最低档：30,000 个 normal 和 720 个 tunnel。两档都要求 15 轮和冻结的逐 workload 观测时长。
- `_validate_budget` 按纯观测计算：normal 为 15 轮 `sum(ceil(round_count / slots) * 30 s)`；tunnel 为 `sum(sessions_per_workload * max_observation_s(W))`，W1..W6 分别为 30、120、90、30、60、90 秒。目标档为 **28 小时 tunnel** 加 **32 slots 下 13.125 小时 normal**（**64 slots 下 6.625 小时**）= **41.125 小时**（或 64 slots 下 **34.625 小时**）纯观测，不含安装、重试、peer 启动与分析。最低档为 **14 小时 tunnel** 加 32 slots 下 **7.875 小时 normal**（64 slots 下 **4 小时**）= **21.875 小时**（或 64 slots 下 **18 小时**）。批准窗口上限为 168 小时，且必须覆盖安装与任何重试；若捕获超出批准窗口，harness 失败关闭。
- README 资源计划：捕获主机 4–8 vCPU / 16–32 GB RAM，训练主机 8–16 vCPU / 32 GB RAM，隔离红队 VM，约 100 GB 磁盘与约 100 GB 传输预算。代码对 smoke/捕获的硬下限为 4 vCPU 与 4 GiB 可用内存，但完整目标档捕获与训练需要更大的主机；4 vCPU/4 GiB 主机不保证实际可完成。
- E2（2 vCPU、总内存 951 MiB）连代码硬下限都无法通过。停止/缩减其他服务也不能增加物理内存或 CPU。真实 C1 smoke 或捕获前需要一台替换或升级后的、已授权的 Linux x86_64 主机。

## 6. Harness 与样本可比性缺口（声明任何结论前必读）

- **当前 harness 不适用于收敛后的默认传输。** `_generate_peer_assets` 目前硬编码 S2 `quicStream.profile = "http3Exit"`、`lookProfile = "u2Look"`（`gate.py:1071-1088`），S2 readiness 期待日志 token `http3Exit|alpn=h3`（`gate.py:1291-1296`），S2 客户端配置也是生成的 H3 客户端配置。它没有 `StreamCoreV1`（ALPN `ts1-streamcore/1`）或 T1（`tlsTcpV1`、ALPN `ts1-tls-tcp/1`、TCP+TLS）的配置/readiness/worker 路径。主线收敛后 StreamCoreV1 成为 UDP 默认、T1 成为 TCP 回落；因此用此 Python 代码树运行门禁只会测试旧 H3/u2Look S2 候选，不得作为 StreamCoreV1/T1 证据报告。适配 harness 需要允许编辑 `.py` 的任务：增加按 profile 生成 S2 配置（streamCoreV1/tlsTcpV1）、正确的 readiness 日志与监听/TCP-UDP 处理、worker/引导适配、聚焦测试，并重新冻结 `evaluator.files`。本分支被禁止编辑 `.py`/`.sh`，因此该适配有意未做。
- **旧的 Tsubasa 冻结样本已不可用。** `tmp/v1.0.0-run` 报告、冻结包和归档在磁盘耗尽重建中丢失；`650bcc98`、`f955a02b`、`4fa40b8f` 等历史哈希仅供溯源/已作废，不能作为当前测量复用或比较。本运行手册不重建也不覆盖它们。
- **未产生任何 C1/LightGBM/R1/R2 证据。** E2 运行在 peer 启动前就被阻塞。离线 C# 测试和本地 LegacyV0 探针不能替代路由化 C1 语料、独立 custodian/R1/R2 或统计优势。即使在该 harness 上完成门禁候选，仍需独立评审、custodian 操作、盲 R1/R2 和冻结计划标准；本处不声明任何 H1–H6、ARM64 一致性、C1 通过或对 Tsubasa/商业工具的优势。
- **不能对旧 Tsubasa 样本断言可比性：** 在完成 harness 适配并重新冻结、以全新预注册的同主机同负载分析重跑之前，传输形态/主动探针结论无法与旧 Tsubasa 样本比较。旧候选运行于不同主机/拓扑，且不是当前 main 产物。

## 7. 相关文件

- [English runbook](HOST-RUNBOOK-LINUX-X64.md)
- [C1 预注册契约](RELEASE-GATE-PREREGISTRATION.md)
- [红队交接流程](HANDOFF-REDTEAM.md)
- [实现说明](NOTES.md)
- [英文状态页](../../docs/en/status.md) 与 [中文状态页](../../docs/zh-CN/status.md)
- [Lingran.TlsTcp 测试](../../tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs) 与 [StreamCore 宿主测试](../../tests/Lingran.ServerHost.Tests/StreamCoreServerHostTests.cs)
