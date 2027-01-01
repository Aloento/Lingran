# C1 发布门禁 Linux x86_64 主机运行手册（标准、显式低规格与 ci-small 配置；非门禁结论声明）

状态：R4（2027-01-01，分支 `v1/agent/anti-detect-r4`，基线 `d882324f`）。本 harness 现有显式 `evaluation_profile`（省略时为 `standard`，或 `low-spec`）以及适配收敛后默认传输的 S2 peer 驱动（`StreamCoreV1` 共享 UDP + `T1/TLS-TCP` 回落）。真实低规格 Linux x86_64 smoke 测量完成了 **27/27 个会话**，写出 `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`；它仅作测量，明确**不是原始 C1、不是已完成的 C1 门禁，也不是结论**。没有完整门禁 manifest 获批，没有 custodian/R1/R2，也没有执行过 30k/50k 会话门禁捕获、LightGBM 训练或打包评估。本文件与英文对应文件是供人类 lead 在一台已授权、独占的 Linux x86_64 主机上执行的要求与命令；它们绝不生成批准或结论。English: [HOST-RUNBOOK-LINUX-X64.md](HOST-RUNBOOK-LINUX-X64.md).

**ci-small 后续（2027-01-01，分支 `v1/agent/anti-detect-ci-small`，基于 main `89e235a0`）：** harness 现在还接受显式 `evaluation_profile: "ci-small"`，用于低成本统计评估（3,000 正常 + 360 隧道会话、5%/10% alpha 网格、独立的 `C1_CI_SMALL_*` 标签，并与 low-spec 相同的低资源主机门槛）。下方 standard 与 low-spec 表格不变；尚无任何 ci-small smoke、抓包、打包、模型或 R1/R2 运行。ci-small 契约、所需人工输入、时间/预算规划与执行清单见成对文档 [中文 ci-small 预注册与运行手册](../../docs/zh-CN/anti-detect-ci-small.md) / [English](../../docs/en/anti-detect-ci-small.md) 与 [README.md](README.md)。ci-small 是单独的降档档位，绝不是原始 C1，也不是 low-spec 原始语料结果。

## 1. 当前 harness 强制的主机硬门禁

| 门禁 | 标准配置（省略/默认） | 低规格配置（`evaluation_profile: "low-spec"`） | 来源 |
| --- | --- | --- | --- |
| 操作系统 / 架构 | Linux x86_64（规范化 `x86_64`/`amd64`） | 相同 | `gate.py` 平台/架构检查；`_validate_platform` |
| CPU | `platform.cpu_count` 为整数 `>= 4`，且等于宿主真实 `os.cpu_count()` | 整数 `>= 2`，且等于宿主真实 `os.cpu_count()` | `GATE_MIN_CPU_COUNT`、`GATE_LOW_SPEC_MIN_CPU_COUNT`、`_validate_platform`、preflight/smoke 实际核数校验；严禁伪造该字段 |
| 可用内存 | 基线与负载期间 `MemAvailable >= 4 GiB`；失败类型 `low_mem_available` | 基线与负载期间 `MemAvailable >= 1 GiB`；相同失败类型 | `host_load_limits`、`evaluate_host_load_baseline`、`evaluate_host_load_phase`、`LOW_SPEC_MEM_AVAILABLE_MIN_BYTES` |
| 磁盘 | `host_load_limits` 根盘下限 25 GiB；smoke 启动可用空间 `>= 4 GiB` | 根盘下限 8 GiB；smoke 启动可用空间 `>= 10 GiB` | `RESERVE_BYTES`、`LOW_SPEC_ROOT_FREE_MIN_BYTES`、`LOW_SPEC_START_FREE_MIN_BYTES`、`GATE_SMOKE_MIN_FREE_BYTES`；preflight 还要求根盘可用空间 `>= budget.hard_disk_cap_bytes + budget.disk_reserve_bytes`（由人类选择 manifest 上限），且 `deploy_root`/`output_root` 必须是不以 `/tmp` 开头的绝对路径 |
| 安静宿主 / 负载策略 | 基线 loadavg1 `<= max(1.5, 0.5*ncpu)`，PSI some avg10 CPU/IO/memory `<= 5/10/5`；负载期间 loadavg1 `<= max(2.0, 0.75*ncpu)`、PSI `<= 10/20/10`、CPU busy `< 85%`、无 bench-lab 进程、swap free 不得下降；任何异常失败关闭 | 相同 PSI/load/CPU-busy/swap/bench-lab 规则；仅 CPU 下限与内存/根盘下限不同 | `host_load_limits(ncpu, profile)`、`evaluate_host_load_baseline(..., profile)`、`evaluate_host_load_phase(..., profile)`、`_load_monitor(..., profile)`；`runtime.host_load_policy` 必须与 `host_load_limits(cpu_count, evaluation_profile)` 完全相等 |
| 权限与工具 | gate 捕获/smoke 以 root 运行（`euid 0`；CAP_NET_ADMIN/CAP_NET_RAW）；`ip`、`tcpdump`、`openssl` 在 PATH 中；`capture.tcpdump_bin` 为存在的文件；`/var/run/netns` 存在；`/sys/class/net/<platform.ns_uplink>` 存在；在批准环境中按 `requirements.txt` 固定 Python 依赖版本（`pip freeze`） | 相同 | `gate.py` preflight/smoke 检查；`requirements.txt` |
| 路由拓扑 | `path.kind = routed_external_peer`；`path.peer_host == path.target_host` 为非回环 IPv4；目标 TCP/UDP 端口不同；`platform.gateway_ip` 为 `prefix_len` 1..30 子网内的非回环 IPv4；`platform.ipv4_pool` 至少包含 `normal.slots` 个该子网内唯一、非回环且不等于网关的地址；`peer.namespace` 为 null 或预先创建（不以 `c1g-` 开头）的 netns，无 namespace 模式要求 `peer_host` 为宿主本地 IPv4；S2/U2/target 监听端口互不相同 | 相同 | `gate.py` `_validate_platform`、路径/peer 校验、preflight/smoke 检查 |

上文 `gate.py` 与 `pilot.py` 的路径位于 `eng/anti-detect-c1/c1/`。低规格配置仅降低表中主机下限并添加诚实的非原始 C1 标签；它**不改变**冻结的 workload、划分、样本数、速率上限、统计门限或结论规则。

## 2. 主机观测与真实低规格 smoke 证据

- **早先的 E2 主机（历史审计，未用于捕获）：** 2 vCPU、`MemTotal` 951 MiB、`MemAvailable` 约 243 MiB、swap 2047 MiB 且已用约 1006 MiB、根盘可用 39 GiB、`/tmp` tmpfs 476 MiB，并有其他服务运行。它连低规格内存都无法满足（951 MiB 总量低于 1 GiB `MemAvailable` 下限），仅用于在独立自建目录中运行轻量现有 Python harness 检查，结束后已删除。把 manifest 改成声称更多 CPU/内存属于伪造，禁止。
- **R4 smoke 主机（2027-01-01，网络地址与实测 hostname 不提交入库）：** 经授权并协调独占的 Linux x86_64 主机，4 vCPU，总内存 8,069,894,144 字节（约 7.52 GiB），基线 `MemAvailable` 7,410,984 kB（约 7.07 GiB），根盘可用约 62.09 GB（约 57.8 GiB），loadavg 约 0.00/0.06/0.03，swap 0，PSI 0，无竞争基准进程。它同时满足标准配置的数值 smoke 下限（4 CPU、>4 GiB 可用、>25 GiB 可用空间）与低规格下限；manifest 特意标记 `evaluation_profile: low-spec`，所有输出都带低规格标签。smoke 复用了预先创建的 peer 网络 namespace，内含路由 macvlan；上游二进制只在主机上暂存（从未提交）。
- **smoke 结果：** manifest 草稿 SHA-256 `2df6355e6d255be169d36bdc87cdff2419fa03124775d7e34d8711605d7cc508`；harness gate-smoke 阶段于 `2027-01-01T17:16:36Z` 开始、结果于 `2027-01-01T17:22:31Z` 创建（约 6 分钟墙钟）；`gate_status=C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`、`evaluation_profile=low-spec`、`final=true`、`measured_only=true`、`all_sessions_ok=true`。全部 **27/27 个会话**完成：15 个 normal（5 个 profile x 3）与 12 个 tunnel（S2 和 U2 x W1..W6 x 1），`sessions_per_profile=3`，每个会话均 `completed`、`integrity_ok`、`timed_out=false`、`errors=[]`；每会话记录携带 `evaluation_profile=low-spec` 与 `gate_status=C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1`。代码冻结 OK：17 个文件，树 SHA-256 `409dcf1a1915a88cba4d2b497890bbcb0f8cb67e4f4922dd7fe5e80e2ef8864a`；产物哈希 OK：S2 `Lingran.ServerHost` `c206bd3a7877cb2071fd8d3902f10ca2ef2522b82cb7ab2d1304a4ba9dcf38fa`、S2 `cli/lingran` `b246f0e5f1515b7bc9f510158b13e00df7ce2d5685e2c723e5af130318adfb1f`、U2 `yamabiko` `f115e27ce4f7ef3efc8d484ae1be274a30fdb21f6d9370ff587feae97bcc3abd`、上游 `tsubasa-tun` `44eabf4f4fc2ea1ae6ae4c8d534758265a02df58ad940c130fcdd203859a0fad`。
- **peer/readiness/清理证据：** 停止前真实存活就绪为 true：target TCP/UDP echo、S2（`udp_bound` true、`tcp_fallback_bound` true，ready log 含 `serve: listening`、`profile: streamCoreV1`、`streamcore: ... alpn=ts1-streamcore/1`、`tcp-fallback: carrier=T1/TLS-TCP`）和 U2（`udp_bound` true）。停止后：三个 peer 进程全部退出（`rc=0`，无存活），`processes_remaining=0`，清理错误 `[]`，生成路径全部删除且 `remaining=[]`；停止后的 `ready=false` 状态不被视为就绪。peer 是带真实 VPN/TUN 进程的真实路由对端 namespace，不是 loopback mock。
- **宿主负载证据：** 在 4 CPU 的低规格限制下采样 70 次（`mem_available_min_bytes=1,073,741,824`、`root_free_min_bytes=8,589,934,592`）。loadavg 前 0.0/0.0557/0.0317，后 0.1831/0.1963/0.0947，最大采样 0.6797；CPU 利用率总区间 3.78%，单采样区间最大 26.52%；`MemAvailable` 前 7,493,537,792、后 7,560,192,000、最小 7,217,360,896 字节（约 6.72 GiB）；根盘可用前 62,090,493,952、后 62,067,822,592、最小 62,067,785,728 字节（约 57.8 GiB）；`anomalies=[]`、`anomaly_detected=false`、`sample_errors=[]`、`monitor_thread_stuck=false`。
- **smoke 输出大小：** 总计 22,612,995 字节（约 22.6 MB），raw-shape 22,091,379 字节，特征 89,116 字节。原始证据（含 smoke manifest 副本及每会话 JSON/log/feature 文件）归档在受版本控制文件之外；仓库不提交任何主机地址、hostname、token、密钥或原始抓包。smoke manifest 副本本身不是可复用的冻结门禁 manifest。
- **成功前两次真实失败暴露并修复的缺陷：** (A) S2 顶层 cover listener 最初与 T1 回落使用相同 TCP 端口，导致 S2 以 `host.quic_stream_start_failed` 快速失败；`_s2_cover_listener_port` 现会选择跳过 target/S2/U2/proxy 端口的不同 TCP 端口，配置/readiness 测试对此断言。(B) 由 attempt tag 派生的 macvlan 会话标签包含连字符且过长，在 peer 就绪后产生 `C1Error: invalid macvlan session tag`；`_run_one_gate_session` 现传入 `secrets.token_hex(4)`，并有回归测试断言该标签约束。失败尝试不写成功测量文件，其远端输出目录已删除。
- **本次低规格 smoke 的实测字节（推荐 manifest 字段使用 profile 最大值；两个候选的 tunnel 字节总和一致）：**

| normal profile | 3 个会话值（字节） | 均值（字节） | 推荐最大值（字节） |
| --- | --- | --- | --- |
| web | 663,552; 1,105,920; 1,181,696 | 983,722.67 | 1,181,696 |
| streaming | 1,310,720 x 3 | 1,310,720.0 | 1,310,720 |
| bulk | 1,327,482 x 3 | 1,327,482.0 | 1,327,482 |
| conferencing | 472,154; 472,256; 472,407 | 472,272.33 | 472,407 |
| api | 1,493,806; 1,495,501; 1,496,524 | 1,495,277.0 | 1,496,524 |

| tunnel workload | S2 字节（1 会话） | U2 字节（1 会话） |
| --- | --- | --- |
| W1 | 0 | 0 |
| W2 | 204,800 | 204,800 |
| W3 | 2,097,152 | 2,097,152 |
| W4 | 14,500,000 | 14,500,000 |
| W5 | 2,097,152 | 2,097,152 |
| W6 | 1,048,576 | 1,048,576 |

仅在冻结目标档下使用这些 smoke 最大值，normal+tunnel 会话字节的 raw-only 下界约为 86.7 GB（约 80.7 GiB），尚未计 wire 开销、安全余量、特征/输出存储与重试；因此 smoke 主机约 58 GiB 的可用根盘不足以承载完整目标档捕获，需要更大存储或另行批准的缩减范围（尚未定义；原始 C1 语料/最低样本量保持不变）。这些是每格一会话的 smoke 观测，不能替代完整语料，也不验证可分类性。

## 3. 人类 lead 在 smoke 或捕获前必须提供的输入

| 输入 | 必需内容与校验 |
| --- | --- |
| 治理哈希 | `governing.plan_v1_2_sha256` 与 `governing.c1_design_sha256` 必须等于 `c1/common.py`/`c1/gate.py` 中的冻结常量。`governing.preregistration_path` 必须是非占位符路径，`governing.preregistration_sha256` 是权威冻结预注册内容的 64 位十六进制 SHA-256。旧 `RELEASE-GATE-PREREGISTRATION.md` 已在文档清理中从当前 main 移除，本代码树不存在；真实门禁 manifest 必须由 lead 提供冻结治理文档/路径/哈希作为依据（smoke 草稿仅把 README 哈希用作草稿标识，不构成门禁授权）。 |
| Evaluator 冻结 | `evaluator.commit` 是精确 git SHA；`evaluator.files` 冻结全部 `c1/**/*.py`（哈希 + 字节数），包括 `gate.py` 列出的全部 15 个关键文件。`verify_gate_code_freeze` 拒绝缺失、多余或被修改的文件。`--code-root` 必须指向根目录含 `c1/` 的 LF 精确目录（此处为 `eng/anti-detect-c1`）。未来任何 harness Python 编辑都必须重新冻结。R4 真实 smoke 使用代码提交 `4c308407a07285e894a7689304fd98bda13385b9`；后续纯文档提交不改 `c1/**/*.py`。 |
| S2 候选产物 | 从精确 Lingran 提交在 Linux x86_64 上构建并置于 `runtime.deploy_root` 下（示例 `/home/ubuntu/c1-release/`）。manifest 需要 `artifacts.candidates.S2.commit`、归档 SHA-256，以及覆盖所有使用可执行文件/库的非空 `binaries` 表（相对路径 -> `{sha256, bytes}`），至少包括客户端入口与 `peer.s2.server_binary`。示例启动命令：`/home/ubuntu/c1-release/cli/lingran run --config /home/ubuntu/c1-release/config/s2-client.json --trust-root /home/ubuntu/c1-release/config/root.pem`（自包含 CLI 目录构建；若放到 `bin/lingran` 也可用单文件）。服务端调用 `Lingran.ServerHost serve --config <deploy>/<server_config> --allow-external-certificate-files`，token 签发调用 `Lingran.ServerHost token issue --store <token_store_dir> --label <token_label> --lifetime-days <n>`。harness 生成的 S2 服务端/客户端配置使用 `quicStream.profile: streamCoreV1` 与 `tcpFallback: true`（同一 peer 端口上的共享 UDP + T1/TLS-TCP 回落），并在另一个顶层 cover listener 端口上监听；就绪要求日志含 `streamCoreV1`、`streamcore ... alpn=ts1-streamcore/1`、`tcp-fallback: carrier=T1/TLS-TCP`，且 peer namespace 内 UDP 与 TCP 回落端口均绑定。 |
| U2 上游产物 | 由 lead 向 `deploy_root` 提供官方上游 `tsubasa-tun`/`yamabiko` Linux x64 二进制；本仓库不提交上游或驱动二进制，也不复制上游源码。R4 smoke 使用了在仓库外按官方 SHA-256 校验的官方 v314.03 资产；manifest 需要 `artifacts.candidates.U2`（commit、归档 SHA-256、binaries）与 `artifacts.upstream`（version、归档 SHA-256、binaries，包含 `peer.u2.server_binary` 及任何原生库）。客户端启动命令必须引用生成的 `config/u2-yamabiko.toml` 并使用环境引用 `TSUBASA_PASSWORD: ENV:TSUBASA_PASSWORD`；服务端以 `-mode server -listen ... -tun ... -tun-addr ... -fec -streams -transport udp` 调用。冻结前核验实际上游资产 CLI 参数/哈希。 |
| 全新 deploy 布局 | 使用持久文件系统上的全新目录，例如 `/home/ubuntu/c1-release/`（不能位于 `/tmp`），尚无 `results/`，且以下 harness 生成路径均不存在：`peer.s2.server_config`、`client_config`、`root_cert`、`pki_dir`、`token_store_dir`、`peer.u2.client_config`。harness 以独占创建写入并拒绝复用。建议：`bin/` 和/或 `cli/` 放冻结二进制，`lib/` 放原生库，`config/` 与 `runtime/` 作为生成路径父目录。 |
| Profile 选择 | 顶层 `evaluation_profile` 可选：省略或 `"standard"` 保持原 4 vCPU / 4 GiB / 25 GiB 下限与原 `C1_GATE_*` 标签；`"low-spec"` 显式启用 2 vCPU / 1 GiB / 8 GiB 下限与 `C1_LOW_SPEC_*` 标签/notice。未知值失败关闭。低规格产物绝不能报告为原始 C1、已完成的 C1 门禁或优势结论。 |
| 角色 / 独立性 | `custodian`：非占位符 `name`、`key_delivery`（带外交付）、`holds_labels_until_adjudication: true`；custodian 必须独立于 S2 作者和红队，保管 Fernet 密钥（32 字节十六进制，仅通过 `C1_CUSTODIAN_KEY_HEX` 注入）与密封标签直至所有提交锁定。`red_team`：互不相同的非占位符 `r1_name`、`r2_name`，`protocol_document_sha256`（lead 提供的冻结红队协议文档的 64 位十六进制 SHA-256），`independent_of_candidate_authors: true`，`blind_before_unblinding_attested: true`。R1 复现 evaluator 的 holdout 分数、校准分数、阈值与指标；R2 仅在 D 上训练自己的盲检测器，在揭盲前冻结并签署 B 上的分数与校准分数。`validate_gate_manifest` 不接受占位符或虚构身份；旧 `HANDOFF-REDTEAM.md` 已从当前 main 移除，因此冻结协议须由 lead 提供。 |
| 时间窗与批准 | `window_request` 包含 `earliest_start_utc`、`latest_end_utc`、`max_duration_hours <= 168`；`approval_request` 只是四字段模板（`schema=c1-release-gate-approval-v1`、`decision=APPROVE_C1_GATE_CAPTURE`、`gate_status=C1_GATE_CANDIDATE`、非占位符 `scope`），绝不是批准本身。发布 lead 之后另发独立精确哈希批准 JSON：`approved_manifest_sha256`、`granted_by`、`granted_at_utc`、与请求完全一致的 `scope`、五个标志全 true（`host_exclusive_confirmed`、`no_gate_verdict_claim_acknowledged`、`frozen_artifacts_accepted`、`custodian_and_redteam_assignments_accepted`、`exact_manifest_only`），且 `granted_window_utc` 位于请求范围内并包含当前时间。harness 代码绝不写批准文件；即使标注低规格的门禁运行也必须具备该批准。 |

### Profile 输出状态标签

| 阶段 | 标准配置 | 低规格配置（`evaluation_profile: "low-spec"`） |
| --- | --- | --- |
| Plan | `C1_GATE_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` | `C1_LOW_SPEC_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` |
| Smoke 测量 | `C1_GATE_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` | `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` |
| 捕获候选（summary/ledger/sessions） | `C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT` | `C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1` |
| 打包状态 | `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM` | 相同包状态，但 attestation/manifest 中校验 `evaluation_profile: "low-spec"`、profile notice 与匹配的低规格捕获标签；绝不是原始 C1 证据 |

### Manifest 字段清单（失败关闭取值）

- `evaluation_profile`（可选顶层）：`"standard"`（省略时的默认值）或 `"low-spec"`；其他值被拒绝。该字段传播至 plan、会话 ledger、捕获 summary、smoke 结果、打包 attestation 与 verify 结果；plan 的 profile 必须等于 manifest 的 profile。
- `platform`：`os: "linux"`、`arch: "x86_64"`、真实 `hostname`、真实 `cpu_count`（标准 `>= 4`，低规格 `>= 2`）、实际 `ns_uplink`、`prefix_len` 1..30、非回环 `gateway_ip`、`ipv4_pool` 长度 `>= normal.slots`。
- `runtime`：不以 `/tmp` 开头的绝对 `deploy_root`；`output_root` 必须等于 `<deploy_root>/results`；`host_load_policy` 必须精确等于 `host_load_limits(cpu_count, evaluation_profile)` 返回的 JSON。
- `path`：`kind: "routed_external_peer"`、`peer_host == target_host` 为非回环 IPv4、互不相同的 `target_tcp_port` 与 `target_udp_port`（1..65535）。
- `candidates`：恰好 `S2` 与 `U2`；绝对路径 `launch_cmd[0]` 位于 `deploy_root` 下并列入该候选冻结 binaries；`proxy_host: "127.0.0.1"`；`proxy_port` 互不相同；`ready_timeout_s` 5..120；env 值为非占位符字面量或 `ENV:NAME` 引用。S2 env 必须通过 `ENV:<token_env>` 引用签发的 token；U2 env 必须通过 `ENV:<password_env>` 引用密码。
- `capture`：`isolation: "per_session_netns"`、`vantage: "client_edge_macvlan"`、`snaplen: 96`、`orig_len_preserved: true`、`keep_audit_pcap: false`、`buffer_kib >= 4096`、`post_worker_drain_s: 0.5`、`bpf_template: "ip and host {client_ip} and host {peer_host}"`、`fresh_candidate_process_per_session: true`、`require_kernel_drops_zero: true`、`tail_gap_gate_condition: false`、`max_block_attempts` 2..5、绝对路径 `tcpdump_bin`。
- `peer`：恰好包含 `bind_host`、`namespace`、`s2`、`u2`；`bind_host` 为 `0.0.0.0` 或非回环 IPv4。`s2` 恰好包含 `server_binary`、`listener_port`、`server_config`、`client_config`、`root_cert`、`pki_dir`、`token_store_dir`、`token_label`、`token_lifetime_days`、`token_env`、`ready_timeout_s`；`u2` 恰好包含 `server_binary`、`listener_port`、`client_config`、`password_env`、`tun_name`、`tun_addr`、`ready_timeout_s`。所有生成路径是互不相同且不与冻结产物冲突的全新相对路径；所有监听端口互不相同。harness 把 S2 顶层 cover listener 派生在不同于 target/s2/u2/proxy 的端口上。
- `tunnel`：`candidates: ["S2","U2"]`、`workloads: ["W1",...,"W6"]`、`rounds: 15`、`per_cell_per_round` 为 4（最低档）或 8（目标档）、整数 `seed`。
- `normal`：`total` 为 30000 或 50000、`rounds: 15`、`observation_s: 30.0`、冻结的五个 profile 及其顺序、`slots` 1..64、整数 `seed`、`rate_cap_version: "normal-shared-bucket-v2"`、精确冻结速率上限（web 0.35、streaming 0.45、bulk 0.40、conferencing 0.25、api 0.40 Mbit/s）、`udp_port` 等于生成配置所用目标 UDP 端口。
- `budget`：五个 profile 的 `measured_profile_bytes`（均 > 0）、W1..W6 的 `measured_tunnel_bytes`（>= 0）、实测的 `smoke_sessions_per_profile >= 3`（不得猜测）、`wire_overhead_factor` 1.0..1.25、`safety_headroom_fraction` 0.10..0.50、正的 `hard_transfer_cap_bytes` 与 `hard_disk_cap_bytes`（在 schema 策略内选择真实上限）、`disk_reserve_bytes`、`projected_disk_bytes_target >= 0`；目标投影和所需余量必须满足。实测字节数必须来自 smoke 输出（`recommended_manifest_fields`），不能编造；低规格 smoke 数值仍只是低规格测量。
- `artifacts`：恰好包含 `candidates`（`S2`/`U2`）与 `upstream`；每项按适用情况提供 commit/version、64 位十六进制归档 SHA-256、非空 binaries 表（每个二进制含 64 位十六进制 SHA-256 与非负整数字节数）。
- `custodian`、`red_team`、`window_request`、`approval_request` 如上述；完整门禁 manifest 必须包含它们（smoke 草稿有意不要求 budget/角色/window）。未知顶层键与占位符值会被递归拒绝。

## 4. 已授权主机上的顺序命令

请从精确代码提交的检出运行，并确保 LF 精确的 evaluator 目录可用。在隔离环境安装 Python 依赖，并把 `pip freeze` 记入运行记录。真实低规格 smoke 主机安装了 numpy，并用系统解释器运行该 Python 3 harness；完整门禁/训练环境应安装并固定全部 `requirements.txt` 依赖（numpy、scipy、lightgbm、cryptography、scikit-learn）。未经重新冻结不得编辑 harness Python；R4 树已支持收敛后的 StreamCoreV1/T1 驱动。

```bash
cd /home/ubuntu/lingran/eng/anti-detect-c1
python3 -m venv /home/ubuntu/c1-venv
/home/ubuntu/c1-venv/bin/pip install -r requirements.txt
/home/ubuntu/c1-venv/bin/pip freeze > /home/ubuntu/c1-work/pip-freeze.txt
/home/ubuntu/c1-venv/bin/python -m unittest discover -s tests -v
```

1. **Smoke 测量（NOT_A_GATE，冻结前）。** 草稿必须包含有效的运行字段（`schema`、`mode`、`gate_status`、`run_id`、`governing`、`platform`、`runtime`、`path`、`candidates`、`capture`、`tunnel`、`normal`、`peer`、`evaluator`、`artifacts`），并可设置顶层 `evaluation_profile: "low-spec"`；budget/角色/window/approval 在 smoke 中故意不要求，若包含则不得为占位符。它仍会校验 evaluator 冻结、产物、该 profile 对应的真实宿主 CPU/内存/负载策略以及真实 peer 进程。请在独占主机上以 root 运行，并在 `deploy_root` 下使用不同于 `results/` 的全新输出目录：

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate smoke \
  --manifest-draft /home/ubuntu/c1-work/manifest.smoke-draft.json \
  --deploy-root /home/ubuntu/c1-release \
  --out /home/ubuntu/c1-release/smoke-20270101-a \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --sessions-per-profile 3
```

Smoke 通过真实路由/tcpdump 路径运行 15 个 normal 会话（5 个 profile x 3）和 12 个 tunnel 会话（S2/U2 x W1..W6 x 1），并对活 peer 就绪和清理做门控。成功写出 `gate-smoke-measurements.json`：标准配置状态为 `C1_GATE_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`；低规格配置为 `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` 并带 `evaluation_profile=low-spec`/`profile_notice`。任何失败写出 `gate-smoke-error.json`（`final=false`）并退出 2。Smoke 不是门禁，不能满足 H1–H6/C1，输出目录不得复用或放在 `runtime.output_root`。

2. **补全并冻结完整 manifest。** 使用 smoke 的 `recommended_manifest_fields`（`measured_profile_bytes`、`measured_tunnel_bytes`、`smoke_sessions_per_profile`，以及 `evaluation_profile`、`host_load_policy`），再加入选定的 wire factor/余量、真实上限、真实角色、独立性声明、治理哈希、时间窗请求、批准请求模板与真实产物。重新计算覆盖所有 `c1/**/*.py` 的 evaluator 冻结。校验并计算哈希：

```bash
sha256sum /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate validate --manifest /home/ubuntu/c1-work/manifest.json
/home/ubuntu/c1-venv/bin/python -m c1.gate plan --manifest /home/ubuntu/c1-work/manifest.json --out /home/ubuntu/c1-work/plan-<run_id>
```

`validate` 输出确定性投影（会话数、wire 字节、预计纯观测小时）；`plan` 在全新 plan 目录写入带哈希的 schedule，并把低规格 plan 标记为 `C1_LOW_SPEC_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT`。不要复用 plan 目录或 output root。

3. **Lead 签发批准。** 发布 lead 审核精确 manifest SHA-256 后，按第 3 节签发独立批准 JSON。该文件不能由 agent 或 harness 生成；标准配置与低规格标注的门禁运行都必须具备。

4. **宿主 preflight**（root，当前时间在批准的窗口内）：

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate preflight \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

Preflight 校验批准哈希/scope/标志/窗口、evaluator 冻结、产物哈希、真实 hostname/架构/CPU 数、root 权限、与 profile 匹配的基线负载/内存/磁盘、必需工具、`/var/run/netns`、uplink、peer namespace/宿主 IP，以及生成路径不存在。任一检查失败即失败关闭。

5. **捕获候选**（root、独占主机、在批准窗口内；不得同时运行其他测试或 TUN/基准工作）：

```bash
sudo /home/ubuntu/c1-venv/bin/python -m c1.gate run \
  --manifest /home/ubuntu/c1-work/manifest.json \
  --approval /home/ubuntu/c1-work/approval.json \
  --plan-dir /home/ubuntu/c1-work/plan-<run_id> \
  --code-root /home/ubuntu/lingran/eng/anti-detect-c1 \
  --deploy-root /home/ubuntu/c1-release
```

退出码 0 写出捕获候选（`capture-summary.json`、`capture-ledger.json`、`features/all.jsonl`）：标准配置状态为 `C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT`，低规格配置为 `C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1`；plan/manifest profile 不一致会失败关闭。任何异常/失败写入 `final=false` 的 summary 并以 2 退出。原始结果应保留在 `tmp/` 之外，且绝不编辑冻结证据。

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

包状态只由已校验的捕获 ledger/schedule/manifest/approval/代码/产物推导，为 `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM`，并携带 manifest 的 evaluation_profile/notice；它绝不是结论，低规格也不是原始 C1 证据。Evaluator 用 `python -m c1.cli train --dev D/features.jsonl --out <model-dir>` 训练，并用 `python -m c1.cli evaluate ... --enforce-minima --gate-requested` 对盲 B 评分一次；R1/R2 独立提交与裁决使用 lead 提供的冻结协议及 `python -m c1.cli adjudicate ...`。Custodian 标签、校准分数、独立 R1 复现、揭盲前盲 R2 评分/签署以及独立评审仍全部必需；本运行手册不提供其中任何一项。

## 5. 时间与资源计划（诚实说明）

- 低规格配置只改变主机下限/标签：冻结的会话数、轮数、观测时长、workload、速率上限与统计门限均不变。目标档：50,000 个 normal 会话和 1,440 个 tunnel 会话；最低档：30,000 个 normal 和 720 个 tunnel。
- `_validate_budget` 按纯观测计算：normal 为 15 轮 `sum(ceil(round_count / slots) * 30 s)`；tunnel 为 `sum(sessions_per_workload * max_observation_s(W))`，W1..W6 分别为 30、120、90、30、60、90 秒。目标档为 **28 小时 tunnel** 加 **32 slots 下 13.125 小时 normal**（**64 slots 下 6.625 小时**）= **41.125 小时**（或 64 slots 下 **34.625 小时**）纯观测，不含安装、重试、peer 启动与分析。最低档为 **14 小时 tunnel** 加 32 slots 下 **7.875 小时 normal**（64 slots 下 **4 小时**）= **21.875 小时**（或 64 slots 下 **18 小时**）。批准窗口上限为 168 小时，且必须覆盖安装与重试；若捕获超出批准窗口，harness 失败关闭。
- 真实低规格 smoke：27 个会话在 4 vCPU / 约 7.07 GiB 可用 / 约 58 GiB 可用根盘上耗时约 6 分钟墙钟（17:16:36Z 至 17:22:31Z），含 peer 启动/就绪、捕获、负载监控和清理。这仅是机制 smoke，不说明完整语料墙钟、分类器可分性或门禁结果。
- 资源规模：README 资源计划建议捕获主机 4–8 vCPU / 16–32 GB RAM，训练主机 8–16 vCPU / 32 GB RAM，隔离红队 VM，约 100 GB 磁盘与约 100 GB 传输预算。根据 smoke 推导的目标档 raw-only 字节下界约为 86.7 GB（约 80.7 GiB），尚未计 wire factor/余量/特征/输出，因此约 58 GiB 可用空间的 smoke 主机无法容纳完整目标档捕获；需要更大磁盘或另行明确批准的缩减范围计划（尚未定义；原始 C1 最低样本量不变）。
- E2（2 vCPU、总内存 951 MiB）连低规格内存都无法通过，不得用于捕获。R4 smoke 主机满足低规格下限（也满足标准配置的数值 CPU/内存/根盘下限），但完整门禁运行仍需完整 manifest、人类角色、lead 批准、足够存储与完整依赖；此类运行尚未发生。

## 6. Harness 与样本可比性缺口（声明任何结论前必读）

- **R4 现已使用收敛后的默认传输。** `_generate_peer_assets` 生成 S2 `quicStream.profile: "streamCoreV1"` 与 `tcpFallback: true`、独立的顶层 cover listener TCP 端口，以及客户端配置 `{"profile": "streamCoreV1", "tcpFallback": true}`；readiness 同时验证 StreamCoreV1 与 T1/TLS-TCP 日志及 UDP/TCP 绑定。R3 的旧限制（硬编码 `http3Exit`/`u2Look`、无 StreamCoreV1/T1 驱动）已修复，并有 S2（StreamCoreV1/T1 回落）与 U2（官方 v314.03）的真实 Linux smoke 证据。但这只是 27 会话的低规格 smoke，不是完整门禁捕获，也不证明任何分类器或主动探针优势。
- **不存在完整 C1 门禁证据。** 尚未运行 custodian、独立 R1/R2、lead 批准、冻结治理预注册/红队协议文档、完整 30k/50k 语料、LightGBM 训练、打包构建或裁决。离线/回环 C# 主动探针测试（T1 与 StreamCore 宿主测试）以及低规格 smoke 不能替代路由化 C1 语料、独立角色或统计优势。
- **旧的 Tsubasa 冻结样本已不可用。** `tmp/v1.0.0-run` 报告、冻结包和归档在磁盘耗尽重建中丢失；`650bcc98`、`f955a02b`、`4fa40b8f` 等历史哈希仅供溯源/已作废，不能作为当前测量复用或比较。R4 原始证据归档在被忽略/受控仓库树之外；本运行手册不重建也不覆盖历史证据。
- **不能对旧 Tsubasa 样本断言可比性：** 没有在全新预注册、同主机、同负载的测量与重新冻结之前，传输形态/主动探针结论不能与旧样本比较。旧候选运行于不同主机/拓扑，且历史冻结样本缺失。本处不声明任何 H1–H6、ARM64 一致性、C1 通过、原始 C1 结果或对 Tsubasa/商业工具的优势。
- **低规格不是原始 C1。** 它是显式降低资源要求的配置，带有诚实的 `C1_LOW_SPEC_*` 标签/状态与 notice；绝不能把低规格 smoke/捕获/打包产物改标为标准 C1 或完整门禁证据。

## 7. 相关文件

- [English runbook](HOST-RUNBOOK-LINUX-X64.md)
- [Harness README](README.md)
- [非门禁 campaign manifest 示例](campaign-manifest.example.json)
- [英文状态页](../../docs/en/status.md) 与 [中文状态页](../../docs/zh-CN/status.md)
- [Lingran.TlsTcp 测试](../../tests/Lingran.TlsTcp.Tests/TlsTcpActiveProbeTests.cs) 与 [StreamCore 宿主测试](../../tests/Lingran.ServerHost.Tests/StreamCoreServerHostTests.cs)
