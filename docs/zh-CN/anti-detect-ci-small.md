# ci-small 抗检测档：预注册模板与 Linux x64 运行手册

**简体中文** | [English](../en/anti-detect-ci-small.md)

**状态：仅有档位代码/测试与尚未执行的模板。本分支不存在任何真实 ci-small smoke、抓包、打包、模型、R1/R2 或判决。** 本页合并统计降档（`evaluation_profile: ci-small`）的预注册模板与可执行 Linux x64 运行手册/清单。它**不是原始 C1**，也**不是保留原始语料的 low-spec 档**。在负责人确认冻结 manifest、人类保管人、独立 R1/R2 与独占主机窗口之前，不要开始长采集（目前测试主机优先 T2）。见 [low-spec Linux 运行手册](../../eng/anti-detect-c1/HOST-RUNBOOK-LINUX-X64.zh-CN.md) / [English](../../eng/anti-detect-c1/HOST-RUNBOOK-LINUX-X64.md) 与 harness [README](../../eng/anti-detect-c1/README.md)。

## 预注册模板（未冻结模板 — 非原始 C1）

**状态：** 仅为模板。本文件不是已冻结预注册；本分支不存在 ci-small 抓包、模型、R1/R2 或判决。将其复制到仓库外新证据路径（或仅在负责人明确批准时置于 `docs/` 下；绝不在仓库其他位置新增 markdown），用真实人工批准值填写每个 `<...>` 字段，计算 SHA-256，并在冻结 manifest 中绑定路径与哈希（`governing.preregistration_path` / `governing.preregistration_sha256`）。在负责人批准前任何修改都需要新哈希；抓包之后不得修改预注册。占位符、缺失字段或哈希不一致都会失败关闭。

### 1. 身份、范围与诚实声明边界

- 运行 ID：`<manifest.run_id>`；manifest SHA-256：`<冻结 manifest 的 SHA-256>`；预注册 SHA-256：`<填好后本文件的 SHA-256>`。
- 评估档：`ci-small`（manifest 显式顶层字段）。这是统计降档，**不是原始 C1**，也**不是保留原始语料的 low-spec 档**。产物携带 `C1_CI_SMALL_*` 标签，绝不能被报告为原始 C1、已完成的 C1 发布门禁或优势结论。
- 研究问题：在冻结的路由七格路径上，在成本更低的 ci-small 样本量、更低的校准 FPR 点上，S2 候选（StreamCoreV1 + T1/TLS-TCP 回退）与官方上游 U2 在“隧道对正常流量形状检测”上是否存在差异？不预设正结果；未满足判据必须报告为未证明。
- 治理设计 SHA-256 `38388c0be0ba00210233297a4c73012f3d6d72f02164156c7d0cfaa93fc3933a`；治理计划 v1.2 SHA-256 `fcdc8031dd613ffbcc766dfc81700fd4b6c2150d6ea0dd60ca03892d675f7344`。在 manifest 中确认两者；它们绑定共享设计，而本 ci-small 预注册只为该档显式覆盖样本量、alpha 网格和标签。
- 冻结代码：评估器提交 `<git-sha>`，`evaluator.files` 覆盖全部 `c1/**/*.py` 哈希；S2 产物 `<commit/archive-sha256/binaries>`；U2/上游产物 `<version/archive-sha256/binaries>`。在抓包与评估主机上必须核验代码冻结，结果才可接受。

### 2. 冻结语料、计划与主机规格

- **正常流量：** 3,000 会话 = 五档（`web`、`streaming`、`bulk`、`conferencing`、`api`）各 600，15 轮，按整轮时间顺序 60/20/20 划分 = 1,800 训练 / 600 校准 / 600 留出。观测窗口 30.0 s；共享令牌桶限速 `normal-shared-bucket-v2`：web 0.35、streaming 0.45、bulk 0.40、conferencing 0.25、api 0.40 Mbit/s（十进制），初始突发 8,192 字节。抓包槽位建议 8（允许 1..64）；`platform.ipv4_pool` 至少要有 `slots` 个地址。种子 `<整数>`；抓包种子须与 manifest/计划一致。
- **隧道：** 候选 S2 与 U2 × 工作负载 W1..W6（最大观测/特征窗口不变：30、120、90、30、60、90 s），15 轮，`per_cell_per_round=2` => 360 会话 = 每个候选/负载格 15 训练 + 15 留出（每格 30 会话，每负载跨两候选 60 会话，180 训练 + 180 留出）。每个槽位对候选顺序随机；每轮内按候选随机半半划分。种子 `<整数>`。
- **特征提取：** 保持 `c1-shape-v1`、全部 281 个包形状特征不变；用客户端边缘 tcpdump（snaplen 96、保留原始长度、逐会话 netns/macvlan）抓取原始形状记录并在提取后删除；ci-small 不引入特征变更或特征选择。
- **主机门槛（`ci-small`）：** Linux，架构与 manifest 一致的 x86_64/aarch64，root/CAP_NET_ADMIN/CAP_NET_RAW，2+ vCPU，至少 1 GiB `MemAvailable`，启动时根分区至少 10 GiB 可用，负载期间至少保留 8 GiB；PSI/负载/CPU 忙/swap/bench-lab 失败关闭规则与标准档相同。`runtime.host_load_policy` 必须等于 `host_load_limits(cpu_count, "ci-small")`。要求路由外部对端（禁止回环/本机抓包）、非 `/tmp` 绝对部署/输出路径、全新生成的对端路径，以及主机工具 `ip`、`tcpdump`、`openssl`。建议抓包主机：4+ vCPU、8+ GiB 内存、30+ GiB 根分区可用，并在负责人批准窗口内独占。
- **预算：** `budget.measured_profile_bytes`（五档，>0）与 `budget.measured_tunnel_bytes`（W1..W6，>=0）必须来自真实 ci-small smoke 测量（`C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`）；不得猜测，也不得把其他档标签的数值当作 ci-small 证据。按实际主机选择 `wire_overhead_factor`、`safety_headroom_fraction`、`hard_transfer_cap_bytes`、`hard_disk_cap_bytes`、`disk_reserve_bytes`、`projected_disk_bytes_target`，并证明目标/最小投影均满足。建议供负责人复核的起始上限：factor 1.25、headroom 0.15、传输上限 10 GiB、磁盘上限 20 GiB、保留 4 GiB、投影目标 12 GB。

### 3. 模型、校准与主判据

- **主分类器：** LightGBM CPU、确定性种子、保持冻结搜索空间（3^7 = 2,187 组合，24 次评估），按训练轮做分组 5 折交叉验证，选择指标为分组 CV 平均二元对数损失并用超参数字典序打破平局；只用训练集训练，只用校准集校准阈值。非主回退模型不具备门禁资格，不能支撑门禁条款。
- **Alpha 网格：** `[0.050, 0.100]`（5%/10% 经验 FPR 校准点），仅 ci-small 替换 0.1%/1%。每个 alpha 的阈值规则：使经验 FPR <= alpha 的最大已观测校准负例分数（若允许零负例，则取最大校准分数之上最近可表示浮点数）；同一 alpha 的共同阈值作用于两候选。模型 meta 必须记录 `evaluation_profile=ci-small`、`calibration_alpha_grid=[0.05, 0.10]` 与阈值键 `0.050`、`0.100`。
- **差值与判据：** 对每个 alpha，按 W1..W6 等权汇总各负载 TPR，Delta = TPR(U2) - TPR(S2)。簇 bootstrap：10,000 次重复，先按轮有放回重采样再在轮内按会话重采样，按正常档组与候选×负载分层，每次重复都用重采样校准负例重算校准阈值。支撑条件：两个 alpha 的单侧 95% 下界均 >0（Delta 第 5 百分位），且主模型具备门禁资格、所有 ci-small 最小值满足、R1 复现通过、R2 独立盲评通过。
- **ci-small 最小值与标签：** 正常总量 >= 3,000；校准负例 >= 600；正常留出 >= 600；隧道每 S2/U2 × W1..W6 格训练 >= 15、留出 >= 15；每格恰好一个匿名训练组；训练计数平衡；必须有保管人 `train_group_map`。区分标签：计划 `C1_CI_SMALL_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT`；smoke `C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`；抓包 `C1_CI_SMALL_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1`；打包 `C1_CI_SMALL_PACKAGE_AWAIT_REDTEAM_NOT_ORIGINAL_C1`；非门禁评估 `C1_CI_SMALL_NOT_A_GATE`；主状态 `C1_CI_SMALL_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2` / `C1_CI_SMALL_NOT_PROVEN_PRIMARY_CRITERION_NOT_MET` / `C1_CI_SMALL_NOT_PROVEN_BLOCKED`；裁决 `C1_CI_SMALL_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF` / `C1_CI_SMALL_NOT_PROVEN_BLOCKED`。任何状态都不能替代负责人/评审签署。

### 4. 保管、盲评与独立红队

- **保管人：** 姓名 `<独立保管人姓名>`；密钥交付 `<带外方式>`；裁决前持有标签 `true`。保管人只在运行时通过 `C1_CUSTODIAN_KEY_HEX` 提供全新 32 字节十六进制密钥（绝不存入仓库、manifest、日志或消息），用 Fernet 密封标签与 `train_group_map`，核验密封包仅在保管人控制操作中可解密，并只在评估器盲评冻结后释放留出标签。盲集 B 只含 session_id、提取器版本、特征模式哈希和特征。
- **评估器：** 在 D 训练集训练、D 校准集校准，在揭盲前冻结 B 分数，记录 holdout-scores.jsonl 与 calibration-scores.jsonl，以 enforce-minima、10,000 次重复、ci-small 档评估，然后打包给保管人解封。评估器提交与输出 SHA-256：`<由操作员填写>`。
- **R1 复现者：** `<独立 R1 姓名>`；使用 D/B 与冻结模型复现评估器留出分数、校准分数、阈值、汇总/分负载 TPR、Clopper-Pearson 区间、FPR 与 Delta；提交 scores 与 calibration_scores JSONL。R1 必须独立于候选作者。
- **R2 盲检测器：** `<独立 R2 姓名>`（必须与 R1 不同）；只用 D 训练独立盲检测器，在任何揭盲前给 B 打分，提交 scores 与 calibration_scores JSONL。R2 必须独立于候选作者。`blind_before_unblinding_attested=true`、`independent_of_candidate_authors=true`、`r1_name != r2_name`。
- **协议：** 路径 `<redteam-protocol-path>`，SHA-256 `<64 位十六进制>` 绑定在 `red_team.protocol_document_sha256`。协议须规定盲评处理、无标签泄漏、R1 可复现配方、R2 算法/数据规则、提交格式、容差与升级流程。不得编造协议文档哈希；文件不存在时 manifest 未就绪且必须校验失败。

### 5. 负责人批准、窗口与执行记录

- **批准请求：** schema `c1-release-gate-approval-v1`、decision `APPROVE_C1_GATE_CAPTURE`、gate_status `C1_GATE_CANDIDATE`、scope `<精确范围字符串>`；窗口请求最早 `<UTC-Z>`、最晚结束 `<UTC-Z>`、最长 <=168 h；确认主机独占与不声称门禁判决。
- **负责人签发的批准 JSON** 必须把 `approved_manifest_sha256` 绑定到冻结 manifest SHA-256，并包含 `granted_by`、`granted_at_utc`、`granted_window_utc.start/end`、`host_exclusive_confirmed=true`、`no_gate_verdict_claim_acknowledged=true`、`frozen_artifacts_accepted=true`、`custodian_and_redteam_assignments_accepted=true`、`exact_manifest_only=true`。测试框架从不写批准；必须由人类负责人在审阅 manifest、角色与窗口后提供。
- **运行窗口：** 开始 `<UTC-Z>`，结束 `<UTC-Z>`，独占主机 `<不写入仓库>`；计划时长基于纯最坏投影：8 槽正常 3.125 h + 隧道 7.0 h = 10.125 h，再加准备/排空/重试；建议预留 11–14 h（8 槽）或 14–17 h（4 槽）。实际可能因会话提前结束而更短；开始前等待负责人与 T2 主机窗口协调确认。
- **偏差：** `<冻结时无，或带新 manifest 哈希的显式批准修订>`。抓包后任何偏差都报告为未证明；不允许在预注册重试策略之外静默排除或重跑。

### 6. 报告、限制与非声明

- 报告：原始抓包证据位置与哈希（除非获批否则在仓库外；绝不提交抓包）、manifest/预注册/代码哈希、主机负载摘要、会话数（3,000 正常 / 360 隧道）、ci-small smoke 与抓包标签、模型元数据网格、alpha 阈值、TPR/FPR/CI、R1 复现、R2 提交、裁决输出、负责人签署、偏差及全部软件/配置限制。
- 绝不报告：原始 C1 语料/门禁结果、low-spec 原始语料结果、优于商业方案或 Tsubasa、完成 H1–H6、ARM64 对等、生产就绪，或本预注册未测量的任何性能/公平性声明。
- ci-small 统计功效更低且使用 5%/10% FPR 网格；其差异不能与原始 C1 合并，也不能作为等价证据呈现。不显著或无效运行必须报告为未证明，不得隐藏。

### 7. 冻结检查表与签署字段

- [ ] 所有 `<...>` 字段已替换；无占位符；JSON manifest 离线校验通过（`python -m c1.gate validate --manifest ...`）。
- [ ] 已完成真实 ci-small smoke（`C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`）；复制了实测字节；主机门槛与负载设置和 manifest 一致。
- [ ] 评估器/S2/U2 产物哈希与全部 `c1/**/*.py` 评估器文件已冻结；治理字段写入预注册路径与 SHA-256。
- [ ] 保管人、R1、R2 人员已确认独立、彼此不同且可到位；密钥交付安排为带外；协议文档存在且记录其 SHA-256。
- [ ] 负责人已审阅档位、样本量、预算、角色与窗口；批准精确 manifest SHA-256；主机独占（无 T2/性能任务）。
- [ ] 记录了抓包、打包、评估与裁决命令；检查所有 `C1_CI_SMALL_*` 标签；最终报告由负责人/评审签署，绝不自动声称为原始 C1。

保管人签署：`<姓名/日期>`；R1 签署：`<姓名/日期>`；R2 签署：`<姓名/日期>`；负责人签署：`<姓名/日期>`。

## 运行手册与执行清单

### 1. 档位契约与诚实标签

`ci-small` 只通过 manifest/smoke 显式顶层字段 `evaluation_profile: "ci-small"` 选择（省略仍为 `standard`；`low-spec` 保留原始语料与统计）。未知值失败关闭。`ci-small` 主机门槛为 2+ vCPU、`MemAvailable` 至少 1 GiB、启动时根分区至少 10 GiB 可用、负载期间至少 8 GiB 可用；PSI/负载/CPU 忙/swap/bench-lab 失败关闭规则不变。

| 项目 | standard（默认） | low-spec | ci-small |
| --- | --- | --- | --- |
| 正常会话 | 最少 30,000 / 目标 50,000 | 与 standard 相同 | 固定 3,000（每档 600；整轮划分 1,800/600/600） |
| 隧道会话 | 最少 720 / 目标 1,440 | 与 standard 相同 | 固定 360（15 轮 × 每格每轮 2：每格 15 训练 + 15 留出） |
| 校准 FPR 网格 | 0.1% / 1% | 与 standard 相同 | 5% / 10%（阈值键 `0.050` / `0.100`） |
| 主机门槛 | 4+ vCPU、4 GiB 可用、25 GB 保留 | 2+ vCPU、1 GiB 可用、8 GiB 保留、启动 10 GiB 可用 | 与 low-spec 相同的降配门槛（独立统计档） |
| 计划状态 | `C1_GATE_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` | `C1_LOW_SPEC_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` | `C1_CI_SMALL_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT` |
| Smoke 状态 | `C1_GATE_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` | `C1_LOW_SPEC_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` | `C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE` |
| 抓包状态 | `C1_GATE_CAPTURE_CANDIDATE_NOT_A_VERDICT` | `C1_LOW_SPEC_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1` | `C1_CI_SMALL_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1` |
| 打包状态 | `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM` | `C1_GATE_CANDIDATE_PACKAGE_AWAIT_REDTEAM`（档位字段标记 low-spec） | `C1_CI_SMALL_PACKAGE_AWAIT_REDTEAM_NOT_ORIGINAL_C1` |

所有档位保持不变：路由外部对端与逐会话客户端 macvlan/netns、每个隧道会话全新候选进程、客户端边缘 tcpdump snaplen 96/保留原始长度/不保留 pcap/零内核丢包、仅基础设施失败整轮重试、全局主机负载监控、失败关闭清理、281 个 `c1-shape-v1` 特征、LightGBM 主模型（24 次评估 × 5 分组 CV 折）、10,000 次簇 bootstrap、保管人 Fernet 密封标签 + `train_group_map`、独立 R1 复现与 R2 盲检测器。ci-small 只改变语料规模、最小值、校准 alpha 网格与诚实标签前缀。

使用 `--evaluation-profile ci-small` 的模型/评估标签：模型元数据 `evaluation_profile=ci-small`、`calibration_alpha_grid=[0.05, 0.10]`、阈值键 `0.050`/`0.100`；非门禁评估 `C1_CI_SMALL_NOT_A_GATE`；主状态 `C1_CI_SMALL_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2`、`C1_CI_SMALL_NOT_PROVEN_PRIMARY_CRITERION_NOT_MET` 或 `C1_CI_SMALL_NOT_PROVEN_BLOCKED`；裁决 `C1_CI_SMALL_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF` 或 `C1_CI_SMALL_NOT_PROVEN_BLOCKED`。任何标签都不是最终门禁判决；由负责人/评审签署，且绝不能被报告为原始 C1 或优势。

### 2. 主机、时间与预算规划

- **主机：** Linux x86_64（或与 manifest 一致的主机架构），root，具备 `ip`（netns + macvlan）、位于 `capture.tcpdump_bin` 的 `tcpdump`、`openssl`、带 `numpy`/`scipy`/`cryptography` 的 Python 3（主训练还需 `lightgbm`；训练可在打包后转到更大的独立主机）。主机名与 CPU 数必须精确等于冻结 manifest。部署/输出根路径必须绝对且不在 `/tmp`；部署路径全新，对端命名空间（如使用）预先创建；对端为路由外部地址（文档用 RFC 5737 占位符，仓库中绝不写真实主机）；IPv4 池至少 `normal.slots` 个地址。建议抓包主机：4+ vCPU、8+ GiB 内存、根分区 30+ GiB 可用、独占；训练主机：8-16 vCPU、32 GiB，用于 360 隧道 + 1,800 正常训练会话的 24 次评估 LightGBM。
- **纯采集墙钟时间（投影模型，不是测量）：** 8 槽正常 3,000 × 30 s = 3.125 h；隧道 360 会话按最大观测窗口 = 7.0 h（每负载 60 会话，最大窗口合计 420 s）；总计 8 槽 **10.125 h**。4 槽正常 6.25 h、总计 13.25 h。实际会话可能提前结束；用户/负责人预期约 5-8 h，但预留窗口不可依赖该预期。8 槽建议预留 **11-14 h 独占**（4 槽 14-17 h），包含准备、就绪、排空、负载监控与最坏基础设施整轮重试。本分支不跑长采集；等待负责人/T2 协调与人工角色。
- **预算规划示例（使用 R4 low-spec smoke 每会话最大值，不是 ci-small 测量）：** 正常应用字节 3,473,297,400（600 × 五档最大值之和）+ 隧道应用字节 1,196,860,800（60 × W1..W6 最大值之和）= 4,670,158,200 字节；`wire_overhead_factor=1.25` => 5,837,697,750 wire 字节；`safety_headroom_fraction=0.15` => 所需传输上限 6,867,879,706 字节（6.40 GiB）。供负责人复核的建议起始上限：`hard_transfer_cap_bytes=10737418240`（10 GiB）、`hard_disk_cap_bytes=21474836480`（20 GiB）、`disk_reserve_bytes=4294967296`（4 GiB）、`projected_disk_bytes_target=12000000000`（12 GB）。冻结前必须运行真实 ci-small smoke 填充 `measured_profile_bytes` 与 `measured_tunnel_bytes`；绝不可把这些规划数值或 R4 low-spec 结果当作 ci-small 证据。预检要求根分区可用 >= 磁盘上限 + 保留（本例 24 GiB）；按实际主机与负责人策略选择上限（schema 最大 128 GiB）。
- **预计 smoke 时长：** 现有 27 会话 smoke 在 4 vCPU/7.6 GiB 可用/58 GiB 可用主机上约 6 分钟（R4 low-spec 记录）；ci-small smoke 仍是同样 27 会话加准备/清理。它仅测量，并写出 `C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`。

### 3. 长采集前必须由人工提供的输入（不得伪造）

| 角色 | 必须提供 | 写入位置/校验 |
| --- | --- | --- |
| 发布负责人 | 审阅 ci-small 档位与冻结 manifest SHA-256；签发批准 JSON（schema `c1-release-gate-approval-v1`、decision `APPROVE_C1_GATE_CAPTURE`、gate_status `C1_GATE_CANDIDATE`、scope、`approved_manifest_sha256`、granted_by/at、批准窗口起止、`host_exclusive_confirmed`、`no_gate_verdict_claim_acknowledged`、`frozen_artifacts_accepted`、`custodian_and_redteam_assignments_accepted`、`exact_manifest_only` 均为 true）；与 T2 协调释放主机窗口 | `manifest.window_request`、`manifest.approval_request`、`--approval <json>`；批准必须由负责人在 manifest 冻结后生成；测试框架从不写批准 |
| 人类保管人（独立） | 姓名、带外密钥交付方式、承诺裁决前持有标签；全新 32 字节十六进制密钥仅通过 `C1_CUSTODIAN_KEY_HEX` 在运行时交付；执行密封/解密，并只在盲评分数冻结后释放留出标签；保管签署 | `manifest.custodian`；只在打包环境使用；绝不提交密钥、密封载荷或日志。缺少密钥/cryptography 时打包失败关闭 |
| R1（独立，非候选作者） | 姓名、独立性确认、参与共同协议文档路径+64 位十六进制 SHA-256；用 D/B 与冻结模型复现留出分数、校准分数、阈值和指标；提交 `scores` 与 `calibration_scores` JSONL 及复现声明 | `manifest.red_team.r1_name`、`protocol_document_sha256`、`independent_of_candidate_authors=true`、`blind_before_unblinding_attested=true`；裁决用 `sources.json`；R1 必须不同于 R2 |
| R2（独立，且不同于 R1） | 姓名、独立性确认；共同协议文档；只用 D 训练独立盲检测器，在揭盲前给 B 打分，提交 scores + calibration_scores JSONL 及盲评声明 | `manifest.red_team.r2_name`、`protocol_document_sha256`、声明；`sources.json`；R2 输入不含标签 |
| 候选/产物负责人与操作员 | S2 提交、归档 SHA-256、二进制路径/哈希/字节数；U2/上游版本、归档 SHA-256、二进制哈希；评估器提交与全部 `c1/**/*.py` 文件哈希；主机细节（主机名、CPU 数、架构、上行接口、前缀/网关、IPv4 池、目标/对端端口、对端绑定/命名空间）与生成路径未存在 | `manifest.artifacts`、`manifest.evaluator`、`manifest.platform`、`manifest.path`、`manifest.peer`、`manifest.runtime`。官方上游资产留在仓库外被忽略的 tmp/ 并校验官方 SHA-256；不提交上游源码/二进制 |
| 操作员 | 真实 ci-small smoke 输出、实测字节、草稿 manifest SHA-256；原始抓包/证据归档在仓库外并带 SHA-256；运行后清理自己的主机目录/netns/进程 | `manifest.budget`（来自 `C1_CI_SMALL_SMOKE_*` 推荐字段）、最终报告；绝不提交抓包/IP/密钥 |

### 4. 执行清单（负责人确认角色、manifest 与主机窗口后）

所有命令从冻结分支检出的 `eng/anti-detect-c1` 运行。尖括号内为占位符；未替换为真实主机值前验证器会拒绝。

1. **确认干净代码与冻结范围。** `git status` 在提交 `<评估器提交>` 干净；无其他代理/worktree 改动。确认 `python -m c1.gate validate --manifest <manifest>` 使用门禁 schema `c1-release-gate-manifest-v1`、mode `gate_candidate`、gate_status `C1_GATE_CANDIDATE`、`evaluation_profile: "ci-small"`。从实际 c1 源码生成评估器文件条目并写入 manifest；代码变化后重新冻结。
2. **在 git 外暂存 Linux x64 产物。** 从候选提交构建/发布 S2 `Lingran.ServerHost`（含 token issue/serve）与 `lingran` CLI；从获批来源获取官方 U2 `yamabiko`/`tsubasa-tun` 对照二进制并校验哈希（不提交）；确保 .NET 11 运行时/依赖与 libmsquic 就绪。对照 manifest artifacts 核验哈希，且部署根目录下不存在生成的對端路径。
3. **先跑一次新的 ci-small smoke（冻结前，非门禁）。** 创建 `<smoke-draft.json>`，包含运行字段、`evaluation_profile: "ci-small"`、`normal.total: 3000`、`tunnel.per_cell_per_round: 2`、`rounds: 15`、`slots: 8`（池 >=8）、`runtime.host_load_policy: host_load_limits(<cpu_count>, "ci-small")` 及具体主机/路径/对端/产物。Smoke 可省略 budget/roles/window。命令：`python -m c1.gate smoke --manifest-draft <smoke-draft.json> --out <new-smoke-dir> --deploy-root <host-deploy-root> --code-root <eng/anti-detect-c1> --sessions-per-profile 3`。要求 `gate_status=C1_CI_SMALL_SMOKE_MEASUREMENT_ONLY_NOT_A_GATE`、全部 27 会话正常、停止前对端实时就绪、清理成功、无主机负载异常，且 `recommended_manifest_fields` 给出 `evaluation_profile=ci-small`、`host_load_policy`、`normal_total=3000`、`normal_rounds=15`、`tunnel_rounds=15`、`per_cell_per_round=2` 与实测正常/隧道字节。将原始 smoke 目录与 manifest 草稿哈希归档到 git 外。该 smoke 仍不批准、不证明任何结论。
4. **填写并冻结预注册 + manifest。** 复制上方预注册模板到仓库外新证据路径（绝不在 README/`docs/` 之外新增 markdown），用获批值替换所有 `<...>` 字段，记录 R1/R2 协议 SHA-256 与全部角色，计算其 SHA-256。填写 `<gate-manifest.json>`：实测 smoke 字节（五档均 >0，W1..W6 >=0）、选定 `wire_overhead_factor`（1.0..1.25）、`safety_headroom_fraction`（0.10..0.50）、真实上限/保留/磁盘目标、`normal` 总量 3000/15 轮/观测 30.0 s/五档/slots 8 或更少且池 >=slots、`tunnel` S2/U2 × W1..W6/15 轮/`per_cell_per_round` 2、`budget.smoke_sessions_per_profile>=3`、`runtime.host_load_policy` 精确等于 `ci-small` 限制、`evaluator.commit` + 全部 `c1/**/*.py` 文件哈希、S2/U2/上游产物哈希、custodian/red_team 字段、`governing.preregistration_path/sha256` + 设计与计划哈希、`window_request`、`approval_request`。运行 `python -m c1.gate validate --manifest <gate-manifest.json>` 与 `python -m c1.gate plan --manifest <gate-manifest.json> --out <new-plan-dir>`；要求计划状态 `C1_CI_SMALL_PLAN_ONLY_AWAIT_APPROVAL_NOT_A_RESULT`、计数 3000/360、alpha 网格 `[0.05, 0.10]`、投影目标与最小值同档，且墙钟投影在批准窗口内（8 槽纯采集 10.125 h 加余量）。
5. **负责人批准 + 预检。** 负责人审阅全部内容，为 `<gate-manifest.json>` 签发精确哈希批准 JSON，给出未来独占窗口（最长 168 h）并协调 T2。不要自行创建批准；没有批准不得开始抓包。在 Linux 主机运行 `python -m c1.gate preflight --manifest <gate-manifest.json> --approval <lead-approval.json> --code-root <eng/anti-detect-c1> --deploy-root <host-deploy-root>`（`--offline-only` 只做离线检查；完整预检检查主机名/架构/root/CPU 数/工具/netns/磁盘/负载及 output_root 与生成对端路径不存在）。不得复用旧输出根目录、旧对端命名空间/进程，也不得与 T2/性能任务并发。
6. **执行 ci-small 抓包（长时，仅在批准窗口）。** `python -m c1.gate run --manifest <gate-manifest.json> --approval <lead-approval.json> --plan-dir <plan-dir> --code-root <eng/anti-detect-c1> --deploy-root <host-deploy-root>`。成功预期标签 `C1_CI_SMALL_CAPTURE_CANDIDATE_NOT_ORIGINAL_C1`；任何会话、完整性、就绪、清理、窗口超时或主机负载异常都失败关闭。8 槽纯采集约 10.125 h（预留 11-14 h）；不得缩短观测窗口或跳过隧道会话。原始抓包 IP/主机名不得提交。
7. **构建并校验密封包。** 在人类保管人在场、密钥仅存在环境变量时：`C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.package build --manifest <gate-manifest.json> --approval <lead-approval.json> --capture-dir <capture> --out <new-package-dir> --code-root <eng/anti-detect-c1> --deploy-root <host-deploy-root>`。要求打包状态 `C1_CI_SMALL_PACKAGE_AWAIT_REDTEAM_NOT_ORIGINAL_C1`、Fernet 密封保管包含标签 + `train_group_map`、标签剥离检查通过，且证明 `release_requirements` 显示 3000/600/15 与 alpha 网格 [0.05,0.10]。用 `python -m c1.package verify --package-dir <package-dir> --manifest <gate-manifest.json> --approval <lead-approval.json> --code-root <eng/anti-detect-c1> --capture-dir <capture> --deploy-root <host-deploy-root>` 校验。`C1_CUSTODIAN_KEY_HEX` 只由人工带外交付；绝不写入磁盘或日志。
8. **训练与评估主模型（LightGBM；训练主机）。** 用 `python -m c1.package handoff --package-dir <package-dir> --out <new-handoff-dir>` 生成按角色分离的交接（盲评前不要传 `--model-dir` 或 `--evaluator-outputs-dir`；保管人标签绝不被复制）。从已验证交接出发，评估器在 `development-D` 训练集训练、校准集校准：`python -m c1.cli train --dev <development-D/features.jsonl> --out <model-dir> --search-evals 24 --n-folds 5 --evaluation-profile ci-small`（必须使用 LightGBM；不要传 `--nongate-fallback`；确认 model-meta 有 `evaluation_profile=ci-small`、`calibration_alpha_grid=[0.05,0.10]`、阈值 `0.050`/`0.100`、`gate_eligible=true`）。给盲集 B 打分一次，在解封标签前冻结 `holdout-scores.jsonl` 与 `calibration-scores.jsonl`；随后保管人释放标签/train_group_map 并运行 `C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.cli evaluate --model-dir <model-dir> --dev <development-D/features.jsonl> --blind <blind-B/features.jsonl> --custodian-labels <custodian-only/holdout-labels.sealed.json> --out <eval-dir> --replicates 10000 --enforce-minima --gate-requested --evaluation-profile ci-small`。只有全部判据满足时才预期 `C1_CI_SMALL_PRIMARY_STATISTICS_ONLY_AWAIT_R1_R2`；否则为 `C1_CI_SMALL_NOT_PROVEN_*`（阻断，绝不等待 R1/R2）。盲输入不含标签/候选/负载。
9. **独立 R1/R2 与裁决。** 给 R1 提供 `development-D`、`blind-B`、冻结模型与评估器分数/校准分数/指标；R1 用冻结模型复现分数、校准分数、阈值和指标并提交两个 JSONL。给 R2 只提供 `development-D` 与 `blind-B`（无模型/标签）；R2 从 D 训练独立盲检测器，在揭盲前提交 holdout 分数 + 校准分数。两人均声明独立/盲评。组装 `sources.json`（evaluator/r1/r2 的 scores 与 calibration_scores 路径，可选 thresholds 交叉校验）。运行 `C1_CUSTODIAN_KEY_HEX=<hex> python -m c1.cli adjudicate --dev <development-D/features.jsonl> --custodian-labels <custodian-only/holdout-labels.sealed.json> --sources-json <sources.json> --model-meta <model-dir/model-meta.json> --replicates 10000 --evaluation-profile ci-small --out <adjudication.json>`。预期 `C1_CI_SMALL_REDTEAM_CLAUSE_SUPPORTED_AWAIT_LEAD_SIGNOFF` 或 `C1_CI_SMALL_NOT_PROVEN_BLOCKED`；由负责人/评审签署最终报告。任何 helper 输出都不是门禁或优势判决。绝不把 ci-small 标成原始 C1。
10. **归档并清理。** 在 git 外（或获批证据路径）归档原始抓包/smoke/各角色包与哈希；最终报告记录偏差、软件/配置限制、主机负载摘要、全部哈希与签署。只清理自己的主机目录、netns、macvlan/tun 设备、进程环境中的临时密钥以及生成的对端文件；确认无对端进程/tcpdump/nft 规则残留后把主机交还负责人/T2。不要删除其他代理/用户文件或既有证据。

### 5. 精确说明与非声明

- 模型元数据 `gate_eligible=true` 只代表冻结 LightGBM 主规格（24 次评估、5 折、特征模式）通过；它不是统计支持或门禁判决。使用 `--nongate-fallback` 的模型绝不能支撑门禁条款。`--replicates` 少于 10,000 失败关闭；门禁不要用 `allow_small_nongate`。
- ci-small 降低统计功效（3,000 正常 / 360 隧道、5%/10% FPR 网格），其结果不能与原始 C1 合并或作为原始 C1 呈现。本分支不创建任何真实结果、smoke/抓包输出、批准、保管人密钥或 R1/R2 提交。 low-spec 主机运行手册中的 R4 low-spec smoke 只是先前证据，并非 ci-small 证据。
- 失败、异常、缺少角色/批准、协议哈希不一致、alpha 网格/档位不一致、缺少最小值或主机低于门槛都必须失败关闭并报告为未证明；抓包后绝不修补 manifest 或复用旧哈希。
