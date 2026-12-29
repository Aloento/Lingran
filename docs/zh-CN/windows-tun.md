# Windows TUN 宿主切片（显式启用）

[English](../en/windows-tun.md) | **简体中文** · [文档索引](index.md)

> [!IMPORTANT]
> 这是前台运行、默认关闭的开发切片，不是 Windows 服务、安装器、VPN 客户端或完整宿主。所有 TUN 自动化测试都使用注入的平台、设备与 TCP 流替身。本文不声明任何真实 Wintun 适配器、提权后的 Windows 路由变更、系统 TUN 抓包或真实远程节点运行已验证。

## 已接入的路径

`TsubasaSharp.Tun.Host` 组合既有的 Wintun 设备封装（`TsubasaSharp.Tun`）、有界 IPv4 NetTCPIP 路由事务后端（`TsubasaSharp.Tun.Windows`）、分流 TUN 抓取/保护规划与日志状态机（`TsubasaSharp.SplitTun`）、真实的 `Client.Net.TunPipeline`、真实的 `TcpStack.VpnHoodTcpTerminator`，以及注入的 TCP 流打开回调。CLI 提供的回调是 `ClientHost.DispatchTunTcpAsync`。

```text
从 Wintun 读取 IPv4 TCP 包
  → TunPipeline（仅 IPv4；校验校验和；丢弃分片/IPv6/受保护目标）
  → VpnHoodTcpTerminator（有界 TCP 状态机）
  → WindowsTunHostOptions.OpenTcpFlow
  → CLI：ClientHost.DispatchTunTcpAsync(source, destination)
  → 既有策略评估 + 实时出口健康 + 选中的已连接直连出口
  → QUIC-STREAM/1（QuicStreamExitSession）
```

- TUN 路径不新增载体，也不新增第二套策略引擎。每条被接受的 TCP 流都走与 TCP 入口流相同的 `ClientHost` 调度接缝，保留失败关闭策略且没有直连回退。
- `QuicStreamExitSession` 通过 `IClientHostDirectExitEndpoint` 报告其实际已连接的中继端点。CLI 用 `ClientHost.GetConnectedDirectExitEndPoints()` 只收集当前已连接出口的实际远端地址，并保护这些中继地址。若不存在已连接的中继地址，则拒绝启动 TUN 宿主（`cli.tun_relay_unavailable`）。
- `WindowsTunPlatformBackend.ReadLocalInterfacesAsync` 把活动存储中的 IPv4 地址加入本地接口保护输入。宿主还把隧道地址作为 `/32` 保护。

## 前提条件与显式启用方式

1. 在 Windows 上运行，并把对应进程架构的官方 Wintun 0.14.1 `wintun.dll` 放在可执行文件旁，或用 `--tun-wintun-dll <file>` 传入绝对路径。仓库不安装驱动。
2. 提供一份有效的客户端配置（QUIC-STREAM/1 端点、令牌引用，以及 `run` 用的信任根），并加入 `tun` 段，例如：

   ```json
   "tun": {
     "mode": "split",
     "includeIpv6": false,
     "routes": ["203.0.113.0/24"]
   }
   ```

   `split` 至少需要一条 IPv4 CIDR 路由；`full` 会映射为显式 IPv4 抓取 `0.0.0.0/0`。本切片要求 `includeIpv6` 为 `false`。配置模式最多允许 128 条 split 路由。
3. 选择一个绝对、非根目录的状态目录，用于独占宿主锁和持久化路由事务日志。宿主会在需要时创建目录；文件系统根、已有文件以及为符号链接/重解析点的日志目录都会被拒绝。
4. 创建适配器或修改适配器/路由状态时，请在已提权的终端中运行；CLI 不会自行提权或请求 UAC。创建 Wintun 适配器需要提权，路由后端通过既有的绝对路径 PowerShell 运行器调用 Windows NetTCPIP cmdlet。

```powershell
tsubasa run --config client.json --trust-root ./pki/ca.pem `
  --tun-adapter ts-tun0 --tun-state-dir C:\ProgramData\Tsubasa\tun `
  --tun-create --tun-wintun-dll C:\path\to\wintun.dll
```

省略 `--tun-create` 表示打开同名既有 Wintun 适配器。`--tun-adapter` 与 `--tun-state-dir` 必须成对出现，且只能用于 `run`；重复或未成对选项是用法错误（退出码 2）。普通 `run` 与 `check-config` 仍会拒绝包含 `tun` 的配置（默认客户端路径保持不变）。

启动成功后，CLI 会打印既有的监听/载体输出行，以及 `tun: starting ...`、`tun: ready adapter=... mtu=... capture-routes=... bypass-routes=...` 与 `tun-data-path: IPv4 TCP only; UDP and DNS rejected; IPv6 not captured`。它是前台进程，用 Ctrl+C 停止。

## 抓取、保护与排除

- 宿主用实际已连接的中继地址、显式传入/读取到的本地接口地址、Windows 后端快照、隧道 `/32` 和默认为空的平台保留前缀列表构建 `ProtectionPolicy`。私有网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`）默认绕过，只有在显式抓取路由覆盖时才成为私有网段 opt-in。`full` 映射为 `0.0.0.0/0`，因此会显式启用全部四个私有网段，既抓取公网 IPv4 也抓取未受保护的私有 IPv4，同时中继端点、本地主机地址/广播、隧道 `/32`、平台保留前缀及其他强制保护仍然绕过。
- 本地主机地址及其子网广播、中继端点、环回、链路本地、组播、广播和已配置的平台保留前缀绝不会被抓取。抓取路由会绕开受保护前缀拆分；被保护/私有/范围外的目标生成绕过路由。保护后若没有任何有效抓取路由，启动被拒绝（`tun.no_effective_capture`）。
- `TunPipeline` 以禁用 IPv6、禁用 DNS 拦截、禁用受保护目标转发的配置运行。仅接受 IPv4 报文；UDP（包括 UDP/53）、ICMP、分片、不支持的协议以及管道层受保护目标都会被丢弃并计入计数，不会回包。TUN 数据路径上的所有 UDP 决策都失败关闭（`tun.udp_no_transport`）。TUN 数据路径的 UDP 失败关闭与 CLI 独立的回环入口无关：合并 main 后，在双方配置 `quicStream.enableDatagrams: true` 与服务端 `quicStream.udpExit.allow` 并完成协商时，同一运行的 CLI 回环入口仍可选择启用 QUIC-STREAM/1 UDP DATAGRAM 出口；TUN 报文绝不会经 UDP DATAGRAM 转发。
- 该路径不提供域名解析、Fake-IP、本地 DNS 监听器、LAN 共享、UDP 传输、防火墙/WFP 规则或系统代理管理。TUN 与自定义 DNS、`systemProxy.enabled` 或 `--rule-set-store` 组合会在任何宿主启动前被拒绝（`cli.tun_dns_unsupported`、`cli.tun_system_proxy_unsupported`、`cli.tun_rule_set_unsupported`）。
- 该路径仅支持数值 IPv4 TCP：目标必须是已被策略覆盖的数值地址；该路径没有域名解析器，域名目标失败关闭。

## 生命周期、日志与清理

1. `WindowsTunHost.StartAsync` 在打开任何资源前校验选项（含 `TcpOptions` 限制），打开或创建 Wintun，恢复陈旧事务，构建分流 TUN 平台计划，准备并应用带日志的适配器/路由事务，然后启动管线与 TCP 终结器。
2. 恢复在适配器仍存在时按持久化 `ITunJournalInventory` 的最新优先顺序执行。当前后端提供归属判断时（内置 Windows 后端通过 `ITunJournalAdapterScope` 提供），日志按当前适配器别名限定范围；同一平台 id 下其他适配器的日志保持不动。该适配器的未完成日志会恢复，遗留 `Applied` 日志按最新优先回滚；从未写入后端状态的 `Prepared` 日志直接标记为已回滚。无法解决的恢复会让启动失败（`tun.recovery_failed`）并保留日志。
3. 文件存储在整个宿主生命周期独占持有 `<state-dir>/tun-host.lock`（`FileShare.None`），因此同一状态目录上的第二个宿主会以 `tun.state_locked` 失败。日志位于 `journals/`，文件名必须是规范的 SHA-256(事务 id)；写入前校验内容、限制大小（8 MiB）、写穿临时文件并原子替换。`LoadAllAsync` 会拒绝文件名不是规范事务哈希的文件；损坏、超限、文件名不规范或含重复键的日志失败关闭（`tun.journal_corrupt`）。
4. 正常停止、运行取消/Ctrl+C 或管线意外退出时，宿主先停止管线、释放 TCP 终结器，在适配器仍打开时回滚路由事务，然后释放管线/设备。正常 Ctrl+C 运行退出码 0 且无 stderr；管线意外退出会报错并以非零码退出。`RunAsync` 已捕获的管线故障在路由回滚成功时仍报告 `tun.pipeline_failed`，不会被误标为回滚失败。
5. 启动失败会清理已获取资源并在返回类型化 `WindowsTunHostException` 前回滚已应用路由；CLI 把错误码映射为 `cli.tun_*` 错误并以非零码退出。若回滚失败，宿主进入 `Faulted`，保留持久化日志供下次显式运行恢复，并报告 `tun.rollback_failed` / `cli.tun_rollback_failed`。这也包括 `ApplyAsync` 内部补偿失败：宿主会重新加载持久化的 `RollbackFailed` 日志、记录其事务 id，并在启动清理阶段再次尝试回滚；若仍失败，则报告 `tun.rollback_failed` 且 `LastCleanupErrorCode=tun.rollback_failed`，同时保留日志供下次显式运行恢复。没有服务、看门狗、崩溃自动恢复或后台守护进程：若进程被杀，路由会保留，直到之后使用同一状态目录的显式启用运行在适配器存在时恢复日志。

## 边界与背压

- `TunPipeline` 持有一个读缓冲（最大 IP 报文长度），一次处理一个报文，并串行化设备写入，不会无界排队报文。
- 应用 `VpnHoodTcpTerminatorOptions` 默认值：最多 256 条并发流、512 个报文 / 2 MiB 的有界发送队列、每方向 16 KiB 中继缓冲与 30 s 处理超时。`WindowsTunHostOptions.TcpOptions` 可在校验范围内覆盖这些值；溢出与失败计数通过 `WindowsTunHostStatus.Tcp` 暴露。
- TCP 终结器的发送队列是有界“满则丢弃”队列：入队先检查 512 个报文 / 2 MiB 限制，再非阻塞调用 `TryWrite`；队列满时新的发送报文会被丢弃并计入计数（写入未使用通道的 `FullMode.Wait`）。`WindowsTunHostStatus.Tcp` 暴露丢弃/溢出/失败计数；宿主状态还暴露管线丢弃与报文计数。
- `ClientHostOptions.MaxConnections` 与 `MaxConnectionsPerSource` 只约束回环入口监听器；TUN 调度直接调用 `ClientHost.DispatchTunTcpAsync`，不继承这些入口限制。TUN 并发由 `VpnHoodTcpTerminatorOptions.MaxConcurrentConnections`（默认 256）以及上述终结器队列/中继边界约束。

## 证据与确切缺口

- 宿主专项测试注入路由后端、假 Wintun 设备与假 TCP 流打开回调，组合真实宿主、策略规划器、日志状态机、`TunPipeline` 与 `VpnHoodTcpTerminator`。覆盖抓取/绕过规划（含 `full` 抓取启用未受保护私有网段并保持强制保护绕过）、应用失败回滚、应用加内部回滚同时失败时保留 `RollbackFailed` 日志与全部 12 个已变更条目、报告 `tun.rollback_failed`/`LastCleanupErrorCode` 并保留事务 id、该日志的下次启动恢复、停止时回滚失败保留、按当前适配器限定的最新优先恢复且不动其他适配器日志、在访问设备/路由前拒绝无效 `TcpOptions`、启动恢复遗留已应用事务、正常取消回滚、经终结器的真实 TCP 握手/数据中继，以及 UDP/受保护目标丢弃。
- 文件日志测试覆盖持久化往返/重开、独占锁、损坏内容拒绝、规范文件名校验以及非法文件名/目录。CLI 测试覆盖选项解析/帮助、普通运行拒绝、配置门禁、`cli.tun_route_apply_failed` 与 `cli.tun_rollback_failed` 失败映射，以及使用真实 `ClientHost`、真实 `WindowsTunHost`、持久化日志的假运行时端到端接线测试，并在退出时清理路由、设备、日志与监听端口。ClientHost 测试覆盖数值 IPv4 TCP 调度与已连接端点报告。
- 未演示：任何真实 Wintun 会话、真实 Windows 适配器/路由/MTU/地址变更、驱动安装或提权流程、真实系统 TUN 抓包、经 TUN 的真实远程 QUIC-STREAM/1 连接、吞吐/性能、IPv6 抓取、UDP/DNS/Fake-IP 支持、Desktop/ServerHost 的 TUN UI 或集成、Windows 服务、安装器、打包，或自动崩溃恢复。Windows 路由后端本身仍只有伪运行器测试加只读快照探针。
- 剩余产品工作包括 Windows 提权实机验证、TUN 的 DNS/Fake-IP 与 UDP 传输、Desktop 集成、服务/打包/安装器以及生产加固。本切片不改变默认 TCP 入口路径。

## 相关文档

- [架构](architecture.md) — 组件与数据流
- [模块参考](modules.md) — `TsubasaSharp.Tun.Host` 及其依赖
- [项目状态](status.md) — 能力矩阵与已验证证据
- [安全模型](security.md) — 信任边界与变更启用条件
- [开发与测试](development.md) — 构建与测试流程
- [文档索引](index.md) · [README](../../README.zh-CN.md)

---

[English](../en/windows-tun.md) | **简体中文**
