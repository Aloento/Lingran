# Windows TUN（显式启用）

[English](../en/windows-tun.md) | **简体中文** · [文档索引](index.md) · [协议与功能](protocols.md)

> [!IMPORTANT]
> 这是一个前台、显式启用的开发切片——不是 Windows 系统服务、安装器、VPN 客户端或完整宿主。所有自动化 TUN 测试都使用注入的平台、设备和 TCP 流替身。不声明已验证真实 Wintun 适配器、提升权限的 Windows 路由变更、系统 TUN 捕获或真实远程节点运行。

## 它做什么

`run --tun-adapter <name> --tun-state-dir <dir>` 把 CLI 挂接到一个 Wintun 适配器。被接受的 IPv4 TCP 数据包由有界 TCP 栈终结，再通过与代理流相同的 `ClientHost` 策略和选中的已连接 StreamCoreV1/T1 客户端宿主出口调度。没有第二个策略引擎，没有直连回退，也没有新增载体。

```text
Wintun 中的 IPv4 TCP 数据包
  → TunPipeline（仅 IPv4；校验和检查；丢弃分片/IPv6/受保护目标）
  → TCP 终结器
  → ClientHost 策略求值 + 最新出口健康 + 选中出口
  → 选中的 ClientHost 出口（UDP 上的 StreamCoreV1，或同端口 T1 回退）
```

TUN 数据路径**仅承载数值 IPv4 TCP**。UDP（包括 UDP/53）、ICMP、分片、IPv6 与受保护目标会被丢弃或拒绝。回环代理仍在同一进程中运行，但只承载 TCP 出口；UDP ASSOCIATE 与 TUN UDP/DNS 不受支持，已移除的 LegacyV0 DATAGRAM 字段会被当前配置校验拒绝。

## 要求与用法

1. **Windows**，以及与进程架构匹配的官方 Wintun **0.14.1** `wintun.dll`，放在可执行文件旁边，或通过 `--tun-wintun-dll <file>` 指定绝对路径。仓库不安装驱动。
2. 有效的客户端配置，包含 StreamCoreV1 节点、凭据、供 `run` 使用的信任根，以及 `tun` 段（默认 `quicStream.profile: streamCoreV1`、`tcpFallback: true`）：

   ```json
   "tun": {
     "mode": "split",
     "includeIpv6": false,
     "routes": ["203.0.113.0/24"]
   }
   ```

   `split` 需要 1–128 条 IPv4 CIDR 路由；`full` 映射为显式 IPv4 捕获 `0.0.0.0/0`。在当前 CLI TUN 切片中 `includeIpv6` 必须为 `false`。TUN 会在启动前拒绝自定义 DNS、`systemProxy.enabled` 与 `--rule-set-store`。
3. 一个**绝对、非根目录的状态目录**，用于独占宿主锁与持久化路由事务日志。宿主会在需要时创建它，并拒绝文件系统根目录、已有文件或重解析点日志目录。
4. 创建适配器或修改适配器/路由状态时，请从**提升权限的终端**运行。CLI 不会自我提权或请求 UAC。路由后端使用 Windows NetTCPIP cmdlet。

```powershell
lingran run --config client.json --trust-root ./pki/ca.pem `
  --tun-adapter ts-tun0 --tun-state-dir C:\ProgramData\Lingran\tun `
  --tun-create --tun-wintun-dll C:\path\to\wintun.dll
```

省略 `--tun-create` 可打开指定名称的已有 Wintun 适配器。`--tun-adapter` 与 `--tun-state-dir` 必须成对提供，且只被 `run` 接受。普通 `run` 与 `check-config` 拒绝包含 `tun` 的配置（`client_host.unsupported_capability`）。

成功后 CLI 会打印常规的监听/载体行，并额外输出 `tun: starting ...`、`tun: ready adapter=... mtu=... capture-routes=... bypass-routes=...` 和 `tun-data-path: IPv4 TCP only; UDP and DNS rejected; IPv6 not captured`。它在前台运行直到 Ctrl+C。

## 捕获与保护

- 宿主保护实际已连接的中继端点（由实时出口报告）、本机地址与子网广播、隧道 `/32`、回环、链路本地、组播、广播，以及配置的平台保留前缀。如果不存在已连接的中继端点，启动会被拒绝（`cli.tun_relay_unavailable`）。
- 在 `split` 模式下私有范围（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`）默认绕过，只有显式捕获路由覆盖时才按需纳入。`full` 映射为 `0.0.0.0/0`，因此会纳入未受保护的私有 IPv4 与公网 IPv4；强制保护仍然绕过。
- 捕获路由会在受保护前缀周围拆分；为受保护、默认私有和范围外目标生成绕过路由。如果保护后没有任何有效捕获，启动会被拒绝（`tun.no_effective_capture`）。
- 此路径不提供 IPv6 捕获、DNS 拦截、Fake-IP、域名解析、本地 DNS 监听器、局域网共享、防火墙/WFP 规则或系统代理管理。目标必须是策略覆盖的数值 IPv4 地址。

## 生命周期、日志与清理

1. 启动时校验参数，打开或创建 Wintun，恢复陈旧事务，生成分流 TUN 计划，应用带日志的适配器/路由事务，然后启动数据包管线与 TCP 终结器。
2. 恢复在适配器存在时运行，按最新优先，并在后端支持时限定到当前适配器别名。未完成事务会恢复；该适配器遗留的 `Applied` 事务会回滚；从未写入状态的 `Prepared` 事务标记为已回滚。无法解决的恢复会使启动失败（`tun.recovery_failed`）并保留日志。
3. `<state-dir>/tun-host.lock` 在宿主生命周期内独占（第二个宿主会得到 `tun.state_locked`）。日志位于 `journals/`，文件名使用规范的 SHA-256(事务 ID)，内容经过校验，大小上限 8 MiB，并原子替换。格式错误、超大、非规范或键重复的日志会失败关闭（`tun.journal_corrupt`）。
4. 正常停止、Ctrl+C/取消或管线意外退出时，宿主先停止管线、释放终结器，**在适配器仍打开时**回滚路由事务，然后再释放管线与设备。正常 Ctrl+C 返回 0；管线意外故障返回非零。
5. 启动失败会清理已获取资源并回滚已应用路由。如果回滚失败，宿主进入 `Faulted`，保留持久化日志并返回非零。没有系统服务、看门狗、崩溃自动恢复或后台守护进程：如果进程被杀死，路由会保留，直到之后使用相同状态目录的显式运行在适配器存在时恢复日志。

## 边界与背压

- `TunPipeline` 使用一个读缓冲、一次处理一个数据包，并串行化设备写入；不会无界排队数据包。
- TCP 终结器默认值：至多 256 条并发流、512 个数据包 / 2 MiB 的发出队列、每方向 16 KiB 中继缓冲，以及 30 s 处理器超时。队列满时丢弃并计入宿主状态。
- TUN 调度直接调用 `ClientHost.DispatchTunTcpAsync`，不继承回环监听器的连接上限。TUN 并发受上述终结器边界与客户端策略流上限约束。

## 证据与剩余缺口

自动化测试把伪造的路由后端、Wintun 设备和 TCP 流打开器注入真实宿主、策略规划器、日志状态机、数据包管线和 TCP 终结器。它们覆盖分流/全量保护规划、应用失败回滚、回滚失败日志保留与下次启动恢复、按适配器限定的最新优先恢复、正常取消清理、TCP 握手与数据中继，以及 UDP/受保护目标丢弃。CLI 测试覆盖参数解析、普通运行拒绝、配置门控与错误映射。

尚未证明：任何真实 Wintun 会话、真实的 Windows 适配器/路由/MTU/地址变更、驱动安装或提权流程、实时系统捕获、通过 TUN 的真实远程 StreamCoreV1/T1 连接、吞吐、IPv6 捕获、UDP/DNS/Fake-IP 支持、Desktop 或 ServerHost 的 TUN 集成、Windows 系统服务、安装器、打包或崩溃自动恢复。Windows 路由后端仍然只有伪造运行器测试与只读快照探测。

总体交付边界见[状态与限制](status.md)，错误代码见[故障排查](troubleshooting.md#tun系统代理与调优)。

---

[English](../en/windows-tun.md) | **简体中文** · [文档索引](index.md)
