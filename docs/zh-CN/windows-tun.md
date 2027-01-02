# Windows TUN（显式 opt-in）

**简体中文** | [English](../en/windows-tun.md) · [文档索引](index.md) · [协议](protocols.md)

> [!IMPORTANT]
> 这是通过 Wintun 捕获数值 IPv4 TCP 的前台显式 opt-in 模式。它不是 Windows 服务、安装器、VPN 客户端或全系统网络宿主。Windows x64 归档已包含官方 Wintun 0.14.1 `wintun.dll`，仅在需要覆盖时使用 `--tun-wintun-dll`。请在提升权限的终端运行；不提供 UDP、DNS、IPv6、防火墙集成或自动崩溃恢复。

## 它做什么

`run --tun-adapter <name> --tun-state-dir <dir>` 把 CLI 附加到 Wintun 适配器。被接受的 IPv4 TCP 数据包由有界 TCP 栈终结，并通过与代理流相同的 `ClientHost` 策略和选中的已连接 StreamCore/TLS-TCP 客户端宿主出口派发。没有第二套策略引擎、直连回退或新载体。

```text
IPv4 TCP packet in Wintun
  → TunPipeline (IPv4 only; checksums checked; fragments/IPv6/protected destinations dropped)
  → TCP terminator
  → ClientHost policy evaluation + fresh exit health + selected exit
  → selected ClientHost exit (StreamCore over UDP, or same-port TLS-TCP fallback)
```

TUN 数据路径**仅支持数值 IPv4 TCP**。UDP（包括 UDP/53）、ICMP、分片、IPv6 与受保护目标会被丢弃或拒绝。回环代理仍在同一进程中运行：它可以承载 TCP 出口，并且仅当 StreamCore 是活跃载体时，可通过其回环 socket 上的 SOCKS5 UDP ASSOCIATE 承载原生 UDP。TUN 捕获本身不承载 UDP/DNS。

## 要求与用法

1. **Windows**，并在可执行文件旁提供与进程架构匹配的官方 Wintun **0.14.1** `wintun.dll`（Windows x64 归档已包含），或用 `--tun-wintun-dll <file>` 指定另一份官方副本的绝对路径。应用不运行单独的安装器。
2. 有效的客户端配置（默认 `quicStream.profile: streamCore`、`tcpFallback: true`），包含 StreamCore 节点、凭据、`run` 使用的信任根，以及 `tun` 配置段：

   ```json
   "tun": {
     "mode": "split",
     "includeIpv6": false,
     "routes": ["203.0.113.0/24"]
   }
   ```

   `split` 需要 1–128 条 IPv4 CIDR 路由；`full` 映射为显式 IPv4 捕获 `0.0.0.0/0`。`includeIpv6` 必须为 `false`。TUN 在启动前拒绝自定义 DNS、`systemProxy.enabled` 与 `--rule-set-store`。
3. 用于独占宿主锁与持久路由事务日志的**绝对、非根状态目录**。宿主会在需要时创建它，并拒绝文件系统根目录、已存在的文件或重解析点日志目录。
4. 创建适配器或更改适配器与路由状态时，请从**提升权限的终端**运行。交互式运行且需要权限时，CLI 会按需请求 UAC；非交互运行会打印可直接复制的高权限命令，`LINGRAN_NO_ELEVATION=1` 可禁用自动请求。路由后端使用 Windows NetTCPIP cmdlet。

```powershell
lingran run --config client.json --trust-root ./pki/ca.pem `
  --tun-adapter ts-tun0 --tun-state-dir C:\ProgramData\Lingran\tun --tun-create
```

默认使用可执行文件旁随归档提供的 `wintun.dll`。仅在需要替换为另一份官方 Wintun 0.14.1 副本时添加 `--tun-wintun-dll C:\path\to\wintun.dll`。

省略 `--tun-create` 可打开指定名称的现有 Wintun 适配器。`--tun-adapter` 与 `--tun-state-dir` 必须一起提供，且只被 `run` 接受。普通 `run` 与 `check-config` 会拒绝包含 `tun` 的配置（`client_host.unsupported_capability`）。

成功后 CLI 会打印常规监听与载体行，以及 `tun: starting ...`、`tun: ready adapter=... mtu=... capture-routes=... bypass-routes=...` 与 `tun-data-path: IPv4 TCP only; UDP and DNS rejected; IPv6 not captured`。它在前台运行直到 Ctrl+C。

## 捕获与保护

- 宿主保护实际连接的已连接中继端点（由实时出口报告）、本机地址与子网广播、隧道 `/32`、回环、链路本地、组播、广播以及配置的平台保留前缀。如果不存在已连接的中继端点，启动会被拒绝（`cli.tun_relay_unavailable`）。
- 私有网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`）在 `split` 模式下默认绕过，只有显式捕获路由覆盖时才 opt-in。`full` 映射为 `0.0.0.0/0`，因此同时 opt-in 非受保护的私有 IPv4 与公网 IPv4；强制保护仍会绕过。
- 捕获路由会围绕受保护前缀切分；为受保护、默认私有与范围外目标生成绕向路由。如果保护后没有任何有效捕获，启动会被拒绝（`tun.no_effective_capture`）。
- 此路径不提供 IPv6 捕获、DNS 拦截、Fake-IP、域名解析、本地 DNS 监听器、局域网共享、防火墙/WFP 规则或系统代理管理。目标必须是策略覆盖的数值 IPv4 地址。

## 生命周期、日志与清理

1. 启动时校验选项，打开或创建 Wintun，恢复过期事务，构建 split-TUN 计划，应用带日志的适配器/路由事务，然后启动数据包管线与 TCP 终结器。
2. 恢复在适配器存在时从新到旧运行，并在后端支持时限定到当前适配器别名。不完整日志会被恢复；该适配器遗留的 `Applied` 日志会回滚；从未写入状态的 `Prepared` 日志会标记为已回滚。无法解决的恢复会使启动失败（`tun.recovery_failed`）并保留日志。
3. `<state-dir>/tun-host.lock` 在宿主生命周期内被独占持有（第二个宿主得到 `tun.state_locked`）。日志位于 `journals/` 下，使用规范的 SHA-256(事务 ID) 名称、经过校验的内容、8 MiB 大小上限与原子替换。畸形、超大、非规范或含重复键的日志会失败关闭（`tun.journal_corrupt`）。
4. 正常停止、Ctrl+C/取消或数据包管线意外退出时，宿主停止管线、释放终结器，**在适配器仍打开时**回滚路由事务，然后释放管线与设备。干净的 Ctrl+C 以 0 退出；管线意外故障以非零退出。
5. 启动失败会清理已获取的资源并回滚已应用路由。若回滚失败，宿主进入 `Faulted`、保留持久日志并以非零退出。没有服务、看门狗、崩溃自动恢复或后台守护进程：如果进程被杀死，路由会保留，直到之后使用同一状态目录的显式运行在适配器存在时恢复日志。

## 边界与背压

- `TunPipeline` 使用一个读取缓冲区，一次处理一个数据包，并串行化设备写入；不会无界排队数据包。
- TCP 终结器默认值：至多 256 个并发流、512 个数据包或 2 MiB 的发送队列、每方向 16 KiB 中继缓冲区与 30 秒处理超时。溢出时满即丢弃并计入宿主状态。
- TUN 派发直接调用 `ClientHost.DispatchTunTcpAsync`，不继承回环监听器的连接限制。TUN 并发受上面终结器边界与客户端策略流限制约束。

## Wintun 与 WinDivert

Windows x64 归档同时包含 Wintun 0.14.1（`wintun.dll`）与 WinDivert 2.2.2（`WinDivert.dll` 与 `WinDivert64.sys`）。Wintun 创建本模式与 Windows L3 客户端使用的 TUN 虚拟网卡；WinDivert 不创建网卡，负责 raw FastTCP 与 Windows L3 网关/NAT 的数据包捕获与重注入。两者数据路径不同，不能互相替代。本 TUN 模式只加载 Wintun；随包 WinDivert 的许可、源码要约与提升权限要求见[安装与运行时要求](install.md)。

## 限制

- 宿主只为策略覆盖的目标承载数值 IPv4 TCP；不提供 DNS 代理、Fake-IP、UDP 中继、IPv6 捕获、防火墙/WFP 规则或系统代理管理。
- 它不安装或签名驱动，不注册 Windows 服务，也不后台运行；交互式运行且需要权限时会按需请求提权，没有自动崩溃恢复。
- 桌面端与 ServerHost 不暴露此 TUN 模式。需要 IPv4/IPv6 原始 IP 捕获与内核转发时，请改用独立的显式 [QUIC-L3 宿主](l3-host.md)模式；不要组合 `tun` 与 `l3`。

## 相关页面

- [客户端配置](client.md) 中的策略、节点与信任。
- [协议与模式](protocols.md) 中的 StreamCore 与 TLS-TCP 回退。
- [安全与信任](security.md) 中的权限与信任边界。
- [故障排查](troubleshooting.md#tun系统代理系统-dns-与调优) 中的 TUN 错误代码。

---

**简体中文** | [English](../en/windows-tun.md) · [文档索引](index.md)
