# Windows TUN 与 Wintun

**简体中文** | [English](../en/windows-tun.md) · [文档索引](index.md) · [协议](protocols.md)

> [!IMPORTANT]
> Windows 代理 TUN 通过 Wintun 为全局（`full`）或分流流量捕获 TCP、UDP 与 ICMPv4/ICMPv6 echo。它是由 `run` 在 `tun.mode` 为 `split` 或 `full` 时启动的前台宿主，不是 Windows 服务、安装器或后台守护进程。Windows x64 归档已包含官方 Wintun 0.14.1 `wintun.dll`，仅在需要覆盖时使用 `--tun-wintun-dll`。打开适配器与应用路由需要 Administrator 提权。

## 它做什么

客户端配置启用 TUN 时，`run` 在 Windows 上组合共享代理 TUN 宿主。Wintun 为规划出的捕获路由投递 IPv4 数据包，并在 `tun.includeIpv6` 启用时投递 IPv6 数据包。TCP 由进程内用户态 TCP 栈终结；UDP 与 ICMPv4/ICMPv6 echo 使用有界代理适配器。三类流都经与代理流相同的 `ClientHost` 策略、最新出口健康状态和选中的已连接承载分发——StreamCore、FastTCP raw 或 TLS-TCP 回退。没有第二套策略引擎、直连回退或额外载体。

```text
Wintun 中的 IPv4/IPv6 数据包
  → TunPipeline（捕获门控；校验和检查；不支持/分片数据包丢弃）
  → TCP 用户态栈或有界 UDP / ICMP echo 适配器
  → ClientHost 策略评估 + 最新出口健康状态 + 选中的出口
  → StreamCore（UDP）、FastTCP raw（下一端口）或 TLS-TCP 回退
```

回环代理仍在同一进程中运行并使用相同承载。被捕获的 TCP、UDP 与 ICMPv4/ICMPv6 echo 流在选中的承载及其回退都不可用时全部失败关闭。已有流不会迁移到其他承载，也不使用任何直连传输。

## 要求与用法

1. **Windows x64**，并在可执行文件旁提供与进程架构匹配的官方 Wintun **0.14.1** `wintun.dll`（Windows x64 归档已包含），或用 `--tun-wintun-dll <file>` 指定另一份官方副本的绝对路径。应用不运行单独的安装器。
2. 有效的客户端配置（默认 `quicStream.profile: streamCore`、`tcpFallback: true`），包含节点、凭据、`run` 使用的信任根，以及已启用的 `tun` 配置段：

   ```json
   "tun": {
     "mode": "split",
     "includeIpv6": false,
     "routes": ["203.0.113.0/24"]
   }
   ```

   `split` 需要 1–128 条 CIDR 路由；`full` 不接受自定义 `routes`，捕获全部 IPv4，并在 `includeIpv6` 为 true 时捕获 IPv6。已启用的 `tun` 配置段中 `includeIpv6` 默认 `true`；IPv6 路由要求它启用。TUN 在启动前拒绝自定义 DNS、`systemProxy.enabled`、`--rule-set-store` 与 `--system-dns`。
3. 可选的**绝对、非根状态目录**，用于独占宿主锁与持久路由事务日志，通过 `--tun-state-dir <dir>` 传入。省略时默认使用 LocalApplicationData/Lingran/tun 并提供安全临时回退。如传入则必须为绝对、非重解析路径；宿主会在需要时创建它，并拒绝文件系统根目录、已存在的文件或重解析点日志目录。
4. **提升的 Administrator 令牌**，用于打开或创建 Wintun，以及修改适配器、地址、MTU、路由或限定范围的 ICMP 防火墙状态。交互式运行且需要权限时，CLI 会按需请求 UAC；非交互运行会打印可直接复制的高权限命令，`LINGRAN_NO_ELEVATION=1` 可禁用自动请求。路由后端通过 PowerShell worker 使用 Windows NetTCPIP cmdlet。

```powershell
lingran run --config client.json --trust-root C:\ProgramData\Lingran\pki\ca.pem
```

不需要单独的 TUN 显式启用参数：`tun.mode` 为 `split` 或 `full` 时，`run` 自动进入代理 TUN 宿主，而 `check-config` 校验同一配置时不打开设备、不创建状态目录、不修改路由也不提权。`--tun-adapter <name>` 选择 Wintun 适配器名称（默认 `Lingran`）；省略 `--tun-create` 打开已有适配器，传入则创建适配器。`--tun-state-dir` 在所有平台均可选；`--tun-adapter`、`--tun-create` 与 `--tun-wintun-dll` 是 Windows 专用的可选控制项，在 Linux 与 macOS 上会被拒绝。未启用 `tun` 配置段却传入其中任一项会以 `cli.tun_config_required` 失败。

成功后 CLI 会打印常规监听、载体与 TUN 状态行（`tun: configured`、`tun: ready`、`run: listening on 127.0.0.1:7890`、`carrier: ...`）。它在前台运行直到 Ctrl+C。

## 捕获与保护

- 宿主保护实时出口报告的实际已连接中继端点、本机地址与子网广播、隧道地址、回环、链路本地、组播、广播以及配置的平台保留前缀。如果不存在已连接的直接中继端点，启动会被拒绝（`cli.tun_relay_unavailable`）。
- 私有网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`fc00::/7`）在 `split` 模式下默认绕过，只有显式捕获路由覆盖时才 opt-in。`full` 同时 opt-in 非受保护的私有地址与公网地址；强制保护仍会绕过。
- 捕获路由会围绕受保护前缀切分；为受保护、默认私有与范围外目标生成绕向路由。如果保护后没有任何有效捕获，启动会被拒绝（`tun.no_effective_capture`）。
- TUN 宿主不提供 DNS 拦截、Fake-IP、域名解析、本地 DNS 监听器、局域网共享或系统代理管理。目标是策略覆盖的数值地址。发往 UDP/53 的 DNS 是普通隧道 UDP 载荷。Windows 适配器/地址/MTU/路由修改与限定范围的入站 ICMP 防火墙允许都归属 TUN 事务与日志；Lingran 不修改系统 DNS、系统代理、WFP 或外部防火墙规则。

## 生命周期、日志与清理

1. 启动时校验选项，打开或创建 Wintun，恢复过期事务，构建捕获计划，应用带日志的适配器/地址/路由事务，然后启动数据包管线与代理适配器。
2. 恢复在适配器存在时运行，从新到旧，并在后端支持时限定到当前适配器。不完整日志会被恢复；该适配器遗留的已应用日志会回滚；从未写入状态的已准备日志会标记为已回滚。无法解决的恢复会使启动失败并保留日志。
3. 状态目录中的独占锁在宿主生命周期内被持有；使用同一目录的第二个宿主会被拒绝。日志经过内容校验、大小限制与原子替换。畸形、超大、非规范或含重复键的日志会失败关闭。
4. 正常停止、Ctrl+C/取消或数据包管线意外退出时，宿主停止管线，并**在适配器仍打开时**回滚路由事务，然后释放管线与设备。干净的 Ctrl+C 以 0 退出；管线意外故障以非零退出。
5. 启动失败会清理已获取的资源并回滚已应用路由。若回滚失败，宿主进入 `Faulted`、保留持久日志并以非零退出。没有服务、看门狗、崩溃自动恢复或后台守护进程：如果进程被杀死，路由会保留，直到之后使用同一状态目录的显式运行在适配器存在时恢复日志。

## 边界与背压

- 管线通过有界队列处理数据包，不会无界排队。默认值包括 MTU 1500（范围 1280–1500）、隧道 IPv4 地址 `10.77.0.1` 与 IPv6 地址 `fd00::1`、至多 1024 个 UDP 流、1024 项的 UDP 接收队列、至多 64 个并发 ICMP echo（ICMP 超时 5 秒），以及 10 秒的流打开超时。
- TCP 由有界的进程内用户态栈终结并经选中的承载中继。溢出或超时按流类型失败关闭或丢弃；不存在无界缓冲，也没有直连回退。
- TUN 派发使用共享的 `ClientHost` 策略与流限制。回环代理监听器仍仅在回环地址上可用。

## Wintun 与 WinDivert

Windows x64 归档同时包含 Wintun 0.14.1（`wintun.dll`）与 WinDivert 2.2.2（`WinDivert.dll` 与 `WinDivert64.sys`）。Wintun 创建代理 TUN（以及移动端 Windows 运行时）使用的 TUN 虚拟网卡；代理 TUN 只加载 Wintun。WinDivert 不创建网卡，负责为 raw FastTCP 客户端/服务端载体捕获并重注入 TCP、UDP 与 ICMP echo 数据包；代理 TUN 不使用 WinDivert。两者数据路径不同，不能互相替代。随包 WinDivert 的许可、源码要约与提升权限要求见[安装与运行时要求](install.md)。

## 限制

- Windows 代理 TUN 为策略覆盖的 TCP、UDP 与 ICMPv4/ICMPv6 echo 承载数值 IPv4 流量，并在启用时承载 IPv6 流量。它不提供 DNS 代理、Fake-IP、域名解析、局域网共享或系统代理管理；发往 UDP/53 的 DNS 是普通隧道 UDP 载荷。
- 它不安装或签名驱动，不注册 Windows 服务，也不后台运行。没有自动崩溃恢复或看门狗；必须在适配器存在时显式恢复日志。
- Windows 的 Wintun、NetTCPIP 路由与防火墙后端代码由单元测试与 fake-backend 测试覆盖；真实提权与真机 TUN/VPN 路径尚未经过端到端验证。共享 TUN/VPN 行为、其他平台与验证状态见 [TUN 与 VPN](tun.md)。

## 相关页面

- [客户端配置](client.md) 中的策略、节点、信任与 `tun` 配置段。
- [协议与模式](protocols.md) 中的 StreamCore、FastTCP raw 与 TLS-TCP 回退。
- [安全与信任](security.md) 中的权限与信任边界。
- [TUN 与 VPN](tun.md) 中的跨平台 TUN 流水线与移动端全局隧道。
- [故障排查](troubleshooting.md#tun系统代理系统-dns-与调优) 中的 TUN 错误代码。

---

**简体中文** | [English](../en/windows-tun.md) · [文档索引](index.md)
