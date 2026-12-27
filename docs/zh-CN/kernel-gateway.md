# Linux 内核网关

**简体中文** | [English](../en/kernel-gateway.md) · [项目 README](../../README.zh-CN.md)

`serve` 默认的 Layer 3 网关是可移植的用户态转发器：终止并转发 TCP/UDP、应答本地 ICMP echo 与 DNS，不改主机转发状态。可选的 Linux 内核网关保留认证传输、源所有权校验与虚拟网关地址，但把通过校验的原始 IP 包写入真实的 Linux TUN 设备，由内核路由、转发与 conntrack/NAT 处理任意 IPv4/IPv6 协议（包括 ICMP 错误与其他 IP 协议），不再依赖用户态逐协议白名单。

此模式仅支持 Linux，不支持 FreeBSD、macOS 或 Windows；这些平台使用用户态网关并报告明确的回退原因。

## 条件与配置

需要 Linux、`/dev/net/tun`、`CAP_NET_ADMIN`（通常为 root），以及 `PATH` 中可用的 `ip`、`nft`、`iptables`、`ip6tables`。内核需要 `inet` nftables、NAT/conntrack、IPv4/IPv6 转发与 masquerade。UDP full-cone 还使用动态 nftables map 及 `fib daddr type local` 预路由检查。接口名、路由表与规则优先级必须未被占用，默认分别为 `tsubasa0`、`65000`、`100`。journal 默认位于 `/var/lib/tsubasa-sharp/kernel-gateway.journal.json`，所在目录必须可写且持久。

`gateway.mode` 可选值为 `userspace`（默认）、`kernel`、`auto`；它与 `gateway.kernel` 均可省略，使用以下默认值：

```json
"gateway": {
  "mode": "auto",
  "allowedNetworks": ["10.0.0.0/8"],
  "clientNetworks": ["10.111.222.0/24", "fd74:7375:6261::/64"],
  "localAddresses": ["10.111.222.2", "fd74:7375:6261::2"],
  "enableIpv6": true,
  "clientToClient": false,
  "kernel": {
    "interfaceName": "tsubasa0",
    "routeTable": 65000,
    "rulePriority": 100,
    "journalPath": "/var/lib/tsubasa-sharp/kernel-gateway.journal.json",
    "udpFullCone": false
  }
}
```

`interfaceName` 为 1–15 个 ASCII 字符，首字符为字母或数字，其余可为字母、数字、`.`、`_`、`-`；`routeTable` 为 1–2,000,000,000 且不能使用 253–255；`rulePriority` 为 1–32,765。`udpFullCone` 需要至少一个 IPv4 客户端网段，否则不生成 full-cone 表项。严格配置解析仍拒绝未知/重复键、错误类型与越界值。

`serve --gateway userspace|kernel|auto` 仅覆盖本次启动的后端，不改配置文件。`kernel` 明确要求内核后端，缺少能力或任何预检/特权设置失败都会阻止启动并执行回滚；`auto` 在 Linux 能力完整时使用内核，否则回退用户态并记录原因；非 Linux 上 `kernel` 明确报错，`auto` 回退。`setup server` 默认不写内核模式。启动日志与 `GET /v1/status` 的 `gatewayRuntime`（请求模式、实际后端、回退原因、能力检查）及顶层 `kernelPacketsWritten`/`kernelPacketsRead` 提供显式能力报告。修改模式或 `gateway.kernel` 需要重启；凭据热重载语义不变。

## 数据路径与策略

认证后的每个出站原始 IP 包仍先校验声明前缀归属、源地址唯一性、单播、IPv6 开关、目的允许网段和大小，再写入 TUN。只有已认证的客户端源前缀可进入内核。网关表在 `input` 钩子丢弃从 TUN 直接发往主机的输入流量；`forward_in` 只接受客户端网段发往 `allowedNetworks` 的流量，`clientToClient=false` 时客户端目的网段在转发前明确丢弃，`true` 时允许并依赖回程路由和源所有权唯一归属交付。`return_in` 只接受目的地址属于 `clientNetworks` 的回程。`postrouting` 对离开非 TUN/非 loopback 接口的客户端源网段做 IPv4/IPv6 masquerade。

`localAddresses` 不绑定到主机接口；发往本地地址的 ICMP echo 和本地 DNS sink 仍由现有用户态逻辑处理，不进入 TUN。内核处理远端 ICMP echo、TTL 过期等 ICMP 错误、分片、SCTP、GRE 及其他 IP 协议。

网关不改变主机默认路由或既有路由规则链，只添加自己的 `ip rule` 优先级并在专用路由表中添加客户端网段经 TUN 的条目；不改 WARP/s-ui 等其他表。它也不清空既有防火墙。为兼容主机常见的 `iptables` `FORWARD DROP`，会在 IPv4/IPv6 的 `filter FORWARD` 中安装四条仅匹配本 TUN 输入/输出、带所有权注释的 `ACCEPT` 规则（`-I ... 1`），清理时优先精确删除。若既有 nftables forward 规则仍拒绝转发，该策略会继续生效；此模式不会重写或绕过它。

## UDP full-cone 与 hairpin

`gateway.kernel.udpFullCone=true` 时，出站 IPv4 UDP 流量经 masquerade 后由 postrouting 钩子学习 `映射端口 -> 客户端地址 . 原始源端口` 的动态 map（2 小时超时）。之后来自**不同远端**、发往本机本地地址该映射端口的 UDP 包会在 prerouting 经 DNAT 送回原客户端，实现 full-cone 而不仅是 endpoint-dependent conntrack 回程；回程仍由 conntrack 维护。该功能只实现 IPv4；IPv6 保持普通 masquerade。映射随专用 nftables 表一起清理。通过主机可达端口回环到映射端口的 hairpin 还取决于路由与主机防火墙策略。

## 事务、崩溃恢复与清理

运行时先探测能力、取得独占 journal 锁，并在存在旧事务时先清理。预检拒绝已存在的接口名、已占用的表/规则优先级或带相同所有权标记的规则，不接管其他进程的状态。打开 TUN 后，运行时先以临时文件+落盘+重命名原子写入版本化 journal（事务 ID、接口、表、优先级、所有路由/规则、sysctl 原值/新值、兼容防火墙规则、是否启用 full-cone），再依次写入转发 sysctl 并读回校验、拉起 TUN、加载 nftables 脚本、添加路由与 `ip rule`、插入并校验 iptables/ip6tables 兼容规则。

正常停止、SIGTERM 取消、启动失败或运行失败时，运行时关闭 TUN 并依次删除自有 iptables 规则、源规则、仅属于自己的专用路由表表内路由、自有 nftables 表，最后恢复 sysctl 原值。清理先确认所有权；缺失视为已清理，真实错误会保留 journal 并报告不完整，供下次启动重试。进程崩溃或被强杀后，下次同一 journal 的 `serve` 会先清理遗留事务再建立新事务。不要手工删除仍对应遗留状态的 journal。恢复只涉及 journal 记录且通过所有权校验的自有资源，不触碰无关的防火墙和主机默认路由。

## 边界

这是 Layer 3 转发器，不是通用防火墙/NAT 管理器。主机既有防火墙策略仍可能阻止转发；需要时请通过主机自身策略另行放行。能力探测只能检查工具、设备与 `CAP_NET_ADMIN`，不能保证内核已加载全部 nftables NAT 模块；实际失败会中止并回滚，`auto` 也不会在启动后静默切换。现有 TUN 为单队列，吞吐受管理与加解密循环限制。单元测试覆盖规划器、命令参数、解析器、journal、恢复语义与选择器；真实 Linux 验证应检查前后 sysctls、规则/路由、nftables、iptables、TUN 和 journal，并覆盖正常停止与崩溃恢复。已记录的真实实验针对用户态 TUN 的终端与 DNS sink 路径，不涵盖内核网关的实际启用。
