# 客户端

**简体中文** | [English](../en/client.md) · [项目 README](../../README.zh-CN.md)

Tsubasa-Sharp 提供桌面应用、Android、iOS 与命令行四种客户端形态。它们共享同一套最新加密会话与配置档案格式；桌面 TUN 使用 raw-IP Layer 3 Transport，普通代理使用同一 Transport 的上游流层。平台入口、捕获方式和权限要求不同，本页说明实际行为与边界；完整参数见 [CLI 参考](cli.md)，字段规则见[配置](configuration.md)。

## 桌面 GUI

桌面应用覆盖 Windows x64/arm64、Linux x64/arm64 与 macOS arm64，是基于 Avalonia 12.2.2 的自包含构建。应用管理配置档案、捕获设置、会话、日志和更新。新版本只有三种捕获方式：**TUN（Layer 3 VPN）**、**系统代理**、**仅本地代理**；旧文档中的“无/None”、规则清单、DNS 传输、适配器与旧版 netstack 选项已不存在。

### 配置档案

- 新建档案的**起始方案**可选**推荐**（默认）或**兼容上游版本**。推荐：载体 `auto`、FEC 16/0、关闭 HARQ 与重排、`obfsPrefix=tls`；若填写合法 Look 主机名则自动关闭混淆（且不能与 fake-TCP 组合）。兼容上游版本：`obfsPrefix=off`、无 Look 主机名、载体 `auto`、FEC 16/0、关闭 HARQ 与重排。
- 起始方案选择器**只在新档案**上出现。编辑既有档案时不显示它，也不会静默改写已保存的值。
- 可以从分享 URI 或二维码导入。若 ID 已存在，可选择**另存为副本（保留两者）**：副本获得新的 ID 后缀（如 `-2`）、显示名与自己的口令，原档案不变；**替换**是单独的危险操作。当前活动档案显示 Active 标记。
- CLI 的 `profile` 子命令与 GUI 使用同一配置档案目录（默认当前用户的 `TsubasaSharp/profiles`）。CLI 只保存口令环境变量名；GUI 的口令只保存在**本次运行的内存**中，不写入配置档案、设置或日志。导入分享 URI 不会把明文口令写入档案文件。
- 分享 URI、终端二维码与 `--qr-png` 生成的图片包含明文口令；导出默认只给出不含机密的描述，显式要求分享 URI 时才会读取口令环境变量并输出秘密。详见[配置](configuration.md#客户端配置档案)与 [CLI 参考](cli.md#profile)。

### 捕获方式

在**设置**中选择**捕获方式**；更改前必须先停止当前会话。

**TUN（Layer 3 VPN）**

- Windows、Linux 与 macOS 受支持桌面的新安装默认方式。它创建系统 TUN 适配器，把完整的 IPv4/IPv6 TCP、UDP、ICMP 原始数据包通过最新 raw-IP Transport 送往服务端 Layer 3 网关；没有内置用户态 TCP 栈，不是本地代理。
- 需要管理员权限（Windows/macOS）或 root（Linux）。Windows 使用 Wintun 库，Linux 需要 `iproute2` 和 `resolvectl`/`resolvconf`，macOS 使用 utun。
- IPv6 默认在安装地址/路由/DNS 后探测网关的本地 ICMPv6 echo；只有探测成功才启用。失败时回滚 IPv6 并安装本地拦截路由，IPv4 继续工作，状态为 `ipv6=false`/`ipv6Status=blocked`。
- 高级选项只有**接口名**、**MTU**（1380 默认；界面范围 1280–1380）、**UDP 路径数**（1–16，默认 1）与 **Windows `wintun.dll` 路径**，保存后在下次 TUN 启动时生效。捕获方式设置保存到 `capture.json`；载体会读取当前档案的 `carrier`，`auto` 在支持 raw fake-TCP 的平台可测量式回退，否则使用 UDP。
- 启动失败时保留错误，不会自动改成别的捕获方式；先解决权限/库/路由器问题，或手动切换为系统代理或仅本地代理。

**系统代理**

- 不需要 TUN 或管理员权限。应用在 `127.0.0.1` 启动本地代理并修改操作系统的**手动**代理设置，停止或退出时通过恢复账本还原。只有遵守系统代理设置的应用会被接管；它不覆盖所有流量，也不等于防火墙或 kill switch。
- Windows 的系统代理后端只配置 HTTP/HTTPS 角色，因此监听器可以是**混合（HTTP + SOCKS5）**或**仅 HTTP**；Linux 与 macOS 的系统后端还配置 SOCKS，必须使用**混合**。**仅 SOCKS5 永远不能用于系统代理**，也从不支持仅 HTTP 的平台（Linux/macOS）选择它。
- 本地监听器自身不做认证；HTTP 角色不认证，SOCKS5 角色也没有内置认证。它只绑定回环地址，请不要转发或暴露。

**仅本地代理**

- 仅在 `127.0.0.1` 的随机端口启动普通本地代理，不修改系统代理、路由或创建 VPN。仪表盘会显示本次实际端点。
- 协议可选**混合（HTTP + SOCKS5，默认）**、**仅 HTTP**、**仅 SOCKS5**。本地监听器不认证，只应在回环使用。

### 更新

**设置**中的更新只在点击时检查 ECDSA 签名的更新 feed（或环境变量 `TSUBASA_UPDATE_FEED` 指定的 feed）。验证并暂存归档后显示暂存路径与打开文件夹操作，仍须由你手动安装；不会自动下载、自动安装或自动运行。默认信任锚只固定演示签名密钥 `tsubasa-demo-2026`，正式发布会用不同的签名密钥，请核对发布页的 `SIGNING.txt`。Windows 可执行文件未做 Authenticode 签名，macOS 应用为 ad-hoc 未公证。

## TUN 的运行方式与权限

`tun` 是前台命令：打开系统 TUN 设备、配置 IPv4 与 IPv6 地址、路由和 DNS，再通过最新 raw-IP Transport 原样收发 TCP/UDP/ICMP 包；按 Ctrl+C 或退出时恢复接口/路由/DNS，并保留恢复日志（journal）以便下次启动时处理未完成的清理。适用场景：让操作系统上的任意应用（包括 ICMP）经服务端 Layer 3 网关访问 `allowedNetworks`。

| 平台 | 接口与依赖 | 说明 |
| --- | --- | --- |
| Windows | 默认接口名 `tsubasa0`；Wintun（发布包或 `--wintun-dll`） | 需要管理员权限；`tun` 总是自行创建和删除适配器。 |
| Linux | 默认 `tsubasa0`；`iproute2`、`resolvectl` 或 `resolvconf` | 需要 root 或 `CAP_NET_ADMIN`；用 `--linux-dns-backend` 选择 DNS 后端。 |
| macOS | 默认 `utun`（系统分配）；`ifconfig`、`route`、`networksetup` | 需要 root 或相应网络授权。 |

命令行可配置（GUI 只暴露其中的一部分，见上）：`--address`（默认 `10.111.222.1/30`）、`--ipv6-address`（默认 `fd74:7375:6261::1/64`）、`--ipv6 auto|off|require`、`--mtu`（默认 1380；`auto`/`require` 时 1280–1380，仅 `--ipv6 off` 时才允许 576–1379）、`--interface`、`--journal PATH`、`--wintun-dll PATH`、`--linux-dns-backend resolvectl|resolvconf`。地址/MTU/接口/DNS 设置只属于本地 TUN，不是服务端 gateway 的配置。

`--ipv6` 行为：`auto`（默认）安装 IPv6 后探测网关本地 ICMPv6 echo，失败则回滚 IPv6 并安装防泄漏路由，IPv4 继续；`require` 在 IPv6 不可用时启动失败并恢复；`off` 安装 IPv6 拦截路由并报告禁用。只给出 IPv6 服务端端点而本机 IPv6 不可用时，`tun` 会失败并恢复。

TUN 不修改防火墙规则。IPv6 失败时的拦截路由是为避免旁路，不是通用 kill switch；停止会话后系统恢复由 journal 记录的状态。

## Android

Android 应用通过 `VpnService` 建立系统 VPN：启动时由系统显示并请求用户授权，连接期间显示前台通知。它使用最新 raw-IP Transport 客户端（不再是旧 TSMS 或 gVisor 栈），使用共享客户端核心与当前活动档案。发布资产是 `arm64-v8a` + `x86_64` 通用 APK，旁加载安装，不在 Google Play 发布，也没有应用内更新。Android VPN 运行时未在实体硬件上验证；请先在桌面验证同一服务端与凭据。

## iOS 与签名要求

iOS 应用包含 Network Extension 数据包隧道扩展，并同样使用最新 raw-IP Transport 客户端在网络扩展进程内运行数据面。发布的 `-selfsigned.ipa` 默认是 ad-hoc 自签名：它可能可以安装并查看界面，但**不能在零售设备上激活 Network Extension**；需要时发布流程可产出 `-applesigned.ipa`。

要自己启用扩展，需要付费的 Apple Developer 团队、自己的供应描述文件，以及同时覆盖应用与扩展的 Network Extensions 与 App Groups 授权；App ID 基准是 `io.github.aloento.tsubasharp` 与 `io.github.aloento.tsubasharp.PacketTunnel`。免费团队不能使用 Network Extensions。应用与扩展必须使用匹配的身份和授权重新签名。iOS 扩展运行时未在实体硬件上验证。详见[开发](development.md#打包与发布)中的签名秘密。

两个移动应用都不通过应用商店分发。

## 命令行客户端

`tsubasa-sharp` 是每个服务端与桌面发布包中的 NativeAOT 可执行文件。GUI 与 CLI 共享配置档案目录与“活动档案”指针；但 `socks5 --profile` 与 `tun --profile` 接受的是**配置档案 JSON 文件的路径**，不读取活动指针。`profile use ID` 只改指针，不启动或重启任何客户端。

```sh
export TSUBASA_PASSWORD='replace-with-your-password'
tsubasa-sharp profile import --uri 'tsubasa-sharp://v1/share?...' --id office
tsubasa-sharp profile use office
tsubasa-sharp socks5 --profile /path/to/TsubasaSharp/profiles/office.profile.json --listen 127.0.0.1:1080
sudo tsubasa-sharp tun --profile /path/to/TsubasaSharp/profiles/office.profile.json
```

`profile import` 从含秘密的分享 URI/文件导入档案，但不保存或打印口令；请自行设置该档案记录的 `passwordEnvironmentVariable`（默认 `TSUBASA_PASSWORD`）。`profile create --server HOST:PORT --preset recommended|upstream-compatible|basic` 可按预先生成新档案。`socks5` 默认监听混合 SOCKS5/HTTP，`http` 默认只提供 HTTP；两者都默认不认证，请只绑定回环。

### 载体的选择

- 中继、代理与 TUN 都通过最新 Transport 连接服务端；对端的共享口令或命名凭据决定使用哪条密钥。
- `--carrier udp|fake-tcp|auto`：`udp` 只走 UDP；`fake-tcp` 使用不可靠 fake-TCP 载体（Linux 原始套接字或 Windows x64 WinDivert；依赖平台与权限）；`auto` 在 UDP 基础上，于支持 raw fake-TCP 的平台添加测量式 fake-TCP 切换/回退。`--look quic` 或 `--obfs` 的 auto 会话留在 UDP；对 `relay`，显式 `--carrier fake-tcp --look quic` 变为 fake-TCP 上的 TLS 记录 Look。
- `--obfs [--obfs-prefix none|random|tls]` 启用仅 UDP 的外层 PSK 混淆；`--look quic --look-name NAME` 用 Look 替代混淆，两者不能组合。Look 会话可协商 CapBack：29 秒无应用活动后休息，新流恢复同一会话。
- 上游链式选项：`relay --next` 作为中间节点（CapHops + CapCarry），`relay --carry-listen HOST:FIRST-LAST --carry-password PW` 提供独立 CapCarry 端口，客户端用 `--via HOST:PORT --via-password PW`；这些只支持 plain/obfs UDP 外层，`--via` 不能与 `--server` 同用，且外层与内层口令必须不同。详见 [CLI 参考](cli.md)。
- 普通会话只提供公开能力位：CapPq、CapStream、CapDatagram、Cap310、Cap312（`0x8199`）；`tun` 的 raw-IP 会话与 Layer 3 网关走同一套 Transport。

### 配置档案参数

档案字段：`id`、`name`、`serverHost`、`serverPort`、`passwordEnvironmentVariable`、`fecGeneration`、`fecRepairs`、`harq`、`reorder`、`obfsPrefix`、`carrier`、`lookName`、活动标记。客户端档案不保存后量子策略；最新会话始终要求 CapPq。`--password`（或环境变量）只在运行时读取，不写入文件。

### 平台限制速查

见[文档首页](index.md#平台与功能矩阵)。平台限制速查：TUN 在三个桌面平台受支持；fake-TCP 只在 Linux x64/arm64 与 Windows x64；Android/iOS 尚未在实体硬件验证；没有应用商店发布或自动更新。
