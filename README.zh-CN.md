# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**一个从零编写、边界清晰的薄 QUIC-STREAM/1 TCP/UDP 出口基础，按可测试的切片逐步构建。**

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md) · [项目状态](docs/zh-CN/status.md)

> [!IMPORTANT]
> **预发布基础——尚非可部署产品。** Tsubasa-Sharp 是仍在开发中的独立实现。尚无带标签的 v1.0.0、可安装包、安装器或完整主机，代码也尚未达到生产级验证。v1 不承诺兼容旧载体：TS1 会话/运行时与 HTTP 通道载体栈已退役。

## 概览

Tsubasa-Sharp 是一个网络传输与路由基础，默认已接线的载体是原生 MsQuic 上的 **QUIC-STREAM/1**（`ts1-quic-stream/1`，QUIC v1 + TLS 1.3），另提供实验性、默认关闭的 **QUIC-FEC/1**（`ts1-quic-fec/1`）TCP profile，须显式配置启用（[规范](docs/zh-CN/quic-fec.md)；UDP CDF 未实现并失败关闭）。围绕它的是策略评估、回环代理入口、数值 TCP/UDP 出口协议以及显式连接器/授权器接缝——每个都是边界清晰的小型库。CLI、`ServerHost` 与桌面运行时组合这条薄 TCP 出口路径，CLI 还可显式启用薄 UDP DATAGRAM 出口。UDP DATAGRAM 默认关闭，需客户端（`quicStream.enableDatagrams: true`）与服务端（`quicStream.udpExit.allow`）同时启用，否则以不可用失败关闭。

### 一览

| 方面 | 当前状态 |
| :--- | :--- |
| **阶段** | 从零编写的预发布基础；持续开发中 |
| **发布** | 没有 v1.0.0 标签、已发布的包、安装器或服务 |
| **载体** | QUIC-STREAM/1（`ts1-quic-stream/1`），QUIC v1 + TLS 1.3；0 号流进行 bearer 准入，之后每条客户端双向流承载一条可靠 TCP 出口流；双方显式启用时可附带尽力而为的 RFC 9221 DATAGRAM UDP 出口。实验性、默认关闭的 QUIC-FEC/1（`ts1-quic-fec/1`）profile 为 TCP flow 在 QUIC DATAGRAM 上提供应用层 FEC/可靠层；尚无 benchmark，UDP CDF 未实现。0-RTT 已禁用（v0）。旧 TS1 会话/运行时与 HTTP 通道/HTTP2 载体项目已删除。 |
| **主机** | `tsubasa` 客户端 CLI、`ServerHost` 开发服务器、由 `Desktop.Runtime` 支撑的 Avalonia 桌面壳——全部只使用薄 QUIC-STREAM/1；CLI 另提供显式启用的 Windows TUN IPv4 TCP 选项 |
| **运行时要求** | 应用本地原生 MsQuic **2.6.5 OpenSSL** 运行时（Windows 为 `msquic.dll`，Linux 为 `libmsquic.so.2`），由运营者提供或经 `scripts/ci/stage-msquic.py` 从固定官方产物暂存（未提交）；`run` 与 `check-config --check-secrets` 必须提供 `--trust-root` |
| **许可** | AGPL-3.0-only |

## 能力

| 领域 | 树中已有的内容 | 状态 |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 与 HTTP/3 出口配置** | `TsubasaSharp.QuicStreams`：`QuicStreamServerHost`、`QuicStreamClientHostComposer`、`QuicStreamExitSession`。两种显式配置由 `profile` 选择（`legacyV0` 默认，`http3Exit` 显式启用）。LegacyV0（ALPN `ts1-quic-stream/1`）中，服务器宣告 max(66, MaxConcurrentFlowsPerConnection + 2) 条入站双向流、每连接 64 条活跃流、16 MiB 流 / 64 MiB 连接窗口、64 KiB 缓冲、5 s 开放头超时与 10 s 握手/认证/连接超时。客户端调优：16 MiB 流窗口、64 KiB 缓冲、64 MiB 连接窗口、CUBIC 或 BBR。可选 UDP DATAGRAM 增加带 `0x02` 标签的可靠控制流（`0x02 | UdpExitProtocol.EncodeOpen`）、3 字节 `UdpExitProtocol.EncodeStatus` 回复，以及 6 字节头部的尽力而为数据报（`u32 flow_id | u8 version=1 | u8 kind=0x02 | payload`）；无 FEC、排序、重传或分片保证。UDP 边界：最大载荷 `min(65507, MaxDatagramSendSize - 6)`、准入前 32 条数据报队列、每流 16 条待处理数据报、打开/认证 5 s、连接 10 s、空闲 60 s、最大生命周期 5 min、清理 5 s，并共享流并发上限。Http3Exit 在同一公共 cover 监听器/端口上以 TCP 提供 HTTP/1.1+HTTP/2、以 UDP 提供 HTTP/3，共享同一证书快照/实时轮换，并在 TCP 上提供 `Alt-Svc`；已认证的 H3 POST 流沿用相同的 9/21 字节 `TcpExitProtocol` 打开头与 `[1, TcpExitStatus]` 前缀，缺失或无效认证则进入 cover 管线。 | 已接线：CLI 配置选择（默认 LegacyV0 TCP 与可选 UDP DATAGRAM；可选 Http3Exit HTTP/3 POST 流）、可选 `ServerHost` `quicStream`（独立 LegacyV0 监听器，或匹配 cover 监听器上的 Http3Exit）、桌面运行时（仅 LegacyV0 TCP；DATAGRAM 保持关闭）。Http3Exit 仅支持 TCP 出口，拒绝 `udpExit`/`enableDatagrams`；不支持 WebTransport、0-RTT 或 HTTP/3 DATAGRAM。原生测试受环境门控；见[当前状态](docs/zh-CN/status.md)与 `native/msquic/PROVENANCE.md`。 |
| **客户端入口与主机** | `Entry` 回环 SOCKS5 CONNECT、HTTP CONNECT 与可选 SOCKS5 UDP ASSOCIATE；`ClientHost` 组合策略、注入的直连 TCP 出口（可附带 UDP 能力）、调用方提供的自定义 DNS（用于域名目标）与运行时派生出口健康。它还为显式启用的 Windows TUN 宿主暴露数值 IPv4 TCP TUN 调度（`DispatchTunTcpAsync`）与已连接中继端点报告。 | 已接线。数值 TCP 与可选 UDP；仅当所选直连出口声明 UDP 且双方协商 RFC 9221 DATAGRAM（`quicStream.enableDatagrams: true` 与服务端 `udpExit.allow`）时，`ClientHost` 才启用 SOCKS5 UDP ASSOCIATE，否则拒绝并以 `Unavailable` 失败关闭。域名目标需要显式自定义 DNS 与逐地址策略评估。TUN 调度保持同一策略、健康与出口选择，且无直连回退；TUN 路径本身仅支持 IPv4 TCP，与 UDP DATAGRAM 选项相互独立。 |
| **出口库** | `TcpExitProtocol` / `UdpExitProtocol` v1 线格式编解码、授权器/连接器契约与套接字连接器（`SocketTcpExitConnector`、`SocketUdpExitConnector`）。 | TCP 与可选 UDP 已通过 QUIC-STREAM/1（`QuicStreamExitSession`）接线；UDP 仅为尽力而为 DATAGRAM，无可靠回退。旧 `TcpExitService`/`UdpExitService` 已删除。 |
| **策略与规则集** | 不可变已编译快照、有序首命中规则、规则集匹配、失败关闭默认值、保护底线；内嵌规范规则集、受校验存储、feed 与离线 bootstrap。 | 通过显式参数接入 `ClientHost` 与 CLI。 |
| **服务器主机** | HTTPS Cover 站点、bearer 令牌生命周期、可选的 `quicStream` QUIC-STREAM/1 监听器（真实 cover 主机 + 单独监听器、可热重载的 cover 证书；可选 `udpExit.allow` 启用 UDP DATAGRAM 出口）与主机自持 ACME 生命周期。 | 边界明确的开发可执行程序。旧 `httpLane` 与 `Exit.Hosting` 已删除；`quicStream` 拒绝 `--tls12-compatibility`。未配置 `quicStream` 时仅提供 cover。 |
| **桌面** | 共享进程内 `Desktop.Runtime` 的 Fluent 2 浅色/深色 Avalonia 壳：严格配置加载、生命周期、实时薄出口健康、已编译策略卡片、配置派生诊断，以及区分结构有效性与运行时准入的设置。 | 开发者预览；通过 `QuicStreamClientHostComposer` 组合 QUIC-STREAM/1。尚未打包。 |
| **DNS** | DoH、DoT、UDP/TCP 上游、按池缓存、Fake-IP 与回环监听器。 | 库；CLI 只使用进程内自定义 DNS 路径处理域名 TCP 目标。 |
| **平台集成** | 分流 TUN 规划器、Linux TUN 路由后端、Windows Wintun 设备与有界 IPv4 路由事务后端、显式启用的前台 Windows TUN 宿主切片（`TsubasaSharp.Tun.Host`，含持久化文件日志与真实 `TunPipeline`/TCP 栈）、系统代理计划/适配器、Linux TCP 自动调优命令。 | Windows TUN 宿主仅经 `run --tun-adapter <name> --tun-state-dir <dir>` 接入，仅承载数值 IPv4 TCP（丢弃/拒绝 UDP/DNS/IPv6，保护中继/本地/私有默认路由，清理/回滚）。仅以注入替身测试；不声明真实 Wintun/路由变更已验证。默认 CLI/Desktop 路径仍仅代理/回环。Linux 自动调优要求显式 root + `--consent`，只用注入文件系统测试。 |
| **诊断** | 25 项检查目录、证据分类、脱敏报告与可选主机探针适配器。 | CLI 不运行探针；桌面 Tools 只运行配置派生检查。 |
| **v1 中退役** | `TsubasaSharp.TS1`、`TsubasaSharp.Session`、`HttpLane`、`HttpLane.Hosting`、`HttpLane.Bond`、`ClientHost.Http2`、`Exit.Hosting`、旧 MsQuic 载体/主机 API、未接入的 `TsubasaSharp.Firewall`、`TsubasaSharp.Gateway`、`TsubasaSharp.KernelGateway` 与 `TsubasaSharp.Relay` 项目及其测试。 | 已删除。保留的 schema/契约名称（`Ts1Credential`、`TcpExitProtocol`、Config `quicStream` 模型、严格证书/主机辅助器）是有意保留的。 |

详见[能力矩阵](docs/zh-CN/status.md)与[模块参考](docs/zh-CN/modules.md)。

## 架构

```mermaid
flowchart LR
    App["代理感知应用"] --> Entry["Entry\nSOCKS5 CONNECT · UDP ASSOCIATE · HTTP CONNECT"]
    Host["ClientHost\n策略 + 注入直连 TCP/UDP 出口"] --> Entry
    CLI["tsubasa CLI / Desktop.Runtime"] --> Host
    Host -- "QUIC-STREAM/1 · ts1-quic-stream/1\nQUIC v1 + TLS 1.3 · bearer 准入" --> Thin["ServerHost + quicStream\nCover HTTPS + QUIC-STREAM/1 监听器\n可选 RFC 9221 DATAGRAM"]
    Thin --> Exit["TcpExitProtocol / UdpExitProtocol\n授权器 + 连接器"]
    Exit --> Target["数值 TCP 目标 / UDP 数据报"]
```

1. **Entry** 接受回环 SOCKS5 CONNECT、HTTP CONNECT，以及仅当组合出口声明支持时才启用的 SOCKS5 UDP ASSOCIATE，并生成有类型的流请求。
2. **ClientHost** 按匹配的传输类型事实评估已编译策略，仅通过调用方提供的解析器解析显式域名，对每个应答再次求值，并通过选中的已连接直连出口打开 `TcpExitRequest` 或 `UdpExitRequest`。
3. **QUIC-STREAM/1** 在 0 号流认证一个 bearer 令牌。之后每条双向流要么是不带标签的 TCP 出口流（`TcpExitProtocol` 开放头/状态与原始中继字节），要么是带 `0x02` 标签的 UDP 控制流（`UdpExitProtocol.EncodeOpen`/`EncodeStatus`），并由同连接的尽力而为 RFC 9221 DATAGRAM 承载 `flow_id | version=1 | kind=0x02 | payload`。
4. **Exit** 按 TCP 允许列表或独立的 UDP 允许列表授权数值目标，并通过注入连接器拨号。没有 DNS、开放中继或直连回退；除非双方显式启用 DATAGRAM，UDP 保持不可用。

各平面与组合规则见[架构](docs/zh-CN/architecture.md)。

## 使用

使用[开发与测试](docs/zh-CN/development.md)中固定的 .NET SDK 从源码构建：

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

使用显式信任根包校验并运行客户端：

```bash
tsubasa check-config --config client.json
tsubasa check-config --config client.json --check-secrets --trust-root ./pki/ca.pem
tsubasa run --config client.json --trust-root ./pki/ca.pem
```

`--trust-root <file>` 是 1–64 个 `CERTIFICATE` 锚点的 UTF-8 PEM 包（至多 1 MiB），它会替换 QUIC-STREAM/1 的平台信任，绝不存入配置。凭据来自环境变量或 `--secret-file-root` 下的仅所有者可读文件。CLI 只监听回环并承载 TCP CONNECT 流，以及双方显式配置 DATAGRAM 时的可选 SOCKS5 UDP ASSOCIATE 数据报（客户端 `quicStream.enableDatagrams: true`，服务端 `quicStream.udpExit.allow`）；否则 UDP 不可用并失败关闭。

从源码运行服务器与桌面：

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
dotnet run --project src/TsubasaSharp.Desktop
```

`ServerConfig.quicStream` 在 Cover HTTPS 旁启用单独的 QUIC-STREAM/1 监听器；未配置时仅提供 cover。客户端 `quicStream` 调优与 `enableDatagrams`（默认 `false`）、服务端上限与 `udpExit.allow`（独立数值 UDP 允许列表）均为可选；省略 `udpExit` 时 DATAGRAM 与 UDP 出口关闭。`tsubasa simulate-policy --config client.json --facts flow-facts.json` 离线评估严格合成事实，不打开套接字、不做 DNS、不读取密钥、不修改设置。

> **实验性 QUIC-FEC/1（仅 TCP）：** 设置 `quicStream.fec.enabled=true`（CLI `--quic-fec` / `--no-quic-fec`）显式启用 `ts1-quic-fec/1` TCP profile；客户端还要求 `quicStream.enableDatagrams=true`。不提供 UDP CDF：`fec.udpFec=true` / `--quic-fec-udp` 与 `fec.tcpFec=false` / `--no-quic-fec-tcp` 会被识别但在校验时拒绝，UDP 关联失败关闭。全部调优键/CLI 参数、线格式、校验与限制见 [QUIC-FEC/1 规范](docs/zh-CN/quic-fec.md)。该 profile 默认关闭且仅经回环测试，尚未做性能 benchmark；关闭时 `ts1-quic-stream/1` 行为不变。

### Windows x64 参考包

[packaging/windows-x64](packaging/windows-x64/README.md) 中提供了一个受跟踪的打包切片，用于生成自包含的 Windows x64 CLI + ServerHost 参考交付物。它会将操作者提供的固定版本 MsQuic 2.6.5 OpenSSL 运行时放到应用本地，复制已入库的 Wintun 0.14.1 DLL，生成 `manifest.json`、CycloneDX SBOM 与 `SHA256SUMS`，并附带覆盖哈希、CLI 帮助/配置及回环 QUIC-STREAM/1 流程的 smoke 脚本：

```powershell
pwsh -NoProfile -File packaging/windows-x64/build.ps1 -MsQuicPackage C:\path\to\Microsoft.Native.Quic.MsQuic.OpenSSL.2.6.5.nupkg
pwsh -NoProfile -File packaging/windows-x64/smoke.ps1 -Bundle .\artifacts\windows-x64\tsubasa-sharp-0.7.0-win-x64
```

这只是单个参考平台切片，不是安装器，也不代表六平台门禁已关闭；不包含 Desktop 与 TUN 接入。

### 管理员命令

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

仅限 Linux；apply/restore 要求有效 root 与显式同意。只允许在当前网络命名空间内提高 `net.ipv4.tcp_wmem`/`tcp_rmem` 最大值（至多 32 MiB）；带 SHA-256 封条的日志支持读回与回滚。`run` 与 `check-config` 从不调用它。测试只使用注入文件系统。

**Linux 吞吐说明：** Linux 上高吞吐部署薄 QUIC DATAGRAM 出口需要操作者设置 `net.core.rmem_max >= 32 MiB`。MsQuic 自行设置 `SO_RCVBUF`；本产品仅记录这一要求，绝不修改 `net.core.*` sysctl（`network-tuning` 只管理 `net.ipv4.tcp_wmem`/`tcp_rmem`）。

## 验证与边界

- **当前树：** 83 个项目（44 源代码、39 测试）。解决方案构建 0 警告、0 错误。2026-12-30 本机 Windows x64 Release 非门控运行（未暂存应用本地 MsQuic DLL）在 39 个程序集上记录 **3,564 通过、92 跳过、0 失败，共 3,656 项**。删除四个未接入项目之前的一次原生门控运行在 43 个程序集上记录 **3,790 通过、12 跳过、0 失败，共 3,802 项**（QuicStreams 72/72、CLI 119/119、Config 310/310、ServerHost 133 通过/1 跳过、Tun.Host 17/17）；删除后尚未重跑原生门控套件。`check-v1-tree.py` 通过，`check-docs.py` 校验七个配对页面与链接，`privacy-scan.py --tracked` 报告 0 项发现。
- **原生证据：** 薄 QUIC-STREAM/1 回环测试是环境门控测试，需要应用本地的 MsQuic 2.6.5 OpenSSL 运行时。`scripts/ci/stage-msquic.py` 为 win-x64/win-arm64/linux-x64/linux-arm64 暂存固定官方产物；CI 在 Windows x64 与 Ubuntu 24.04 x64 上运行原生门控测试，macOS 仅运行纯托管构建/测试（尚无固定 dylib），并对 ARM64 做不执行的交叉构建。本机执行证据仅 Windows x64；生产、远程节点、Linux/macOS/ARM64 原生执行、有损网络及吞吐/抗检测资格均未验证。
- **失败关闭。** 只有显式有序规则放行流量；保护底线生效；没有直连回退。UDP DATAGRAM 需双方显式启用，且没有可靠流回退。TLS 1.3、精确主机名与 serverAuth EKU 按提供的根校验证；不使用 0-RTT。
- **密钥留在本地。** 令牌存储只保存摘要而非明文；配置凭据引用为环境变量或仅所有者可读文件。ACME 与身份密钥在磁盘上未加密，依赖主机文件权限。
- **不是 VPN。** 默认路径未接入 TUN 抓取；显式启用的前台 Windows TUN CLI 切片仅承载数值 IPv4 TCP，且只有注入替身测试，没有真实 Wintun/路由/系统抓包验证。网络/操作系统诊断探针未端到端接线。不再保留旧 TS1/HTTP 通道兼容路径。LegacyV0 的薄 UDP 出口是尽力而为的 DATAGRAM 扩展，不提供 FEC、分片、排序或重传保证。显式启用的 `quicStream.profile: http3Exit` 是在公共 cover 端点上的标准 HTTP/3 cover/隧道出口配置；仍不支持 WebTransport、0-RTT 或 HTTP/3 DATAGRAM。

## 相关文档

| 页面 | 内容 |
| :--- | :--- |
| [文档索引](docs/zh-CN/index.md) | 手册地图与状态用语 |
| [架构](docs/zh-CN/architecture.md) | 平面、流与组合规则 |
| [Windows TUN 宿主切片](docs/zh-CN/windows-tun.md) | 显式启用的 Windows TUN CLI 选项、保护、日志/清理、边界与缺口 |
| [QUIC-FEC/1 规范（TCP，实验性）](docs/zh-CN/quic-fec.md) | 默认关闭的编码数据报 TCP profile：线格式、协商、FEC/恢复、credit、失败模式、调优与验证限制 |
| [模块参考](docs/zh-CN/modules.md) | 每个项目的职责与 README 链接 |
| [安全模型](docs/zh-CN/security.md) | 信任边界与验证限制 |
| [项目状态](docs/zh-CN/status.md) | 能力矩阵与非目标 |
| [开发与测试](docs/zh-CN/development.md) | 构建要求、测试层级与贡献规则 |

## 许可

Tsubasa-Sharp 以 **AGPL-3.0-only** 授权。完整文本见 [LICENSE](LICENSE)，第三方声明见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。

---

**简体中文** | [English](README.md) · [文档](docs/zh-CN/index.md)
