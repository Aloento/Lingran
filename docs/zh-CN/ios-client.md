# iOS 客户端

**简体中文** | [English](../en/ios-client.md) · [文档索引](index.md)

iOS 客户端是分组隧道客户端，默认数据面为 **QUIC-L3**，并可通过移动端私有开关显式选择 **ClientHost TUN**。包含它的应用负责校验存储在 App Group 容器中的共享客户端配置，并通过 `NETunnelProviderManager` 启动 NetworkExtension 分组隧道扩展。扩展加载同一配置，默认运行共享的 `L3QuicTunClient`（TLS 1.3、标准 ALPN `h3`、StreamCore admission 准入）并把 `NEPacketTunnelFlow` 桥接给它。显式选择 `clienthost-tun` 时，只有注册了进程内 `IClientHostTunDispatcher` 工厂才会运行 `ClientHostTunClient`（共享 `ClientHostTunEngine`）；否则回退到已配置的 QUIC-L3 路径并显示可见提示。见[三承载 ClientHost TUN 数据面接入状态](#三承载-clienthost-tun-数据面接入状态)。应用与扩展链接静态构建的 MsQuic 2.6.5 OpenSSL 归档；模拟器产物未签名，设备构建需要你自己的 Apple 签名。

## 要求与构建

- 带 .NET SDK **11.0.101** 与 iOS workload（Xcode 27.3）的 macOS 构建主机。共享的 iOS MsQuic 归档由 `scripts/ci/build-msquic-ios.sh` 从固定源码为 `ios-arm64` 与 `iossimulator-arm64` 构建；不提交本地二进制。见 [MsQuic 来源记录](../legal/msquic-PROVENANCE.md#ios-source-build-arm64-device-arm64-simulator)。
- 用 `-p:MsQuicIosLibrary=<absolute-path>` 传入归档，或暂存到 `tmp/native-staged/ios/<rid>/libmsquic.a`；缺少归档会使构建失败。应用与隧道扩展都静态链接它，因为 iOS 不能加载非系统 dylib。
- 应用 bundle 标识为 `to.aloen.lingran`；扩展为 `to.aloen.lingran.tunnel`，扩展点为 `com.apple.networkextension.packet-tunnel`。两者的授权都声明 `packet-tunnel-provider` 与 App Group `group.to.aloen.lingran`。

```bash
dotnet test tests/Lingran.Mobile.iOS.Tests/Lingran.Mobile.iOS.Tests.csproj -c Release
dotnet build src/Lingran.Mobile.iOS/Lingran.Mobile.iOS.csproj -c Release -p:RuntimeIdentifier=iossimulator-arm64 -p:EnableCodeSigning=false -p:MsQuicIosLibrary=<absolute-libmsquic.a>
```

模拟器包使用 `EnableCodeSigning=false` 无签名构建。设备或归档构建必须注册带 Network Extensions 与 App Groups 能力的匹配 App ID，为两个 bundle 创建配置描述文件，并使用你的 Apple Developer 团队签名。仓库不包含 Team ID、证书、私钥或配置描述文件。

## App Group 配置与凭据

扩展与应用读取与 CLI 相同的严格客户端 version 1 JSON，外加信任根 PEM、节点凭据与可选的移动端私有数据面开关。相对于 App Group 容器的路径：

| App Group 相对路径 | 内容 |
| :--- | :--- |
| `l3-client.json` | 共享客户端 JSON（`version`、`nodes`、`pools`、`policy`，以及包含 `nodeId`、`port`、`capture`、`requestedMtu` 的 `l3`）。`l3.nodeId` 必须引用已配置节点。 |
| `trust-roots.pem` | 包含 1–32 个 CA 证书的 UTF-8 PEM（最大 1 MiB），用于严格的 TLS 1.3 服务器校验。 |
| `data-plane.json` | 可选的移动端私有数据面开关；缺失时选择 `l3-quic`。存在时必须是严格 UTF-8（可带 BOM）、最大 4096 字节，且恰好包含 schema 1 以及 `l3-quic` 或 `clienthost-tun` 的 dataPlane。 |
| `secrets/<name>` | 仅属主可访问的常规文件，保存节点 bearer 令牌：最大 4096 字节、严格 UTF-8、去除尾部 CR/LF、规范的 43 字符令牌。也接受 `environment` 凭据引用，但扩展在设备上通常没有操作者设置的环境变量。 |

- `IosSecretResolver` 只接受 `environment` 与 `file` 凭据引用。文件名必须是配置密钥根目录下的单个路径段；符号链接或重解析点、Unix 上组/其他用户可访问的文件、无效 UTF-8、超大文件与不支持的引用类型都会失败关闭。诊断绝不包含令牌值或密钥文件名。
- `data-plane.json` 独立于共享客户端 schema，应用的导入区域不会导入它；请通过设备工具写入 App Group 容器，并在修改后重启应用。缺失文件（或缺失目录）选择默认的 `l3-quic`。未知或重复属性、注释、尾随逗号、无效 UTF-8、畸形 JSON、错误 schema 及其他值都会以 `mobile.data_plane.config_invalid`、`config_too_large` 或 `config_unreadable` 失败关闭；应用会在接触 NetworkExtension 之前失败，扩展也会启动失败。`clienthost-tun` 要求 full 捕获；配合 `l3.capture.mode = "split"` 时以 `mobile.data_plane.capture_invalid` 失败关闭。加载器在嵌入场景下接受显式 `IosL3ConfigPaths.DataPlaneConfigPath`，否则读取 `l3-client.json` 同目录下的 `data-plane.json`。
- 中继端点在设备上从节点端点主机解析：IP 字面量直接校验；主机名优先解析 IPv4，再 IPv6，并解包 IPv4 映射的 IPv6。Any、IPv6 组播与不支持的地址族结果会被拒绝。UDP 端口为 `l3.port`，TLS 名称为节点 `serverName` 或端点主机。
- 应用与扩展各自独立加载并校验这些文件（包括 `data-plane.json`）。在应用中，启动会在接触 NetworkExtension 之前校验配置：缺失容器、无效配置、无效数据面开关、缺失密钥或错误信任根都会在脱敏后失败，不发起隧道请求。成功后查找或创建 `NETunnelProviderManager`，保存 `NETunnelProviderProtocol`（提供者配置仅为标记 `{"l3":"v1"}`，绝不是密钥配置），重载偏好并启动或停止隧道会话。
- 应用的 **导入配置** 区域可接受 `l3-client.json` JSON 文件或粘贴的文本，先通过共享客户端解析器校验，只有有效时才会原子写入 App Group 中的 `l3-client.json`；未通过校验的输入绝不会覆盖现有文件。它也可以用相同的校验与原子写入方式导入 `trust-roots.pem`。不会导入凭据与私钥；令牌仍必须放置在 `secrets/` 下。导入不会导入 `data-plane.json`，也不会启动隧道；请停止 VPN 并重启应用以加载新文件，并安装带 App Groups 与 Network Extensions 能力的配置描述文件。没有 App Group 容器时无法导入，应用与扩展都失败关闭。

## 根据 L3 OFFER 构建隧道计划

以下基于 OFFER 的计划适用于默认 `l3-quic` 路径以及显式 `clienthost-tun` 的回退；显式全局 TUN 路径随后单独说明。

- 扩展使用共享的 `IL3TunClient`/`IL3TunDevice` 契约；iOS 不暴露原始 TUN 文件描述符。`L3QuicTunClient` 在租约仍为 Reserved 时、CONFIRM 之前，以校验后的租约调用平台建立回调，并在返回数据流设备之前通过 `NEPacketTunnelProvider.SetTunnelNetworkSettings` 应用隧道设置。
- IPv4 必需；仅 IPv6 或无效地址族的 OFFER 会在 CONFIRM 前被拒绝。本地 IPv4 接口地址使用 `/32` 前缀；协商的 MTU 必须在 1280–1500 之间，并同时应用于隧道设置与数据流设备。
- **Full 捕获（默认）：** IPv6 始终被捕获。OFFER 包含 IPv6 时安装其 `/128` 单播地址；否则分配仅本地黑洞 ULA，避免 IPv6 流量泄漏到隧道外。路由为 `0.0.0.0/0` 与 `::/0`；`Validate()` 要求恰好是这些默认路由，并拒绝更窄、额外、不匹配或非零前缀的路由。DNS 使用 RFC 5737 占位地址 `192.0.2.53`，由默认路由捕获并被 L3 策略丢弃（失败关闭；没有 DNS 代理）。`TunnelRemoteAddress` 是 API 要求的 RFC 5737 虚拟标签。
- **显式 split 捕获：** `l3.capture.mode = "split"` 配合规范 CIDR 路由，只安装操作者配置的 IPv4/IPv6 路由，每地址族至多 512 条，无主机位、无重复、无空捕获。除非协商的 OFFER 包含 IPv6，否则 IPv6 split 路由会被拒绝。split 模式不安装自定义 DNS，因此继续使用系统 DNS。
- **Full 捕获保护：** full 捕获设置 `IncludeAllNetworks=true`、`ExcludeLocalNetworks=false` 与 `EnforceRoutes=true`（iOS 16.4+）；split 捕获设置 `IncludeAllNetworks=false`，其余两个协议默认值保持不变。
- **显式 ClientHost TUN 路径：** 使用 `clienthost-tun` 且 full 捕获时，扩展直接从 `l3.requestedMtu`（1280–1500）构建 `MobileGlobalTunPlan`，不等待 L3 OFFER 或租约。`NetworkExtensionTunnelPlatform.CreateGlobalSettings` 安装固定本地文档 IPv4 地址 `192.0.2.2/32` 与计划定义的 RFC 4193 文档 ULA IPv6 地址（`/128`）、两条默认路由、DNS 占位 `192.0.2.53` 与 MTU；`EstablishGlobalTunAsync` 应用这些设置并把 `NEPacketTunnelFlow` 包装为数据流设备。上述 full 捕获旁路保护仍然生效；split 捕获不能与 `clienthost-tun` 组合。

## 数据包流与生命周期

- `PacketTunnelFlowDevice.ReadPacketAsync` 恰好返回一个完整数据包（关闭时返回 0）。单次在途的 `ReadPackets` 回调向容量 64 的有界通道供包；读取泵等待容量以提供背压，超过调用方缓冲区的数据包会被拒绝而不是截断。回调协议号必须与 IP 头版本匹配；`WritePacketAsync` 校验版本、串行化写入并调用 `WritePackets`，返回 `false` 会转为 `IOException`。释放会完成队列、释放读取泵并忽略迟到的回调。
- 启动隧道会用绑定到已加载配置的计划工厂创建会话。任何加载或启动失败都会以 `NSError` 结束，清除并释放失败的会话与配置，绝不报告成功或留下路由。客户端启动返回后，会话重新读取客户端状态，只有运行中的客户端才会发布 Running；已经 Faulted 的客户端会被拆除。
- Stop 会同步清除活动会话与配置引用、取消进行中的启动、停止共享客户端、用 `SetTunnelNetworkSettings(nil)` 清除隧道设置、重置 `Reasserting`、释放会话与配置、等待已退役会话的释放，然后调用完成处理程序。迟到的被放弃启动不能发布 Running，也不能清除较新隧道的设置。
- `ReassertAsync` 只对已应用计划且运行中的会话有效。它在所有权复查期间持有停止门、把 `Reasserting` 设为 true、重新应用同一计划并重置标志。Stop 会排在正在进行的 apply 之后，然后清除设置；在 apply 前被取代的 reassert 不会发起 apply。
- 运行时故障会调度受跟踪的清理，在产生任何 stop/clear 副作用之前检查代次与客户端所有权。Stop 与 Dispose 会等待它，避免过期清理清除较新的隧道。成功启动后，提供者会话故障会释放活动引用、释放退役的会话/配置并调用 `CancelTunnel`，让 NetworkExtension 停止隧道。`HandleAppMessage` 只接受 `status` 与 `reassert`；它不是配置或密钥通道。
- 对 `IClientHostTunClient`，`IosTunnelSession` 要求平台实现 `IClientHostTunPlatform`；启动通过该平台应用并建立全局 TUN，运行中的 `ReassertAsync` 使用全局计划调用 `ReassertGlobalTunAsync`，Stop 与故障清理清除设置并释放数据包设备。仅支持旧路径的平台会以全局 TUN 错误失败，而不会应用租约计划。提供者通过 `LingranTunnelProvider.ConfigureClientHostTunDispatcherFactory` 与移动端解析器构建生产客户端工厂；回退提示会追加到 Starting、Running 与故障状态。

## 三承载 ClientHost TUN 数据面接入状态

- `Lingran.Mobile.Core` 现提供平台无关的 `MobileGlobalTunPlan`、`IClientHostTunDispatcher`/`ClientHostTunDispatcher` 与 `ClientHostTunEngine`。全局计划固定双栈捕获、`0.0.0.0/0` 与 `::/0`，以及失败关闭 DNS 占位 `192.0.2.53`；没有 DNS 代理（`DnsProxyImplemented=false`）。iOS 守卫测试比较 `IosTunnelPlan` full 的默认路由、DNS 占位与 MTU 同该全局计划一致，并核对 `IosTunnelBypassGuard` 的 `IncludeAllNetworks`/`ExcludeLocalNetworks`/`EnforceRoutes`；split 计划继续使用系统 DNS，不宣称全局捕获。
- `ClientHostTunDispatcher` 仅把 TUN 端点与调用方取消令牌原样转发到共享 `ClientHost.DispatchTunTcpAsync`、`DispatchTunUdpAsync` 与 `DispatchTunIcmpAsync`；不新增策略、DNS、socket、承载或 DIRECT 回退。`ClientHostTunEngine` 解析 IPv4/IPv6，校验 IP 头、传输层校验和、长度、单播、分片与 MTU；按 UDP 五元组映射到有界 `IEntryUdpFlow` 流表并回写完整 IPv4/IPv6+UDP 响应包。对 ICMPv4/ICMPv6 Echo（type 8/128，code 0），先移除 8 字节 Echo 头再调用 `IEntryIcmpFlow.EchoAsync`，随后按请求的 identifier/sequence 与正确校验和构造 Echo Reply。畸形、超限、分片、被拒绝、不可用、超时、回复过大与无回复均失败关闭，计入可观测计数，绝不回退到其它出口。
- **已显式接线，但不会自动启用：** `IosL3ConfigStore.LoadAsync` 在共享客户端之前读取 `data-plane.json`，并以 `l3-quic` 为默认。使用 `clienthost-tun` 且 full 捕获时，`LingranTunnelProvider.CreateProductionClientFactory` 通过 `MobileDataPlaneResolver` 解析开关，只有通过 `LingranTunnelProvider.ConfigureClientHostTunDispatcherFactory` 设置的进程内工厂返回非空 dispatcher，才会组合 `ClientHostTunClient`；`NetworkExtensionTunnelPlatform` 用全局设置与 reassert 方法实现 `IClientHostTunPlatform`，`IosTunnelSession` 将其用于启动、reassert 与清理。引擎对 TCP 一律以 `TcpUnsupported` 丢弃，不调用 `DispatchTunTcpAsync`，因为共享 TUN TCP 分派仅支持 IPv4，且尚不存在移动三承载 ClientHost 组合/出口注入。
- **本构建未注册生产 dispatcher：** iOS 工厂默认为 null，共享侧也没有移动三承载 host/policy/exit 绑定。使用默认工厂时，有效的 full 捕获 `clienthost-tun` 选择会回退到已校验的 QUIC-L3 路径，并在 Starting、Running 与故障状态后追加这条非敏感提示：`ClientHost TUN data plane is unavailable (no shared three-carrier mobile dispatcher is registered); falling back to the configured L3 path.` 这是唯一的回退，且仅针对该显式选择：没有 DIRECT 或 slow 旁路，不会在已安装客户端启动后回退，畸形/超限/不可读开关文件、split 捕获或无效全局计划也不回退。dispatcher 工厂抛出异常会被视为不可用并产生同一提示。
- 移动侧不伪造、不绕过的共享阻塞：生产 exit 中只有 StreamCore 实现 `IClientHostDirectUdpExit`；没有任何生产 exit（包括 `ClientHostCompositeExit`）实现 `IClientHostDirectIcmpExit`，因此真实宿主上的 ICMP 分派以 `Unavailable` 失败关闭；TLS-TCP 与 FastTCP raw 不提供 UDP/ICMP 出口；共享侧也没有移动三承载 host/policy/exit 绑定。Android/iOS 因此仍不能宣称具备生产三承载全局 TUN。默认启用 dispatcher 前需要共享侧补齐 IPv6 TCP 分派、生产 UDP+ICMP 出口与移动宿主组合。
- 离线覆盖使用 fake dispatcher/TUN 与真实数据包字节：IPv4/IPv6 UDP 往返、ICMPv4/ICMPv6 Echo、校验和、MTU/分片/畸形输入、拒绝无回退、有界与空闲回收流表、同五元组并发、停止/释放清理及故障状态/事件。新增托管测试覆盖 `data-plane.json` 解析与失败关闭、解析器的显式回退提示、iOS 隧道计划/全局设置，以及 iOS 会话使用 fake 的全局启动、reassert、停止、故障清理、回退提示与拒绝仅旧路径平台。这些均为使用 fake 的托管代码测试，不构成真机、模拟器或三承载端到端连通性声明。

## 限制

- 打包限制：模拟器应用未签名，不交付签名 IPA、TestFlight 或 App Store 包。真实设备使用需要你的 Apple Developer 团队注册匹配的 App ID、App Groups 与 Network Extensions 能力，创建配置描述文件并签名归档。
- 配置可通过上文的应用内导入或手工写入 App Group 容器交付；`data-plane.json` 只能手动放置，绝不会被导入。没有二维码/配置引导，没有 Keychain 支持的密钥存储，也不包含内置凭据；替换文件后请重启应用。
- 未实现自动路径变化监控与自动 reassert 触发；reassert 只通过 `ReassertAsync` 与提供者 `reassert` 消息暴露。
- 不提供 DNS 代理。Full 捕获使用失败关闭的占位地址，split 捕获继续使用系统 DNS。仅 IPv6 的 OFFER 会在 CONFIRM 前被拒绝，split IPv6 路由需要 IPv6 租约。
- 默认 iOS 客户端仍是 QUIC-L3 单一数据面，不是三承载全局 TUN 客户端。显式 `clienthost-tun` 只有由共享移动宿主提供进程内 dispatcher 时才能运行 `ClientHostTunClient`；本构建未注册任何 dispatcher，因此会带提示回退到 QUIC-L3。引擎内 TCP 失败关闭、无 DNS 代理，且共享侧尚缺 IPv6 TCP 分派、生产 UDP/ICMP 出口与移动宿主组合。
- 模拟器构建未签名；设备签名、配置描述文件与 App Group 容器由操作者提供。并行的 Android 客户端见 [Android 客户端](android-client.md)。

## 相关页面

- [Android 客户端](android-client.md) 中并行的 Android L3 客户端。
- [QUIC-L3 宿主](l3-host.md) 中的共享 L3 协议与宿主要求。
- [安装与运行时要求](install.md) 中的移动端打包。
- [安全与信任](security.md) 中的密钥与信任边界。

---

**简体中文** | [English](../en/ios-client.md)