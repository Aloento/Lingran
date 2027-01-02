# FastTCP bootstrap 前门与客户端接线

分支：`v1/agent/anti-detect-wiring`（基于 `v1/agent/t2-integrated`）。本文记录当前已落地的接线、可复现测试与未完成边界；不是“抗检测优于 Tsubasa”的统计结论。

## 已实现

| 层 | 入口 | 行为 |
| :--- | :--- | :--- |
| 服务端公共档 | `FakeTcpAppearancePublicProfile.CreateServerOptions/CreateClientOptions/CreateProtocolConfig` | 强制真实 cover 后端、OS TCP 模板、无 SYN 自定义 option、TLS record look、symbol 1408（启用 TCP timestamp 时 1396） |
| 服务端前门 | `ServerHostCommandLine` 的 `--fasttcp-bootstrap-port/--fasttcp-bootstrap-key-env/--fasttcp-bootstrap-token-store` | 在真实 Kestrel HTTPS cover 监听上增加 `POST /api/fasttcp/bootstrap`，不改变普通浏览器探测的证书/站点响应 |
| 权威与端点 | `FakeTcpBootstrapTokenAuthority` + `FastTcpBootstrapEndpoint` | 43 字符一次性 token，绑定客户端 IP 与目标端口，默认 TTL 30 s（1–300 s），每 IP 限速默认 8/min；不落盘、仅保存 HMAC 摘要 |
| 传输 | `FakeTcpBootstrapHttpClient` + `FakeTcpBootstrapWire` | 默认 TLS 1.3 + Bearer 取 token；token 只作为首个外观载荷中的 47 字节固定帧发送，不写进 TCP option 或 URL |
| 客户端宿主 | `ClientHostOptions.FastTcpBootstrap`、`IClientHostFastTcpCarrier` | `StartAsync` 先获取 token，再把 `ClientHostFastTcpBootstrapContext` 交给每个 carrier 的 `ConfigureFastTcpAsync`，全部成功后才 `StartAsync` 各 exit |

## 服务端 CLI

```text
# 环境变量放 base64 / base64url / hex，至少 32 字节；可用 hex: 或 base64: 前缀
set LINGRAN_FASTTCP_BOOTSTRAP_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
lingran-server serve --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
```

- `check-config` 只校验配置和环境变量，不监听端口；输出只显示 `tls=TLS 1.3` 与 `bearerStore=in-memory|shared`，不打印密钥或环境变量名。
- `--fasttcp-bootstrap-port` 必须与 `--fasttcp-bootstrap-key-env` 成对出现；`--fasttcp-bootstrap-token-store` 可省略（默认内存 Bearer store），也必须有端口和密钥。
- 前门拒绝与 `--tls12-compatibility` 同时使用。`ServerHostFastTcpBootstrapOptions.AllowTls12CompatibilityForTesting` 仅供嵌入测试在 TLS 1.2 fallback 主机上验证“cover 正常、bootstrap 403/空响应”；bootstrap endpoint 对 TLS 1.2 和 Early-Data 仍 fail closed。
- 普通 GET / 及其他 cover 路径不经过 bootstrap handler；未注册路径保持原 cover 行为。

## 客户端 API 与 raw carrier

```csharp
var bootstrap = new ClientHostFastTcpBootstrapOptions
{
    CoverBaseUri = new Uri("https://cover.example/"),
    BearerToken = bearer,                    // 仅用于 HTTPS 请求，不会进入 FastTCP 外观载荷
    TargetPort = 18443,
    LocalAddress = localAddress,
    ServerEndPoint = new IPEndPoint(serverAddress, 18443),
    AdmissionKey = admissionKey,
    // 可选：显式信任根（例如 CLI --trust-root 加载的证书）。为空时保留系统证书校验。
    TrustRoots = trustRoots,
};
var host = ClientHost.Create(plan, policy, exits, secrets, new ClientHostOptions { FastTcpBootstrap = bootstrap });
await host.StartAsync();
```

### bootstrap HTTPS 的证书校验

- `FakeTcpBootstrapHttpClient` 默认构造 `SocketsHttpHandler`，仅允许 TLS 1.3、禁重定向/cookie/压缩，并要求 `CoverBaseUri` 为 HTTPS。
- 自签名/私有 CA 的 cover 前门可通过 `ClientHostFastTcpBootstrapOptions.TrustRoots`（最多 64 个 `X509Certificate2`）或 `FakeTcpBootstrapHttpClient` 的可选 `trustRoots` 参数配置显式信任根。传入非空 roots 时，内置处理器用 `X509Chain` 的 `CustomRootTrust` 替换系统信任库，同时要求：叶子证书 SAN 匹配 `CoverBaseUri` 主机名/IP（IPv6 去括号）、证书在 `VerificationTime` 有效期内、链构建成功、EKU 包含 serverAuth（`1.3.6.1.5.5.7.3.1`，缺失 EKU 时仍由链 ApplicationPolicy 强制要求），以及平台报告的 `RemoteCertificateNotAvailable`/`RemoteCertificateNameMismatch` 不出现。未传 roots 时保持原有系统信任校验，不降低默认安全性。
- `TrustRoots` 只作用于内置 TLS 处理器：显式注入 `HttpHandler` 时如同时提供非空 `TrustRoots` 会被 `Validate()`/构造函数以 `ArgumentException` 拒绝，由注入处理器自行负责校验。
- `FastTcpRawClientHostComposer.Bind/CreateHost` 会把配置的信任根（CLI `--trust-root` 加载结果）同时传入 raw StreamCore TLS 与 bootstrap 选项；`FastTcpRawExitSession` 每个 flow 重新获取 bootstrap token 时复用同一 `BootstrapOptions`，因此每流 token 获取也使用相同信任根。CLI 已解析 raw 出站配置并走该组合；其他宿主（Desktop/嵌入组合）按各自传入的 trust roots 生效。

`IClientHostFastTcpCarrier` 继承 `IClientHostDirectTcpExit`，新增 `ConfigureFastTcpAsync(context, ct)`。`context.AppearanceOptions` 来自公共档并已设置 `BootstrapToken`；carrier 必须在真实 TCP 载体中用它调用 `FakeTcpAppearanceClient`，不得丢弃或重放给其他端口/地址。

- 任一 direct exit 未实现 carrier 接口：在发任何 HTTP 请求前抛 `client_host.fasttcp_carrier_unsupported`。
- HTTPS 获取 token 失败：抛 `client_host.fasttcp_bootstrap_failed`，不会配置或启动任何 exit。
- carrier 拒绝配置：抛 `client_host.fasttcp_carrier_configure_failed`，不会启动 exit。
- 取消：`StartAsync` 按调用方 token 传播 `OperationCanceledException`，不启动 exit。
- 客户端 raw carrier 已实现为 `FastTcpRawExitSession`（见下节）；CLI 已解析 `quicStream.fastTcpRaw` 出站配置并通过上述 composer 注入 `ClientHostExit`，bootstrap HTTPS 与 raw TLS 共用 `--trust-root` 信任根；其他宿主以各自组合代码为准。

## Raw packet opt-in（服务端监听 + 客户端出口）

真实 IP 包路径不是默认传输；须显式开启，且不改变默认 T1/UDP 回落。服务端监听复用 `quicStream.bind/port`，因此必须同时满足：

- `quicStream.profile = "streamCoreV1"` 且 `quicStream.tcpFallback = false`（raw 监听和内核 T1 监听不能共用同一 TCP 端口）。
- `quicStream.port` 等于 `--fasttcp-bootstrap-port`；不能使用 `UseEphemeralPortsForTesting`（raw 需要具体监听端口）。
- 现有 TLS 1.3 证书、TcpExit 目标白名单、Bearer token store 继续生效；`--tls12-compatibility` 与 raw 互斥（测试嵌入仅可用 `AllowTls12CompatibilityForTesting`）。
- `FastTcpAppearanceServerOptions` 走公共档：真实 Kestrel cover 后端、OS TCP 模板、无自定义 SYN option、record look 开启、symbol 1408（TCP timestamp 时 1396）。未认证、错误认证、重放以及错误端口流逐字节透传到本进程 Cover 的 Kestrel BoundPort，不创建 StreamCore 会话。

服务端选项（C#）：`ServerHostOptions.FastTcpRaw = new ServerHostFastTcpRawOptions { Device = new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0" }, AdmissionKey = key, Authority = bootstrapAuthority }`。`Device.Open()` 只在 `StartAsync` 执行；`check-config` 不打开 native provider，也不访问文件/设备。Linux 走 `/dev/net/tun`（`LinuxTunPacketProvider`，需 root/CAP_NET_ADMIN）；Windows 走 operator-supplied WinDivert 2.2.2（`--fasttcp-raw-windivert-dir` 指定 DLL 目录/文件，`--fasttcp-raw-windivert-filter` 指定过滤表达式；不内嵌、不自动下载）。

```text
# 两个 env 均为 base64 / base64url / hex；bootstrap >= 32B，raw AdmissionKey >= 16B（两端一致）
set LINGRAN_FASTTCP_BOOTSTRAP_KEY=<redacted>
set LINGRAN_FASTTCP_RAW_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-bootstrap-port 4443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
lingran-server serve --config server.json --fasttcp-bootstrap-port 4443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
# Windows 将 raw 参数换为：
#   --fasttcp-raw-windivert-dir C:/opt/windivert --fasttcp-raw-windivert-filter "tcp and tcp.DstPort == 4443" --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
```

错误码：`host.fasttcp_raw_options_invalid`（配置/组合校验失败，`check-config` exit 1，诊断路径 `$.fastTcpRaw`）、`host.fasttcp_raw_runtime_unavailable`（native provider 不可用/无权限/缺少 WinDivert 供应）、`host.fasttcp_raw_start_failed`（监听启动并清理失败）。CLI 组合错误 exit 2；输出 `fasttcp-raw: device=linux-tun interface=<if>` 或 `device=windivert supply=operator-provided filter=explicit` 及 `cover=real-kestrel tls=TLS 1.3 recordLook=on mtu=... maxSessions=... protocolProfile=default|lossy-wan`，不打印 key、env 名或 WinDivert 路径。

`--fasttcp-raw-protocol-profile default|lossy-wan`（C#：`ServerHostFastTcpRawOptions.ProtocolProfile`）是显式 opt-in 的协议档位。`default` 保持既有默认（Fate、初始速率 50 Mbps、mid-loss base parity 封顶 3、partial parity scaling 关、congestion-aware parity 关、startup rate guard 0、忽略拥塞丢包基线关）；`lossy-wan` 为高丢包/高 RTT 链路实测候选：BBR、初始 100 Mbps、自适应目标失败率 0.02、初始丢包估计 0.05、EWMA alpha 0.10、mid-loss base parity 封顶 20（不超过 base protocol 的 `AdaptiveMaxBaseParityRows`），并显式启用 `AdaptivePartialBlockParityScaling=true`、`AdaptiveParitySuppressCongestionExpansion=false`、`BbrStartupRateGuardMbps=0`、`BbrIgnoreCongestedLossBaseline=true`；BBR 在 `LossBaseline>=0.01` 时自动使用短混合修复重试超时，无需额外开关。`lossy-wan` 与 brutal base rate control 或非 bbr 的 `--streamcore-rate-control` 冲突会被拒绝；客户端配置必须选择相同 `protocolProfile`。`default` 路径逐字段保留 base protocol 的上述四值。

> 路径边界（2027-01-02 更新）：`default` 产品 raw 仍保持原直连路径（`FastTcpRawExitSession` 的 `StreamCoreTcpFlow` / `FastTcpRawServerRuntime` 的 `SessionProcessor`），不启用 mux 或自适应流窗，逐字段行为不变。显式选择 `lossyWan`（服务端 `ProtocolProfile=LossyWan`）时，每个 raw exit 延迟建立并复用一条长寿命 admitted `TunnelClientSession`：客户端只在首个 flow（或共享会话失效后的新 flow）执行 bootstrap/TLS 1.3 + TS1Q + `TunnelClientSession.CreateAdmitted`，后续并发 flow 只调用 `OpenFlowAsync`；服务端把已通过 TLS 1.3 + TS1Q 的 `StreamCoreTlsSession` 交给 `TunnelSessionServer.TryStartAdmittedSession`，由同一已准入会话承载多条 flow。mux 使用 `TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile` 的 4 MiB 接收窗、`AdaptiveFlowWindow=true`、最小 1 MiB、BDP 2×、升级阈值 35 Mbps。两端必须使用相同 `lossyWan` profile（与旧版/直连 `lossyWan` 对端 wire 不兼容，会被拒绝或无法打开 flow）；`default` 对端不解析 mux 帧。单 flow 的 TcpExit authorizer/connector 与 allowlist 继续由服务端配置执行。

服务端运行链：`FastTcpRawDeviceOptions.Open()` → `NativePacketProviderFastTcpDevice`（保留全部 8 个 native metadata 字段）→ `FastTcpRawListener` → `FakeTcpStreamCoreServer`/Appearance → TLS 1.3(ALPN `ts1-streamcore/1`)+TS1Q → 现有 `StreamCoreServerHost.SessionProcessor` + `TcpExitProtocol` allowlist/connector（`default`）；`lossyWan` 则交给 `TunnelSessionServer.TryStartAdmittedSession`，由共享 mux 的 authorizer/connector/allowlist 处理每个 flow。后台 pump 批量接收/发送，未认证流经真实 Kestrel cover 代理逐字节透传。

客户端 raw 出口（C# API）：`FastTcpRawExitSession` 实现 `IClientHostDirectTcpExit`、`IClientHostDirectExitEndpoint`、`IClientHostFastTcpCarrier`，`CarrierKind = ClientCarrierKind.FastTcpRaw`。组合示例：

```csharp
var bootstrap = new ClientHostFastTcpBootstrapOptions
{
    CoverBaseUri = new Uri("https://cover.example/"), BearerToken = bearer, TargetPort = 4443,
    LocalAddress = clientAddress, ServerEndPoint = serverEndPoint, AdmissionKey = admissionKey,
};
var rawExit = new FastTcpRawExitSession(nodeId, new FastTcpRawExitOptions
{
    NodeId = nodeId, ServerName = "cover.example", TrustRoots = [rootCertificate],
    Device = new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0" }, // 或 WinDivertDllPath/WinDivertFilter
    TlsBackend = StreamCoreTlsBackend.Auto, // Win10 无原生 TLS1.3 测试时选 Portable
});
var exits = new[] { new ClientHostExit(nodeId, rawExit) };
var host = ClientHost.Create(plan, policy, exits, secrets, new ClientHostOptions { FastTcpBootstrap = bootstrap });
await host.StartAsync();
```

- `ConfigureFastTcpAsync` 保留 `BootstrapOptions` 并接收初始外观选项；`StartAsync` 只打开配置的 raw device（无设备/参数错时 fail closed 为 `Unavailable`，不落到 UDP/TCP）。
- `default` 每个被策略允许的 TCP flow 建一条独立 appearance TCP + record-look + TLS 1.3 + TS1Q 会话；首个 flow 使用 ClientHost 初始 token，后续 flow 由同一 `BootstrapOptions` 实时请求新的 one-time token（`ConnectWithBootstrapTokenAsync`），不跨 flow 重放；无 `BootstrapOptions` 的独立用法只带初始 token（仅适合单 flow）。`default` 在该会话上直接发送 TcpExit open + 字节流，保持既有直连兼容语义。`lossyWan` 每个 raw exit 只延迟建立并复用一条 admitted `TunnelClientSession`：首个 flow（或共享会话失效后的新 flow）最多执行一次 bootstrap/token、Appearance、TLS 1.3、TS1Q 与 `CreateAdmitted`，后续 flow 只调用 `OpenFlowAsync`，不重跑 bootstrap/TLS/TS1Q/FEC/HARQ/BBR 冷启动。单个 flow 的 `DisposeAsync` 只关闭该 `TunnelFlow`，不释放共享会话；exit 的 `CloseAsync`/`DisposeAsync` 负责关闭共享 `TunnelClientSession`、carrier 与 raw device。共享会话失效时，新 flow 在会话门的有界并发控制下最多重建一次（仅取一张新 bootstrap token），旧 flow 保持错误隔离；安全/准入失败映射与 fail-closed State 行为保持不变。
- `ProtocolConfig` 通过 `CreateSessionProtocolConfig` 按 MTU/record-look 几何自动选 symbol 预算；TLS 1.3 无 0-RTT，Bearer 只经 HTTPS 前门和 TLS 内 TS1Q，bootstrap token 只进首个外观载荷。
- `FastTcpRawExitOptions.ProtocolProfile` 与客户端 `fastTcpRaw.protocolProfile` 对应：`default` 保持既有默认（Fate、50 Mbps、mid-loss 3、partial scaling 关、congestion-aware parity 关、startup guard 0、忽略拥塞丢包基线关），直连且不用 mux；`lossyWan` 显式启用 BBR、初始 100 Mbps、失败目标 0.02、初始丢包估计 0.05、EWMA 0.10、mid-loss 封顶 20，并设置 `AdaptivePartialBlockParityScaling=true`、`AdaptiveParitySuppressCongestionExpansion=false`、`BbrStartupRateGuardMbps=0`、`BbrIgnoreCongestedLossBaseline=true`；BBR 短修复重试在 LossBaseline≥1% 时自动生效。`lossyWan` 同时启用共享 TunnelCore mux + 自适应流窗（见上节），不是仅协议字段叠加。非 default profile 不能与自定义 `ProtocolConfigFactory` 同时使用。

## Raw 回归入口

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawPacketTests|FullyQualifiedName~FastTcpRawDeviceFactoryTests'
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawServerHostTests|FullyQualifiedName~FastTcpRawCommandLineTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawExitSessionTests'
```

- `FastTcpRawServerHostTests` 使用内存 packet device（无需 root）启动真实 ServerHost/Kestrel/authority：`default` TLS1.3+TS1Q+TcpExit echo 9000B，随后重放同 token 流落真实 cover 且 session 计数不增；`lossyWan` 产品客户端/服务端双端用例并发 4 条 flow，断言 bootstrap/HTTP/Redeemed=1、Appearance 与 runtime 各只接受 1 条会话、`tunnel.AcceptedSessions=1`/`tunnel.ActiveSessions=1`/`tunnel.FlowsOpened=4`，512 KiB/流 + echo exact 且 allowlist 生效；也验证缺少 bootstrap/同 authority、错误 profile/fallback/端口在绑定前拒绝。
- `FastTcpRawExitSessionTests` 使用真实 Portable TLS1.3/TS1Q 与内存 device：`default` 两个直连 flow 分别取到并消费不同 token（Redeemed=2，Accepted=2，cover=0）；`lossyWan` 4 个并发 flow 共享同一 admitted 会话（HTTP/Redeemed/Appearance/Tunnel Accepted=1，FlowsOpened=4），各自收发正确、单 flow Dispose 不影响其余 flow、exit Dispose 清理共享会话/carrier/device、共享会话失效后新 flow 并发重建一次且旧 flow 错误隔离，以及单 flow 被拒绝时保留共享会话并映射 Denied、TS1Q 准入拒绝映射 Denied/Faulted；另覆盖无 configure/坏选项 fail closed。
### 客户端 CLI / Desktop 配置

CLI 与 Desktop 使用同一份客户端配置（`Lingran.Config.ClientQuicStreamConfig.FastTcpRaw`）；未填写 `fastTcpRaw` 时完全保持原 UDP/T1 行为。填写后为 raw-only：必须同时写 `profile: streamCoreV1` 与 `tcpFallback: false`，且当前仅支持单节点（多节点在组合期以 `fasttcp.raw.client.single_node_required` fail closed）。

```json
{
  "quicStream": {
    "profile": "streamCoreV1",
    "tcpFallback": false,
    "tlsBackend": "auto",
    "fastTcpRaw": {
      "coverBaseUri": "https://cover.example/",
      "localAddress": "10.77.0.1",
      "serverAddress": "10.77.0.2",
      "linuxTunInterface": "tun0",
      "winDivertDllPath": "C:/opt/windivert",
      "winDivertFilter": "tcp and tcp.DstPort == 4443",
      "validateOfficialWinDivertSupply": true,
      "winDivertQueueCapacity": 1024,
      "receiveBatchSize": 32,
      "pollMilliseconds": 50,
      "admissionKeyEnv": "LINGRAN_FASTTCP_RAW_KEY",
      "bootstrapPath": "/api/fasttcp/bootstrap",
      "mtuBytes": 1500,
      "enableTcpTimestamps": false,
      "protocolProfile": "default"
    }
  }
}
```

- `serverAddress` 是 FastTCP 服务的 IP 字面量，端口取 client plan 中该节点 endpoint 的端口；`coverBaseUri` 是真实 Kestrel HTTPS 前门地址（通常 443，可与 FastTCP 端口不同）；`localAddress`/`serverAddress` 必须同地址族。
- `protocolProfile` 可省略（默认 `default`）或设为 `lossyWan`；设为 `lossyWan` 时服务端必须加 `--fasttcp-raw-protocol-profile lossy-wan`（或 C# 设置相同的 `ProtocolProfile`），启用上节所述 BBR/自适应FEC/partial scaling/忽略拥塞丢包基线/BBR短重试超时，并让两端走共享 TunnelCore mux + `AdaptiveFlowWindow` 自适应流窗。未同步升级的两端不可混用 `lossyWan` 直连版与 mux 版。未知值给出 `invalid_enum`。默认档行为与直连路径不变。
- `admissionKeyEnv` 是环境变量名（不写 key）：CLI 从进程环境读取，Desktop 优先从 `DesktopRuntimeLoadOptions.SecretEnvironment`、否则从进程环境读取；值可为 base64/base64url/hex，解码后至少 16 字节，两端一致。缺失/过短/格式错误给 `cli.fasttcp_raw_admission_key_invalid`，不输出原值。
- 长期 Bearer 来自 plan 节点 secret（与 TS1Q/前门共享同一 Bearer token store）；HTTPS bootstrap token 请求只携带到前门，不进入日志。
- Linux 至少配置 `linuxTunInterface`；Windows 同时配置 `winDivertDllPath` 与 `winDivertFilter`（同一配置可同时保留两平台字段，平台相关校验在组合期只检查当前系统）。`validateOfficialWinDivertSupply` 默认 true。
- 组合阶段只校验配置/凭据/计划并构造 `FastTcpRawExitSession`，不打开设备、不发网络请求；`ClientHost.StartAsync` 才获取首 token、打开 raw device；provider/权限/供应失败时退出状态 fail closed，不回落 UDP 或 T1。

CLI 示例（`check-config --check-secrets` 只做离线组合；实际 `run` 才需要 root/CAP_NET_ADMIN 或 Administrator）：

```text
set LINGRAN_FASTTCP_RAW_KEY=<redacted>
lingran check-config --config client.json --check-secrets --trust-root root.pem
lingran run --config client.json --trust-root root.pem
```

稳定错误码：`fasttcp.raw.client.single_node_required`、`fasttcp.raw.client.admission_key_invalid`、`fasttcp.raw.client.device_invalid`（当前平台缺少 TUN 接口名 / 缺 WinDivert 路径或 filter / 批参数非法；不会打开设备）、`fasttcp.raw.client.bootstrap_invalid`（cover URI/地址/key/端口非法）；CLI 入口对缺失/短 key 另给 `cli.fasttcp_raw_admission_key_invalid`。`CarrierKind` 为 `ClientCarrierKind.FastTcpRaw`，Desktop/CLI 状态显示为 `fasttcp-raw` / `FastTCP raw`；配置诊断与普通输出不显示 key、token 或 WinDivert 路径。

- **真实产品 raw TUN 实验夹具**：`Lingran.FastTcp.Experiment` 新增 `product-raw-selftest`、`product-raw-tun`、`product-raw-matrix`。该夹具不绕过产品入口：服务端启动真实 `StreamCoreServerHost`、Kestrel cover/bootstrap HTTPS、Bearer token store 与 `FastTcpRawServerRuntime`；客户端使用 `ClientHostFastTcpBootstrap.AcquireAsync` 与 `FastTcpRawExitSession`，同一 exit 并发打开 4 个 flow 并复用一条 admitted TunnelCore 会话，两端显式选择 `lossyWan`（共享 TunnelCore mux/AdaptiveFlowWindow），数据面经 Linux TUN 与自有 netns/veth/tc-netem。结果校验 `bootstrapAccepted=bootstrapRedeemed=bootstrapHttpRequests=runtimeAcceptedSessions=appearanceAcceptedSessions=tunnelAcceptedSessions=1`、`flowsOpened=flows`，并保留原有单流报告字段。它是实验网测量，不是 WAN/WinDivert 证据。
- **`product-raw-matrix` 的 netns 内前提**：夹具在两个自建网络命名空间中设置 `net.ipv4.ip_nonlocal_bind=1`（虚拟 raw 端点不赋在接口上而由 TUN 应用接管），并在 client netns 添加仅匹配 cover 目标端口 19443 的 SNAT（把 HTTPS bootstrap 的源地址映射为虚拟 raw 源 IP 10.77.0.1），使一次性 token 的源 IP/目标端口绑定与随后 appearance 包一致；不修改全局 sysctl 或宿主 netfilter。任何规则随自建 netns 删除。
- 当前缺口：离线 C# 测试已证明 `lossyWan` 产品 raw 路径 4 并发 flow 共用一个 admitted 会话；修复后的 A1 4 流 5%/120ms 重测尚未执行，不能沿用修复前的 60.43 Mbps / p95 694 ms / HARQ 35125 作为修复后性能结论。默认/Config 仍为 `default`，不启用 `lossyWan`；WinDivert 真实数据包路径尚未实测，不能以 direct harness 对照或本实验网结果冒充 WAN。

## 权限与多实例边界

- **密钥权限**：服务端权威密钥通过环境变量提供，不写入配置输出或日志；共享 `--fasttcp-bootstrap-token-store` 目录的 Bearer token 持久化沿用 `JsonFileBearerTokenStore` 的私有文件权限检查。
- **短时 token 不持久化**：`FakeTcpBootstrapTokenAuthority` 的签发/一次性/重放/限速状态在进程内，重启即失效未使用 token（fail closed）。当前 `ServerHostCommandLine` 每次 serve 构造新的内存 authority。
- **多实例**：共享 Bearer store 可让多个 ServerHost 实例看到同一批长期 Bearer；短时 bootstrap token 与限速表不共享。若部署多实例/负载均衡，必须按客户端 IP 与目标端口做会话亲和，或在上层实现共享 authority（目前没有）；否则签发与兑换落到不同实例会失败并落 cover，或各实例限速独立生效。
- **持久化/审计**：尚未实现短时 token 的加密持久化、跨进程撤销或审计日志；只在单实例内支持 TTL、一次性防重放、IP/端口绑定。
- **安全边界未放宽**：TLS 1.3 only、无 0-RTT、Bearer/TS1Q 认证保留；失败、过期、错误 IP/端口、重放、未携带 token 或非 StreamCore 后续载荷全部透传真实 cover 后端，不创建 StreamCore 会话。

## 主线整合说明

当前 main 新增显式 opt-in 的第三载体与 raw 服务端独立端口：`fastTcpFallback=true` 且启用 `tcpFallback` 时组合 StreamCoreV1 → FastTCP → T1（`fastTcpRaw.serverPort` 与 `--fasttcp-raw-port` / `fastTcpRaw.Port` 让 raw 避开内核 T1 端口，bootstrap 目标端口跟随 raw 端口）。`fastTcpFallback=false` 是 kill switch：跳过 raw 块并保持普通 StreamCoreV1/T1 组合；省略时保持上文旧 raw-only 语义。默认仍是 StreamCoreV1 → T1，三级模式不是默认。

## 高丢包握手加固（2027-01-02）

lossyWan 产品 smoke 观测：双向 10–20% 丢包时多个 cookie 握手在 admitted 之前以 `The StreamCore cookie handshake failed.` / `StreamCore handshake timed out.` 失败，且成败非单调。修复均保持默认端口、配置结构与全部认证校验不变：

- **Bootstrap token 重发（客户端）：** `FakeTcpAppearanceClient` 保留编码后的 47 字节 bootstrap token 记录，按 `SynRetryMs` 间隔重发完全相同的 TCP 序列范围，总发送次数不超过 `MaxSynAttempts`（默认 200 ms / 5 次，即 0–800 ms）；传输关闭、释放或收到任意对端应用数据报即停止。纯 ACK 不会停止重发（cover 代理同样会 ACK），因此丢失的 token 可恢复而不会提前接受或提升任何流。
- **Token 接受前后的 gap 容忍（服务端）：** `FakeTcpAppearanceServer.HandlePendingPacket` 中，尚未接受 token 的 pending 流对序号超前的分段只回复期望序号的累积 ACK；不兑换、不拒绝、不提升、不送入 cover。首 token 丢失因此成为可重传 gap，而不会落入 cover 死路。一次性 token 已成功兑换后，序号超前且形似 StreamCore 的分段提升为外观会话，使丢失的首个 Hello 可重试；超前的非 StreamCore 分段被忽略（既不提升也不送 cover），落后的重复 token 获得累积 ACK。晚到并进入已接受会话传输的重复 token 记录由 `FakeTcpStreamCoreServer` 直接消费，不进入 TLS 字节流，也不提前关闭 Accept 重放窗口。Token HMAC/一次性/IP/端口校验、StreamCore cookie HMAC、TLS 1.3/ALPN/TS1Q 校验与外观序号/look 掩码仍全部强制执行；伪造 cookie 与畸形 Hello 均被丢弃，永不完成 `AcceptAsync`（见 `FakeTcpBootstrapGapSecurityTests`）。
- **Cookie 截止时间由既有选项派生：** `StreamCoreTlsSecurity.ResolveHandshakeOptions` 对显式 `StreamCoreTlsClientOptions.HandshakeOptions` 原样使用；为空时由 `HandshakeTimeout` 派生 cookie 握手预算（夹在 10 ms..120 s，比外层 deadline 提前 25 ms；重发间隔 `HandshakeTimeout/4` 夹在 5..50 ms）。默认 10 s 现在得到 9975 ms / 50 ms，而非原先固定 2 s / 50 ms。外层取消令牌仍约束整个操作；静音传输会在配置的截止时间内 fail closed。
- **预认证阶段 FEC 保护（后续修复）：** `StreamSender` 对 partial block 保留完整 base parity 行，直到收到首个通过 HMAC 校验的已认证 REPORT，而不仅是本地调用 `EnableReportAuthentication` 为止。安装本地密钥时，最后的 TLS/TS1Q/nonce 尾字节可能仍在字节环或尾部缓冲中；若按启用后的状态以缩放 parity（1 行 parity + 1 个数据包）封块，两个包同时丢失会使握手永久死锁（对端已启用并持续泵 REPORT，本端仍按 pre-key 拒绝）。只有合法已认证 REPORT 能证明对端也安装了共享密钥、请求驱动 HARQ 可用，才解除保护；篡改、未加标签或被拒绝的 REPORT 都不会解除。Partial parity scaling 对正常流量仍是 opt-in；认证前仍不构建也不发送 REPORT 帧。

验证（Windows 本地，未接触 A1）：新增纯 C# 确定性有损测试 `FakeTcpBootstrapHandshakeLossTests`（16 例：首 token 丢失、首个 StreamCore Hello 丢失、9 个 10/15/20% 双向丢失 + 5 ms 延迟种子矩阵、无 token 预认证对照、永久丢 token 有界失败）与 `FakeTcpBootstrapGapSecurityTests`（2 个负控），以及 `HandshakeDeadlineResolutionTests`（8 例）和 `ByteStreamAndTailTests` 的预认证/门控 parity 回归（含 `EnableReportAuthentication_KeepsFullBaseParityForUnsealedPreAuthTail` 覆盖尾部已在 pending 缓冲或仍在写队列两种情况，以及 `ReportAuthenticationGatedSender_ResumesPartialParityScalingOnlyAfterAuthenticatedReport` 覆盖篡改与合法已认证 REPORT）。Cookie 修复前原始 12 个有损用例全部失败于 cookie 超时（12/12）；最终预认证 parity 修复后全量 `Lingran.FastTcp.Tests` 连续 3 次 187/187 通过（30s 协议截止时间下分别为 43 s、42 s、42 s），`Lingran.StreamCore.Tests` 180/180，`Lingran.StreamCore.Security.Tests` 98/98。建议安排 A1 TUN/netem 高丢包 smoke（10–20% 丢包、20/120 ms 延迟）复测真实产品 raw 路径。

## 回归入口

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FakeTcpAppearance|FullyQualifiedName~FakeTcpBootstrap'
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpBootstrapFrontDoorHostTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~ClientHostFastTcpBootstrapTests'
```

审计报告与原始发现见仓库外的 `tmp/v1.0.0-run/anti-detect-audit-report.md`。
