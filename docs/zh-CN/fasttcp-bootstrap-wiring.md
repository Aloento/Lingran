# FastTCP bootstrap 前门与客户端接线

范围：当前 main `e5dfbe80`（最初接线于 `v1/agent/anti-detect-p0`，基于 `v1/agent/t2-integrated`）。本文记录当前已落地的接线、可复现测试与未完成边界；不是“抗检测优于 Tsubasa”的统计结论。

## 已实现

| 层 | 入口 | 行为 |
| :--- | :--- | :--- |
| 服务端公共档 | `FakeTcpAppearancePublicProfile.CreateServerOptions/CreateClientOptions/CreateProtocolConfig` | 强制真实 cover 后端、OS TCP 模板、无 SYN 自定义 option、TLS record look、symbol 1408（启用 TCP timestamp 时 1396） |
| 服务端前门 | `ServerHostCommandLine` 的 `--fasttcp-bootstrap-port/--fasttcp-bootstrap-key-env/--fasttcp-bootstrap-token-store` | 在真实 Kestrel HTTPS cover 监听上增加 `POST /api/fasttcp/bootstrap`，不改变普通浏览器探测的证书/站点响应 |
| 权威与端点 | `FakeTcpBootstrapTokenAuthority` + `FastTcpBootstrapEndpoint` | 43 字符一次性 token，绑定客户端 IP 与目标端口，默认 TTL 30 s（1–300 s），每 IP 限速默认 8/min；不落盘、仅保存 HMAC 摘要 |
| 传输 | `FakeTcpBootstrapHttpClient` + `FakeTcpBootstrapWire` | 默认 TLS 1.3 + Bearer 取 token；token 只作为首个外观载荷中的 47 字节固定帧发送，不写进 TCP option 或 URL |
| 客户端宿主 | `ClientHostOptions.FastTcpBootstrap`、`IClientHostFastTcpCarrier` | `StartAsync` 先获取 token，再把 `ClientHostFastTcpBootstrapContext` 交给每个 carrier 的 `ConfigureFastTcpAsync`，全部成功后才 `StartAsync` 各 exit |

## 服务端 CLI

### 零配置自动 bootstrap（raw 默认）

开启 raw FastTCP 监听时不再需要手工配置 bootstrap 端口、bootstrap HMAC key 或短时 token：`ServerHostPlanBuilder` 自动在同一个真实 Kestrel Cover TLS 1.3 前门上挂载 `POST /api/fasttcp/bootstrap`，自动把 token 的 targetPort 绑定为 `quicStream.port`，并复用 `quicStream.tokenStoreDirectory` 中已有的长期 Bearer 凭据存储校验 Bearer。操作者只需保留既有的长期 Bearer 凭据文件（与客户端 plan secret 对应）和显式 raw 监听参数；短时 bootstrap token 由客户端通过 HTTPS 自动获取，不写入配置或日志。未显式提供 bootstrap HMAC key 时，服务进程随机生成 256-bit 进程内 authority 密钥；重启或跨实例会使旧短时 token fail closed（落入真实 cover）。

```text
set LINGRAN_FASTTCP_RAW_KEY=<base64|base64url|hex, >=16 bytes, same on both ends>
lingran-server check-config --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
lingran-server serve --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
```

自动模式的输出为 `fasttcp-bootstrap: targetPort=<port> path=/api/fasttcp/bootstrap tls=TLS 1.3 bearerStore=configured auto=true`。自动模式要求 `quicStream.tokenStoreDirectory` 已存在（沿用既有 fail-closed 规则，不创建目录）且为共享 `JsonFileBearerTokenStore`；`--tls12-compatibility`、缺少/损坏的 token store 仍会被拒绝。`ServerHostPlanBuilder` 会把归一化后的 options 带回 `ServerHost.Options`，`StreamCoreServerHost` 使用同一份 options 启动 raw 监听。

### 显式 flags（兼容旧用法）

```text
# 环境变量放 base64 / base64url / hex，至少 32 字节；可用 hex: 或 base64: 前缀
set LINGRAN_FASTTCP_BOOTSTRAP_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
lingran-server serve --config server.json --fasttcp-bootstrap-port 18443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY --fasttcp-bootstrap-token-store C:/state/bearer-tokens
```

- `check-config` 只校验配置和环境变量，不监听端口；输出只显示 `tls=TLS 1.3` 与 `bearerStore=in-memory|shared`，不打印密钥或环境变量名。
- `--fasttcp-bootstrap-port` 与 `--fasttcp-bootstrap-key-env` 在显式模式下仍必须成对出现；显式模式下 `--fasttcp-bootstrap-token-store` 可省略（默认内存 Bearer store，仅测试/单进程原型；生产请显式给共享 store）。显式 `--fasttcp-bootstrap-port` 用于独立挂载前门时仍须与 raw 的 `quicStream.port` 一致。
- 前门拒绝与 `--tls12-compatibility` 同时使用。`ServerHostFastTcpBootstrapOptions.AllowTls12CompatibilityForTesting` 仅供嵌入测试在 TLS 1.2 fallback 主机上验证“cover 正常、bootstrap 403/空响应”；bootstrap endpoint 对 TLS 1.2 和 Early-Data 仍 fail closed。
- 普通 GET / 及其他 cover 路径不经过 bootstrap handler；未注册路径保持原 cover 行为。
- 精确的 bootstrap 路径在缺少或错误 Bearer 时返回 false 且不写响应头（不再返回可枚举的 401/WWW-Authenticate），由同一真实 cover 站点照常响应；因此匿名主动探测该路径与任意未注册路径不可区分。有效 Bearer + 错误方法仍为 405+Allow+no-store；有效 Bearer + 正确 POST 才返回 200 JSON。TLS 1.3-only 传输策略在认证前拒绝 TLS 1.2/Early-Data；仅在明确开启 TLS 1.2 测试兼容回退时才会看到 403 差异（生产 raw 配置拒绝该回退）。

## 权限与多实例边界

- 自动模式只使用 `quicStream.tokenStoreDirectory` 中已存在的长期 Bearer 凭据存储；目录缺失、不可读写或不是共享 `JsonFileBearerTokenStore` 时启动前失败，不自动创建目录。
- 未显式提供 bootstrap HMAC key 时，每个服务进程随机生成 authority key：多实例/重启之间短时 token 不通用，旧 token 无效后按未认证流落入真实 cover（fail closed）。需要多实例共享 bootstrap 时必须显式配置同一 key env；Bearer 长期凭据由共享 token store 协调。
- 短时 token 仅保存在进程内存（最多 4096 条、进程内每秒/每分钟每 IP 限速），不落盘；HTTPS 前门只返回一次明文，服务端只保存 HMAC 摘要。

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
};
var host = ClientHost.Create(plan, policy, exits, secrets, new ClientHostOptions { FastTcpBootstrap = bootstrap });
await host.StartAsync();
```

`IClientHostFastTcpCarrier` 继承 `IClientHostDirectTcpExit`，新增 `ConfigureFastTcpAsync(context, ct)`。`context.AppearanceOptions` 来自公共档并已设置 `BootstrapToken`；carrier 必须在真实 TCP 载体中用它调用 `FakeTcpAppearanceClient`，不得丢弃或重放给其他端口/地址。

- 任一 direct exit 未实现 carrier 接口：在发任何 HTTP 请求前抛 `client_host.fasttcp_carrier_unsupported`。
- HTTPS 获取 token 失败：抛 `client_host.fasttcp_bootstrap_failed`，不会配置或启动任何 exit。
- carrier 拒绝配置：抛 `client_host.fasttcp_carrier_configure_failed`，不会启动 exit。
- 取消：`StartAsync` 按调用方 token 传播 `OperationCanceledException`，不启动 exit。
- 客户端 raw carrier 已实现为 `FastTcpRawExitSession`（见下节）；CLI/Desktop 的 `fastTcpRaw` 配置解析与宿主注入见“客户端 CLI / Desktop 配置”。

## Raw packet opt-in（服务端监听 + 客户端出口）

真实 IP 包路径不是默认传输；须显式开启，且不改变默认 T1/UDP 回落。服务端监听复用 `quicStream.bind/port`，因此必须同时满足：

- `quicStream.profile = "streamCoreV1"` 且 `quicStream.tcpFallback = false`（raw 监听和内核 T1 监听不能共用同一 TCP 端口）。
- 显式 `--fasttcp-bootstrap-port` 时它必须等于 `quicStream.port`；零配置自动模式直接绑定 `quicStream.port`。不能使用 `UseEphemeralPortsForTesting`（raw 需要具体监听端口）。
- 现有 TLS 1.3 证书、TcpExit 目标白名单、Bearer token store 继续生效；`--tls12-compatibility` 与 raw 互斥（测试嵌入仅可用 `AllowTls12CompatibilityForTesting`）。
- `FastTcpAppearanceServerOptions` 走公共档：真实 Kestrel cover 后端、OS TCP 模板、无自定义 SYN option、record look 开启、symbol 1408（TCP timestamp 时 1396）。未认证、错误认证、重放以及错误端口流逐字节透传到本进程 Cover 的 Kestrel BoundPort，不创建 StreamCore 会话。

服务端选项（C#）：`ServerHostOptions.FastTcpRaw = new ServerHostFastTcpRawOptions { Device = new FastTcpRawDeviceOptions { LinuxTunInterface = "tun0" }, AdmissionKey = key, Authority = bootstrapAuthority }`。不设置 `FastTcpBootstrap` 时 `ServerHostPlanBuilder` 自动挂载前门（使用 `quicStream.tokenStoreDirectory`）；设置时必须共享同一个 `Authority` 且 `TargetPort == quicStream.port`。`Device.Open()` 只在 `StartAsync` 执行；`check-config` 不打开 native provider，也不访问文件/设备。Linux 走 `/dev/net/tun`（`LinuxTunPacketProvider`，需 root/CAP_NET_ADMIN）；Windows 走 operator-supplied WinDivert 2.2.2（`--fasttcp-raw-windivert-dir` 指定 DLL 目录/文件，`--fasttcp-raw-windivert-filter` 指定过滤表达式；不内嵌、不自动下载）。

```text
# 默认零配置 bootstrap：只需 raw AdmissionKey env（base64/base64url/hex, >=16B，两端一致）
set LINGRAN_FASTTCP_RAW_KEY=<redacted>
lingran-server check-config --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
lingran-server serve --config server.json --fasttcp-raw-linux-tun tun0 --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
# 兼容显式模式（可选）：额外传 --fasttcp-bootstrap-port 4443 --fasttcp-bootstrap-key-env LINGRAN_FASTTCP_BOOTSTRAP_KEY
# （bootstrap >= 32B）；未传 --fasttcp-bootstrap-token-store 时显式模式使用内存 Bearer store
# Windows 将 raw 参数换为：
#   --fasttcp-raw-windivert-dir C:/opt/windivert --fasttcp-raw-windivert-filter "tcp and tcp.DstPort == 4443" --fasttcp-raw-key-env LINGRAN_FASTTCP_RAW_KEY
```

错误码：`host.fasttcp_raw_options_invalid`（配置/组合校验失败，`check-config` exit 1，诊断路径 `$.fastTcpRaw`）、`host.fasttcp_raw_runtime_unavailable`（native provider 不可用/无权限/缺少 WinDivert 供应）、`host.fasttcp_raw_start_failed`（监听启动并清理失败）。CLI 组合错误 exit 2；输出 `fasttcp-raw: device=linux-tun interface=<if>` 或 `device=windivert supply=operator-provided filter=explicit` 及 `cover=real-kestrel tls=TLS 1.3 recordLook=on mtu=... maxSessions=... protocolProfile=default|lossy-wan`，不打印 key、env 名或 WinDivert 路径。

`--fasttcp-raw-protocol-profile default|lossy-wan`（C#：`ServerHostFastTcpRawOptions.ProtocolProfile`）是显式 opt-in 的协议档位。`default` 保持既有默认（Fate、初始速率 50 Mbps、mid-loss base parity 封顶 3、partial parity scaling 关、congestion-aware parity 关、startup rate guard 0、忽略拥塞丢包基线关）；`lossy-wan` 为高丢包/高 RTT 链路实测候选：BBR、初始 100 Mbps、自适应目标失败率 0.02、初始丢包估计 0.05、EWMA alpha 0.10、mid-loss base parity 封顶 20（不超过 base protocol 的 `AdaptiveMaxBaseParityRows`），并显式启用 `AdaptivePartialBlockParityScaling=true`、`AdaptiveParitySuppressCongestionExpansion=false`、`BbrStartupRateGuardMbps=0`、`BbrIgnoreCongestedLossBaseline=true`；BBR 在 `LossBaseline>=0.01` 时自动使用短混合修复重试超时，无需额外开关。`lossy-wan` 与 brutal base rate control 或非 bbr 的 `--streamcore-rate-control` 冲突会被拒绝；客户端配置必须选择相同 `protocolProfile`。`default` 路径逐字段保留 base protocol 的上述四值。

> 路径边界（2027-01-02 更新）：`default` 产品 raw 仍保持原直连路径（`FastTcpRawExitSession` 的 `StreamCoreTcpFlow` / `FastTcpRawServerRuntime` 的 `SessionProcessor`），不启用 mux 或自适应流窗，逐字段行为不变。显式选择 `lossyWan`（服务端 `ProtocolProfile=LossyWan`）时，两端都把已通过 TLS 1.3 + TS1Q 的 `StreamCoreTlsSession` 交给共享 TunnelCore mux：客户端 `TunnelClientSession.CreateAdmitted` → `OpenFlowAsync`，服务端 `TunnelSessionServer.TryStartAdmittedSession`；mux 使用 `TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile` 的 4 MiB 接收窗、`AdaptiveFlowWindow=true`、最小 1 MiB、BDP 2×、升级阈值 35 Mbps。两端必须使用相同 `lossyWan` profile（与旧版/直连 `lossyWan` 对端 wire 不兼容，会被拒绝或无法打开 flow）；`default` 对端不解析 mux 帧。多 flow 共享该 mux 会话，单 flow 的 TcpExit authorizer/connector 与 allowlist 继续由服务端配置执行。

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
- 每个被策略允许的 TCP flow 建一条独立 appearance TCP + record-look + TLS 1.3 + TS1Q 会话；首个 flow 使用 ClientHost 初始 token，后续 flow 由同一 `BootstrapOptions` 实时请求新的 one-time token（`ConnectWithBootstrapTokenAsync`），不跨 flow 重放；无 `BootstrapOptions` 的独立用法只带初始 token（仅适合单 flow）。`default` 在该会话上直接发送 TcpExit open + 字节流；`lossyWan` 在该会话上创建共享 TunnelCore mux 并 `OpenFlowAsync`，返回值包装 `TunnelFlow` 并在释放时同步释放 mux/TLS 会话。
- `ProtocolConfig` 通过 `CreateSessionProtocolConfig` 按 MTU/record-look 几何自动选 symbol 预算；TLS 1.3 无 0-RTT，Bearer 只经 HTTPS 前门和 TLS 内 TS1Q，bootstrap token 只进首个外观载荷。
- `FastTcpRawExitOptions.ProtocolProfile` 与客户端 `fastTcpRaw.protocolProfile` 对应：`default` 保持既有默认（Fate、50 Mbps、mid-loss 3、partial scaling 关、congestion-aware parity 关、startup guard 0、忽略拥塞丢包基线关），直连且不用 mux；`lossyWan` 显式启用 BBR、初始 100 Mbps、失败目标 0.02、初始丢包估计 0.05、EWMA 0.10、mid-loss 封顶 20，并设置 `AdaptivePartialBlockParityScaling=true`、`AdaptiveParitySuppressCongestionExpansion=false`、`BbrStartupRateGuardMbps=0`、`BbrIgnoreCongestedLossBaseline=true`；BBR 短修复重试在 LossBaseline≥1% 时自动生效。`lossyWan` 同时启用共享 TunnelCore mux + 自适应流窗（见上节），不是仅协议字段叠加。非 default profile 不能与自定义 `ProtocolConfigFactory` 同时使用。

## Raw 回归入口

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawPacketTests|FullyQualifiedName~FastTcpRawDeviceFactoryTests|FullyQualifiedName~FakeTcpAppearanceRedTeamTests|FullyQualifiedName~FakeTcpBootstrapTokenTests'
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawServerHostTests|FullyQualifiedName~FastTcpRawCommandLineTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpRawExitSessionTests'
```

- `FastTcpRawServerHostTests` 使用内存 packet device（无需 root）启动真实 ServerHost/Kestrel/authority：`default` TLS1.3+TS1Q+TcpExit echo 9000B，随后重放同 token 流落真实 cover 且 session 计数不增；并新增 `lossyWan` 产品客户端/服务端双端用例（两次独立 flow、各拿新 token、64 KiB+echo exact、mux 路径与 allowlist 生效）；也验证没有显式 bootstrap 选项时自动挂载前门（复用配置的 Bearer store）、缺少 bootstrap/同 authority、错误 profile/fallback/端口在绑定前拒绝。
- `FastTcpRawExitSessionTests` 使用真实 Portable TLS1.3/TS1Q 与内存 device：连续两个 flow 分别取到并消费不同 token（Redeemed=2，Accepted=2，cover=0），以及无 configure/坏选项 fail closed。
- `FakeTcpAppearanceRedTeamTests` 覆盖 64 槽 pending/每 IP 8 槽与半开过期、cover 代理 256 乱序段上限与 512 未确认段上限（超限发 RST 并释放）、畸形 TLS record 长度/类型/明文 TS/错误 bootstrap token 逐字节落真实 cover、静态 HTTP 错误路径与无软件水印/无 option 253 扫描。

### 客户端 CLI / Desktop 配置

CLI 与 Desktop 使用同一份客户端配置（`Lingran.Config.ClientQuicStreamConfig.FastTcpRaw`）；未填写 `fastTcpRaw` 时完全保持原 UDP/T1 行为。填写后为 raw-only：必须同时写 `profile: streamCoreV1` 与 `tcpFallback: false`，且当前仅支持单节点（多节点在组合期以 `fasttcp.raw.client.single_node_required` fail closed）。Desktop Settings 的非敏感结构化载体编辑器提供这些字段、显式启用 FastTCP raw 开关以及 raw-only/三级/熔断模式选择，并显示本地化组合提示；Dashboard/Network/Tools/Settings 展示配置计划与观测到的回退层级。界面只改写 JSON 的 `quicStream` 块（保留其他区段），`admissionKeyEnv` 仅显示环境变量名，从不展示或编辑准入密钥值；ConfigValidator 与运行时闸门仍是权威。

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

- `lossyWan` 产品 raw 路径已改为每条 raw exit 复用一条 admitted `TunnelClientSession` 并承载多条 TunnelCore 逻辑流；独立 172.16.0.137 x64 Linux TUN + two-netns + tc-netem 验证 4 并发流×3rep 全部 valid/exact/SHA 且共享会话计数=1（报告见 tmp/v1.0.0-run/reports/t2-product-shared-20270102/；非 A1、非公网 WAN、非 WinDivert，不构成硬门）；默认/Config 仍 `default` 直连，WinDivert 路径未实测。

## 权限与多实例边界

- **密钥权限**：自动模式下 bootstrap HMAC 密钥为进程内随机生成，不落盘、不输出；显式模式可由环境变量提供（>=32B），不写入配置输出或日志。长期 Bearer 目录（自动模式使用 `quicStream.tokenStoreDirectory`，显式模式可用 `--fasttcp-bootstrap-token-store`）沿用 `JsonFileBearerTokenStore` 的私有文件权限检查。
- **短时 token 不持久化**：`FakeTcpBootstrapTokenAuthority` 的签发/一次性/重放/限速状态在进程内，重启即失效未使用 token（fail closed）。当前 `ServerHostCommandLine` 每次 serve 构造新的内存 authority（自动模式随机密钥；显式模式由 `--fasttcp-bootstrap-key-env` 派生 HMAC authority，但 token 状态仍只在进程内）。
- **多实例**：共享 Bearer store 可让多个 ServerHost 实例看到同一批长期 Bearer；短时 bootstrap token 与限速表不共享。若部署多实例/负载均衡，必须按客户端 IP 与目标端口做会话亲和，或在上层实现共享 authority（目前没有）；否则签发与兑换落到不同实例会失败并落 cover，或各实例限速独立生效。
- **持久化/审计**：尚未实现短时 token 的加密持久化、跨进程撤销或审计日志；只在单实例内支持 TTL、一次性防重放、IP/端口绑定。
- **安全边界未放宽**：TLS 1.3 only、无 0-RTT、Bearer/TS1Q 认证保留；失败、过期、错误 IP/端口、重放、未携带 token 或非 StreamCore 后续载荷全部透传真实 cover 后端，不创建 StreamCore 会话。

## 主线整合说明

当前 main 新增显式 opt-in 的第三载体与 raw 服务端独立端口：`fastTcpFallback=true` 且启用 `tcpFallback` 时组合 StreamCoreV1 → FastTCP → T1（`fastTcpRaw.serverPort` 与 `--fasttcp-raw-port` / `fastTcpRaw.Port` 让 raw 避开内核 T1 端口，bootstrap 目标端口跟随 raw 端口）。`fastTcpFallback=false` 是 kill switch：跳过 raw 块并保持普通 StreamCoreV1/T1 组合；省略时保持上文旧 raw-only 语义。默认仍是 StreamCoreV1 → T1，三级模式不是默认。

## 回归入口

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FakeTcpAppearance|FullyQualifiedName~FakeTcpBootstrap'  # 包含 FakeTcpAppearanceRedTeamTests
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpBootstrapFrontDoorHostTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~ClientHostFastTcpBootstrapTests'
```

审计报告与原始发现见仓库外的 `tmp/v1.0.0-run/anti-detect-audit-report.md`。

## 冻结前验证记录（2027-01-02）

- **冻结候选：** `v1/agent/anti-detect-p0@bb97e508`（仅测试同步提交 `c47cdc64`、`d9c1beab`、`bb97e508`；产品代码未变）。现有最终 min3 包仍为 `anti-detect-p0-a1-min3-package.tar.gz`（18,680,648 字节，SHA-256 `985ccf3164075d088e249fe3b14e8c967946d5d54d6e6610eb383204b9d374a7`；`Lingran.FastTcp.Tests.dll` SHA-256 `31912c77436f7698cb3a2540e3d9e8b900657ff29023bea86637ca8c558cb7c1`；169 项测试）。未重新构建。
- **已记录的 A1 最终运行：** 2027-01-02 04:52:09–04:54:03 UTC，GO→`CLEANUP_OK` 约 2 分 18 秒（≤3 分钟上限）：FastTcp 全量 169/169，三个此前完成同步修复的目标压力迭代 20/20；`run-summary.txt` 记录 `STRESS_PASS=20 STRESS_FAIL=0`/`FULL_RC=0`；结果归档 SHA-256 `cbdfe8ef3df88fb8aced1675cad012a613cb68e1694dd3c85c02e200a5fa8a05`，解压日志与 `SHA256SUMS` 全部匹配。日志记录前态 `OWN_PRE_ABSENT`、无残留进程/netns 变更，清理仅限自有 `anti-detect-p0-min3-20270102*` 路径。这些是已记录日志，不是 anti-final 审计重新执行的运行。
- **本地冻结前回归（Windows，`v1/agent/anti-final@e5dfbe80`，未接触 A1）：** FastTcp 169/169，同一三目标过滤本地额外 20/20 次迭代；Cover 248 通过/6 跳过；TlsTcp 84/84；StreamCore.Security 90/90；Auth 82/82；StreamCore 177/177；StreamCore.Carrier 60/60；ClientHost FastTcp/bootstrap 过滤 11/11；CLI FastTcpRaw/CliHttp3 过滤 4 通过/3 跳过。ServerHost 选定过滤：19 通过/2 跳过/1 失败；失败是既有 Windows 10 便携 TLS 1.3 基线（`StreamCore_udp_malformed_probes...`，`handshake_failure (40)`），已在未修改 main `92bc6f96` 复现。ServerHostHttp3Native：0 通过/18 跳过。此前 min1/min2 红测（各 168/169）均为测试同步失败，未改产品即修复并保留为历史。
- **仍未确立：** 公网/长采统计优势、路由化红队矩阵、真实 WinDivert/TUN 特权抓包、ARM64 对等性、受控同场 Tsubasa 对比、负责人批准的冻结门禁 manifest、人类保管人、独立 R1/R2 协议与密封盲测留出集。不存在原始 C1 门禁运行或 ci-small 运行；不声明门禁或优势通过。

## 与 C1 manifest 示例的兼容性（2027-01-02）

- `eng/anti-detect-c1/campaign-manifest.example.json` 已采用当前 `cli/lingran run --config ... --trust-root ...` 启动形态，标明 `StreamCoreV1/T1` S2 配置，指向成对 ci-small 文档，并保持显式 `non_gate` / `NOT_A_GATE`、不含门禁/审批字段。聚焦的 NON-GATE 规划回归通过；本次审计无需改动 manifest 示例。没有编辑任何冻结历史证据或审批。
