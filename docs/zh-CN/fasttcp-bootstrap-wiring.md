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

## 客户端 API（尚未有产品 raw carrier）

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
- 当前仓库没有把 `FakeTcpAppearanceClient` 接到 OS raw packet I/O 的生产 carrier，CLI/Desktop 也尚未解析客户端 bootstrap 配置；因此“CLI 一条命令走通客户端 FastTCP 数据面”仍不可用。下一步是实现 `IClientHostFastTcpCarrier` 的真实适配器并在 CLI/Desktop 组合层注入。

## 权限与多实例边界

- **密钥权限**：服务端权威密钥通过环境变量提供，不写入配置输出或日志；共享 `--fasttcp-bootstrap-token-store` 目录的 Bearer token 持久化沿用 `JsonFileBearerTokenStore` 的私有文件权限检查。
- **短时 token 不持久化**：`FakeTcpBootstrapTokenAuthority` 的签发/一次性/重放/限速状态在进程内，重启即失效未使用 token（fail closed）。当前 `ServerHostCommandLine` 每次 serve 构造新的内存 authority。
- **多实例**：共享 Bearer store 可让多个 ServerHost 实例看到同一批长期 Bearer；短时 bootstrap token 与限速表不共享。若部署多实例/负载均衡，必须按客户端 IP 与目标端口做会话亲和，或在上层实现共享 authority（目前没有）；否则签发与兑换落到不同实例会失败并落 cover，或各实例限速独立生效。
- **持久化/审计**：尚未实现短时 token 的加密持久化、跨进程撤销或审计日志；只在单实例内支持 TTL、一次性防重放、IP/端口绑定。
- **安全边界未放宽**：TLS 1.3 only、无 0-RTT、Bearer/TS1Q 认证保留；失败、过期、错误 IP/端口、重放、未携带 token 或非 StreamCore 后续载荷全部透传真实 cover 后端，不创建 StreamCore 会话。

## 回归入口

```powershell
dotnet test tests/Lingran.FastTcp.Tests/Lingran.FastTcp.Tests.csproj --filter 'FullyQualifiedName~FakeTcpAppearance|FullyQualifiedName~FakeTcpBootstrap'
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj --filter 'FullyQualifiedName~FastTcpBootstrapFrontDoorHostTests'
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj --filter 'FullyQualifiedName~ClientHostFastTcpBootstrapTests'
```

审计报告与原始发现见仓库外的 `tmp/v1.0.0-run/anti-detect-audit-report.md`。
