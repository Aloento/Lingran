# TsubasaSharp.V1.Cli

A bounded, foreground v1 client command-line host. It loads a strictly validated client
configuration, resolves explicitly referenced operator credentials, composes the real HTTP/2
client host, and exposes its existing loopback SOCKS5 / HTTP CONNECT listener.
It is a development slice, not an installer, GUI or service.

## English

```text
tsubasa check-config --config <client.json> [--secret-file-root <directory>] [--check-secrets]
tsubasa run --config <client.json> [--secret-file-root <directory>]
tsubasa help
```

- `check-config` loads the explicit JSON file through `ConfigCodec` / the client host config
  loader, validates every client-host capability gate, compiles and probes the CLI default-route
  policy, and prints an accepted plan summary. Without `--check-secrets` it does not read
  environment variables or files. With `--check-secrets` it resolves credentials, composes the
  real `HttpLaneClientHostComposer` host (real owned HttpLane/H2 carrier objects), disposes it,
  and reports `secrets: resolved` and `composition: accepted`; it does not start listeners or
  connect to a carrier.
- `run` performs the same validation, then starts the real host and blocks in the foreground.
  It prints the bound loopback listener and exit states, and Ctrl+C stops it cleanly
  (`run: stopping`, `run: stopped`, exit 0). A rejected startup prints a sanitized diagnostic
  and exits 1. Usage errors exit 2; help exits 0.
- Diagnostics go to stderr in the form `error: <code> [<json-path>]: <message>`. Exit path and
  status lines go to stdout. Warnings, such as the policy note that an auto contender has
  unknown latency, remain visible and do not reject a valid plan.

### Configuration and secrets

The config path is mandatory and is not echoed. Parsing, validation, size and unknown-field
rules come from the existing config and client-host modules. The CLI additionally rejects
`policy.ruleSetIds` and `SecretReferenceKind.Store`. DNS pools/modes, fake-IP, TUN, LAN sharing,
system proxy and every other capability already rejected by `ClientHostConfigLoader` fail closed
with diagnostics before a listener is opened. There is no direct, plaintext or unconfigured
fallback.

Only environment and file credential references are resolved, by the CLI itself. An environment
reference names the variable; a file reference names one bare file under the explicit
`--secret-file-root`. The root must exist. Files must be regular, non-reparse owner-only files
(4096-byte cap, UTF-8, optional trailing CR/LF removed) and are checked for group/other or broad
\(non-owner) ACL access. Resolved values are held in memory, passed to the existing
`ClientHostSecretLoader` as TS1 credentials, cleared on disposal, and never printed. Diagnostics
do not include reference names, values or filesystem paths. There is no plaintext token in
config, command line or committed fixtures.

### Actual routing scope

The CLI builds one compiled rule-based policy: a terminal match-all route to the configured
`policy.defaultPool`. Pools map to the policy selector kinds Auto, Smart, Manual, Failover and
LoadBalance. All configured nodes are treated as Healthy with unknown latency in the policy
probe because this CLI has no independent health/latency signal. With a static all-Healthy
context a selected exit must also actually be connected: `ClientHost.DispatchTcpAsync` fails an
unavailable flow rather than retrying a different node. There is no extra CLI-level health probe,
multi-node retry or supervisor. The session runtime's own reconnect behavior is used as shipped.

`run` exposes the existing real `ClientHost`: a loopback-only entry listener supporting SOCKS5
and HTTP CONNECT, only numeric-IP TCP CONNECT destinations, and the configured pool's selected
TS1 exit. Domain targets are rejected (the CLI does not resolve DNS), as are UDP and all
unwired features above. The HTTP/2 client carrier uses the existing composer with its default
`HttpLaneClientHostOptions` (lane path `/api/stream`, default packet/queue bounds); there are
no new CLI switches for these advanced options. No installer, GUI, service, TUN/OS control,
ACME or automatic proxy configuration exists. TLS / platform requirements are those of the
existing HttpLane carrier and are not relaxed here (in particular, no TLS 1.2 fallback).

### Verify

`dotnet build src/TsubasaSharp.V1.Cli/TsubasaSharp.V1.Cli.csproj -c Release`

`dotnet test tests/TsubasaSharp.V1.Cli.Tests/TsubasaSharp.V1.Cli.Tests.csproj -c Release`

The tests use synthetic tokens, placeholder endpoints, temporary owner-only files and loopback
sockets only. They exercise strict config rejection, secret redaction, real composer validation,
the CLI policy bridge and a test-injected real `ClientHost` over loopback via
`CliCommandLine.ServeHostAsync`. The public `run` command against a real remote node is not
exercised locally (no network and no trusted TLS lane endpoint is available in tests).

## 中文

这是一个边界明确的前台 v1 客户端命令行宿主：严格加载经过验证的客户端配置，显式解析操作者提供的
凭据引用，组装真实的 HTTP/2 客户端宿主，并暴露现有的本机回环 SOCKS5 / HTTP CONNECT 监听器。
它是开发阶段的切片，不是安装器、GUI 或系统服务。

```text
tsubasa check-config --config <client.json> [--secret-file-root <directory>] [--check-secrets]
tsubasa run --config <client.json> [--secret-file-root <directory>]
tsubasa help
```

- `check-config` 通过 `ConfigCodec` 和客户端宿主配置加载器加载显式 JSON 文件，检查客户端宿主
  能力门禁，编译并探测 CLI 默认路由策略，然后输出已接受的计划摘要。不加 `--check-secrets` 时
  不会读取环境变量或文件；加上后还会解析凭据、用真实 `HttpLaneClientHostComposer` 组装宿主
  并立即释放，报告 `secrets: resolved` 与 `composition: accepted`。它不会启动监听器，也不会
  连接 carrier。
- `run` 完成同样的校验后启动真实宿主，并在前台阻塞。它打印实际绑定的回环监听地址和各出口
  状态；Ctrl+C 会干净停止（`run: stopping`、`run: stopped`，退出码 0）。启动被拒绝时输出
  已脱敏诊断并退出 1；用法错误退出 2；帮助退出 0。
- 诊断输出到 stderr，格式为 `error: <code> [<json-path>]: <message>`；退出路径与状态输出到
  stdout。警告（例如 auto 候选节点延迟未知）会显示，但不会拒绝有效计划。

配置路径必须显式提供，且不会回显。解析、验证、大小与未知字段规则复用现有配置和客户端宿主模块。
CLI 还会拒绝 `policy.ruleSetIds` 与 `SecretReferenceKind.Store`。DNS 池/模式、fake-IP、TUN、
LAN 共享、系统代理以及其他已被 `ClientHostConfigLoader` 拒绝的能力，都会在打开任何监听器之前
以诊断形式 fail-closed；不存在直连、明文或静默降级回退。

凭据只支持环境变量与文件引用，并由 CLI 自己解析。环境引用指向环境变量名；文件引用指向
`--secret-file-root` 下的单个裸文件名，根目录必须存在。文件必须是普通、非重解析点且仅所有者
可访问的文件（最多 4096 字节、UTF-8，末尾 CR/LF 会被去掉），并检查组/其他用户或不符合范围的
ACL。解析后的值仅保存在内存中，作为 TS1 凭据交给现有 `ClientHostSecretLoader`，释放时清零，
绝不打印。诊断不会泄露引用名、值或文件路径。配置、命令行和提交的夹具中都没有明文 token。

### 实际路由范围

CLI 只编译一条基于规则的策略：最终 match-all 规则路由到配置的 `policy.defaultPool`。各池映射
到策略的 Auto、Smart、Manual、Failover、LoadBalance 选择器。由于没有独立的健康/延迟信号，
策略探测会把所有配置节点视为 Healthy、延迟未知。即使静态全 Healthy 的上下文选中了某出口，该
出口也必须真正处于已连接状态：`ClientHost.DispatchTcpAsync` 在出口不可用时会让该流失败，不会
自动改试另一个节点。CLI 不提供额外的健康探测、多节点重试或进程监督器；沿用已交付的会话运行时
自带的重连行为。

`run` 使用现有真实 `ClientHost`：仅回环入口，支持 SOCKS5 和 HTTP CONNECT，仅数值 IP 的 TCP
CONNECT 目标，经选中池的已选 TS1 出口转发。域名目标会被拒绝（CLI 不做 DNS 解析），UDP 及以上
未接线的功能同样被拒绝。HTTP/2 客户端 carrier 使用现有 composer 的默认
`HttpLaneClientHostOptions`（lane 路径 `/api/stream`，默认包大小/队列上限）；没有新增高级
选项开关。不包含安装器、GUI、服务、TUN/系统控制、ACME 或自动代理配置。TLS 与平台要求沿用现有
HttpLane carrier，CLI 不会放宽（特别地，没有 TLS 1.2 回退）。

### 验证

`dotnet build src/TsubasaSharp.V1.Cli/TsubasaSharp.V1.Cli.csproj -c Release`

`dotnet test tests/TsubasaSharp.V1.Cli.Tests/TsubasaSharp.V1.Cli.Tests.csproj -c Release`

测试只使用合成 token、占位端点、临时仅所有者可访问文件与回环套接字；覆盖严格配置拒绝、凭据脱敏、
真实 composer 校验、CLI 策略桥，以及通过 `CliCommandLine.ServeHostAsync` 注入真实
`ClientHost` 的回环交互。测试环境没有外网，也没有受信任的真实 TLS lane 端点，因此没有对真实
远程节点运行公开的 `run` 命令。
