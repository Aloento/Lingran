# iOS 客户端基础

[English](../en/ios-client.md) | **简体中文** · [文档索引](index.md)

> [!IMPORTANT]
> 这是**预发布客户端基础**，不是完成或通过资格验证的 iOS VPN 应用。真实 L3 客户端路径已在源码中接通——共享 App Group 配置、`NETunnelProviderManager` 控制、`NEPacketTunnelProvider`、共享 `L3QuicTunClient`/`L3QuicClientSession` 以及静态链接的 iOS MsQuic/OpenSSL 归档——其托管测试与未签名模拟器构建通过。但它**尚未**在 Apple 设备或模拟器上运行，签名、provisioning 与 App Group 容器行为均未验证。请勿把本页当作 Lingran v1.0.0 或 iOS VPN 已完成的证据。精确边界见[状态与限制](status.md)。

## 本分支包含的内容

| 层 | 项目 | 作用 |
| :--- | :--- | :--- |
| 纯 C# 规划、配置与生命周期 | `src/Lingran.Mobile.iOS.Core`（`net11.0`） | `IosTunnelPlan` 根据已协商的 L3 OFFER 生成完整或分流 NetworkExtension 设置；`IosL3Configuration`/`IosL3ConfigStore` 与 `IosSecretResolver` 校验共享客户端配置、信任根、中继 endpoint 与凭据文件并构建真实 `L3QuicClientOptions`；`IosTunnelSession`/`IIosTunnelPlatform` 实现启动、停止、重声明、故障清理与启动代次所有权。 |
| NetworkExtension 数据包隧道扩展 | `src/Lingran.Mobile.iOS.Tunnel`（`net11.0-ios`，`OutputType=Library`，`IsAppExtension=true`） | `LingranTunnelProvider : NEPacketTunnelProvider` 加载 App Group 配置，创建真实 `L3QuicTunClient`（`L3QuicClientSession`），在 CONFIRM 之前应用设置，通过 `PacketTunnelFlowDevice : IL3TunDevice` 桥接 `NEPacketTunnelFlow`，并链接固定版本的静态 MsQuic/OpenSSL 归档。 |
| Avalonia.iOS 外壳与 VPN 控制器 | `src/Lingran.Mobile.iOS`（`net11.0-ios`，`Avalonia.iOS` 12.2.2） | `AppDelegate : AvaloniaAppDelegate<App>` 启动应用；`App` 以 `IosUiDispatcher` 和共享 `MainWindowViewModel` 调用 `DesktopShellServices.CreateLocal(...)`。`LingranVpnHost` 默认使用生产 `IosVpnProviderController`，它先校验 App Group 配置，再通过 `NETunnelProviderManager`/`NETunnelProviderSession` 启停扩展。 |
| 托管测试 | `tests/Lingran.Mobile.iOS.Tests`（`net11.0`） | **58** 个 xUnit 测试，覆盖计划、路由校验、协议号、严格配置/密钥加载、完整/分流捕获、Unix 仅属主可读密钥权限、`IosTunnelBypassGuard` 捕获到旁路标志映射（3 个测试），以及不依赖 NetworkExtension 运行时的生命周期/状态所有权（重声明期间停止、陈旧故障清理、启动返回前故障、孤儿客户端释放）。 |

`Lingran.Mobile.iOS` 与 `Lingran.Mobile.iOS.Tunnel` 均在 `Lingran.Mobile.slnx` 中；应用以 `IsAppExtension=true` 引用扩展，SDK 将 `.appex` 内嵌到应用的 `PlugIns` 目录。bundle id 为 `to.aloen.lingran` 与 `to.aloen.lingran.tunnel`；扩展点是 `com.apple.networkextension.packet-tunnel`，principal class 是 `LingranTunnelProvider`；应用和扩展的 entitlement 均声明 `packet-tunnel-provider` 与 App Group `group.to.aloen.lingran`。

## 共享 L3 配置与凭据

本实现没有发明新的移动端 JSON schema。扩展读取与桌面/CLI 客户端相同的严格客户端配置（`ConfigCodec.ParseClient` → `ClientHostConfigLoader.FromClientConfig`）、一个信任根 PEM 及其节点凭据。生产路径由 `IosL3AppGroup.CreatePaths` 从 App Group 容器根目录派生：

| App Group 相对路径 | 内容 |
| :--- | :--- |
| `l3-client.json` | 共享客户端 JSON（`version`、`nodes`、`pools`、`policy`，以及包含 `nodeId`、`port`、`capture`、`requestedMtu` 的 `l3`）。`l3.nodeId` 必须引用已配置节点。 |
| `trust-roots.pem` | UTF-8 PEM，包含 1–32 个 CA 证书（至多 1 MiB），供共享 L3 会话进行严格 TLS 1.3 服务端校验。 |
| `secrets/<name>` | 仅属主可读的普通文件，包含节点 bearer token（至多 4096 字节、UTF-8、去除末尾 CR/LF、规范 43 字符 256 位 token）。凭据引用也可以使用 `environment` 类型，但真机扩展进程通常没有操作者设置的环境变量。 |

- `IosSecretResolver` 只接受 `environment` 与 `file` 凭据引用。文件名必须是配置的 secrets 根目录下的单个路径段；符号链接/reparse point、Unix 上同组或其他用户可读的文件、非法 UTF-8、超大文件与不支持的类型都会失败关闭。诊断与异常绝不包含 token 值或密钥文件名。
- 中继 endpoint 在设备上从节点 endpoint host 解析：IP 字面量直接校验；主机名使用 `Dns.GetHostAddressesAsync`，优先 IPv4，其次 IPv6，并把 IPv4 映射的 IPv6 地址还原为 IPv4。Any 地址、IPv6 组播与不支持的地址族会被拒绝。
- `IosL3Configuration` 拥有已解析的凭据材料与信任根，在销毁时释放；它构建 `L3QuicClientOptions`，设置 `OfferedFamilies = IPv4|IPv6` 和配置的 `RequestedMtu`。`CreateClient()` 返回真实 `L3QuicTunClient`。代码中不伪造服务器地址、信任锚或 token，仓库也不提交 Team ID、证书、私钥或密钥。
- 宿主应用与扩展会各自独立加载并校验这些文件。在应用中，`IosVpnProviderController.StartAsync` **先**校验配置，再接触 NetworkExtension；容器缺失、配置无效、密钥缺失或信任根错误会变成脱敏的 `Faulted` 状态且不发出隧道请求。成功后它查找或创建 `to.aloen.lingran.tunnel` 的 `NETunnelProviderManager`，保存 `NETunnelProviderProtocol`（provider configuration 仅为协议标记 `{"l3":"v1"}`，不是密钥配置），重新加载 preferences 并调用 `NETunnelProviderSession.StartTunnel`；`StopAsync` 重新加载 manager 并调用 `StopTunnel`。`Status` 将 `NEVpnStatus` 映射为应用阶段。
- **目前没有配置导入/设置 UI。** 需要操作者或未来的管理流程把文件写入 App Group 容器，并安装带 App Groups 与 Network Extensions 能力的 provisioning profile。缺少这些能力时容器不可用，应用与扩展都会失败关闭。

## 根据真实 L3 OFFER 生成的隧道计划

- 扩展使用共享 `IL3TunClient`/`IL3TunDevice` 契约，绝不复用 `PosixTunDevice`：iOS 不提供原始 TUN 文件描述符。`L3QuicTunClient` 在 lease 仍为 Reserved、CONFIRM 之前以已校验的 `L3LeaseSnapshot` 调用平台建立回调。
- IPv4 必需；仅 IPv6 或非法地址族的 OFFER 会在 CONFIRM 之前被拒绝。本地 IPv4 接口地址以 /32 安装。协商 MTU 必须在共享 L3 的 1280–1500 范围内，并应用到隧道设置与 flow 设备。
- **完整捕获（默认）：** IPv6 始终被捕获。OFFER 包含 IPv6 时安装其单播 /128 地址；否则分配一个仅本地使用的黑洞 ULA，防止 IPv6 流量泄漏到隧道之外。包含路由为 `0.0.0.0/0` 与 `::/0`；`Validate()` 要求恰好是这两条全零默认路由，拒绝更窄、额外、地址族不匹配或前缀非零的路由。DNS 使用 RFC 5737 文档占位地址，它被默认路由捕获并由 L3 策略丢弃（失败关闭，没有 DNS 代理）。`TunnelRemoteAddress` 是 API 要求的 RFC 5737 虚拟标签，不是可达网关。
- **显式分流捕获：** `l3.capture.mode = split` 配合规范 CIDR 路由时，只安装操作者配置的 IPv4/IPv6 路由（每地址族至多 512 条，不能带主机位、不能重复、不能为空捕获）。只有协商 OFFER 确实包含 IPv6 时才接受 IPv6 分流路由。分流模式不安装自定义 DNS，系统 DNS 继续生效；这是操作者显式选择的分流隧道行为，不是完整隧道的失败关闭行为。
- `NetworkExtensionTunnelPlatform` 在分流模式某一地址族没有路由时不设置 `NEIPv4Settings`/`NEIPv6Settings`，且仅在计划带 DNS 服务器（完整模式）时安装 `NEDnsSettings`。

## 数据包流与生命周期

- `PacketTunnelFlowDevice.ReadPacketAsync` 恰好返回一个完整数据包（关闭时返回 0）。同一时刻只有一个未完成的 `NEPacketTunnelFlow.ReadPackets` 回调向容量为 64 的有界 channel 投递数据包；pump 在容量满时等待以实现背压，超过调用方缓冲区的数据包会被拒绝而不是截断。回调 protocol number（Darwin `AF_INET=2`、`AF_INET6=30`）必须与 IP 头版本一致；`WritePacketAsync` 校验版本、串行化写入并调用 `WritePackets`，返回 `false` 会变成 `IOException`。释放会结束队列、释放 pump 并忽略迟到的回调。
- `LingranTunnelProvider.StartTunnel` 创建 `IosTunnelSession`，其计划工厂绑定到已加载的 `IosL3Configuration`。除非设置了可选的进程内测试钩子 `ConfigureClientFactory`，它会加载 App Group 配置，仅在当前会话仍拥有该启动时采用配置，并以 `configuration.CreateClient` 启动会话。任何加载/启动失败都会以 `NSError` 完成，清理并释放失败的会话与配置，绝不报告成功或留下路由；后续启动不会被误判为已活动。
- `IosTunnelSession.StartAsync` 应用 `SetTunnelNetworkSettings` 并等待完成回调，然后才创建 flow 设备并在 CONFIRM 之前返回。客户端启动返回后，它会再次读取 `client.Status`，只在客户端为 Running 时发布 Running；已 Faulted 的客户端会被拆除而不是发布 Running。缺少客户端工厂时以 `NotConfiguredMessage` 失败关闭。
- `StopTunnel` 同步清除活动会话/配置引用，取消进行中的启动，停止共享客户端，以 `SetTunnelNetworkSettings(nil)` 清除设置，重置 `Reasserting`，释放会话与配置，等待任何已退役会话的销毁，然后才调用完成回调。迟到的被放弃启动不能发布 Running，也不能清除较新隧道的设置（有回归测试覆盖）。
- `ReassertAsync` 只接受已应用计划且处于 Running 的会话。它持有 stop gate 跨越所有权复查、`SetReasserting(true)`、重新应用同一计划并重置标志；Stop 在正在进行的 apply 之后串行执行并清除设置，而 apply 前被取代的 reassert 不会发出 apply。**没有**实现路径变化监控或自动 reassert 触发；reassert 通过 `ReassertAsync` 与 provider 消息 `"reassert"` 暴露。
- 运行时故障会调度受跟踪的清理任务，在任何停止/清除副作用之前检查代次与客户端所有权；Stop 与 Dispose 会等待该任务，因此陈旧清理不能清除较新隧道的设置。成功启动后 provider 会话故障会释放活动引用，释放退役的会话/配置，并调用 `NEPacketTunnelProvider.CancelTunnel(NSError)` 让 NetworkExtension 停止隧道。`HandleAppMessage` 只接受 `status` 与 `reassert`，不是配置或密钥通道。

## 静态 iOS MsQuic/OpenSSL 供给

- `src/Lingran.Mobile.iOS` 与 `src/Lingran.Mobile.iOS.Tunnel` 都链接静态单体 `libmsquic.a`（MsQuic 2.6.5 core/platform 加 OpenSSL 3.5.8-dev `libssl.a`/`libcrypto.a`），因为 iOS 不能加载非系统 dylib，且两个二进制都传递引用 `Meziantou.Framework.MsQuic`。归档由 `MsQuicIosLibrary` 选择（CI 传入 `-p:MsQuicIosLibrary=<绝对路径>`；各项目也会自动探测 `tmp/native-staged/ios/$(RuntimeIdentifier)/libmsquic.a`），以 `NativeReference Kind="Static" ForceLoad="true"` 加入；属性指向不存在的文件时构建失败。**仓库不提交任何原生二进制。**
- `scripts/ci/build-msquic-ios.sh` 在带 Xcode 的 macOS 上运行，下载并 SHA-256 校验固定的 MsQuic `v2.6.5`（commit `a184457bfdc955bf06591583e8b95e0c84267bcb`）与 OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9` 源码归档。它使用 OpenSSL 上游 iOS xcrun 目标（`ios64-xcrun`、`iossimulator-arm64-xcrun`；no-shared、no-tests/apps/docs/zlib、固定合成前缀、最低 iOS 15.0）构建 OpenSSL，并用 `cmake/toolchains/ios.cmake`（`PLATFORM=OS64` 或 `SIMULATORARM64`、外部静态 OpenSSL、静态库目标 `msquic_lib`、关闭 tools/tests/perf/logging、部署目标 15.0）构建 MsQuic。暂存前校验只有 `arm64` 架构，且包含 `MsQuicOpenVersion`、`MsQuicClose` 与 `SSL_CTX_new` 符号。
- `Meziantou.Framework.MsQuic` 检测到 iOS 后通过 `[DllImport("__Internal", EntryPoint="MsQuicOpenVersion")]` 打开 API 表，而不是 `dlopen`；缺少静态归档会产生明确的不可用原因，不会伪造成功。桌面加载代码保持不变。
- `ios-native-build` CI 任务（xcode-27 runner、Xcode 27.3、CMake 4.5.1）构建两个归档，按 `native/msquic/manifest.json` 校验大小/SHA-256，并作为保留 14 天的 `ios-msquic-2.6.5` artifact 上传；`ios-build` 任务下载该 artifact 以链接模拟器应用与内嵌扩展。清单固定 `ios-arm64` 与 `iossimulator-arm64` 两个 `source-build` 条目（含源码归档、配方、SDK/平台目标与工具链版本）；`scripts/ci/stage-msquic.py` 校验 iOS 构建元数据，`--check-manifest` 覆盖全部十个条目。见 [MsQuic 来源说明](../legal/msquic-PROVENANCE.md#ios-source-build-arm64-device-arm64-simulator)。

| RID | SDK / MsQuic 平台 | OpenSSL 目标 | `libmsquic.a` 字节数 | SHA-256 |
| :--- | :--- | :--- | ---: | :--- |
| `ios-arm64` | `iphoneos` / `OS64` | `ios64-xcrun` | 12,243,096 | `2b64a44444b3961d27f73eb819d0cbf6eb87f4031045af438df311650097a568` |
| `iossimulator-arm64` | `iphonesimulator` / `SIMULATORARM64` | `iossimulator-arm64-xcrun` | 12,361,368 | `14c3d2f350839376d6f0fbc0a9e6b637eda1e6e871f07d6b1d780ccecc6fa4ad` |

## 已验证证据（2026-12-30）

- **本地 Windows .NET SDK 11.0.101 与 iOS 工作负载 27.3.11109：** `dotnet test tests/Lingran.Mobile.iOS.Tests/Lingran.Mobile.iOS.Tests.csproj -c Release` 通过 **55/55**（0 失败、0 跳过）。`dotnet build src/Lingran.Mobile.iOS.Tunnel/Lingran.Mobile.iOS.Tunnel.csproj -t:Compile -c Release -p:RuntimeIdentifier=iossimulator-arm64` 与针对 `src/Lingran.Mobile.iOS/Lingran.Mobile.iOS.csproj` 的同一命令均为 0 警告、0 错误。Windows 上的 `-t:Compile` 只是托管/源码生成证据，不链接原生应用。Unix 仅属主密钥权限测试在 Windows 提前返回，在 macOS CI 上实际执行。
- **GitHub Actions CI run [`52771984168`](https://github.com/Aloento/Lingran/actions/runs/52771984168)，commit `9db1e6a4`（iOS L3 切片已合并 main `ced5a8bb`）：** 工作流 **成功**，全部 **12 个**展开任务通过；仓库 `checks` 通过（隐私 0 发现、双语文档与项目树检查通过、清单有效）。
- **`ios-native-build` 任务 [`163339073560`](https://github.com/Aloento/Lingran/actions/jobs/163339073560) 成功：** 在 `xcode-27` runner 与 Xcode 27.3 上从固定源码构建两个静态归档，按清单固定值校验字节与 SHA-256，并上传未提交的归档。当时（改名前的）固定哈希再次由这次独立 CI 构建重现确认；表格已于 2027-01-02 按下文所述刷新。
- **2027-01-02 固定值刷新与脚本修复（release-audit）：** 改名 `ad018742` 将合成 OpenSSL 前缀从 `/tsubasasharp/ios-<rid>` 改为 `/lingran/ios-<rid>`，但未更新固定归档字节。托管 run `53141864976` 作业 `164561599421`（head `1dc36de7`）用新前缀构建了两个归档，并在 BSD ar 头归一化后记录：设备 `12,243,096` 字节 SHA-256 `2b64a44444b3961d27f73eb819d0cbf6eb87f4031045af438df311650097a568`，模拟器 `12,361,368` 字节 SHA-256 `14c3d2f350839376d6f0fbc0a9e6b637eda1e6e871f07d6b1d780ccecc6fa4ad`。manifest 固定值（上表）已刷新为这些值，第 180 行的 `$(rid)` echo 错误已改为 `$rid`。该任务在 artifact 上传步骤之前就因旧固定值校验失败，因此没有产生 iOS artifact；刷新后的固定值仍需下一次托管 `ios-native-build` 运行通过暂存/上传，并由 `ios-build` 链接模拟器应用后确认。
- **`ios-build` 任务 [`163341725214`](https://github.com/Aloento/Lingran/actions/jobs/163341725214) 成功：** 运行同样的 **55/55** 托管测试，然后以 `EnableCodeSigning=false` 和下载的模拟器 `libmsquic.a` 为 `iossimulator-arm64` 构建应用与扩展；构建结果为 **0 错误、12 条警告**（构建耗时 00:06:51.37）。验证了未签名 `.app`、内嵌 `.appex`、bundle id、扩展点、principal class、appex 可执行文件为 `arm64`、不存在动态 `libmsquic` 依赖。appex 导出 `MsQuicOpenVersion`（唯一直接 P/Invoke 入口），其完整符号表包含静态链接的内部符号 `MsQuicClose` 与 `SSL_CTX_new`；主应用可执行文件也导出 `MsQuicOpenVersion`。12 条警告是既有的 `Lingran.RuleSets.Tool` 宿主文件 `PublishFolderType` 提示，不是 iOS 代码警告。
- **整个工作流状态：** run `52771984168`（commit `9db1e6a4`）**成功**：全部 12 个展开任务通过，包括桌面/原生套件与两个 iOS 任务。更早的 run `52756280980`（代码提交 `6ed0acf1`）的 `checks`、`ios-native-build` 与 `ios-build` 任务也已成功，但整体仅因无关的桌面 `QuicLook` 测试任务失败；随后合并 main `ced5a8bb` 引入了确定性的 QuicLook 时序修复。该 run 之后分支合并了后续 main `267e82ba`（有界 HARQ 反馈修复，不涉及 iOS 代码）并做纯文档引用更新；最终 tip 的仓库检查另行运行（见[状态与限制](status.md)）。
- **工具链说明：** .NET 11 iOS 工作负载 27.3 要求 Xcode 27.3；`macos-latest` 提供 Xcode 26.6，`xcode-27` 镜像默认选中 27.1，因此任务显式选择 `/Applications/Xcode_27.3.app`。iOS 27 需要 `UIApplicationSceneManifest`（MT7199）；Avalonia.iOS 12.2.2 动态提供场景委托，因此应用 manifest 只声明单场景，不写静态具名配置。模拟器构建以 `EnableCodeSigning=false` 保持未签名；真机/归档构建仍需要真实签名。
- **在当前 main `92bc6f96` 加 release-audit 文档改动上重新运行的仓库守卫（2027-01-02，本地 worktree）：** 112 个项目（59 个源码、53 个测试：`Lingran.slnx` 105 个中 54 个源码/51 个测试，`Lingran.Mobile.slnx` 7 个中 5 个源码/2 个测试）、29 对双语文档（`check-docs.py` 校验链接、锚点与中英文结构，其 17 项自测通过）、隐私扫描在 1,787 个文件中 0 条发现（1,752 个文本文件、385,484 行）。这些守卫不是 iOS 运行时或托管 CI 证据：`92bc6f96` 上没有 `ci.yml` 运行，最近一次托管运行的 `ios-native-build` 任务失败于 `scripts/ci/build-msquic-ios.sh:180`（`rid` 变量错误）与归档大小不匹配；脚本修复与固定值刷新已在 release-audit 分支完成，等待下一次托管运行确认。`android-build` 任务直接构建 Android 项目而非整个移动解决方案，因为解决方案现在也包含 iOS 项目。
- **尚无新的本地完整代码树测试运行：** 本地本切片只运行了受影响的 iOS 托管套件（55 项）与仓库守卫；CI run `52771984168` 覆盖仓库 CI 矩阵，但本分支不声明新的本地完整桌面/移动/原生测试套件快照。

### 2027-01-01 移动修复回植切片

- 从旧分支 `v1/agent/mobile-l3-next`（`efbe38ee`）回植以下修复，未合并其历史：
  - 两个 `Info.plist` 均移除 `CFBundleExecutable` 键，使 CompileAppManifest 填入真实可执行文件名（`Lingran.Mobile.iOS`、`Lingran.Mobile.iOS.Tunnel`）；旧分支 CI 证据表明字面量 `$(Executable)` 占位符会让 simctl 以缺少可执行文件为由拒绝应用包。`ios-build` 现断言构建后的两个 plist 值与可执行位；`MobileBrandIdentityTests` 检查源码 plist 不含占位符。
  - `IosTunnelBypassGuard` 将完整捕获映射为 `IncludeAllNetworks=true`、`ExcludeLocalNetworks=false`、`EnforceRoutes=true`（仅 iOS 16.4+ 应用 EnforceRoutes），分流捕获映射为 `IncludeAllNetworks=false` 且另外两个协议默认值保持不变；`IosVpnProviderController` 把该守卫应用到保存的 `NETunnelProviderProtocol`。新增 3 个托管测试覆盖该映射。
  - `LingranTunnelProvider` 为每次启动持有 `CancellationTokenSource`（`_startCts`）；`StartTunnel` 把它的令牌传入 `IosTunnelSession.StartAsync`，`StopTunnel` 在排队清理前同步取消，从而关闭 Stop 之后排队的启动进入会话启动的窗口。
- 本代码树在 Windows 上的本地验证（新 main 基线 `b9d79597`，现已成为 main `8f417775`；由移动端提交记录，未由本次文档改动重跑）：`dotnet test tests/Lingran.Mobile.iOS.Tests/Lingran.Mobile.iOS.Tests.csproj -c Release` **58 通过、0 失败、0 跳过**。`dotnet build src/Lingran.Mobile.iOS.Tunnel/Lingran.Mobile.iOS.Tunnel.csproj -t:Compile -c Release -p:RuntimeIdentifier=iossimulator-arm64` 与针对 `src/Lingran.Mobile.iOS/Lingran.Mobile.iOS.csproj` 的同一命令均为 **0 警告、0 错误**，并刷新了 `obj/Release/net11.0-ios/iossimulator-arm64/` 下的托管程序集（Windows 上仅编译源码，不做原生链接，也未运行模拟器/设备）。应用/扩展接线只做了编译检查；托管测试只执行纯 C# 的旁路守卫转换。

## 尚未验证及后续工作

- **尚未在 Apple 硬件或模拟器上运行任何内容：** 没有应用启动、UI 检查、NetworkExtension provisioning/数据包隧道启动、`setTunnelNetworkSettings` 接受、`NEPacketTunnelFlow` 读写、背压、权限提示、`CancelTunnel`、App Group 容器访问、设备上密钥文件解析，或 IPv4/IPv6 数据包流。静态链接与符号存在是构建证据，不是运行时证据；`MsQuicOpenVersion` 与 TLS/QUIC 握手机制从未在 iOS 上执行。
- **未提供也未验证签名与 provisioning。** 真实 Apple 开发者账号与团队必须注册带 Network Extensions（`packet-tunnel-provider`）与 App Groups（`group.to.aloen.lingran`）的 App ID，为应用与扩展创建匹配 provisioning profile，并签名归档。模拟器产物是未签名/ad-hoc 构建；不交付 IPA、TestFlight 或 App Store 包。
- **配置下发仍是手工且未验证。** 操作者必须填充 App Group 容器（`l3-client.json`、`trust-roots.pem`、仅属主可读的密钥文件）。没有应用内导入、Keychain/Keystore 密钥存储、二维码/配置引导或配置校验 UI；不包含示例生产凭据。
- **剩余功能缺口：** 自动路径变化监控/reassert、DNS 代理（完整模式使用失败关闭占位地址，分流模式保留系统 DNS）、仅 IPv6 的 OFFER（在 CONFIRM 前拒绝），以及任何 Android 对齐工作。iOS 设备测试未覆盖共享远程 L3 服务端/网关。
- **不声明设备、运行时、App Store 或生产资格验证，Lingran v1.0.0 尚未完成。**

另请参阅 [Android 客户端基础](android-client.md)（并行的 Android 客户端基础及不同的 POSIX-fd 设计）与 [QUIC-L3/1 宿主显式启用](l3-host.md)（共享 L3 协议与宿主路径）。
