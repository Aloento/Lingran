# iOS 客户端基础

[English](../en/ios-client.md) | **简体中文** · [文档索引](index.md)

> [!IMPORTANT]
> 这是**基础脚手架**，不是完成的 iOS VPN 客户端。未签名模拟器应用可在 CI 构建，托管计划/生命周期测试通过，但数据包隧道尚未在设备上运行，尚未签名或配置 provisioning，也尚未接入共享 L3 服务器配置。请勿把本页当作 Tsubasa-Sharp v1.0.0 或 iOS VPN 已完成的证据。精确边界见[状态与限制](status.md)。

## 分支包含的内容

| 层 | 项目 | 作用 |
| :--- | :--- | :--- |
| 纯 C# 规划与生命周期 | `src/TsubasaSharp.Mobile.iOS.Core`（`net11.0`） | `IosTunnelPlan` 根据已协商的 L3 OFFER 生成 NetworkExtension 设置；`IosIpv4Mask` 与 `IosPacketProtocol` 处理 IPv4 掩码与 Darwin 地址族号；`IosTunnelSession`/`IIosTunnelPlatform` 实现启动、停止、重声明、故障清理与启动代次所有权。 |
| NetworkExtension 数据包隧道扩展 | `src/TsubasaSharp.Mobile.iOS.Tunnel`（`net11.0-ios`，`OutputType=Library`，`IsAppExtension=true`） | `PacketTunnelFlowDevice` 在 `NEPacketTunnelFlow` 上实现 `IL3TunDevice`；`NetworkExtensionTunnelPlatform` 构建并应用 `NEPacketTunnelNetworkSettings`；`TsubasaTunnelProvider : NEPacketTunnelProvider` 通过共享 `L3QuicTunClient` 驱动会话。 |
| Avalonia.iOS 外壳 | `src/TsubasaSharp.Mobile.iOS`（`net11.0-ios`，`Avalonia.iOS` 12.2.2） | `AppDelegate : AvaloniaAppDelegate<App>` 启动应用；`App` 以 `IosUiDispatcher` 调用 `DesktopShellServices.CreateLocal(...)` 和共享 `MainWindowViewModel`；`IosShellViewModel`/`IosShellView` 在共享外壳上增加 iOS VPN 文案与展示。 |
| 托管测试 | `tests/TsubasaSharp.Mobile.iOS.Tests`（`net11.0`） | 42 个 xUnit 测试，覆盖计划、路由校验、协议号以及不依赖 NetworkExtension 运行时的生命周期/状态所有权，包括重声明期间停止、陈旧故障清理与启动返回前故障与孤儿客户端释放回归用例。 |

`TsubasaSharp.Mobile.iOS` 与它的 `TsubasaSharp.Mobile.iOS.Tunnel` 扩展均在 `TsubasaSharp.Mobile.slnx` 中；应用以 `IsAppExtension=true` 引用扩展，SDK 将其 `.appex` 内嵌到应用的 `PlugIns` 目录。应用和扩展的 bundle id 分别为 `to.aloen.tsubasasharp` 与 `to.aloen.tsubasasharp.tunnel`。扩展的 `NSExtensionPointIdentifier` 为数据包隧道 provider 的扩展点 `com.apple.networkextension.packet-tunnel`，`NSExtensionPrincipalClass` 为 `TsubasaTunnelProvider`；entitlement 声明 `packet-tunnel-provider` 的 Network Extensions capability。

## 根据真实 L3 OFFER 生成的隧道计划

- 扩展使用共享的 `IL3TunClient`/`IL3TunDevice` 契约，绝不复用 `PosixTunDevice`：iOS 不提供原始 TUN 文件描述符。`L3QuicTunClient` 在 CONFIRM 之前、lease 仍为 Reserved 时以已校验的 `L3LeaseSnapshot` 调用平台的建立回调。
- IPv4 必需；IPv6-only 或非法地址族 OFFER 会在 CONFIRM 前被拒绝。IPv4 本地接口地址以 /32 安装。
- IPv6 始终被捕获。若 OFFER 含 IPv6，则安装其单播地址为 /128；否则分配仅本地黑洞 ULA，避免 IPv6 流量泄漏到隧道外。
- NetworkExtension 的捕获路由为 `0.0.0.0/0` 与 `::/0`。`Validate()` 要求每个地址族恰好有一条完整默认路由（全零目的地址、前缀长度 0），拒绝可能绕过捕获的窄路由、额外路由、地址族不匹配或非零前缀路由。MTU 严格取自协商 OFFER，且必须在 L3 的 1280–1500 范围内。
- DNS 使用 RFC 5737 文档地址占位，由默认路由捕获后按 L3 策略丢弃（失败关闭；尚无 DNS 代理）。`TunnelRemoteAddress` 是 API 要求的 RFC 5737 虚拟标签，不是真实网关。`Validate()` 还拒绝不安全的地址族、前缀、MTU、DNS、session name 与 IPv6 泄漏覆盖。

## 数据包流与生命周期

- `PacketTunnelFlowDevice.ReadPacketAsync` 每次返回恰好一个完整数据包（关闭时为 0）。同一时刻只保留一个未完成的 `NEPacketTunnelFlow.ReadPackets` 回调向有界 64 包 Channel 供包；读泵在容量满时等待以施加背压，大于调用方缓冲区的包会被拒绝，绝不截断。回调协议号（Darwin `AF_INET=2`、`AF_INET6=30`）必须与 IP 头版本一致。
- `WritePacketAsync` 校验 IP 头、串行化写入、转换为 NSData 并调用 `WritePackets`；返回 `false` 会变成 `IOException`，不会静默当作成功。`ReadPackets` 没有原生取消 API；释放时完成队列、解除读泵等待并忽略迟到回调。
- `StartTunnel` 创建会话并在后台等待 `StartAsync`。会话应用 `SetTunnelNetworkSettings` 并等待完成回调后，才创建设备并在 CONFIRM 前交回。客户端启动返回后，会话重新读取 `client.Status`，仅对 Running 客户端发布 Running；已经 Faulted 的客户端会被清理而不会发布 Running。未配置客户端工厂时抛出 `NotConfiguredMessage`，provider 用 `NSError`（绝不用 nil）调用 `completionHandler`，清除并释放失败会话（使后续启动不会误报已激活），也不安装路由。
- `StopTunnel` 同步清除活动会话引用、停止共享客户端、以 `SetTunnelNetworkSettings(nil)` 清除设置、复位 `Reasserting`、释放会话，并等待已退役会话的释放完成后再调用停止完成回调。在途启动会被同步取消，其代次不能再发布 Running；被放弃的启动即使迟到也不能清除更新隧道的设置（有回归测试覆盖）。
- `ReassertAsync` 仅接受正在 Running 且已有已应用计划的会话。它在停止门控内完成所有权复查、`SetReasserting(true)`、重新应用设置与清除标志；Stop 会串行等待在途应用完成后再清理设置，而在应用前已被取代的重声明不会发出应用。真正的重声明失败在同一门控内拆除。**尚未**实现路径变化监听与自动重声明触发；provider 目前通过应用消息 `"reassert"` 与 `ReassertAsync` 方法暴露重声明。
- 运行时故障会调度受跟踪的清理任务，在任何停止/清除副作用前检查代次与客户端所有权。Stop 与 Dispose 会等待该清理完成后才返回，因此陈旧清理任务不能清除更新隧道的设置。会话在成功启动后故障时，provider 释放活动引用并调用 `NEPacketTunnelProvider.CancelTunnel(NSError)`，让 NetworkExtension 停止隧道；已终止的退役会话释放时不会再次清除设置。
- `HandleAppMessage` 还接受 `"status"`。它是小型控制通道，不是配置或密钥通道。

## 失败关闭的配置边界

扩展启动时 `TsubasaTunnelProvider.ConfigureClientFactory == null`，因此无法建立隧道。共享 L3 服务器设置（endpoint、server name、信任根、bearer token、offer 地址族）、iOS 原生 MsQuic 运行库，以及应用侧真实的 `NETunnelProviderManager` 控制器均仍待接入。应用侧 `TsubasaVpnHost` 默认没有 `IIosVpnController`：点击 Start 只显示显式失败关闭状态，不发送 NetworkExtension 请求。仓库不提交 Team ID、证书、密钥或编造的服务器设置。

## 已验证证据（2026-12-30）

- **本地 Windows .NET 11.0.101 与 iOS 工作负载 27.3.11109**：`dotnet test tests/TsubasaSharp.Mobile.iOS.Tests/TsubasaSharp.Mobile.iOS.Tests.csproj -c Release` 通过 **42/42**（0 失败、0 跳过）。应用与扩展分别以 `-t:Compile -c Release -p:RuntimeIdentifier=iossimulator-arm64` 编译：`dotnet build src/TsubasaSharp.Mobile.iOS.Tunnel/TsubasaSharp.Mobile.iOS.Tunnel.csproj ...` 与 `dotnet build src/TsubasaSharp.Mobile.iOS/TsubasaSharp.Mobile.iOS.csproj ...`，均为 0 警告 0 错误。Windows 上普通完整构建虽返回 0，但会跳过 Xcode 原生链接/打包，不构成 app bundle 证据。
- **GitHub Actions `ios-build` 任务通过**：CI run [52717324303](https://github.com/Aloento/Tsubasa-Sharp/actions/runs/52717324303)（job [163154319475](https://github.com/Aloento/Tsubasa-Sharp/actions/jobs/163154319475)），commit `f5ea4ff79a15545b885b244c86ad07af530742b9`（当时将 main `79bdb9de` 合并入 iOS 分支），在 GitHub 托管的 `xcode-27` runner 上显式选择 **Xcode 27.3**。
- 该任务运行同样的 **42/42** 托管测试，然后以 `dotnet build src/TsubasaSharp.Mobile.iOS/TsubasaSharp.Mobile.iOS.csproj -c Release -p:RuntimeIdentifier=iossimulator-arm64 -p:EnableCodeSigning=false` 构建应用与扩展。结果：**Build succeeded，0 错误，12 条警告**；12 条警告全部来自传递的 `TsubasaSharp.RuleSets.Tool` 主机 apphost/runtimeconfig/deps 文件不进入 app bundle。构建步骤耗时 6 分 56 秒（Time Elapsed 00:06:55.55）；整个任务耗时 8 分 57 秒。
- 验证步骤断言存在 `.app` bundle、内嵌的 `PlugIns/TsubasaSharp.Mobile.iOS.Tunnel.appex`、两者 `Info.plist` 的 bundle id、扩展点 `com.apple.networkextension.packet-tunnel` 与 principal class `TsubasaTunnelProvider`。产物是**未签名模拟器构建**，未安装、未启动。
- **工具链发现**：`macos-latest` 当前提供 Xcode 26.6，而工作负载 27.3.11109 要求 Xcode 27.3；`xcode-27` 镜像含 27.3 但默认选中 27.1，直到任务执行 `xcode-select`。iOS 27 SDK 要求 `UIApplicationSceneManifest`（MT7199）；Avalonia.iOS 12.2.2 动态提供场景委托，因此应用 manifest 仅声明单场景，不写静态具名配置。否则模拟器构建还会查找 Apple 签名密钥，所以 CI 显式设置 `EnableCodeSigning=false`；设备/归档构建仍需真实签名。
- `android-build` 任务直接构建 Android 项目，而不是整个移动解决方案，因为移动解决方案现在也包含 iOS 应用与扩展。本合并分支的仓库检查报告 **102 个项目**（56 个源码、46 个测试：`TsubasaSharp.slnx` 95 个，`TsubasaSharp.Mobile.slnx` 7 个）、**17 对双语文档**、隐私扫描 0 条发现。

## 尚未验证与下一步所需

- 未执行设备或模拟器启动、UI 运行时检查、数据包收发、DNS 行为或 NetworkExtension 系统集成。这里不声明模拟器能运行数据包隧道 provider。provider 的 `CancelTunnel` 路径、失败启动会话释放与停止/退役顺序只有代码评审和编译验证；42 个托管测试以伪实现覆盖平台无关会话，不覆盖 iOS NetworkExtension 运行时。
- Apple Developer 账号要求：启用 Network Extensions capability 的已注册 App ID、应用与扩展各自的 provisioning profile、签名证书/团队配置，以及正确授权的 archive/IPA。这些均未提交也未验证。
- 签名后的真机测试必须确认 `setTunnelNetworkSettings` 被接受、`NEPacketTunnelFlow` 读写行为、有界队列背压、隧道权限提示、provider `CancelTunnel` 处理、网络切换时的重声明以及真实 IPv4/IPv6 路由；在此之前必须先接入共享 L3 配置与 iOS 原生 MsQuic 运行库。
- 不声明 App Store 分发或生产资格验证。本分支仍是基础阶段，不表示 v1.0.0 已完成。

Android 客户端基础及其不同的 POSIX fd 设计见 [Android 客户端基础](android-client.md)。
