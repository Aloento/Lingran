# iOS 客户端

**简体中文** | [English](../en/ios-client.md) · [文档索引](index.md)

iOS 客户端是基于共享代理 TUN 栈的全局隧道 VPN 分组隧道客户端。包含它的应用负责校验存储在 App Group 容器中的标准客户端配置，并通过 `NETunnelProviderManager` 启动 NetworkExtension 分组隧道扩展。扩展加载同一配置，在共享 TUN 流水线上运行 `ProxyTunClient`，并把 `NEPacketTunnelFlow` 桥接给它。TCP、UDP 与 ICMPv4/ICMPv6 echo 经同一 `ClientHost` 组合由 StreamCore、FastTCP raw 与 TLS-TCP 承载，没有直连回退。应用与扩展链接静态构建的 MsQuic 2.6.5 OpenSSL 归档；模拟器产物未签名，设备构建需要你自己的 Apple 签名。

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

扩展与应用读取与 CLI 相同的严格客户端 version 1 JSON，外加重信根 PEM 与节点凭据。相对于 App Group 容器 `group.to.aloen.lingran` 的路径：

| App Group 相对路径 | 内容 |
| :--- | :--- |
| `client.json` | 共享客户端 JSON（`version`、`nodes`、`pools`、`policy`、`quicStream`，以及 `mode: "full"` 的 `tun`）。VPN 始终使用全局隧道。 |
| `trust-roots.pem` | 包含 1–32 个 CA 证书的 UTF-8 PEM（最大 1 MiB），用于严格的 TLS 服务器校验。 |
| `secrets/<name>` | 仅属主可访问的常规文件，保存节点 bearer 令牌：最大 4096 字节、严格 UTF-8、去除尾部 CR/LF、规范的 43 字符令牌。也接受 `environment` 凭据引用，但扩展在设备上通常没有操作者设置的环境变量。 |

- `IosSecretResolver` 只接受 `environment` 与 `file` 凭据引用。文件名必须是配置密钥根目录下的单个路径段；符号链接或重解析点、Unix 上组/其他用户可访问的文件、无效 UTF-8、超大文件与不支持的引用类型都会失败关闭。诊断绝不包含令牌值或密钥文件名。
- 应用与扩展各自独立加载并校验这些文件。在应用中，启动会在接触 NetworkExtension 之前校验配置：缺失容器、无效配置、缺失密钥或错误信任根会转为脱敏的 `Faulted` 状态，不发起隧道请求。成功后查找或创建 `NETunnelProviderManager`，保存 `NETunnelProviderProtocol`（提供者配置仅为标记，绝不是密钥配置），重载偏好并启动或停止隧道会话。
- 应用的 **导入配置** 区域可接受 `client.json` 文件或粘贴的文本，先通过共享客户端解析器校验，只有有效时才会原子写入 App Group 中的 `client.json`；未通过校验的输入绝不会覆盖现有文件。它也可以用相同的校验与原子写入方式导入 `trust-roots.pem`。不会导入凭据与私钥；令牌仍必须放置在 `secrets/` 下。导入不会启动隧道；请停止 VPN 并重启应用以加载新文件，并安装带 App Groups 与 Network Extensions 能力的配置描述文件。没有 App Group 容器时无法导入，应用与扩展都失败关闭。
- `tun.mode: "split"` 会以 `mobile.config.tun_split_unsupported` 被拒绝（`Split TUN capture is not supported on mobile; the VPN always captures all traffic. Set tun.mode to full or disabled.`）。共享承载组合提供 StreamCore、FastTCP raw 与 TLS-TCP；raw 的准入密钥或设备不可用时会警告并跳过，所有启用的承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。

## 隧道计划

- 扩展使用共享 TUN 流水线与分组数据流平台后端；iOS 不暴露原始 TUN 文件描述符，而是通过 NetworkExtension 使用 `NEPacketTunnelFlow`。隧道设置在返回数据流之前通过 `NEPacketTunnelProvider.SetTunnelNetworkSettings` 应用。
- 隧道计划始终为全局捕获：IPv4 `/32` 与 IPv6 `/128` 接口地址，默认路由 `0.0.0.0/0` 与 `::/0`。MTU 同时应用于隧道设置与分组数据流设备，并受平台 TUN 范围约束。
- DNS 使用 RFC 5737 占位地址 `192.0.2.53` 作为隧道 DNS 服务器。发往 UDP/53 的 DNS 数据包由默认路由捕获，并作为普通隧道 UDP 载荷经选中的承载传输；不存在本地 DNS 代理，也不会回退到外部解析器。`TunnelRemoteAddress` 是 API 要求的 RFC 5737 虚拟标签。
- 全局捕获设置 `IncludeAllNetworks=true`、`ExcludeLocalNetworks=false` 与 `EnforceRoutes=true`（iOS 16.4+），使流量不能逃出隧道。TUN 拒绝自定义 DNS、`systemProxy.enabled`、`--rule-set-store` 与 `--system-dns`。

## 数据包流与生命周期

- 启动隧道会创建绑定到已加载配置的会话。任何加载或启动失败都会以 `NSError` 结束，清除并释放失败的会话与配置，绝不报告成功或留下路由。客户端启动返回后，会话重新读取客户端状态，只有运行中的客户端才会发布 Running；已经 Faulted 的客户端会被拆除。
- Stop 会同步清除活动会话与配置引用、取消进行中的启动、停止共享客户端、用 `SetTunnelNetworkSettings(nil)` 清除隧道设置、重置 `Reasserting`、释放会话与配置、等待已退役会话的释放，然后调用完成处理程序。迟到的被放弃启动不能发布 Running，也不能清除较新隧道的设置。
- `ReassertAsync` 只对已应用计划且运行中的会话有效。它在所有权复查期间持有停止门、把 `Reasserting` 设为 true、重新应用同一计划并重置标志。Stop 会排在正在进行的 apply 之后，然后清除设置；在 apply 前被取代的 reassert 不会发起 apply。
- 运行时故障会调度受跟踪的清理，在产生任何 stop/clear 副作用之前检查代次与客户端所有权。Stop 与 Dispose 会等待它，避免过期清理清除较新的隧道。成功启动后，提供者会话故障会释放活动引用、释放退役的会话/配置并调用 `CancelTunnel`，让 NetworkExtension 停止隧道。`HandleAppMessage` 只接受 `status` 与 `reassert`；它不是配置或密钥通道。

## 限制

- 打包限制：模拟器应用未签名，不交付签名 IPA、TestFlight 或 App Store 包。真实设备使用需要你的 Apple Developer 团队注册匹配的 App ID、App Groups 与 Network Extensions 能力，创建配置描述文件并签名归档。
- 配置可通过上文的应用内导入或手工写入 App Group 容器交付。没有二维码/配置引导，没有 Keychain 支持的密钥存储，也不包含内置凭据；替换文件后请重启应用。
- 未实现自动路径变化监控与自动 reassert 触发；reassert 只通过 `ReassertAsync` 与提供者 `reassert` 消息暴露。
- 移动端 VPN 仅提供全局隧道。分流 TUN 捕获会以 `mobile.config.tun_split_unsupported` 被拒绝；没有本地代理监听器、遗留原始 IP 配置、局域网共享或系统代理集成。DNS 不经代理：UDP/53 是普通隧道 UDP 载荷，并使用失败关闭的占位地址。见 [TUN 与 VPN](tun.md)。
- 模拟器构建未签名；设备签名、配置描述文件与 App Group 容器由操作者提供。托管单元测试与模拟器构建不会端到端验证真机 TUN/VPN 路径与提权；真机验证仍待完成。并行的 Android 客户端见 [Android 客户端](android-client.md)。

## 相关页面

- [Android 客户端](android-client.md) 中并行的 Android 全局隧道客户端。
- [TUN 与 VPN](tun.md) 中的共享 TUN 流水线、承载与平台要求。
- [安装与运行时要求](install.md) 中的移动端打包。
- [安全与信任](security.md) 中的密钥与信任边界。

---

**简体中文** | [English](../en/ios-client.md)
