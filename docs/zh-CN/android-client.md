# Android 客户端基础

[English](../en/android-client.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> **状态：Android L3 客户端路径已通过构建验证；真实配置加载、感知捕获模式的 TUN 计划与有界重连已接入；设备运行时仍未验证。** 应用现从私有目录 `files/l3/` 读取共享客户端 v1 文档（`client.json`、`trust-roots.pem`，以及用于文件凭据的可选 `secrets/<name>`），使用共享 `Lingran.Config` 解析器/校验器验证；若固定的原生 `libmsquic.so` 未通过 `MsQuicHostRuntime` 的 2.6.5 OpenSSL 门禁则拒绝启动；否则把真实的 `L3QuicTunClient`（封装已评审的 `L3QuicClientSession`、ALPN `ts1-quic-l3/1`、严格 TLS/准入）安装进 `LingranVpnHost`。前台服务在会话 `beforeConfirm` 钩子内调用 `VpnService.Builder.establish()`，应用完整或拆分捕获路由与 DNS 策略，在运行时故障后有界次数重连，并在 Stop/撤销/销毁时清理。托管测试和原生门控的主机回环测试通过；包含两个固定 Android `libmsquic.so` 的 Release APK/AAB 构建成功，且 head `e7e0beae` 上的 CI run `52746219529` 全部 11 个作业通过，包括 `android-build`（job `163251690655`），隐私门禁 run `52746219637` 也成功。**没有可用的设备或模拟器**：APK 安装/启动、Android 上的原生加载、界面、VPN 授权、前台通知、`Builder.establish()`、POSIX TUN 读写以及真机上的真实握手仍未验证。

## 工具链锁定（已在构建主机验证）

| 组件 | 版本 / 位置 |
| :--- | :--- |
| .NET SDK | 由 `global.json` 固定的 `11.0.101`（`rollForward: latestFeature`） |
<!-- privacy-scan: allow-next-line ip.public reason="four-part workload set version, not an IP address" -->
| 工作负载集 | `11.0.101.2` |
| Android 工作负载 | `android 37.2.65/11.0.100`（SDK `11.0.100`）；包 `Microsoft.Android.Ref.37`、`Microsoft.Android.Runtime.37.*`、`Microsoft.Android.Sdk.Windows 37.2.65` |
| Android SDK | `platforms/android-37.0`、`build-tools/37.0.0`、`platform-tools 37.0.1`、`cmdline-tools 21.0` |
<!-- privacy-scan: allow-next-line ip.public reason="JDK version string, not an IP address" -->
| JDK | Microsoft Build of OpenJDK `21.0.13.1+2-LTS` |
| Avalonia | `Avalonia.Android`、`Avalonia`、`Avalonia.Themes.Fluent`、`Avalonia.Fonts.Inter` `12.2.2`（集中管理于 `Directory.Packages.props`） |
| Android 目标 | `net11.0-android`、`SupportedOSPlatformVersion 26.0`（minSdk 26）、target/compile SDK 37 |
| ABI | `android-arm64`（arm64-v8a）与 `android-x64`（x86_64） |
| 原生 NDK / CMake | Android NDK `27.2.12479018`（r27c）与 SDK CMake `3.31.6`（Ninja）；在 CI 中安装，并由 `scripts/ci/build-msquic-android.sh` 从固定源码构建 `libmsquic.so` |

使用的安装命令（此前 SDK/JDK 目录不存在，`dotnet` 不在 `PATH` 中）：

```powershell
dotnet workload install android --verbosity normal
dotnet build src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj `
  -t:InstallAndroidDependencies `
  -p:AndroidSdkDirectory=$sdk `
  -p:JavaSdkDirectory=$jdk `
  -p:AcceptAndroidSDKLicenses=True -p:AndroidInstallJavaDependencies=True -p:AndroidDependencyInstallationTimeout=20
sdkmanager --sdk_root=$sdk "ndk;27.2.12479018" "cmake;3.31.6"
```

将 `$sdk` 与 `$jdk` 替换为你安装的 Android SDK 与 JDK 目录（它们不提交到仓库）。

构建与测试：

```powershell
$sdk = '<Android SDK directory>'
$jdk = '<JDK directory>'
dotnet build src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
dotnet test tests/Lingran.Mobile.Core.Tests/Lingran.Mobile.Core.Tests.csproj -c Release
dotnet build Lingran.Mobile.slnx -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
```

移动适配器及配置到会话路径的真实 MsQuic 回环测试与 L3.Quic 测试一样需要门控：暂存主机 MsQuic 2.6.5 OpenSSL 库，设置 `LINGRAN_MSQUIC_INTEGRATION=1` 并传入 `-p:MsQuicNativeDll=<staged file>`（例如 Windows 的 `tmp/host-staged/msquic.dll`，Linux 上先执行 `stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged` 后使用 `tmp/native-staged/libmsquic.so.2`）；未设置环境变量时它们报告为跳过，而不是通过。

固定 Android 原生构建（二进制依据 [docs/legal/msquic-PROVENANCE.md](../legal/msquic-PROVENANCE.md#android-source-build-arm64-v8a-x86_64) 的固定配方构建，不提交仓库）：

```bash
ANDROID_SDK_ROOT=<android-sdk> bash scripts/ci/build-msquic-android.sh
dotnet build src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=<android-sdk> -p:JavaSdkDirectory=<jdk>
```

脚本通过 `stage-msquic.py --fetch-android-sources` 校验并解压固定源码，使用 NDK `27.2.12479018` 与 SDK CMake `3.31.6` 构建两个 ABI，通过 `stage-msquic.py --archive` 按 `native/msquic/manifest.json` 校验每个构建文件，再暂存到 `tmp/native-staged/android/<abi>/libmsquic.so`（及 `stage-metadata.json`），最后运行 `scripts/ci/verify-android-msquic.py`。Android 项目会自动拾取这些暂存文件；通过 `-p:MsQuicAndroidNativeDir=<dir>` 可指定其他暂存根目录。构建文件缺失或与固定值不符会失败关闭，且不会从非固定来源下载二进制。

## 项目

| 项目 | 职责 |
| :--- | :--- |
| [Lingran.Mobile.Core](../../src/Lingran.Mobile.Core/Lingran.Mobile.Core.csproj) | 平台无关的移动契约与逻辑：`IL3TunClient`、封装 `L3QuicClientSession` 的真实适配器 `L3QuicTunClient`、`DeferredTunDevice`、`PosixTunDevice`、`MobileL3ConfigurationLoader`（共享客户端 v1 + 信任根 + 环境/文件凭据 -> 类型化 `L3QuicClientOptions` 与捕获计划）、`VpnRoute`/`VpnCapturePlan`/感知捕获的 `VpnTunnelPlan`、`VpnReconnectPolicy`，以及带 `IVpnServicePlatform` 边界的前台生命周期控制器 `VpnServiceController`。引用 `Lingran.Config`、`Lingran.L3` 与 `Lingran.L3.Quic`。 |
| [Lingran.Mobile.Android](../../src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj) | Avalonia.Android 单视图外壳、带配置重载与 VPN 授权的 `MainActivity`、`AndroidL3ClientRuntime`（私有 `files/l3` 配置加载、原生运行时预检、`LingranVpnHost.Install`）、将生命周期委托给使用 `VpnReconnectPolicy.AndroidDefault` 的 `VpnServiceController` 的 `LingranVpnService` 前台服务、感知捕获的 `AndroidTunBinder`（`VpnService.Builder` -> fd）、`LingranVpnHost`（可空客户端 + 已安装捕获计划 + 拥有的配置）、平台 UI 状态，以及为暂存 `libmsquic.so` 添加的可选 `AndroidNativeLibrary` 项。 |
| [Lingran.Mobile.Core.Tests](../../tests/Lingran.Mobile.Core.Tests/Lingran.Mobile.Core.Tests.csproj) | 110 个托管单元测试与 4 个原生门控 MsQuic 回环测试：捕获/路由计划校验、加载器安全/校验（缺失/无效配置、信任根、环境/文件凭据、拆分捕获、中继解析）、延迟 TUN、使用伪实现的适配器生命周期/取消、控制器重复启动/握手期停止/start-id 用例、运行时故障重连成功/耗尽/取消/合并，以及真实 `L3QuicServer` 回环的适配器与加载器到真实会话测试。 |

`Lingran.Mobile.slnx` 包含移动项目（Android、iOS 与移动核心/测试）。桌面解决方案 `Lingran.slnx`（及 `Lingran.Core.slnf`）不包含移动项目，因为桌面 CI runner 不安装 Android 工作负载；`scripts/ci/check-v1-tree.py` 要求每个受跟踪的 `*.csproj` 恰好列在两个解决方案之一中。`.github/workflows/ci.yml` 的 `android-build` 作业（Ubuntu 24.04）会安装 Android 工作负载/SDK/JDK，通过 `sdkmanager` 安装 NDK `27.2.12479018` 与 CMake `3.31.6`，运行托管移动测试，从固定源码构建并暂存两个 Android MsQuic 库，针对固定的 Linux 主机 MsQuic 库运行原生门控移动测试，直接以 Release 构建 `src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj`（不是 `Lingran.Mobile.slnx`，后者还包含由 `ios-build` 构建的 iOS 应用/扩展），并校验 APK 签名、16 KB 对齐、badging（`package: name='to.aloen.lingran'`、`minSdkVersion:'26'` 与 `targetSdkVersion:'37'` 分别作为三条独立的行锚定断言）、托管运行时条目，以及两个 `lib/<abi>/libmsquic.so` 条目与 manifest 固定值一致。head `e7e0beae` 上的 CI run `52746219529` 全部 11 个作业通过，包括该 Android 作业（`163251690655`；证据见下方），同一 SHA 的隐私门禁 run `52746219637` 也成功；该工作流没有设备或模拟器作业。

## 外壳

`App` 使用 `AndroidUiDispatcher` 调用 `DesktopShellServices.CreateLocal(...)` 创建 `MainWindowViewModel` 与 `AndroidShellViewModel`（复用共享本地化并在 `AppLocalizerCatalog` 中新增 Android VPN 键），把 `MobileShellView` 设为单视图。外壳展示共享仪表盘视图模型（连接/断开状态、配置摘要与指标）、共享页面横向导航、语言与主题切换，以及 Android VPN 卡片。尚未移植桌面视图的页面显示本地化的 `android.module.note` 占位提示，其共享视图模型仍保持加载。VPN 卡片显示实时服务阶段/消息（`LingranVpnHost.Status`，每 500 ms 轮询）与启动/停止操作；提示说明私有配置布局与重连行为。界面目前没有配置编辑器、文件选择器或 Android Keystore 集成。

## 配置、凭据与捕获

`AndroidL3ClientRuntime` 在 `MainActivity.OnCreate` 以及无客户端时点击启动时，从应用私有目录 `files/l3/` 加载配置：

```text
files/l3/client.json          共享客户端 v1 文档；必须包含 l3 段
files/l3/trust-roots.pem      1..32 个公开 CERTIFICATE 块，用作 L3 TLS 锚点
files/l3/secrets/<name>       可选凭据文件，用于 node.credential.kind = "file"
```

- **仅共享 schema**：加载器对共享客户端 v1 文档调用 `ConfigCodec.ParseClient` 与 `ConfigValidator.Validate`（不新增移动专用 JSON schema）。它要求 `l3` 段的 `nodeId` 引用已配置节点且节点端点为绝对 HTTPS URL；中继地址取自节点端点主机（TLS/SNI 使用节点 `serverName`），UDP 端口为 `l3.port`（节点端点端口不用于 L3，与 CLI 一致）。主机名解析为单播地址，优先 IPv4 再 IPv6；IPv4 映射地址会解包；任意/未指定、广播及 IPv4/IPv6 组播结果都会以 `mobile.l3.relay_invalid` 失败关闭。
- **捕获**：`l3.capture.mode = "full"` 要求同时获得 IPv4 与 IPv6 租约，安装 `0.0.0.0/0` 与 `::/0`，并使用隧道内失败关闭 DNS 占位地址（`192.0.2.53`）；`l3.capture.mode = "split"` 接受 1..128 条规范且唯一的非默认 CIDR 路由（拒绝 `/0` 与纯 IPv6 列表，要求至少一条 IPv4 路由），仅安装这些路由、仅捕获路由中出现的地址族，且不配置 VPN DNS 服务器，因此系统 DNS 保持不变。`beforeConfirm` 中收到的租约地址族必须与捕获计划要求完全一致，否则计划会在 CONFIRM 前抛出异常，TUN 绝不会建立。
- **凭据**：`node.credential.kind = "environment"` 读取进程环境（测试中可注入字典）；`"file"` 读取 `files/l3/secrets/` 下的单个文件名（不允许分隔符/路径穿越/控制字符，必须是普通非重解析文件，最大 4096 字节，严格 UTF-8 并去除末尾 CR/LF）。在 Android Keystore 支持的凭据存储实现前，`"store"` 失败关闭。解析值必须是规范的 43 字符 bearer token（`BearerTokenFormat.IsWellFormed`）。诊断只包含稳定代码/路径与通用消息，绝不包含 token 或凭据引用名。
- **信任根**：`trust-roots.pem` 必须是严格 UTF-8（可有 BOM）、不超过 1 MiB，且只包含 1..32 个可成功导入的 PEM `CERTIFICATE` 块；任何其他标签（例如私钥块）、额外文本、无效数据或超出数量上限都会失败关闭。
- **原生预检与失败**：配置解析通过后，必须先由 `MsQuicHostRuntime.EnsureSupported()` 接受加载的原生运行时为恰好 2.6.5 OpenSSL，才会创建并安装 `L3QuicTunClient`。任何失败都让 `LingranVpnHost` 保持失败关闭并显示安全状态（`mobile.l3.config_missing` 显示 `NotConfiguredMessage`；其他失败显示 `L3 configuration error (<code>): <message>` 或原生运行时错误）；不会请求授权，也不会启动服务/TUN。
- **配置置入**：这些文件必须由设备工具或未来的配置下发流程放入应用私有目录；当前没有界面导入流程，也没有 Android Keystore 存储引用。
- **重载与恢复**：一旦安装了有效客户端，`ReloadAsync` 在该应用进程余下的生命周期内都会提前返回，包括首次启动或认证失败导致 VPN 停止之后；点击启动会复用已安装的 `L3QuicClientOptions`。修正 `files/l3/client.json`、信任根或 token 文件后，需要重启应用进程才能加载修正后的配置。停止状态下的重载路径属于未来工作。

## VPN 服务、真实 L3 适配器与 fd 路径

```text
UI 启动 VPN
  -> MainActivity.RequestVpnStart()
       LingranVpnHost.Client 为 null -> 状态 Starting（Loading L3 configuration...）-> AndroidL3ClientRuntime.ReloadAsync()
         配置无效/缺失或原生运行时门禁失败 -> 状态 Error，停止（不请求授权、不启动服务、不建立 TUN）
         有效 -> RequestVpnStartCore()
       Client 已安装 -> VpnService.Prepare() 授权 -> onActivityResult OK -> StartForegroundService(ActionStart)
  -> LingranVpnService（前台服务类型 specialUse；控制器使用 VpnReconnectPolicy.AndroidDefault）
       VpnServiceController.StartAsync(startId)
         每条 Start 命令都记录最新 start id；Starting/Running/Stopping 期间的重复 Start 被合并/拒绝：
           不会启动第二个会话，不重置状态与通知，并用当前通知文本重新调用 StartForeground
         接受启动：同步调用 StartForegroundCompat(Starting) 并发布状态 Starting
         client = LingranVpnHost.Client；订阅 StatusChanged
         client.StartAsync(EstablishTun, token) 在串行生命周期队列上执行
            解析 L3QuicClientOptions；创建 DeferredTunDevice + 真实 L3QuicClientSession(options, deferred, beforeConfirm)
            真实会话：TLS 1.3/ALPN -> TS1Q 准入 -> stream 4 HELLO/OFFER -> 校验 OFFER
              beforeConfirm(lease Reserved)：
                EstablishTun(lease, ct)：
                  AndroidTunBinder.Establish(this, lease, LingranVpnHost.CapturePlan, "Lingran")
                    VpnTunnelPlan.Create(lease, capturePlan, sessionName)
                      完整捕获：租约必须为 IPv4+IPv6；路由 0.0.0.0/0 + ::/0；DNS 占位地址
                      拆分捕获：租约地址族必须与路由地址族一致；仅列出的路由；不配置 DNS 服务器
                    VpnService.Builder：SetSession、SetMtu（接受的 MTU）、按捕获标志 AddAddress IPv4 /32 与 IPv6 /128、
                      为计划中的每条路由 AddRoute、仅在 ConfigureDnsServer 时 AddDnsServer、
                      SetBlocking(true)、AddDisallowedApplication(PackageName)
                    Establish() -> null 则抛异常；DetachFd() -> PosixTunDevice(fd, "tun0", plan.Mtu)
                  返回设备 -> deferred.Bind(device)   // 任何失败都在 CONFIRM 前抛出
              真实会话发送 CONFIRM -> CONFIRMED -> Active -> 在已绑定设备上启动 TUN 读写泵
       成功 -> 适配器 Running、控制器状态 Running、更新通知
       首次启动失败 -> 适配器释放会话与已绑定 TUN 并发布 Faulted；控制器调用 client.StopAsync、
                      状态 Error、停止前台、StopService（最新 start id）；首次启动失败不重连
       Running 期间会话意外终止 -> 适配器观察 Closed，释放会话与 TUN，发布 Faulted；
                      控制器执行有界重连策略（若策略禁用则失败关闭清理）
UI 停止 VPN / 通知 Stop 操作 -> StartService/PendingIntent 以新的最新 startId=N 送达 ActionStop
  -> LingranVpnService.OnStartCommand 将 N 传给 VpnServiceController.StopAsync(N, "Stopped by user.", true)
       在任何状态变更前将 N 记录为最新送达的 start id；同步取消进行中的启动/重连令牌，随后执行排队的清理：
       client.StopAsync（BYE、释放会话、释放 TUN fd）、状态 Stopped、停止前台、StopSelf(N)
       （因 N 是 Android 最新 start id 而被接受）
OnRevoke -> 没有新送达 id 的生命周期停止：使用已记录的最新 id 调用 StopSelf(id)；若从未送达过
            OnStartCommand id，则调用 StopSelf()（无 id）
OnDestroy -> 相同取消与清理路径，但不调用 StopService
```

细节：

- `L3QuicTunClient` 接受 `L3QuicClientOptions` 或 `Func<L3QuicClientOptions>` 工厂（Android 传入 `() => configuration.ClientOptions`）。每次 `StartAsync` 都用 `DeferredTunDevice` 占位符与 `beforeConfirm` 钩子创建新的真实 `L3QuicClientSession`，钩子调用平台 `establishTun` 回调并在 CONFIRM 前绑定返回的设备。若回调抛异常、返回 null、绑定失败、CONFIRM/启动失败，或会话在 TUN 未绑定时变为 Active，适配器会释放会话/设备、发布 `Faulted` 并重新抛出。`StopAsync` 通过 `CloseAsync` 发送 BYE，先释放会话再释放 TUN 设备；`DisposeAsync` 幂等；运行中会话 `Closed` 完成视为故障，清理后发布 `Faulted`。`StopAsync`/`DisposeAsync` 在等待适配器门之前取消当前启动 CTS（并递增停止 epoch），因此进行中的 `StartAsync` 会被及时取消；若启动在 Stop 已请求后仍返回成功，则转为取消，释放会话/TUN 并发布 `Stopped` 与 `Tunnel start was cancelled.`。
- `DeferredTunDevice` 实现真实的 `Lingran.L3.IL3TunDevice`。在 `Bind` 前名称报告为 `tun-pending`、MTU 为 `0`，读写抛出 `InvalidOperationException`，绝不假装搬运流量。`Bind` 只能调用一次；`DisposeAsync` 幂等并只释放已绑定设备一次。
- `VpnRoute`/`VpnCapturePlan`/`VpnTunnelPlan` 基于真实 `L3LeaseSnapshot` 构建。规范 CIDR 解析拒绝主机位、非规范形式与 IPv4 映射 IPv6。完整捕获要求双栈租约，使用 `/32` IPv4 与 `/128` IPv6 接口前缀加默认路由；拆分捕获仅使用配置的非默认路由与匹配的租约地址族。地址来自接受的 offer；MTU 为 1280..1500，同时传给 builder 与 `PosixTunDevice`。完整捕获 DNS 为 `192.0.2.53`（RFC 5737 文档地址），由隧道路由送入并在 L3 服务端策略处被丢弃，因此 DNS 失败关闭且不会回退到底层解析器；拆分捕获不添加 DNS 服务器。L3 栈没有 DNS 代理。
- `PosixTunDevice` 基于拥有的 POSIX fd 实现 `Lingran.L3.IL3TunDevice`（`Name`、`Mtu`、`ReadPacketAsync`、`WritePacketAsync`、`IAsyncDisposable`），使用 libc `poll`/`read`/`write`/`close`。读取以 100 ms 分片 poll 并响应取消；处理 `EINTR`/`EAGAIN`；释放时只关闭 fd 一次。该代码为 Android/Linux 编译；在本切片中**尚未**在 Android 上或针对真实 Linux TUN 设备执行（原生门控测试使用主机回环/伪 TUN 设备）。
- `AddDisallowedApplication(service.PackageName!)` 把整个应用排除在 VPN 之外，使进程内 MsQuic QUIC 中继 UDP socket 绕过 TUN，不会回环进入默认路由。MsQuic 不暴露 socket fd 供 `VpnService.protect()` 使用，因此采用自排除机制；上线前必须在真实设备/模拟器上配合真实适配器验证。
- `LingranVpnHost` 是 UI、服务与客户端之间的进程内接缝。它原子地持有可空客户端、已安装的 `VpnCapturePlan` 与拥有的 `MobileL3ClientConfiguration`（信任锚点）。`AndroidL3ClientRuntime.ReloadAsync` 仅在配置/原生预检通过后安装客户端；`null` 是显式的未配置失败关闭状态。`SetClient` 保留给简单宿主/测试（完整捕获）。不存在移动专用 JSON schema，也不存在伪造的直连回退。
- `AndroidL3ClientRuntime` 用门保护重载，若已有客户端安装则直接返回（绝不在运行中服务下替换配置），并在每次失败时发布安全诊断。一旦安装了有效客户端，在应用进程重启前不会重新加载（即使启动/认证失败），因此修正 `files/l3` 需要重启进程。`AndroidTunBinder` 隔离在 `LingranVpnHost.CapturePlan` 之后，将捕获标志/路由/DNS 传给 `VpnService.Builder`。
- `VpnServiceController`（位于 `Lingran.Mobile.Core`，平台边界 `IVpnServicePlatform`）负责前台服务生命周期。它只在状态、前台与 start-id 记录上持有短锁；客户端操作在尾部队列上串行执行，控制器绝不在 L3 握手期间持锁。`StartAsync(int startId)` 为每条 ActionStart 命令记录最新 start id，并在 Starting/Running/Stopping 期间合并重复启动，用当前通知文本重新调用 StartForeground，因此重复启动绝不会把运行中的隧道状态重置为 Starting。`StopAsync(int startId, reason, stopService)` 处理送达 `OnStartCommand` 的每条 ActionStop（UI Stop 与通知 Stop 使用 `StartService`/`PendingIntent.GetService`，会以新的最新 start id 送达 ActionStop）：它在任何状态变更前于锁内记录该 id，随后同步取消进行中的启动/重连令牌并执行排队清理。无先前启动的全新 ActionStop 也会记录其 id 并用 `StopSelf(N)` 停止。没有新送达 start id 的生命周期回调（`OnRevoke`、`OnDestroy`）保留已记录的最新 id，并在显式撤销且从未送达 OnStartCommand id 时调用 `StopSelf()`（无 id）；`OnDestroy` 不调用 StopSelf。每条失败/故障/Stop 路径在已知 id 时用最新送达的 start id 调用 `StopService`，否则使用无 id 回退。`StopAsync` 在排队清理运行之前同步取消进行中的令牌，因此 Stop/撤销/销毁能及时取消停滞的握手或重连；迟到的成功不能转为 Running。运行时 `Faulted` 事件由适配器持有其门时发布，因此控制器异步调度清理/重连。`LingranVpnService` 只提供 Android 操作（通知/前台、`StopSelf(startId)`/`StopSelf()`、状态发布与感知捕获的 `AndroidTunBinder` TUN 建立）。
- `POST_NOTIFICATIONS` 已在清单中声明，但尚未实现运行时权限请求（Android 13+）。

## 重连策略

- `VpnReconnectPolicy` 默认禁用（`MaxAttempts = 0`），因此用原始构造函数创建的控制器保持失败关闭的运行时故障清理。`LingranVpnService` 显式启用 `VpnReconnectPolicy.AndroidDefault`：`MaxAttempts = 3`，指数退避 `1s`、`2s`、`4s`，上限 `15s`；`Validate()` 限制重试次数为 0..10、初始延迟为 `(0, 1m]`、最大延迟为 `[initial, 10m]`。
- 只有 Running 期间的意外 `Faulted` 事件才启动重连。首次启动失败（配置错误、握手/认证失败、TUN 建立失败）仍立即失败关闭：`Error`、`StopForeground` 与 `StopSelf(最新 start id)`，绝不自动重试。
- 运行时故障后，控制器先停止旧客户端，发布 `Starting` 与 `Reconnecting the L3 tunnel after a fault (attempt n/N): <message>` 并更新通知（`Reconnecting Lingran VPN…`），等待退避后调用同一个 `L3QuicTunClient.StartAsync(EstablishTun, token)`（通过 beforeConfirm 建立新会话与新 TUN）。成功则回到 `Running` 与 `RunningNotification`。所有尝试耗尽后发布 `Error`，消息为 `L3 tunnel terminated after N reconnect attempt(s): <last message>`，移除前台通知并用最新送达的 start id 停止。重连期间的重复 ActionStart 命令会合并，不会启动第二个会话。
- Stop、ActionStop（UI 或通知）、撤销与销毁会设置 `Stopping` 并同步取消共享运行令牌；进行中的退避或重试握手观察到取消后返回，由排队的 Stop 清理负责最终 `Stopped` 发布、前台移除与停止 id。Stop 之后迟到的重试成功不能转为 Running。
- Android 服务以 `VpnReconnectPolicy.AndroidDefault` 创建控制器；其他调用方（测试、未来宿主）除非显式启用，否则使用禁用的策略。

## 构建证据（移动 L3 接线切片）

- `dotnet test tests/Lingran.Mobile.Core.Tests/Lingran.Mobile.Core.Tests.csproj -c Release`：**106 通过，0 失败，4 跳过**（未设置环境门控时四个真实 MsQuic 测试被跳过）。设置 `LINGRAN_MSQUIC_INTEGRATION=1` 并传入 `-p:MsQuicNativeDll=tmp/host-staged/msquic.dll`（win-x64 由 `stage-msquic.py --rid win-x64 --out-dir tmp/host-staged` 暂存）：**110 通过，0 失败，0 跳过**。托管测试新增覆盖捕获/路由计划语义、配置/信任根/凭据安全与诊断、中继解析（优先 IPv4、IPv6、映射解包、任意/广播/组播/无法解析拒绝）、拆分/完整捕获映射、控制器重复启动/握手期停止/start-id 回归，以及重连成功/耗尽/退避取消/握手取消/重复启动。原生门控测试在原有 2 个适配器回环测试之外新增 2 个加载器到会话测试：真实 `L3QuicServer` 回环接受由 `client.json` + `trust-roots.pem` + `secrets/l3-token.txt` 配置的会话（完整捕获；回调期间观察到 Reserved 租约且服务端 reserved=1/active=0；计划 MTU 1400 与默认路由；Running；Stop 后租约释放/TUN 关闭），并在任何 TUN 回调前拒绝错误的文件 token。
- 较早的直接 Android 应用 Release 项目构建（`dotnet build src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj -c Release ...`）同样以 **0 警告，0 错误**（2:38.67）通过，生成 419 个 APK 条目，包含相同的固定 `libmsquic.so` 哈希，无 `libssl`/`libcrypto`，v2/v3 签名有效，`zipalign -c -P 16 4` 退出码 0，badging 相同。该中间产物在最终的仅隐私修复的加载器重构（`MobileL3ConfigurationLoader` 中三元表达式改为 switch 表达式）之后已被下面的最终解决方案构建覆盖；不再沿用较早产物的大小/哈希值。
- 在记录该构建时的源码上运行 `dotnet build Lingran.Mobile.slnx -c Release ...`：**0 警告，0 错误**（2:07.14）。记录产物为 `to.aloen.lingran-Signed.apk` 79,109,384 字节（SHA-256 `4b6d33bf83574b067733b6a7a0dec5880d45cbc24bc04e8e2ecebd9c45ce54b8`）与已签名 AAB 79,001,305 字节（SHA-256 `bb828e46180777ae58fdab25d4859e6f5a72ee62e5f0dcda741473fb80716f6c`）；APK 具有 419 个条目，两个 `libmsquic.so` 条目由改名前的 `/tsubasasharp/openssl` 前缀构建（`lib/arm64-v8a/libmsquic.so` 6,065,056 字节，SHA-256 `808c8902426a819b436741804a2000c774fcab8daea750937aadc53b3b1ef3cf`；`lib/x86_64/libmsquic.so` 6,464,912 字节，SHA-256 `ea0106cf13812df679c3e5a1cccf8dfef9a2f5e02c19754bdbd38f4a5c11d53f`），匹配当时的 manifest 固定值，无 `libssl`/`libcrypto` 条目，v2/v3 签名有效（调试密钥库），`zipalign -c -P 16 4` 退出码 0，badging 为包名 `to.aloen.lingran`、`minSdkVersion:'26'`、`targetSdkVersion:'37'`。这些 APK/AAB 字节是改名前的历史产物；manifest 固定值已于 2027-01-02 更新为 `/lingran/openssl`（下一条），APK/AAB 必须在最终候选上重新构建并重新计算哈希（库的字节数不变）。解决方案构建会把部分共享依赖编译到其 `bin/Debug` 路径（既有解决方案配置怪癖）。
- 生成的清单：`minSdkVersion 26`、`targetSdkVersion 37`，包名 `to.aloen.lingran`，versionName `1.0.0`；权限 `INTERNET`、`FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_SPECIAL_USE`、`POST_NOTIFICATIONS`；`<application android:allowBackup="false">`；启动 Activity `MainActivity`（exported，`@style/MyTheme.NoActionBar`）；服务 `to.aloen.lingran.LingranVpnService` 带 `android:exported="false"`、`android:foregroundServiceType="specialUse"`、`android:permission="android.permission.BIND_VPN_SERVICE"`、`PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data 与 `android.net.VpnService` intent filter（这是较早构建的描述；下文 2027-01-01 移动修复回植切片已将子类型声明改为 `<property>`）。
- Android MsQuic 供给（仅静态检查）：`stage-msquic.py --check-manifest` 列出 `android-arm64` 与 `android-x64` 的 `source-build` 条目。两个剥离后的库均由固定的 MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` 源码构建并校验 manifest 后暂存；省略 `--archive` 会失败关闭。原生构建验证（两个 ABI）：ELF64 DYN AArch64 / x86-64；SONAME `libmsquic.so`；`DT_NEEDED` 仅 `libdl.so`、`libm.so`、`libc.so`（OpenSSL 静态链接）；每个 LOAD 段 `Align 0x4000`（16 KB）；导出定义符号仅有 `MsQuicOpenVersion@@msquic` 与 `MsQuicClose@@msquic`；无 `EVP_*`/`OPENSSL_*` 导出。在另一个工作目录完整重建后，两个 ABI 的剥离产物字节数与 SHA-256 完全一致。`verify-android-msquic.py` 会拒绝哈希不匹配、嵌入宿主路径或缺失暂存；暂存时 `--archive` 哈希不符会失败且不写出产物。详见 [docs/legal/msquic-PROVENANCE.md](../legal/msquic-PROVENANCE.md#android-source-build-arm64-v8a-x86_64)。
- 2027-01-02 固定值刷新（release-audit）：托管 run `53141864976` 作业 `164561599465` 用 `/lingran/openssl` 构建了两个剥离库；上传的 `android-msquic-built-libs` artifact（artifact `18401484759`）已在本地重新计算哈希：`lib/arm64-v8a/libmsquic.so` 6,065,056 字节 SHA-256 `5fc1392f49da519aa91826ebd9c24d50a7d5ceee52b9f9913c457826381dc6bc`，`lib/x86_64/libmsquic.so` 6,464,912 字节 SHA-256 `cc718299331291969e6ab995c9ed24d6eb2264a69f3afda9dea64cb9bb0455dd`。嵌入字符串包含 `/lingran/openssl`，不含 `/tsubasasharp` 或宿主路径；针对更新后的 manifest，`stage-msquic.py --archive` 与 `verify-android-msquic.py`（ELF64 DYN、`DT_NEEDED` 仅 libc/libdl/libm、0x4000 LOAD 对齐、仅导出 `MsQuicClose`/`MsQuicOpenVersion`）均通过。托管任务此前在旧固定值校验处停止；Android 暂存、APK 条目检查、原生门控测试与新增 aapt2 manifest 断言仍需下一次托管运行确认。
- CI 证据：head `e7e0beae` 上的 GitHub Actions run `52746219529`（2026-12-30）全部 **11/11 个作业**成功；`Android build and APK checks (native MsQuic 2.6.5)` 作业 `163251690655` 所有步骤通过：托管移动测试 **106 通过 / 0 失败 / 4 跳过**；Linux NDK/CMake 固定源码构建两个 ABI（OpenSSL 探测标志已归一化，manifest 静态校验包括 16 KB LOAD 对齐且仅导出 `MsQuicClose`/`MsQuicOpenVersion`）；使用固定 Linux 主机 MsQuic 库的原生门控测试 **110 通过 / 0 失败 / 0 跳过**；直接构建 Android 应用项目 Release（`src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj`，而非移动解决方案）**0 警告，0 错误**；APK 签名 v2+v3 有效（调试签名者），`zipalign -c -P 16 4` 退出码 0，badging 断言通过，**419 个条目**中两个 `libmsquic.so` 哈希与 manifest 固定值一致且无未固定的 `libssl`/`libcrypto`。同一 SHA 的 `v1 privacy gate` run `52746219637` 成功。合并 main `bc160df9` 的仅文档评审修复由本地守卫与 Release 构建验证；推送会触发该 tip 的新 CI 运行。
- 在当前 main `92bc6f96` 加 release-audit 文档改动上重新运行的仓库检查（2027-01-02，本地 worktree）：`scripts/ci/check-v1-tree.py` 通过（**112 个项目**：`Lingran.slnx` 105 个中 54 个源码、51 个测试，加 `Lingran.Mobile.slnx` 7 个中 5 个源码、2 个测试；合计 59 个源码、53 个测试；无移除的旧项目引用）；`scripts/ci/check-docs.py` 通过（**29 对配对页面**，链接、锚点与引用定义可解析，中英文结构对齐，17 项检查器自测通过）；`scripts/v1/privacy-scan.py --tracked` 报告 0 条发现，扫描 1,787 个文件（1,752 个文本文件、385,484 行；历史 CI run `52746219529` 的隐私检查也通过）。这些守卫不是 Android 运行时或托管 CI 证据：`92bc6f96` 上没有 `ci.yml` 运行，最近一次托管 Android 任务因 MsQuic 源码构建 SHA 不匹配失败。`android-build` 的 badging 断言已在本地用真实 `aapt2 dump badging` 输出（通过）与被篡改的包名/minSdk/target 输出（每种篡改均退出 1）验证。
- 历史 CI 证据：run `52703543177`（head `b6e9468c`，L3 接线之前）全部 10 个作业通过，包括 `android-build` 作业 `163108625934`（Linux 固定源码构建/暂存匹配两个固定值、托管测试 64 通过/2 跳过、原生门控测试 66 通过/0 跳过、Release 构建与 APK 检查）；隐私门禁 `52703543296` 成功。更早的 run `52685677953`（head `f84e7be1`）仅作为加入原生步骤前的托管脚手架证据保留。main `650bcc98` 上的 run `52740443952` 全部 11 个作业通过，包括 Android 构建与 APK 检查。当前代码树的守卫计数与 iOS 证据见[状态与限制](status.md)与 [iOS 客户端基础](ios-client.md)。
- 未在 Android 上验证：没有可用的设备或模拟器（`adb devices` 为空；固件虚拟化已禁用，且未安装模拟器包/系统镜像），因此安装/启动 APK、从 APK 加载 `libmsquic.so`、Android 上的 2.6.5/OpenSSL 运行时门禁、界面渲染、VPN 授权对话框、前台服务/通知行为、`VpnService.Builder.establish()`、POSIX TUN 读写、Android 上真实 L3 TLS/ALPN/TS1Q 协商、真实网络故障下的重连，以及已安装默认路由时的应用自排除仍未验证。宿主原生回环测试不是 Android 运行时证据。

### 2027-01-01 移动修复回植切片

- 从旧分支 `v1/agent/mobile-l3-next`（`efbe38ee`）回植仍然相关且已核实的修复，未合并其历史：`AndroidManifest.xml` 现显式声明 `LingranVpnService`，包含 `android:exported="false"`、`android:permission="android.permission.BIND_VPN_SERVICE"`、`android:foregroundServiceType="specialUse"`、`android.net.VpnService` intent-filter，以及作为 `<property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE">` 的 specialUse 子类型；已移除生成 `<meta-data>` 的 C# `[MetaData]` 属性。`android-build` 作业现运行 `aapt2 dump xmltree`，逐项断言每个属性/action/property 并拒绝将子类型声明为 `<meta-data>`；`MobileBrandIdentityTests` 在源码层守住同一契约。
- 本代码树在 Windows 上的本地验证（新 main 基线 `b9d79597`，现已成为 main `8f417775`；由移动端提交记录，未由本次文档改动重跑）：`dotnet test tests/Lingran.Mobile.Core.Tests/Lingran.Mobile.Core.Tests.csproj -c Release` **110 通过、0 失败、4 跳过**；直接 `dotnet build src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj -c Release` **0 警告、0 错误**（2:53.04）。重建的 APK（417 个条目，本机未暂存可选的 `libmsquic.so` 原生项，故不含该库）经 `aapt2 dump xmltree` 检查：服务块包含 `exported=false`、`permission=android.permission.BIND_VPN_SERVICE`、`foregroundServiceType=0x40000000`、`android.net.VpnService` action 与 specialUse `<property>`；CI 清单检查逻辑在该输出上通过。未进行设备/模拟器运行。

## 构建集成说明

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool`（通过 `InternalsVisibleTo` 当作库使用的 `Exe` 项目）曾触发 `NETSDK1150` 与随后的 `NETSDK1047`。`Lingran.RuleSets.Tool.csproj` 声明 `<IsRidAgnostic>true</IsRidAgnostic>` 与 `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` 并附说明注释；`RuleSets.Tool.Tests` 与 `RuleSets.Feed.Tests` 已在原生供给切片重跑。
- `Lingran.Auth` 为服务端处理器携带 ASP.NET Core 共享框架引用；它会传递流入 Android 应用，而 Android 没有 `Microsoft.AspNetCore.App` 运行时包（`NETSDK1082`）。`Lingran.Mobile.Android.csproj` 在 `RemoveServerFrameworkReference` 中移除该传递 `FrameworkReference`；移动端路径不使用 ASP.NET Core 类型。`Lingran.Mobile.Core` 引用 `Lingran.Config`、`Lingran.L3` 与 `Lingran.L3.Quic`（后者传递带入 MsQuic、MsQuic.Hosting 与 Auth）。
- Release APK/AAB 使用自动生成的调试密钥库签名。发布前需配置正式密钥库。

## Android 上的 MsQuic 2.6.5 OpenSSL：固定原生供给与剩余阻塞

`native/msquic/manifest.json` 以 `source-build` 工件固定 `android-arm64` 与 `android-x64`；二进制不提交。每个条目固定剥离后 `libmsquic.so` 的大小/SHA-256，以及固定的 MsQuic/OpenSSL 源码、NDK/CMake 版本、API 级别、`scripts/ci/build-msquic-android.sh` 与 `scripts/ci/verify-android-msquic.py`；完整配方见 [docs/legal/msquic-PROVENANCE.md](../legal/msquic-PROVENANCE.md#android-source-build-arm64-v8a-x86_64)。`stage-msquic.py --fetch-android-sources` 下载并校验两个源码包；`--archive <已构建文件>` 会先按 manifest 校验构建文件再暂存，未提供时失败关闭。

- **构建**：MsQuic `v2.6.5`（commit `a184457bfdc955bf06591583e8b95e0c84267bcb`），OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9`（`3.5.8-dev`），NDK `27.2.12479018`，CMake `3.31.6`，`ANDROID_PLATFORM=android-26`，以静态 `-fPIC` 方式将 OpenSSL 链接进 `libmsquic.so`，`-Wl,-z,max-page-size=16384`，`-Wl,--build-id=none`，`llvm-strip --strip-unneeded --remove-section=.comment`。构建做了路径归一化：`-ffile-prefix-map=<msquic-source>=/src/msquic-2.6.5`，OpenSSL 使用固定合成前缀 `/lingran/openssl`（不执行安装；将生成的头文件合并到源码头文件上），并用 `SOURCE_DATE_EPOCH=1735689600` 固定 OpenSSL 的 `built on:` 元数据。OpenSSL 在 Unix 上探测到的 clang 标志（`-Wa,--noexecstack`、`-Qunused-arguments`）会从生成的 Makefile 中移除，使两种宿主使用相同编译标志并生成相同的 `buildinfo.h`；剥离时还会移除 `.comment` 段，避免 NDK clang 驱动的标识字符串随构建宿主机不同。脚本元数据与理由见 [docs/legal/msquic-PROVENANCE.md](../legal/msquic-PROVENANCE.md#android-source-build-arm64-v8a-x86_64)。
- **API 26 变通**：`src/platform/selfsign_openssl.c` 使用 `glob`/`globfree`，而 Bionic 仅从 API 28 起声明/导出它们。构建以 `-Dglob(...)=1 -Dglobfree(...)=((void)0)` 编译掉这两处调用；不修改任何 MsQuic 源文件。客户端不使用自签名；Android API < 28 上的服务端自签名在上游加保护或 minSdk 提升到 28 前不受支持。
- **静态验证**：`scripts/ci/verify-android-msquic.py` 重新校验 manifest 固定值并检查无工作目录/SDK 宿主路径嵌入，再断言两个 ABI 均为 ELF64 DYN（AArch64 / x86-64），SONAME 为 `libmsquic.so`，`NEEDED` 仅 `libdl.so`、`libm.so`、`libc.so`；每个 LOAD 段按 `0x4000`（16 KB）对齐；导出定义符号仅有 `MsQuicOpenVersion@@msquic` 与 `MsQuicClose@@msquic`，无 `EVP_*`/`OPENSSL_*` 导出。
- **打包**：`Lingran.Mobile.Android.csproj` 为 `tmp/native-staged/android/arm64-v8a/libmsquic.so` 与 `.../x86_64/libmsquic.so` 添加可选 `AndroidNativeLibrary` 项（可覆盖 `MsQuicAndroidNativeDir`）。两者均暂存后，Release APK 含这两个条目且哈希与 manifest 一致，并通过 `zipalign -c -P 16 4` 与 APK 签名方案 v2/v3 验证；`android-build` CI 步骤还会断言两个 APK 条目与 manifest 固定值一致。
- **加载器**：`MsQuicApi.GetLibraryCandidates` 增加了显式 Android 分支，只探测 `libmsquic.so`（不探测未打包的带版本名 `libmsquic.so.2`）；`TryLoadLibrary` 传入 `OperatingSystem.IsAndroid()`。`tests/Lingran.MsQuic.Tests/MsQuicAndroidLoaderTests.cs` 中的单元测试固定了 Android 与 Linux 候选列表。`MsQuicHostRuntime` 仍要求恰好 2.6.5 OpenSSL 并拒绝 Schannel；Android 在安装客户端前将其作为预检调用。

剩余阻塞 / 未验证：

1. **无 Android 运行时验证**：没有可用的设备或模拟器（`adb devices` 为空；固件虚拟化已禁用，且未安装模拟器包/系统镜像）。从 APK 原生库目录加载 `libmsquic.so`、`MsQuicOpenVersion`/API 表打开、2.6.5/OpenSSL 运行时门禁、Android 上 QUIC/TLS/ALPN/TS1Q 握手、界面渲染、VPN 授权/前台通知、`VpnService.Builder.establish()`、POSIX TUN 读写、真实网络故障下的运行时重连与真实 Android VPN 上的应用自排除均未验证。Windows 主机与 Linux CI 原生回环测试验证了加载器/会话/适配器与真实已评审会话的协作，但不是 Android 运行证据。
2. **配置置入、凭据存储与重载**：配置从应用私有 `files/l3/` 读取，必须由设备工具或未来流程置入；当前没有界面导入/文件选择器，没有 Android Keystore 支持的凭据存储（`SecretReferenceKind.Store` 被失败关闭），且自定义环境变量通常对 Android 应用不可用，因此 `files/l3/secrets/` 下的文件凭据是当前预期的配置路径。一旦安装了有效客户端，`AndroidL3ClientRuntime.ReloadAsync` 在该进程余下的生命周期内提前返回（包括启动/认证失败之后），因此修正 token/配置/信任根需要重启应用进程；点击启动会复用已安装的 `L3QuicClientOptions`。不引入移动专用 JSON schema，也不提供伪造回退。
3. **真实网关/DNS/UDP 数据路径**：Android 客户端使用共享客户端 v1 配置与 L3 服务器进行 QUIC-L3/1 通信，但 L3 栈未实现 DNS 拦截。完整捕获使用失败关闭的隧道内文档 DNS 占位地址（`192.0.2.53`）并要求双栈租约；拆分捕获不改动系统 DNS 且要求至少一条 IPv4 路由。`Lingran.L3.Hosts` 提供已接入 CLI 与 ServerHost 的显式启用 L3 宿主路径：`L3TunHost`、Linux/Windows/macOS 客户端路由/地址平台（Linux 客户端全链端到端门禁含真实 TUN 与干净 `StopAsync` 回滚，已在评审 tip `0b99e044` 于 2026-12-30 通过；Windows Wintun 与 macOS utun 有真实地址/路由事务门禁；Windows 客户端经 WSL2 Linux 内核网关在 CI `52966391122`（tip `afe19e14`）通过双栈 IPv4+IPv6 套接字级端到端（UDP4/TCP4/ICMPv4 echo 与转换 ICMPv4 差错；UDP6/TCP6/ICMPv6 echo 与转换 ICMPv6 差错；策略拒绝与干净回滚；带测试限域 IPv6 默认路径 fixture 与已校验移除的限域 ICMPv4 type 3 / ICMPv6 type 1 防火墙规则），Windows WinDivert 服务端网关在 CI `52957182717`（tip `10541758`）中通过与 WSL2 Linux 客户端的真实双栈宿主路径门禁（相同协议覆盖、策略拒绝与客户端/网关回滚）。历史单宿主部分运行 `52821799186` 记录在 l3-host.md。Windows 客户端 -> Windows WinDivert 服务端同拓扑路径与 Windows/macOS full-tunnel 仍未证明；macOS 不增加签名或 DNS 接管），以及 Linux/macOS 14+ 内核网关与 Windows WinDivert Model R2 网关（macOS 为双栈并带范围受控的有界 C# IPv4 Fragmentation Needed 回退（macOS 真实服务端网关 + MsQuic 客户端会话原始包切片已在运行 52956904443 通过，路由化 L3TunHost 客户端 + 网关端到端仍受单一 XNU FIB 阻塞）；Linux 有已记录的真实 netns 门禁；Windows 使用操作者提供的 WinDivert 2.2.2，不是 WFP 内核 NAT）。它尚未接入 Android，不声明 Windows 或 macOS 上完整的 L3 宿主栈真实客户端 OS TUN/路由流量运行，尚未在设备上针对可达的服务器/网关运行端到端隧道。
4. **无设备/模拟器 CI**：head `e7e0beae` 上的 CI run `52746219529` 全部 11 个作业通过，包括 `android-build` 作业 `163251690655`（Linux NDK/CMake 固定源码构建/暂存匹配两个固定值、托管移动测试 106 通过/0 失败/4 跳过、使用固定 Linux 主机 MsQuic 库的原生门控测试 110 通过/0 失败/0 跳过、直接 Android 项目 Release 构建 0 警告/0 错误、APK 签名/16 KB 对齐/badging 与 419 个条目的 manifest 固定值校验）；同一 SHA 的隐私门禁 run `52746219637` 成功。历史 run `52703543177`（head `b6e9468c`，本切片之前）全部 10 个作业通过，当时计数为托管 64 通过/2 跳过、原生门控 66 通过/0 跳过。目前仍没有模拟器/设备 CI 作业，因此设备上的加载与 VPN/TUN 行为仍未验证。PROVENANCE 中的 Windows Git Bash Perl 变通仅限主机；Linux CI 在缺失时安装 `liblocale-maketext-simple-perl`。

## 下一步可执行切片

1. 进行一次真实设备/模拟器集成验证：置入 `files/l3/client.json`、`trust-roots.pem` 与 `secrets/<name>`（调试工具），安装 APK，验证 `libmsquic.so` 加载 + 2.6.5 OpenSSL 门禁、界面、VPN 授权、前台通知、`Builder.establish()`、完整/拆分路由与 DNS 行为、POSIX TUN 读写、Stop/撤销/故障/重连、通知 Stop 操作以及针对可达 L3 服务器/网关的自排除。
2. 增加安全的配置/凭据流程（Android Keystore 支持的存储或共享设置导入）、停止状态下的重载路径（当前安装客户端后修正配置/token 需重启应用进程）、在外壳中展示配置诊断/状态，并实现 Android 13+ 通知权限请求。
3. 增加模拟器/设备 CI 作业（在具备 KVM 的 Linux runner 上使用可用的 API 26 与 API 34-37 镜像），前提是 `android-build` 已绿；配置发布签名并内置 MsQuic/OpenSSL 许可声明；把剩余共享页面移植到 Android 视图。

---

[English](../en/android-client.md) | **简体中文**
