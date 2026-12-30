# Android 客户端基础

[English](../en/android-client.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> **状态：构建已验证的基础；固定原生运行时已构建并打包；真实 L3 适配器已接入；尚未在 Android 上做运行时验证。** Release APK/AAB 产物可构建并通过签名/对齐/清单检查，现包含由 `scripts/ci/build-msquic-android.sh` 从固定的 MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` 源码构建、并按 `native/msquic/manifest.json` 校验的两个 ABI 的真实 `libmsquic.so`。共享移动核心同时包含托管单元测试与原生门控的真实 MsQuic 回环测试（在构建主机上针对固定的 2.6.5 库运行，并非 Android 运行证据）。`L3QuicTunClient` 封装已评审的 `L3QuicClientSession`，并将 `DeferredTunDevice` 在会话的 `beforeConfirm` 钩子中绑定；旧的不可用客户端与本地 `IL3TunDevice` 镜像均已删除。应用尚未在设备或模拟器上启动，`libmsquic.so` 尚未在 Android 上加载，尚未在 Android 上建立任何 VPN 会话；在共享 L3 连接配置路径落地前 `TsubasaVpnHost.Client` 保持 `null`，因此界面与服务继续保持失败关闭。

## 工具链锁定（已在构建主机验证）

| 组件 | 版本 / 位置 |
| :--- | :--- |
| .NET SDK | `11.0.101`，由 `global.json` 锁定（`rollForward: latestFeature`） |
<!-- privacy-scan: allow-next-line ip.public reason="四段式工作负载集版本号，不是 IP 地址" -->
| 工作负载集 | `11.0.101.2` |
| Android 工作负载 | `android 37.2.65/11.0.100`（SDK `11.0.100`）；包 `Microsoft.Android.Ref.37`、`Microsoft.Android.Runtime.37.*`、`Microsoft.Android.Sdk.Windows 37.2.65` |
| Android SDK | `platforms/android-37.0`、`build-tools/37.0.0`、`platform-tools 37.0.1`、`cmdline-tools 21.0` |
<!-- privacy-scan: allow-next-line ip.public reason="JDK 版本字符串，不是 IP 地址" -->
| JDK | Microsoft Build of OpenJDK `21.0.13.1+2-LTS` |
| Avalonia | `Avalonia.Android`、`Avalonia`、`Avalonia.Themes.Fluent`、`Avalonia.Fonts.Inter` `12.2.2`（集中管理于 `Directory.Packages.props`） |
| Android 目标 | `net11.0-android`，`SupportedOSPlatformVersion 26.0`（minSdk 26），target/compile SDK 37 |
| ABI | `android-arm64`（arm64-v8a）与 `android-x64`（x86_64） |
| 原生 NDK / CMake | Android NDK `27.2.12479018`（r27c）与 SDK CMake `3.31.6`（Ninja），在 CI 中安装，并由 `scripts/ci/build-msquic-android.sh` 用于从固定源码构建 `libmsquic.so` |

使用的准备工作命令（此前不存在 SDK/JDK 目录，且 `dotnet` 不在 `PATH` 上）：

```powershell
dotnet workload install android --verbosity normal
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj `
  -t:InstallAndroidDependencies `
  -p:AndroidSdkDirectory=$sdk `
  -p:JavaSdkDirectory=$jdk `
  -p:AcceptAndroidSDKLicenses=True -p:AndroidInstallJavaDependencies=True -p:AndroidDependencyInstallationTimeout=20
sdkmanager --sdk_root=$sdk "ndk;27.2.12479018" "cmake;3.31.6"
```

请把 `$sdk` 与 `$jdk` 设为自行准备的 Android SDK 与 JDK 目录（不提交到仓库）。

构建与测试：

```powershell
$sdk = '<Android SDK 目录>'
$jdk = '<JDK 目录>'
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
dotnet test tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj -c Release
dotnet build TsubasaSharp.Mobile.slnx -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
```

移动适配器的真实 MsQuic 回环测试与 L3.Quic 测试一样受门控：先暂存主机上的 MsQuic 2.6.5 OpenSSL 库并设置 `TSUBASHARP_MSQUIC_INTEGRATION=1`，同时传入 `-p:MsQuicNativeDll=<暂存文件>`（例如 Windows 上 `tmp/native-staged/win-x64/msquic.dll`，或在 Linux 上运行 `stage-msquic.py --rid linux-x64 --out-dir tmp/native-staged` 后使用 `tmp/native-staged/libmsquic.so.2`）；未设置环境变量时这些测试报告为跳过，而不是通过。

固定 Android 原生构建（二进制由 [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64) 中的固定配方构建，不提交到仓库）：

```bash
ANDROID_SDK_ROOT=<android-sdk> bash scripts/ci/build-msquic-android.sh
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=<android-sdk> -p:JavaSdkDirectory=<jdk>
```

脚本通过 `stage-msquic.py --fetch-android-sources` 校验并解压固定源码，用 NDK `27.2.12479018` 与 SDK CMake `3.31.6` 构建两个 ABI，通过 `stage-msquic.py --archive` 按 `native/msquic/manifest.json` 校验每个构建文件，再暂存到 `tmp/native-staged/android/<abi>/libmsquic.so`（及 `stage-metadata.json`），最后运行 `scripts/ci/verify-android-msquic.py`。Android 项目会自动拾取这些暂存文件；通过 `-p:MsQuicAndroidNativeDir=<dir>` 可指定其他暂存根目录。构建文件缺失或与固定值不符会失败关闭，且不会从非固定来源下载二进制。

## 项目

| 项目 | 职责 |
| :--- | :--- |
| [TsubasaSharp.Mobile.Core](../../src/TsubasaSharp.Mobile.Core/TsubasaSharp.Mobile.Core.csproj) | 平台无关的移动契约与基于 fd 的 TUN 数据包设备：`IL3TunClient`、封装真实 `L3QuicClientSession` 的 `L3QuicTunClient` 适配器、`DeferredTunDevice`、基于真实 `L3LeaseSnapshot` 的 `VpnTunnelPlan`、`PosixTunDevice`，以及前台生命周期控制器 `VpnServiceController` 及其 `IVpnServicePlatform` 边界（重复启动合并、最新 start-id 记录、及时取消启动）；引用 `TsubasaSharp.L3` 与 `TsubasaSharp.L3.Quic`。 |
| [TsubasaSharp.Mobile.Android](../../src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj) | Avalonia.Android 单视图外壳、带 VPN 授权的 `MainActivity`、将生命周期委托给 `VpnServiceController` 的 `TsubasaVpnService` 前台服务、`AndroidTunBinder`（`VpnService.Builder` -> fd）、可空的 `TsubasaVpnHost`、平台 UI 状态，以及为已暂存 `libmsquic.so` 添加的可选 `AndroidNativeLibrary` 项。 |
| [TsubasaSharp.Mobile.Core.Tests](../../tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj) | 64 个托管单元测试（计划校验、延迟 TUN、使用伪会话/伪 TUN 的适配器生命周期与取消、控制器的重复启动/握手期停止/前台 start-id 用例（含 ActionStart/ActionStop 送达的 start id）、无先前启动的 ActionStop 与无 id 生命周期回退，适配器-控制器运行时故障清理，以及通过真实适配器与控制器层的挂起握手期 Stop 取消）加 2 个原生门控的真实 MsQuic 回环测试（`L3QuicServer` + `L3QuicTunClient`）。 |

`TsubasaSharp.Mobile.slnx` 包含这三个项目。桌面解决方案 `TsubasaSharp.slnx`（及 `TsubasaSharp.Core.slnf`）不包含移动项目，因为桌面 CI runner 不安装 Android 工作负载；`scripts/ci/check-v1-tree.py` 要求每个受跟踪的 `*.csproj` 恰好列在两个解决方案之一中。`.github/workflows/ci.yml` 的 `android-build` 作业（Ubuntu 24.04）会安装 Android 工作负载/SDK/JDK，通过 `sdkmanager` 安装 NDK `27.2.12479018` 与 CMake `3.31.6`，运行托管移动测试，从固定源码构建并暂存两个 Android MsQuic 库，针对固定的 Linux 主机 MsQuic 库运行原生门控移动测试，构建 `TsubasaSharp.Mobile.slnx`，并校验 APK 签名、16 KB 对齐、badging（`package: name='to.aloen.tsubasasharp'`、`minSdkVersion:'26'` 与 `targetSdkVersion:'37'` 分别作为三条独立的行锚定断言）、托管运行时条目，以及两个 `lib/<abi>/libmsquic.so` 条目与 manifest 固定值一致。GitHub Actions run 52703543177（head `b6e9468c`）已成功执行完整的原生 `android-build` 作业（163108625934）：NDK/CMake 安装、固定源码构建与暂存、托管测试（64 通过，2 跳过）、Linux 主机原生门控测试（66 通过，0 失败，0 跳过）、Release 构建，以及 APK 签名/对齐/badging/固定值校验。更早的加入原生步骤前运行 52685677953（head `f84e7be1`）仅作为托管脚手架的历史证据保留；两次运行都不构成设备或模拟器验证。隐私门禁 run 52703543296 也已通过。

## 外壳

`App` 使用 `AndroidUiDispatcher` 调用 `DesktopShellServices.CreateLocal(...)` 创建 `MainWindowViewModel` 与 `AndroidShellViewModel`（复用共享本地化，并在 `AppLocalizerCatalog` 中新增 Android VPN 键），把 `MobileShellView` 设为单视图。外壳展示共享的仪表盘视图模型（连接/断开状态、配置摘要与指标）、共享页面的横向导航、语言与主题切换，以及 Android VPN 卡片。尚未移植桌面视图的页面显示本地化的 `android.module.note` 占位提示，其共享视图模型仍保持加载。在共享 L3 服务器设置尚未配置时，VPN 卡片提示与启动操作显式保持失败关闭。

## VPN 服务、真实 L3 适配器与 fd 路径

```text
UI 启动 VPN
  -> MainActivity.RequestVpnStart()
       TsubasaVpnHost.Client 为 null? -> 状态 Error（NotConfiguredMessage），停止（不请求授权、不启动服务、不建立 TUN）
       否则 VpnService.Prepare() 授权 -> onActivityResult OK -> StartForegroundService(ActionStart)
  -> TsubasaVpnService（前台服务类型 specialUse）
       VpnServiceController.StartAsync(startId)
         每条 Start 命令都记录最新 start id；Starting/Running/Stopping 期间的重复 Start 被合并/拒绝：
           不会启动第二个会话，不重置状态与通知，并用当前通知文本重新调用 StartForeground
         接受启动：同步调用 StartForegroundCompat(Starting) 并发布状态 Starting
         client = TsubasaVpnHost.Client；订阅 StatusChanged
         client.StartAsync(EstablishTun, token) 在串行生命周期队列上执行
            解析 L3QuicClientOptions；创建 DeferredTunDevice + 真实 L3QuicClientSession(options, deferred, beforeConfirm)
            真实会话：TLS 1.3/ALPN -> TS1Q 准入 -> stream 4 HELLO/OFFER -> 校验 OFFER
              beforeConfirm(lease Reserved)：
                EstablishTun(lease, ct)：
                  AndroidTunBinder.Establish(this, lease, "Tsubasa Sharp")
                    VpnTunnelPlan.Create(lease, sessionName)   // 必须含 IPv4；/32 + /128；采用协商 MTU；失败关闭 DNS
                    VpnService.Builder：SetSession、SetMtu、AddAddress IPv4 /32、AddAddress IPv6 /128
                      （协商地址或本地黑洞 ULA）、AddRoute 0.0.0.0/0、AddRoute ::/0、
                      AddDnsServer（由默认路由捕获的文档占位地址）、
                      SetBlocking(true)、AddDisallowedApplication(PackageName)
                    Establish() -> null 则抛异常；DetachFd() -> PosixTunDevice(fd, "tun0", plan.Mtu)
                  返回设备 -> deferred.Bind(device)   // 任何失败都在 CONFIRM 前抛出
              真实会话发送 CONFIRM -> CONFIRMED -> Active -> 在已绑定设备上启动 TUN 读写泵
       成功 -> 适配器 Running、控制器状态 Running、更新通知
       失败 -> 适配器释放会话与已绑定 TUN 并发布 Faulted；控制器调用 client.StopAsync、
               状态 Error、停止前台、StopService（最新 start id）
       会话意外终止 -> 适配器观察 Closed，释放会话与 TUN，发布 Faulted；
               控制器在适配器事件线程之外调度清理、状态 Error、停止前台、
               StopService（最新 start id）
UI 停止 VPN / 通知 Stop 操作 -> StartService/PendingIntent 以新的最新 startId=N 送达 ActionStop
  -> TsubasaVpnService.OnStartCommand 将 N 传给 VpnServiceController.StopAsync(N, "Stopped by user.", true)
       在任何状态变更前将 N 记录为最新送达的 start id；同步取消进行中的启动令牌，随后执行排队的清理：
       client.StopAsync（BYE、释放会话、释放 TUN fd）、状态 Stopped、停止前台、StopSelf(N)
       （因 N 是 Android 最新 start id 而被接受）
OnRevoke -> 没有新送达 id 的生命周期停止：使用已记录的最新 id 调用 StopSelf(id)；若从未送达过
            OnStartCommand id，则调用 StopSelf()（无 id）
OnDestroy -> 相同取消与清理路径，但不调用 StopService
```

细节：

- `L3QuicTunClient` 接受 `L3QuicClientOptions` 或 `Func<L3QuicClientOptions>` 工厂（供未来共享配置路径使用）。每次 `StartAsync` 都用 `DeferredTunDevice` 占位符与 `beforeConfirm` 钩子创建新的真实 `L3QuicClientSession`，钩子调用平台 `establishTun` 回调并在 CONFIRM 前绑定返回的设备。若回调抛异常、返回 null、绑定失败、CONFIRM/启动失败，或会话在 TUN 未绑定时变为 Active，适配器会释放会话/设备、发布 `Faulted` 并重新抛出。`StopAsync` 通过 `CloseAsync` 发送 BYE，先释放会话再释放 TUN 设备；`DisposeAsync` 幂等；运行中会话 `Closed` 完成视为故障，清理后发布 `Faulted`。`StopAsync`/`DisposeAsync` 在等待适配器门之前取消当前启动 CTS（并递增停止 epoch），因此进行中的 `StartAsync` 会被及时取消；若启动在 Stop 已请求后仍返回成功，则转为取消，释放会话/TUN 并发布 `Stopped` 与 `Tunnel start was cancelled.`。
- `DeferredTunDevice` 实现真实的 `TsubasaSharp.L3.IL3TunDevice`。在 `Bind` 前名称报告为 `tun-pending`、MTU 为 `0`，读写抛出 `InvalidOperationException`，绝不假装搬运流量。`Bind` 只能调用一次；`DisposeAsync` 幂等并只释放已绑定设备一次。
- `VpnTunnelPlan` 基于真实 `L3LeaseSnapshot` 构建：地址族掩码必须有效且包含 IPv4（纯 IPv6 offer 在 `beforeConfirm` 内被拒绝，不会发送 CONFIRM）；MTU 必须为 1280..1500；租约地址必须是可用单播。L3 地址池是任意的，租约不携带前缀或网关，因此计划使用 `/32` IPv4 与 `/128` IPv6 接口前缀加默认路由，不再使用旧的 `/30` DNS 推导。IPv6 始终被捕获：offer 带 IPv6 时使用租约地址，否则使用本地黑洞 ULA。DNS 服务器为 `192.0.2.53`（RFC 5737 文档地址）：它由默认路由送入隧道，在 L3 服务端策略处被丢弃，因此 DNS 失败关闭且不会回退到底层网络解析器。L3 栈没有 DNS 代理。
- `PosixTunDevice` 基于拥有的 POSIX fd 实现 `TsubasaSharp.L3.IL3TunDevice`（`Name`、`Mtu`、`ReadPacketAsync`、`WritePacketAsync`、`IAsyncDisposable`），使用 libc `poll`/`read`/`write`/`close`。读取以 100 ms 分片 poll 并响应取消；处理 `EINTR`/`EAGAIN`；释放时只关闭 fd 一次。该代码为 Android/Linux 编译；在本切片中**尚未**在 Android 上或针对真实 Linux TUN 设备执行（原生门控 CI 测试使用主机回环/伪 TUN 设备）。
- `AddDisallowedApplication(service.PackageName!)` 把整个应用排除在 VPN 之外，使进程内 MsQuic QUIC 中继 UDP socket 绕过 TUN，不会回环进入默认路由。MsQuic 不暴露 socket fd 供 `VpnService.protect()` 使用，因此采用自排除机制；上线前必须在真实设备/模拟器上配合真实适配器验证。
- `TsubasaVpnHost` 是 UI、服务与客户端之间的进程内接缝。`Client` 可空；在共享 L3 配置/凭据路径构造 `L3QuicTunClient` 并调用 `TsubasaVpnHost.SetClient` 之前保持 `null`。`null` 是显式的未配置失败关闭状态：`MainActivity` 显示 `NotConfiguredMessage`，不请求授权、不启动服务；服务在无已配置客户端时绝不建立 TUN。不存在移动专用 JSON schema，也不存在伪造的直连回退。
- `VpnServiceController`（位于 `TsubasaSharp.Mobile.Core`，平台边界 `IVpnServicePlatform`）负责前台服务生命周期。它只在状态、前台与 start-id 记录上持有短锁；客户端操作在尾部队列上串行执行，控制器绝不在 L3 握手期间持锁。`StartAsync(int startId)` 为每条 ActionStart 命令记录最新 start id，并在 Starting/Running/Stopping 期间合并重复启动，用当前通知文本重新调用 StartForeground，因此重复启动绝不会把运行中的隧道状态重置为 Starting。`StopAsync(int startId, reason, stopService)` 处理送达 `OnStartCommand` 的每条 ActionStop（UI Stop 与通知 Stop 使用 `StartService`/`PendingIntent.GetService`，会以新的最新 start id 送达 ActionStop）：它在任何状态变更前于锁内记录该 id，随后同步取消进行中的启动令牌并执行排队清理。这修复了 start-id 缺口：Android 的 `getLastStartId()` 已前进到 ActionStop id，而控制器只记得更早的 ActionStart id，导致 `StopSelf(oldId)` 被静默拒绝；无先前启动的全新 ActionStop 也会记录其 id 并用 `StopSelf(N)` 停止。没有新送达 start id 的生命周期回调（`OnRevoke`、`OnDestroy`）保留已记录的最新 id，并在显式撤销且从未送达 OnStartCommand id 时调用 `StopSelf()`（无 id）；`OnDestroy` 不调用 StopSelf。每条失败/故障/Stop 路径在已知 id 时用最新送达的 start id 调用 `StopService`，否则使用无 id 回退。`StopAsync` 在排队清理运行之前同步取消进行中的启动令牌，因此 Stop/撤销/销毁能及时取消停滞的握手；迟到的成功不能转为 Running。运行时 `Faulted` 事件由适配器持有其门时发布，因此控制器异步调度清理。`TsubasaVpnService` 只提供 Android 操作（通知/前台、`StopSelf(startId)`/`StopSelf()`、状态发布与 `AndroidTunBinder` TUN 建立）；控制器状态机由模拟 Android 最新送达 id 约束的确定性宿主机测试覆盖。
- `POST_NOTIFICATIONS` 已在清单中声明，但尚未实现运行时权限请求（Android 13+）。

## 构建证据（原生供给切片与合并后健全性检查）

- `dotnet test tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj -c Release`：**64 通过，0 失败，2 跳过**（未设置环境门控时两个真实 MsQuic 测试被跳过）。设置 `TSUBASHARP_MSQUIC_INTEGRATION=1` 并传入 `-p:MsQuicNativeDll=tmp/host-staged/msquic.dll`（win-x64 由 `stage-msquic.py --rid win-x64 --out-dir tmp/host-staged` 暂存）：**66 通过，0 失败，0 跳过**。托管测试覆盖 Starting/Running/Stopping 期间的重复 Start、后续故障/Stop 使用最新 start id、ActionStart→ActionStop 送达 id 顺序（包括挂起握手期间、ActionStop 清理等待期间再次送达 ActionStart，以及无先前启动的全新 ActionStop）、无 id 生命周期 StopSelf 回退、挂起握手期间的 Stop/撤销/销毁（等待前先取消令牌）、Stop 后迟到的成功、未配置时失败关闭、适配器 `StopAsync`/`DisposeAsync` 取消挂起启动、真实适配器故障通过控制器清理，以及通过真实适配器与控制器层在停滞握手期间执行 ActionStop 的用例。伪平台模拟 Android 规则：`StopSelf(id)` 仅在 id 等于送达 `OnStartCommand` 的最新 start id 时生效，并把被拒绝的调用与已接受调用分别记录。原生测试通过真实 `L3QuicServer`/`L3QuicClientSession` MsQuic 回环运行 `L3QuicTunClient`：回调在 CONFIRM 前观察到 Reserved 租约且服务端 reserved=1/active=0；接受的 MTU 1400 到达计划/TUN；`StopAsync` 释放租约并关闭 TUN；宿主回调失败得到 `L3QuicException`（`TunnelUnavailable`）、适配器 `Faulted` 且服务端预留被释放。原生门控测试在 Windows 构建主机（66 通过，0 失败，0 跳过）与 Linux CI 主机（run 52703543177，66 通过，0 失败，0 跳过）均通过；托管套件在该 CI 中为 64 通过，0 失败，2 跳过。原生供给证据记录于 `main` `f84e7be1` 之上，随后在 `b6e9468c`（合并 `main` `fb2a1bd0`：L3 M2、QUIC-FEC、Windows 打包 CI）通过 CI。
- `dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release ...`：**0 警告，0 错误**（3:17.35）。
- `dotnet build TsubasaSharp.Mobile.slnx -c Release ...`：**0 警告，0 错误**（合并 `main` `fb2a1bd0` 并归一化原生标志后为 3:09.44）。暂存两个 Android MsQuic 库时，合并后的解决方案构建的 `to.aloen.tsubasasharp-Signed.apk` 为 78,892,296 字节（SHA-256 `decc6b825a3bf4a9a40ebfc3f291a048a172b69e5251a8dad141065da6727bf1`），已签名 AAB 为 78,785,735 字节（SHA-256 `e4bf2f27fb9fa67449813006ce9b6d1cbbace4da04dd88366e17535583376280`），419 个 APK zip 条目（AAB 为 423 个）；`lib/arm64-v8a/libmsquic.so` 与 `lib/x86_64/libmsquic.so` 哈希与 manifest 一致，无 `libssl`/`libcrypto` 条目；`apksigner verify` 通过 APK Signature Scheme v2 与 v3；`zipalign -c -P 16 4` 退出码 0。
- Android MsQuic 供给（仅静态检查）：`stage-msquic.py --check-manifest` 列出 `android-arm64` 与 `android-x64` 的 `source-build` 条目。两个剥离后的库均由固定的 MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` 源码构建并校验 manifest 后暂存；省略 `--archive` 会失败关闭。原生构建验证（两个 ABI）：ELF64 DYN AArch64 / x86-64；SONAME `libmsquic.so`；`DT_NEEDED` 仅 `libdl.so`、`libm.so`、`libc.so`（OpenSSL 静态链接）；每个 LOAD 段 `Align 0x4000`（16 KB）；导出定义符号仅有 `MsQuicOpenVersion@@msquic` 与 `MsQuicClose@@msquic`；无 `EVP_*`/`OPENSSL_*` 导出。在另一个工作目录完整重建后，两个 ABI 的剥离产物字节数与 SHA-256 完全一致。`verify-android-msquic.py` 会拒绝哈希不匹配、嵌入宿主路径或缺失暂存；暂存时 `--archive` 哈希不符会失败且不写出产物。详见 [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64)。
- 生成的清单（与上一片相同）：`minSdkVersion 26`、`targetSdkVersion 37`，包名 `to.aloen.tsubasasharp`，versionName `1.0.0`；权限 `INTERNET`、`FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_SPECIAL_USE`、`POST_NOTIFICATIONS`；`<application android:allowBackup="false">`；启动 Activity `MainActivity`（exported，`@style/MyTheme.NoActionBar`）；服务 `to.aloen.tsubasasharp.TsubasaVpnService` 带 `android:exported="false"`、`android:foregroundServiceType="specialUse"`、`android:permission="android.permission.BIND_VPN_SERVICE"`、`PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data 与 `android.net.VpnService` intent filter。
- 当前合并代码树（main `650bcc98`）的仓库检查：`scripts/ci/check-v1-tree.py` 通过（**102 个项目**：`TsubasaSharp.slnx` 95 个加 `TsubasaSharp.Mobile.slnx` 7 个，56 个源码、46 个测试；无移除的旧项目引用）；`scripts/ci/check-docs.py` 通过（**17 对配对页面**，链接可解析）；隐私扫描 0 发现。`android-build` 的 badging 断言已在本地用真实 `aapt2 dump badging` 输出（通过）与被篡改的包名/minSdk/target 输出（每种篡改均退出 1）验证。GitHub Actions CI run 52703543177（head `b6e9468c`）全部 10 个作业通过，包括原生 `android-build` 作业 163108625934（Linux 固定源码构建与两个 manifest 固定值匹配、托管测试 64 通过/2 跳过、原生门控测试 66 通过/0 失败/0 跳过、Release 构建、APK 签名/对齐/badging 与两个 manifest 固定值校验）和 Windows x64 参考包；隐私门禁 run 52703543296 也通过。在 main `3b614d6c` 上，CI run 52734972263 通过了 Android 构建与 APK 检查任务；该次运行整体在 Ubuntu 原生 leg 上失败于 1 项 QuicLook 测试。在当前 main `650bcc98` 上，CI 运行 `52740443952` 全部 11 个任务通过，包括 Android 构建与 APK 检查。更早的 run 52685677953（head `f84e7be1`）仅作为加入原生步骤前的托管脚手架历史证据保留。当前代码树的守卫计数与 iOS 证据见[状态与限制](status.md)与 [iOS 客户端基础](ios-client.md)。
- 未在 Android 上验证：安装/启动 APK、APK 内原生 `libmsquic.so` 加载与 2.6.5 运行时门禁、界面渲染、VPN 授权对话框、前台服务/通知行为、`VpnService.Builder.establish()`、POSIX TUN 读写、Android 上的真实 L3 协商，以及默认路由安装后的应用自排除。没有可用的模拟器包、系统镜像或已连接设备（`adb devices` 为空；固件虚拟化已禁用）。

## 构建集成说明

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool`（通过 `InternalsVisibleTo` 当作库使用的 `Exe` 项目）曾触发 `NETSDK1150` 与随后的 `NETSDK1047`。`TsubasaSharp.RuleSets.Tool.csproj` 声明 `<IsRidAgnostic>true</IsRidAgnostic>` 与 `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` 并附说明注释；上一片已重跑 `RuleSets.Tool.Tests` 与 `RuleSets.Feed.Tests`。
- `TsubasaSharp.Auth` 为服务端处理器携带 ASP.NET Core 共享框架引用；它会传递流入 Android 应用，而 Android 没有 `Microsoft.AspNetCore.App` 运行时包（`NETSDK1082`）。`TsubasaSharp.Mobile.Android.csproj` 在 `RemoveServerFrameworkReference` 中移除该传递 `FrameworkReference`；移动端路径不使用 ASP.NET Core 类型。`TsubasaSharp.Mobile.Core` 现引用 `TsubasaSharp.L3` 与 `TsubasaSharp.L3.Quic`（后者传递带入 MsQuic、MsQuic.Hosting 与 Auth）。
- Release APK/AAB 使用自动生成的调试密钥库签名。发布前需配置正式密钥库。

## Android 上的 MsQuic 2.6.5 OpenSSL：固定原生供给与剩余阻塞

`native/msquic/manifest.json` 以 `source-build` 工件固定 `android-arm64` 与 `android-x64`；二进制不提交。每个条目固定剥离后 `libmsquic.so` 的大小/SHA-256，以及固定的 MsQuic/OpenSSL 源码、NDK/CMake 版本、API 级别、`scripts/ci/build-msquic-android.sh` 与 `scripts/ci/verify-android-msquic.py`；完整配方见 [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64)。`stage-msquic.py --fetch-android-sources` 下载并校验两个源码包；`--archive <已构建文件>` 会先按 manifest 校验构建文件再暂存，未提供时失败关闭。

- **构建**：MsQuic `v2.6.5`（commit `a184457bfdc955bf06591583e8b95e0c84267bcb`），OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9`（`3.5.8-dev`），NDK `27.2.12479018`，CMake `3.31.6`，`ANDROID_PLATFORM=android-26`，以静态 `-fPIC` 方式将 OpenSSL 链接进 `libmsquic.so`，`-Wl,-z,max-page-size=16384`，`-Wl,--build-id=none`，`llvm-strip --strip-unneeded --remove-section=.comment`。构建做了路径归一化：`-ffile-prefix-map=<msquic-source>=/src/msquic-2.6.5`，OpenSSL 使用固定合成前缀 `/tsubasasharp/openssl`（不执行安装；将生成的头文件合并到源码头文件上），并用 `SOURCE_DATE_EPOCH=1735689600` 固定 OpenSSL 的 `built on:` 元数据。OpenSSL 在 Unix 上探测到的 clang 标志（`-Wa,--noexecstack`、`-Qunused-arguments`）会从生成的 Makefile 中移除，使两种宿主使用相同编译标志并生成相同的 `buildinfo.h`；剥离时还会移除 `.comment` 段，避免 NDK clang 驱动的标识字符串随构建宿主机不同。脚本元数据与理由见 [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build-arm64-v8a-x86_64)。
- **API 26 变通**：`src/platform/selfsign_openssl.c` 使用 `glob`/`globfree`，而 Bionic 仅从 API 28 起声明/导出它们。构建以 `-Dglob(...)=1 -Dglobfree(...)=((void)0)` 编译掉这两处调用；不修改任何 MsQuic 源文件。客户端不使用自签名；Android API < 28 上的服务端自签名在上游加保护或 minSdk 提升到 28 前不受支持。
- **静态验证**：`scripts/ci/verify-android-msquic.py` 重新校验 manifest 固定值并检查无工作目录/SDK 宿主路径嵌入，再断言两个 ABI 均为 ELF64 DYN（AArch64 / x86-64），SONAME 为 `libmsquic.so`，`NEEDED` 仅 `libdl.so`、`libm.so`、`libc.so`；每个 LOAD 段按 `0x4000`（16 KB）对齐；导出定义符号仅有 `MsQuicOpenVersion@@msquic` 与 `MsQuicClose@@msquic`，无 `EVP_*`/`OPENSSL_*` 导出。
- **打包**：`TsubasaSharp.Mobile.Android.csproj` 为 `tmp/native-staged/android/arm64-v8a/libmsquic.so` 与 `.../x86_64/libmsquic.so` 添加可选 `AndroidNativeLibrary` 项（可覆盖 `MsQuicAndroidNativeDir`）。两者均暂存后，Release APK 含这两个条目且哈希与 manifest 一致，并通过 `zipalign -c -P 16 4` 与 APK 签名方案 v2/v3 验证；`android-build` CI 步骤还会断言两个 APK 条目与 manifest 固定值一致。
- **加载器**：`MsQuicApi.GetLibraryCandidates` 增加了显式 Android 分支，只探测 `libmsquic.so`（不探测未打包的带版本名 `libmsquic.so.2`）；`TryLoadLibrary` 传入 `OperatingSystem.IsAndroid()`。`tests/TsubasaSharp.MsQuic.Tests/MsQuicAndroidLoaderTests.cs` 中的单元测试固定了 Android 与 Linux 候选列表。`MsQuicHostRuntime` 仍要求恰好 2.6.5 OpenSSL 并拒绝 Schannel。

剩余阻塞 / 未验证：

1. **无 Android 运行时验证**：无可用设备或模拟器（`adb devices` 为空；固件虚拟化关闭）。在 Android 上从 APK 原生库目录加载 `libmsquic.so`、`MsQuicOpenVersion`/API 表打开、2.6.5 运行时门禁、QUIC/TLS 握手、`VpnService.Builder.establish()`、POSIX TUN 读写、VPN 授权/前台通知及真实 Android VPN 会话均未验证。Windows 主机与 Linux CI 主机原生回环测试验证了适配器与真实已评审会话的协作，但不是 Android 运行证据。
2. **共享 L3 配置尚未接入**：`TsubasaVpnHost.Client` 保持 `null`，VPN 启动操作以 `NotConfiguredMessage` 失败关闭。构造 `L3QuicClientOptions` 需要共享的 `RemoteEndPoint`、`ServerName`、信任根与 bearer token；目前尚无通用 L3 配置/凭据路径与 Android Keystore 存储。本切片特意不新增孤立的移动专用 JSON schema，也不提供伪造回退。
3. **真实网关/DNS/UDP 数据路径**：L3 核心是带内存 TUN 测试的会话/重组层。`TsubasaSharp.L3.Hosts` 现提供已接入 CLI 与 ServerHost 的显式启用 L3 宿主路径：`L3TunHost`、Linux/Windows/macOS 客户端路由/地址平台（Windows Wintun 与 macOS utun 后端有真实地址/路由事务门禁，不是 `L3TunHost` + QUIC 的真实隧道流量运行；full-tunnel/IPv6 绕过路由仅有计划/伪系统覆盖；macOS 不增加签名或 DNS 接管），以及 Linux/macOS 14+ 内核网关后端（macOS 为局部 IPv4-only；Linux 有已记录的真实 netns 门禁）。它尚未接入 Android，Android 仍没有共享 L3 配置或 VPN 会话；Windows 服务端网关未实现，也不声明 L3 宿主栈的真实客户端 OS TUN/路由流量全链运行。L3 栈未实现 DNS 拦截。Android DNS 在共享 DNS 设计落地前为失败关闭的隧道内文档占位地址，仅靠当前切片无法端到端验证真实设备隧道。
4. **Android 运行时仍未验证**：原生 `android-build` CI 作业已自动化，并在 GitHub Actions run 52703543177（job 163108625934，head `b6e9468c`）通过：Linux NDK/CMake 安装、固定源码构建/暂存且与两个 manifest 固定值匹配、托管测试 64 通过/2 跳过、原生门控测试 66 通过/0 失败/0 跳过、APK 固定值校验；隐私门禁 run 52703543296 也通过。目前没有模拟器/设备 CI 作业，因此设备上的加载与 VPN/TUN 行为仍未验证。PROVENANCE 中的 Windows Git Bash Perl 变通仅限主机；Linux CI 在缺失时安装 `liblocale-maketext-simple-perl`。
5. **许可声明**：MsQuic（MIT）与 OpenSSL（Apache-2.0）声明已固定在 `native/msquic/` 下，但 APK 尚未内置许可声明文件或界面。
6. **路由排除**：QUIC 中继 UDP socket 不得被 VPN 捕获。本切片通过 `VpnService.Builder.AddDisallowedApplication(packageName)` 自排除整个应用，因为 MsQuic 不暴露 socket fd 供 `VpnService.protect()` 使用。必须在真机上验证：默认路由已安装时中继仍能到达服务器。

## 下一步可执行切片

1. 待 L3/Config 负责人新增通用字段后接入共享 L3 连接配置：把 bearer token 存入 Android Keystore，从共享设置读取端点/服务器名/信任根，构造 `L3QuicTunClient` 并在应用启动时通过 `TsubasaVpnHost.SetClient` 注册，同时在移动外壳上提供配置/状态。在配置有效之前保持 `null` 失败关闭。
2. 增加模拟器/设备集成检查（API 26 以及可用的 API 34-37 镜像）：加载已暂存 `libmsquic.so`，核对 2.6.5 OpenSSL 运行时门禁，对可达的服务器/网关打开真实 QUIC-L3/1 会话，通过 `adb` 完成 VPN 授权、启动服务、验证 TUN fd 创建、IPv4/IPv6 默认路由、失败关闭 DNS、停止/撤权/故障清理、通知 Stop 操作，以及应用被排除在隧道之外。
3. 增加安装并启动 APK、实际走通 VPN 路径的模拟器/设备 CI 作业（API 26 以及可用的 API 34-37 镜像）。原生 `android-build` 工作流已在 GitHub Actions run 52703543177（job 163108625934）的 Linux 运行器中验证通过；目前尚未有模拟器/设备作业。
4. 配置发布签名、内置 MsQuic/OpenSSL 许可声明、实现 Android 13+ 通知权限请求，并把剩余共享页面移植到 Android 视图。

---

[English](../en/android-client.md) | **简体中文**
