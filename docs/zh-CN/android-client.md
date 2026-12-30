# Android 客户端基础

[English](../en/android-client.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> **状态：构建已验证的脚手架，尚未做运行时验证。** Release APK/AAB 产物可构建并通过签名/对齐/清单检查，共享移动核心单元测试通过。但应用尚未在设备或模拟器上启动，尚未在 Android 上建立任何 VPN 会话，且此构建未接入共享 L3 客户端（VPN 启动路径按失败关闭处理）。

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

使用的准备工作命令（此前不存在 SDK/JDK 目录，且 `dotnet` 不在 `PATH` 上）：

```powershell
dotnet workload install android --verbosity normal
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj `
  -t:InstallAndroidDependencies `
  -p:AndroidSdkDirectory=$sdk `
  -p:JavaSdkDirectory=$jdk `
  -p:AcceptAndroidSDKLicenses=True -p:AndroidInstallJavaDependencies=True -p:AndroidDependencyInstallationTimeout=20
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

## 项目

| 项目 | 职责 |
| :--- | :--- |
| [TsubasaSharp.Mobile.Core](../../src/TsubasaSharp.Mobile.Core/TsubasaSharp.Mobile.Core.csproj) | 平台无关的移动契约与基于 fd 的 TUN 数据包设备：`IL3TunClient`、`UnavailableL3TunClient`、`VpnTunnelOffer`、`VpnTunnelPlan`、`PosixTunDevice`，以及临时的本地 `TsubasaSharp.L3.IL3TunDevice` 接缝。 |
| [TsubasaSharp.Mobile.Android](../../src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj) | Avalonia.Android 单视图外壳、带 VPN 授权的 `MainActivity`、`TsubasaVpnService` 前台服务、`AndroidTunBinder`（`VpnService.Builder` -> fd）以及平台 UI 状态。 |
| [TsubasaSharp.Mobile.Core.Tests](../../tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj) | 25 个单元测试，覆盖 offer/plan 校验与失败关闭的客户端。 |

`TsubasaSharp.Mobile.slnx` 包含这三个项目。桌面解决方案 `TsubasaSharp.slnx`（及 `TsubasaSharp.Core.slnf`）保持不变，因为桌面 CI runner 不安装 Android 工作负载；`scripts/ci/check-v1-tree.py` 要求每个受跟踪的 `*.csproj` 恰好列在两个解决方案之一中。目前还没有 CI 作业构建移动解决方案。

## 外壳

`App` 使用 `AndroidUiDispatcher` 调用 `DesktopShellServices.CreateLocal(...)` 创建 `MainWindowViewModel` 与 `AndroidShellViewModel`（复用共享本地化，并在 `AppLocalizerCatalog` 中新增 Android VPN 键），把 `MobileShellView` 设为单视图。外壳展示共享的仪表盘视图模型（连接/断开状态、配置摘要与指标）、共享页面的横向导航、语言与主题切换，以及 Android VPN 卡片。尚未移植桌面视图的页面显示本地化的 `android.module.note` 占位提示，其共享视图模型仍保持加载。

## VPN 服务与 fd 路径

```text
UI 启动 VPN
  -> MainActivity.RequestVpnStart()
       客户端不可用? -> TsubasaVpnHost.Status = Error，停止（不请求授权、不启动服务、不建立 TUN）
       否则 VpnService.Prepare() 授权 -> onActivityResult OK -> StartForegroundService(ActionStart)
  -> TsubasaVpnService（前台服务类型 specialUse）
       StartForegroundCompat + 状态 Starting
       IL3TunClient.StartAsync(EstablishTun, token)   // 后台任务
            EstablishTun(offer, ct) 即 beforeConfirm 回调：
              AndroidTunBinder.Establish(this, offer, "Tsubasa Sharp")
                VpnTunnelPlan.Create(offer, sessionName)  // 校验 offer 并推导计划
                VpnService.Builder: SetSession、SetMtu、AddAddress IPv4 /30、AddRoute 0.0.0.0/0、
                  AddAddress IPv6 /64（协商地址，或本地黑洞 ULA 地址）、
                  AddRoute ::/0、AddDnsServer（IPv4 /30 的另一个可用主机）、
                  SetBlocking(true)、AddDisallowedApplication(PackageName)
                Establish() -> null 则抛异常；DetachFd() -> PosixTunDevice(fd, "tun0", Mtu)
            返回设备；StartAsync 成功后由客户端拥有该设备
       成功 -> 状态 Running（"L3 lease confirmed"）、前台通知
       失败 -> 停止客户端、释放设备（关闭 fd）、状态 Error、停止前台、StopSelf
UI 停止 VPN / 通知 Stop 操作 -> ActionStop -> client.StopAsync、释放设备、状态 Stopped
OnRevoke / OnDestroy -> 相同清理路径（仅撤销时 StopSelf）
```

细节：

- `VpnTunnelOffer` 镜像 L3 OFFER 字段：`FamilyMask`（`IPv4`，可选 `IPv6`）、`Mtu` 1280..1500、单播 `Ipv4Address`/`Ipv6Address`。`VpnTunnelPlan` 推导 /30 隧道地址与 DNS 服务器，使用协商的 IPv6 地址或黑洞 ULA，并校验所有字段。
- `PosixTunDevice` 基于拥有的 POSIX fd 实现 `IL3TunDevice`（`Name`、`Mtu`、`ReadPacketAsync`、`WritePacketAsync`、`IAsyncDisposable`），使用 libc `poll`/`read`/`write`/`close`。读取以 100 ms 分片 poll 并响应取消；处理 `EINTR`/`EAGAIN`；释放时只关闭 fd 一次。该代码为 Android/Linux 编译，**尚未**在本切片于任一平台实际执行。
- `AddDisallowedApplication(service.PackageName!)` 把应用自身排除在 VPN 之外，使未来进程内 MsQuic UDP socket 不会回环进入 TUN。这是目前可用的路由排除方式，因为 MsQuic 不暴露 socket fd 供 `VpnService.protect()` 使用。必须与真实 L3 客户端在设备上重新验证。
- `TsubasaVpnHost` 是 UI、服务与客户端之间的进程内接缝。本构建唯一的客户端是 `UnavailableL3TunClient.Instance`：其 `StartAsync` 从不调用隧道回调，并以 `L3TunClientUnavailableException` 失败，因此绝不会创建 TUN，也没有任何伪造。
- `POST_NOTIFICATIONS` 已在清单中声明，但尚未实现运行时权限请求（Android 13+）。
- `v1/agent/l3-core` 上正在构建的共享 L3 客户端（`TsubasaSharp.L3.Quic`，带 `beforeConfirm` 回调的 `L3QuicClientSession`）尚未合并到此分支的基线。接入步骤：引用真实 `TsubasaSharp.L3` 项目，删除临时 `src/TsubasaSharp.Mobile.Core/L3/IL3TunDevice.cs` 接缝，实现一个 `IL3TunClient` 适配器调用真实会话的 `StartAsync`，把服务的 `EstablishTun` 回调从真实 offer 类型映射过来，并在应用启动时通过 `TsubasaVpnHost.SetClient` 注册。

## 构建证据（本切片）

- `dotnet test tests/TsubasaSharp.Mobile.Core.Tests/TsubasaSharp.Mobile.Core.Tests.csproj -c Release`：**25 通过，0 失败，0 跳过**。
- `dotnet build TsubasaSharp.Mobile.slnx -c Release ...`：**0 警告，0 错误**（2:21.00）。
- `RuleSets.Tool` 项目改动后的回归检查：`TsubasaSharp.RuleSets.Tool.Tests` **91 通过，0 失败**；`TsubasaSharp.RuleSets.Feed.Tests` **26 通过，0 失败**。
- `dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release ...`：**0 警告，0 错误**（最终构建 2:10.64）。产物：`to.aloen.tsubasasharp-Signed.apk`（59,133,051 字节）与 `to.aloen.tsubasasharp-Signed.aab`（59,026,750 字节）。
- 生成的清单：`minSdkVersion 26`、`targetSdkVersion 37`，包名 `to.aloen.tsubasasharp`，versionName `1.0.0`；权限 `INTERNET`、`FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_SPECIAL_USE`、`POST_NOTIFICATIONS`；`<application android:allowBackup="false">`；启动 Activity `MainActivity`（exported，`@style/MyTheme.NoActionBar`）；服务 `to.aloen.tsubasasharp.TsubasaVpnService` 带 `android:exported="false"`、`android:foregroundServiceType="specialUse"`、`android:permission="android.permission.BIND_VPN_SERVICE"`、`PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data 与 `android.net.VpnService` intent filter。
- APK 检查：417 个 zip 条目；`lib/arm64-v8a/` 与 `lib/x86_64/` 各含 `libcoreclr.so`、`libclrjit.so`、`libmonodroid.so`、`libassembly-store.so`、`libSystem.*.Native.so`、`libSkiaSharp.so`、`libHarfBuzzSharp.so` 与 `libxamarin-app.so`（托管程序集打包在 `libassembly-store.so` 中；自包含）。不包含 MsQuic 或 OpenSSL 原生库。
- `apksigner verify --verbose --print-certs`：APK Signature Scheme v2 与 v3 验证通过；签名者 `CN=Android Debug, O=Android, C=US`（默认调试密钥库；尚未配置发布签名）。
- 对 APK 执行 `zipalign -c -P 16 -v 4`：`Verification successful`（16 KB 页对齐）。
- 未验证：安装/启动、Android 上的 UI 渲染、VPN 授权对话框、前台服务/通知行为、`VpnService.Builder.establish()`、POSIX TUN 读写、真实 L3 协商。没有可用的模拟器包、系统镜像或已连接设备，且此主机禁用了固件虚拟化（`adb devices` 为空）。

## 构建集成说明

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool`（一个通过 `InternalsVisibleTo` 当作库使用的 `Exe` 项目）先触发 `NETSDK1150`（自包含 Android 应用引用框架依赖可执行文件），随后触发 `NETSDK1047`（RID/SelfContained 流入可执行文件）。`TsubasaSharp.RuleSets.Tool.csproj` 现声明 `<IsRidAgnostic>true</IsRidAgnostic>` 与 `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` 并附说明注释。工具自身的构建/发布不受影响；已运行 `RuleSets.Tool.Tests` 与 `RuleSets.Feed.Tests` 确认。
- `TsubasaSharp.Auth` 为服务端处理器携带 ASP.NET Core 共享框架引用；它会传递流入 Android 应用，而 Android 没有 `Microsoft.AspNetCore.App` 运行时包（`NETSDK1082`）。Android 项目含目标 `RemoveServerFrameworkReference`，在 `AddTransitiveFrameworkReferences` 之后、`ResolveFrameworkReferences` 之前移除传递的 `FrameworkReference`。移动端代码不使用 ASP.NET Core 类型。
- Release APK/AAB 使用自动生成的调试密钥库签名。发布前需配置正式密钥库。

## Android 上的 MsQuic 2.6.5 OpenSSL：需求与阻塞

**不存在也未提交任何 Android MsQuic 二进制。** `native/msquic/manifest.json` 仅锁定 `win-x64`、`win-arm64`、`linux-x64` 与 `linux-arm64`；`scripts/ci/stage-msquic.py --check-manifest` 不认识 Android 产物，也未做 Android 加载器改动。以下内容均未在本主机验证。

1. **原生构建供给。** 为 `android-arm64`（ABI `arm64-v8a`）与 `android-x64`（ABI `x86_64`）使用 OpenSSL TLS 提供者构建 `msquic` `v2.6.5`。Android 没有系统 OpenSSL：用 NDK 交叉编译 OpenSSL 3.x，并静态链接进 `libmsquic.so` 或在 APK 中打包 `libssl`/`libcrypto` `.so`（需附许可声明）。[native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md) 记录的上游源码固定压缩包为 `https://github.com/microsoft/msquic/archive/refs/tags/v2.6.5.tar.gz`（SHA-256 `9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3`）。
2. **NDK 工具链。** 工作负载 `37.2.65` 的 `AndroidNdkVersion` 默认是 `27.2.12479018`（r27c，见 `Xamarin.Installer.Common.props`）；本切片未安装 NDK（`sdkmanager --list_installed` 仅列出 build-tools 37.0.0、cmdline-tools 21.0 与 platform-tools 37.0.1）。使用 `$ANDROID_NDK/build/cmake/android.toolchain.cmake`、`ANDROID_ABI=arm64-v8a`/`x86_64`、`ANDROID_PLATFORM=android-26` 构建，并以 `-Wl,-z,max-page-size=16384` 链接，以满足较新 Android 版本的 16 KB 页大小要求。
3. **固定供应链。** 在 `native/msquic/manifest.json` 与 `PROVENANCE.md` 中增加 Android 条目（源码/可复现构建配方或已校验压缩包 URL、大小、SHA-256、每个暂存成员 SHA-256、上游 commit、许可证、OpenSSL 源码/版本与哈希），并让 `stage-msquic.py` 支持暂存这些产物。绝不编造或提交未验证的二进制。
4. **打包。** 将暂存的 `libmsquic.so`（若动态链接则还有 `libssl`/`libcrypto`）作为按 ABI 区分的 Android 原生库加入，使其进入 APK 的 `lib/arm64-v8a/` 与 `lib/x86_64/`。显式保留 `Abi` 元数据。
5. **加载器。** `src/Meziantou.Framework.MsQuic/Interop/MsQuicApi.cs`（`TryLoadLibrary`、`GetLibraryCandidates`）目前把 Android 当作普通 Linux：先尝试 `NativeLibrary.TryLoad("libmsquic.so.2", assembly, AssemblyDirectory | SafeDirectories)`，再尝试 `libmsquic.so`。需在设备上验证 Android 能否为这些名称解析 APK 原生库目录；若不能，需增加显式 Android 分支使用应用原生库目录，和/或用加载器探测的名称打包该库。`src/TsubasaSharp.MsQuic.Hosting/MsQuicHostRuntime.cs` 要求 MsQuic 恰为 `2.6.5` 且使用 OpenSSL，并拒绝 Schannel；此门禁必须保留。
6. **路由排除。** QUIC 中继 UDP socket 不得被 VPN 捕获。本切片通过 `VpnService.Builder.AddDisallowedApplication(packageName)` 自排除整个应用，因为 MsQuic 不暴露 socket fd 供 `VpnService.protect()` 使用。接入真实客户端后必须在设备上验证：在默认路由已安装时，中继仍能到达服务器。

## 下一步可执行切片

1. `v1/agent/l3-core` 合并后，用真实的 `TsubasaSharp.L3` 项目取代临时接缝，并围绕 `L3QuicClientSession` 实现生产 `IL3TunClient` 适配器（offer -> `AndroidTunBinder` 于 `beforeConfirm` 中），通过 `TsubasaVpnHost.SetClient` 注入，并为外壳增加真实的连接配置。
2. 增加模拟器/设备集成检查（通过 `adb` 完成 VPN 授权、启动服务、验证 TUN fd 创建与失败关闭错误路径、通知操作）。
3. 在固定的 NDK/OpenSSL 配方下提供并验证 Android MsQuic 2.6.5 OpenSSL 二进制，然后增加安装 Android 工作负载并构建 `TsubasaSharp.Mobile.slnx` 的 CI 作业。
4. 配置发布签名与 Android 13+ 通知权限请求；把剩余共享页面移植到 Android 视图。

---

[English](../en/android-client.md) | **简体中文**
