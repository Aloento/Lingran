# Android 客户端基础

[English](../en/android-client.md) | **简体中文** · [文档索引](index.md)

> [!NOTE]
> **状态：构建已验证的脚手架，原生运行时已通过静态验证，尚未做运行时验证。** Release APK/AAB 产物可构建并通过签名/对齐/清单检查，共享移动核心单元测试通过。固定的 MsQuic 2.6.5 OpenSSL 源码构建现已为 arm64-v8a 与 x86_64 产出通过静态验证的 `libmsquic.so`；暂存后会打包进 APK。但应用尚未在设备或模拟器上启动，原生库尚未在运行时加载，尚未在 Android 上建立任何 VPN 会话，且此构建未接入共享 L3 客户端（VPN 启动路径按失败关闭处理）。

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
| 原生 NDK / CMake | Android NDK `27.2.12479018`（r27c）与 SDK CMake `3.31.6`（Ninja），仅用于从固定源码构建 `libmsquic.so`（托管 APK 构建不需要） |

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

可选的原生运行时暂存（二进制由固定配方 [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build) 在本地构建，不提交到仓库；Android 项目会自动拾取 `tmp/native-staged/android/<abi>/libmsquic.so`）：

```powershell
python scripts/ci/stage-msquic.py --rid android-arm64 --archive <built-arm64-libmsquic.so> --out-dir tmp/native-staged/android/arm64-v8a
python scripts/ci/stage-msquic.py --rid android-x64 --archive <built-x86_64-libmsquic.so> --out-dir tmp/native-staged/android/x86_64
dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=$sdk -p:JavaSdkDirectory=$jdk
```

通过 `-p:MsQuicAndroidNativeDir=<dir>` 可指定其他暂存根目录。`stage-msquic.py` 会按 `native/msquic/manifest.json` 校验所提供文件的大小与 SHA-256；对 source-build RID 未提供 `--archive` 时会失败关闭。

## 项目

| 项目 | 职责 |
| :--- | :--- |
| [TsubasaSharp.Mobile.Core](../../src/TsubasaSharp.Mobile.Core/TsubasaSharp.Mobile.Core.csproj) | 平台无关的移动契约与基于 fd 的 TUN 数据包设备：`IL3TunClient`、`UnavailableL3TunClient`、`VpnTunnelOffer`、`VpnTunnelPlan`、`PosixTunDevice`，以及临时的本地 `TsubasaSharp.L3.IL3TunDevice` 接缝。 |
| [TsubasaSharp.Mobile.Android](../../src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj) | Avalonia.Android 单视图外壳、带 VPN 授权的 `MainActivity`、`TsubasaVpnService` 前台服务、`AndroidTunBinder`（`VpnService.Builder` -> fd）、平台 UI 状态，以及为已暂存 `libmsquic.so` 添加的可选 `AndroidNativeLibrary` 项。 |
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
- `dotnet build src/TsubasaSharp.Mobile.Android/TsubasaSharp.Mobile.Android.csproj -c Release ...`：**0 警告，0 错误**。未暂存原生库时：2:10.64，`to.aloen.tsubasasharp-Signed.apk` 59,133,051 字节，`to.aloen.tsubasasharp-Signed.aab` 59,026,750 字节。暂存两个 MsQuic 库后：3:23.07，APK 64,236,808 字节，已签名 AAB 64,131,050 字节。
- Android MsQuic 供给（本切片，仅静态检查）：`stage-msquic.py --check-manifest` 将 `android-arm64` 与 `android-x64` 列为 `source-build` 条目。两个剥离后的库均由固定的 MsQuic `v2.6.5` / OpenSSL `3.5.8-dev` 源码构建，经 manifest 校验后暂存；省略 `--archive` 会失败关闭。`dotnet test tests/TsubasaSharp.MsQuic.Tests/TsubasaSharp.MsQuic.Tests.csproj -c Release`：**18 通过，0 失败，0 跳过**（包含两个新增的 Android/Linux 加载器候选测试）。
- 原生构建验证（两个 ABI）：ELF64 DYN AArch64 / x86-64；SONAME `libmsquic.so`；`DT_NEEDED` 仅 `libdl.so`、`libm.so`、`libc.so`（OpenSSL 静态链接）；每个 LOAD 段 `Align 0x4000`（16 KB）；导出定义符号仅有 `MsQuicOpenVersion@@msquic` 与 `MsQuicClose@@msquic`；无 `EVP_*`/`OPENSSL_*` 导出。详见 [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build)。
- 生成的清单：`minSdkVersion 26`、`targetSdkVersion 37`，包名 `to.aloen.tsubasasharp`，versionName `1.0.0`；权限 `INTERNET`、`FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_SPECIAL_USE`、`POST_NOTIFICATIONS`；`<application android:allowBackup="false">`；启动 Activity `MainActivity`（exported，`@style/MyTheme.NoActionBar`）；服务 `to.aloen.tsubasasharp.TsubasaVpnService` 带 `android:exported="false"`、`android:foregroundServiceType="specialUse"`、`android:permission="android.permission.BIND_VPN_SERVICE"`、`PROPERTY_SPECIAL_USE_FGS_SUBTYPE` meta-data 与 `android.net.VpnService` intent filter。
- APK 检查（仅托管脚手架构建）：417 个 zip 条目；`lib/arm64-v8a/` 与 `lib/x86_64/` 各含 `libcoreclr.so`、`libclrjit.so`、`libmonodroid.so`、`libassembly-store.so`、`libSystem.*.Native.so`、`libSkiaSharp.so`、`libHarfBuzzSharp.so` 与 `libxamarin-app.so`（托管程序集打包在 `libassembly-store.so` 中；自包含）。暂存原生运行时后 APK 有 419 个条目，并额外包含 `lib/arm64-v8a/libmsquic.so`（6,069,672 字节，SHA-256 `9bfb9e6a97882c63064d450f3a3c6b52a7c62e7430532d42c24295edc49509c4`）与 `lib/x86_64/libmsquic.so`（6,465,424 字节，SHA-256 `6b7d118a5e0d0d7aedb3ebd40509a6de547611f8bf54c4cbca80d8cae8fc0a75`），解包后哈希不变；OpenSSL 位于 `libmsquic.so` 内部，不存在 `libssl`/`libcrypto` 条目。
- `apksigner verify --verbose --print-certs`：APK Signature Scheme v2 与 v3 验证通过；签名者 `CN=Android Debug, O=Android, C=US`（默认调试密钥库；尚未配置发布签名）。
- 对 APK 执行 `zipalign -c -P 16 -v 4`：`Verification successful`（16 KB 页对齐）。
- 未验证：从 APK 加载原生库与 `MsQuicOpenVersion`/2.6.5 运行时门禁、安装/启动、Android 上的 UI 渲染、VPN 授权对话框、前台服务/通知行为、`VpnService.Builder.establish()`、POSIX TUN 读写、真实 L3 协商。没有可用的模拟器包、系统镜像或已连接设备，且此主机禁用了固件虚拟化（`adb devices` 为空）。

## 构建集成说明

- `Desktop.Core` -> `Desktop.Runtime` -> `RuleSets.Feed` -> `RuleSets.Tool`（一个通过 `InternalsVisibleTo` 当作库使用的 `Exe` 项目）先触发 `NETSDK1150`（自包含 Android 应用引用框架依赖可执行文件），随后触发 `NETSDK1047`（RID/SelfContained 流入可执行文件）。`TsubasaSharp.RuleSets.Tool.csproj` 现声明 `<IsRidAgnostic>true</IsRidAgnostic>` 与 `<ShouldBeValidatedAsExecutableReference>false</ShouldBeValidatedAsExecutableReference>` 并附说明注释。工具自身的构建/发布不受影响；已运行 `RuleSets.Tool.Tests` 与 `RuleSets.Feed.Tests` 确认。
- `TsubasaSharp.Auth` 为服务端处理器携带 ASP.NET Core 共享框架引用；它会传递流入 Android 应用，而 Android 没有 `Microsoft.AspNetCore.App` 运行时包（`NETSDK1082`）。Android 项目含目标 `RemoveServerFrameworkReference`，在 `AddTransitiveFrameworkReferences` 之后、`ResolveFrameworkReferences` 之前移除传递的 `FrameworkReference`。移动端代码不使用 ASP.NET Core 类型。
- Release APK/AAB 使用自动生成的调试密钥库签名。发布前需配置正式密钥库。

## Android 上的 MsQuic 2.6.5 OpenSSL：固定原生供给与剩余阻塞

`native/msquic/manifest.json` 以 `source-build` 工件固定 `android-arm64` 与 `android-x64`；二进制不提交。每个条目固定剥离后 `libmsquic.so` 的大小/SHA-256，以及固定的 MsQuic/OpenSSL 源码、NDK/CMake 版本与 API 级别；完整配方见 [native/msquic/PROVENANCE.md](../../native/msquic/PROVENANCE.md#android-source-build)。`stage-msquic.py --archive <已构建文件>` 会先按 manifest 校验本地构建文件再暂存；未提供 `--archive` 时失败关闭。

- **构建**：MsQuic `v2.6.5`（commit `a184457bfdc955bf06591583e8b95e0c84267bcb`），OpenSSL commit `453eaaa9e6bb1304730abacfbb73d51868cb6ab9`（`3.5.8-dev`），NDK `27.2.12479018`，CMake `3.31.6`，`ANDROID_PLATFORM=android-26`，以静态 `-fPIC` 方式将 OpenSSL 链接进 `libmsquic.so`，`-Wl,-z,max-page-size=16384`，`llvm-strip --strip-unneeded`。
- **API 26 变通**：`src/platform/selfsign_openssl.c` 使用 `glob`/`globfree`，而 Bionic 仅从 API 28 起声明/导出它们。构建以 `-Dglob(...)=1 -Dglobfree(...)=((void)0)` 编译掉这两处调用；不修改任何 MsQuic 源文件。客户端不使用自签名；Android API < 28 上的服务端自签名在上游加保护或 minSdk 提升到 28 前不受支持。
- **静态验证**：两个 ABI 均为 ELF64 DYN（AArch64 / x86-64），SONAME 为 `libmsquic.so`，`NEEDED` 仅 `libdl.so`、`libm.so`、`libc.so`；每个 LOAD 段按 `0x4000`（16 KB）对齐；导出定义符号仅有 `MsQuicOpenVersion@@msquic` 与 `MsQuicClose@@msquic`，无 `EVP_*`/`OPENSSL_*` 导出。
- **打包**：`TsubasaSharp.Mobile.Android.csproj` 为 `tmp/native-staged/android/arm64-v8a/libmsquic.so` 与 `.../x86_64/libmsquic.so` 添加可选 `AndroidNativeLibrary` 项（可覆盖 `MsQuicAndroidNativeDir`）。两者均暂存后，Release APK 含这两个条目且哈希与 manifest 一致，并通过 `zipalign -c -P 16 4` 与 APK 签名方案 v2/v3 验证。
- **加载器**：`MsQuicApi.GetLibraryCandidates` 增加了显式 Android 分支，只探测 `libmsquic.so`（不探测未打包的带版本名 `libmsquic.so.2`）；`TryLoadLibrary` 传入 `OperatingSystem.IsAndroid()`。`tests/TsubasaSharp.MsQuic.Tests/MsQuicAndroidLoaderTests.cs` 中的单元测试固定了 Android 与 Linux 候选列表。`MsQuicHostRuntime` 仍要求恰好 2.6.5 OpenSSL 并拒绝 Schannel。

剩余阻塞 / 未验证：

1. **无运行时验证**：无可用设备或模拟器（`adb devices` 为空；固件虚拟化关闭）。在 Android 上从 APK 原生库目录加载 `libmsquic.so`、`MsQuicOpenVersion`/API 表打开、2.6.5 运行时门禁、QUIC/TLS 握手及所有 VPN/TUN 行为均未验证。
2. **供给仅为本地构建**：原生二进制不提交，Android 构建配方尚未接入 CI。未来 CI 作业需安装 NDK `27.2.12479018` + CMake `3.31.6`、构建固定源码（或消费经批准工件库）、通过 `stage-msquic.py` 暂存，再构建移动解决方案并校验 APK。PROVENANCE 中的 Windows Perl 变通仅限主机；Linux CI 无需复制 Perl 模块。
3. **许可声明**：MsQuic（MIT）与 OpenSSL（Apache-2.0）声明已固定在 `native/msquic/` 下，但 APK 尚未内置许可声明文件或界面。
4. **路由排除**：QUIC 中继 UDP socket 不得被 VPN 捕获。本切片通过 `VpnService.Builder.AddDisallowedApplication(packageName)` 自排除整个应用，因为 MsQuic 不暴露 socket fd 供 `VpnService.protect()` 使用。接入真实客户端后必须在设备上验证：在默认路由已安装时中继仍能到达服务器。
5. **真实 L3 客户端尚未接入**：VPN 启动路径仍使用 `UnavailableL3TunClient` 并失败关闭；`L3QuicClientSession` 集成待 `v1/agent/l3-core` 合并。


## 下一步可执行切片

1. `v1/agent/l3-core` 合并后，用真实的 `TsubasaSharp.L3` 项目取代临时接缝，并围绕 `L3QuicClientSession` 实现生产 `IL3TunClient` 适配器（offer -> `AndroidTunBinder` 于 `beforeConfirm` 中），通过 `TsubasaVpnHost.SetClient` 注入，并为外壳增加真实的连接配置。
2. 增加模拟器/设备集成检查：加载 `libmsquic.so` 并核对 2.6.5 OpenSSL 运行时门禁、打开 QUIC/TLS 连接、通过 `adb` 完成 VPN 授权、启动服务、验证 TUN fd 创建与失败关闭错误路径、通知操作，以及应用自身被排除在隧道之外。
3. 增加移动 CI：安装 Android 工作负载、NDK `27.2.12479018` 与 CMake `3.31.6`，重新构建并暂存固定的 Android MsQuic 库，构建 `TsubasaSharp.Mobile.slnx`，并校验 APK 原生条目、签名与 16 KB 对齐。
4. 配置发布签名、内置 MsQuic/OpenSSL 许可声明、实现 Android 13+ 通知权限请求；把剩余共享页面移植到 Android 视图。

---

[English](../en/android-client.md) | **简体中文**
