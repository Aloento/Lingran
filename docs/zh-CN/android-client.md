# Android 客户端

**简体中文** | [English](../en/android-client.md) · [文档索引](index.md)

Android 客户端是基于共享代理 TUN 栈的全局隧道 VPN 客户端。它从应用私有存储加载标准的客户端 version 1 `client.json`，用与 CLI 相同的解析器与策略引擎校验，并在 Android `VpnService` 内运行 `ProxyTunClient`。TCP、UDP 与 ICMPv4/ICMPv6 echo 经同一 `ClientHost` 组合由 StreamCore、FastTCP raw 与 TLS-TCP 承载，执行严格证书校验且没有直连回退。应用以 debug 签名的 APK 分发，不是商店签名发布版本。

## 要求与构建

- Android 8.0（API 26）或更高版本，支持 `arm64-v8a`（android-arm64）与 `x86_64`（android-x64）ABI。目标与编译 SDK 为 37。
- .NET SDK **11.0.101** 与 Android workload、JDK 21、Android NDK 27.2 与 CMake 3.31.6（用于构建本地 MsQuic）。SDK 与 JDK 不提交到仓库。
- 两个 Android ABI 的固定 MsQuic **2.6.5** OpenSSL 库。使用 `scripts/ci/build-msquic-android.sh` 构建；暂存文件位于 `tmp/native-staged/android/<abi>/libmsquic.so`，项目会自动使用，或用 `-p:MsQuicAndroidNativeDir=<dir>` 指定其他目录。源码与固定值见 [MsQuic 来源记录](../legal/msquic-PROVENANCE.md#android-source-build-arm64-v8a-x86_64)。

```bash
export ANDROID_SDK_ROOT=<android-sdk>
export JAVA_HOME=<jdk>
bash scripts/ci/build-msquic-android.sh
dotnet build src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=$ANDROID_SDK_ROOT -p:JavaSdkDirectory=$JAVA_HOME
```

组装 Android 包时，把构建好的 APK 传给 `python packaging/release/package_mobile.py --kind android --apk <debug-signed-apk> --output-dir dist`。脚本会校验 ZIP 完整性与固定的 Android `libmsquic.so` 摘要，并在清单中记录包的签名与验证状态。

## 配置布局

运行时在应用启动时，以及在未安装客户端时按 Start 的情况下，从应用私有文件目录（Android `FilesDir`）加载标准客户端文件：

```text
client.json          共享客户端 v1 文档，tun.mode 为 full
trust-roots.pem      1..32 个公开 CERTIFICATE 块，用作 TLS 信任锚
secrets/<name>       node.credential.kind = "file" 的可选凭据文件
```

- **仅共享 schema：** 加载器使用共享客户端解析器与校验器；没有移动端专用 JSON schema。请配置 `nodes`、凭据、信任与 `tun.mode: "full"`。移动端不支持分流捕获：`mode` 为 `"split"` 的 `tun` 配置段会以 `mobile.config.tun_split_unsupported` 失败（`Split TUN capture is not supported on mobile; the VPN always captures all traffic. Set tun.mode to full or disabled.`）。
- **承载：** 共享 ClientHost 按默认顺序提供 StreamCore、FastTCP raw 与 TLS-TCP；FastTCP raw 需要与桌面端相同的准入密钥与 raw 设备可用性，不可用时警告并跳过。所有启用的承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo。没有任何可用承载时失败关闭；没有直连回退。
- **凭据：** `node.credential.kind: "environment"` 读取进程环境；`"file"` 读取 `secrets/` 下的单个文件名，不得包含分隔符、路径穿越或控制字符。文件必须是常规、非重解析文件，最大 4096 字节，严格 UTF-8，并去除尾部 CR/LF。在存在 Keystore 支持的凭据存储之前，`"store"` 会被拒绝。解析结果必须是规范的 43 字符 bearer 令牌。诊断信息绝不包含令牌或凭据引用名称。
- **信任根：** `trust-roots.pem` 必须是严格 UTF-8（可带 BOM），最大 1 MiB，只包含 1–32 个可成功导入的 PEM `CERTIFICATE` 块。私钥块、额外文本、无效数据或超量块会失败关闭。
- **准备与重载：** 应用的 **导入配置** 区域可接受 `client.json` 文件或粘贴的配置文本，先通过共享解析器校验再写入，只有文档有效时才会原子替换 `client.json`；未通过校验的文档不会改动现有文件。同一区域可用相同的整文件写入方式导入 `trust-roots.pem`（1–32 个公开 `CERTIFICATE` 块，最大 1 MiB）。导入只会写入 `client.json` 与 `trust-roots.pem`；不会导入凭据，凭据必须保留在环境变量或 `secrets/` 中，也没有 Keystore 存储引用。成功导入后应用会请求重新加载配置，但不会在服务运行时替换已安装的客户端：请停止 VPN 并重启应用进程以加载新文件。其他情况下配置在应用启动时加载；你也可通过设备工具放置文件。

## VPN 服务与捕获

- 在应用中按 Start 会通过 `VpnService.prepare` 请求 Android VPN 同意。前台服务（`specialUse`）通过共享代理 TUN 栈创建 TUN，并且只在同意后才运行隧道。
- VPN 始终捕获全部流量。全局捕获安装 `/32` IPv4 与 `/128` IPv6 接口地址及默认路由。失败关闭的 DNS 占位地址 `192.0.2.53`（RFC 5737）作为 VPN DNS 服务器；隧道内捕获的发往 UDP/53 的 DNS 数据包是普通隧道 UDP 载荷，只经选中的承载传输。不存在 VPN 分流捕获模式，也不存在本地 DNS 代理。
- 应用通过 `AddDisallowedApplication` 把自己排除在 VPN 之外，使自身承载 socket 绕过 TUN，不会回环进入默认路由。服务拥有会话与 TUN，并在 Stop、VPN 撤销与服务销毁时清理。
- 错误配置、认证失败或 TUN 建立失败会立即以错误停止服务。会话故障会关闭或使受影响的流失效；宿主绝不回退到直连。Stop、撤销与销毁会取消进行中的工作，迟到的成功不会发布为运行中的隧道。

## 限制

- Android 客户端仅提供全局隧道 VPN。它不提供分流 TUN 捕获、遗留原始 IP 配置、本地代理监听器或桌面式纯代理模式；`tun.mode: split` 会以 `mobile.config.tun_split_unsupported` 被拒绝。共享 TUN 流水线与平台权限见 [TUN 与 VPN](tun.md)。
- 没有通用配置编辑器、二维码引导、Android Keystore 支持的密钥存储或内置凭据；配置与信任根可按上文从文件或剪贴板导入。已声明 `POST_NOTIFICATIONS`，但尚未实现 Android 13+ 的运行时通知权限请求。
- 不提供 DNS 代理：VPN 使用失败关闭的占位地址而不是系统 DNS。不支持局域网共享或系统代理集成，TUN 也拒绝自定义 DNS 与 `systemProxy.enabled`。
- APK 使用 debug 签名，没有 Play 商店发布签名、Play 上传准备或应用内更新器。
- Android VPN 使用共享的 MsQuic 承载栈与代理 TUN 流水线；托管单元测试不会端到端验证真机 TUN/VPN 路径与提权。真机验证仍待完成。

## 相关页面

- [iOS 客户端](ios-client.md) 中并行的 iOS 全局隧道 VPN 客户端。
- [TUN 与 VPN](tun.md) 中的共享 TUN 流水线、承载与平台要求。
- [安装与运行时要求](install.md) 中的便携归档与移动端打包。
- [安全与信任](security.md) 中的密钥与信任边界。

---

**简体中文** | [English](../en/android-client.md)
