# Android 客户端

**简体中文** | [English](../en/android-client.md) · [文档索引](index.md)

Android 客户端是 L3 VPN 客户端，默认数据面为 **QUIC-L3**，并可通过移动端私有开关显式选择 **ClientHost TUN**。它从应用私有存储加载共享的客户端 version 1 配置，用与 CLI 相同的解析器与策略引擎校验，默认在 Android `VpnService` 内运行真实的 `L3QuicTunClient`（TLS 1.3、标准 ALPN `h3`、StreamCore admission 准入、严格证书校验）。显式选择 `clienthost-tun` 时，只有注册了进程内 `IClientHostTunDispatcher` 工厂才会运行 `ClientHostTunClient`（共享 `ClientHostTunEngine`）；否则回退到已配置的 QUIC-L3 路径并显示可见提示。见[三承载 ClientHost TUN 数据面接入状态](#三承载-clienthost-tun-数据面接入状态)。应用以 debug 签名的 APK 分发，不是商店签名发布版本。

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

运行时在应用启动时，以及在未安装客户端时按 Start 的情况下，从 `files/l3/` 下的应用私有文件加载（先读取数据面开关）：

```text
files/l3/client.json          shared client v1 document; must contain an l3 section
files/l3/trust-roots.pem      1..32 public CERTIFICATE blocks used as L3 TLS anchors
files/l3/secrets/<name>       optional credential files for node.credential.kind = "file"
files/l3/data-plane.json      optional mobile-private data-plane switch (absent = l3-quic)
```

- **仅共享 schema：** 加载器使用共享客户端解析器与校验器；没有移动端专用 JSON schema。`l3.nodeId` 必须引用一个已配置节点，其端点必须是绝对 HTTPS URL。中继地址取节点端点主机（或用于 TLS/SNI 的 `serverName`）；UDP 端口为 `l3.port`。主机名解析为单播地址，优先 IPv4 再 IPv6；IPv4 映射地址会解包；any/未指定、广播与组播结果会以 `mobile.l3.relay_invalid` 失败关闭。
- **数据面开关：** `data-plane.json` 独立于共享客户端 schema，绝不属于共享 `client.json`。缺失文件（或缺失目录）选择默认的 `l3-quic`。存在的文件必须是严格 UTF-8（可带 BOM），最大 4096 字节，且恰好包含 `{"schema":1,"dataPlane":"l3-quic"|"clienthost-tun"}`；未知或重复属性、注释、尾随逗号、无效 UTF-8、畸形 JSON、错误 schema 及其他值都会在安装任何客户端或请求 VPN 同意之前以 `mobile.data_plane.config_invalid`、`config_too_large` 或 `config_unreadable` 失败关闭。应用的导入区域不会导入该开关：请使用设备工具放置，并在修改后重启应用进程。`clienthost-tun` 要求 full 捕获；配合 `l3.capture.mode: "split"` 时以 `mobile.data_plane.capture_invalid` 失败关闭。
- **捕获：** `l3.capture.mode: "full"` 需要 IPv4 与 IPv6 租约，并安装 `0.0.0.0/0` 与 `::/0`，同时使用失败关闭的隧道内 DNS 占位地址 `192.0.2.53`。`l3.capture.mode: "split"` 接受 1–128 条规范且唯一的非默认 CIDR 路由，拒绝 `/0` 与仅 IPv6 的列表，要求至少一条 IPv4 路由，只安装这些路由，只捕获其中出现的地址族，并且不添加 VPN DNS 服务器，因此系统 DNS 保持不变。CONFIRM 前提供的租约必须与捕获计划要求的地址族完全一致，否则不会建立隧道。
- **凭据：** `node.credential.kind: "environment"` 读取进程环境；`"file"` 读取 `files/l3/secrets/` 下的单个文件名，不得包含分隔符、路径穿越或控制字符。文件必须是常规、非重解析文件，最大 4096 字节，严格 UTF-8，并去除尾部 CR/LF。在存在 Keystore 支持的凭据存储之前，`"store"` 会被拒绝。解析结果必须是规范的 43 字符 bearer 令牌。诊断信息绝不包含令牌或凭据引用名称。
- **信任根：** `trust-roots.pem` 必须是严格 UTF-8（可带 BOM），最大 1 MiB，只包含 1–32 个可成功导入的 PEM `CERTIFICATE` 块。私钥块、额外文本、无效数据或超量块会失败关闭。
- **本地运行时预检：** 在安装 QUIC-L3 客户端之前（默认路径、显式 `l3-quic`，或显式 `clienthost-tun` 的回退），加载的运行时必须报告恰好为 MsQuic 2.6.5 OpenSSL。任何失败都会让 VPN 宿主保持失败关闭：不请求同意、不启动服务、不创建 TUN。被选中的 `clienthost-tun` 客户端不使用 MsQuic，会跳过此预检。
- **准备与重载：** 应用的 **导入配置** 区域可接受 `client.json` 文件或粘贴的配置文本，先通过共享解析器校验再写入，只有文档有效时才会原子替换 `files/l3/client.json`；未通过校验的文档不会改动现有文件。同一区域可用相同的整文件写入方式导入 `trust-roots.pem`（1–32 个公开 `CERTIFICATE` 块，最大 1 MiB）。导入只会写入 `client.json` 与 `trust-roots.pem`；不会导入凭据，凭据必须保留在环境变量或 `files/l3/secrets/` 中，也没有 Keystore 存储引用。`data-plane.json` 同样不会被导入，需要单独放置。成功导入后应用会请求重新加载配置，但不会在服务运行时替换已安装的客户端：请停止 VPN 并重启应用进程以加载新文件。其他情况下配置在应用启动时加载；你仍可通过设备工具放置文件。

## VPN 服务与捕获

- 在应用中按 Start 会通过 `VpnService.prepare` 请求 Android VPN 同意。前台服务（`specialUse`）在 OFFER 校验通过后，于会话的 `beforeConfirm` 钩子内使用已接受的 MTU、租约地址、捕获路由与 DNS 计划建立 TUN。
- Full 捕获需要双栈租约，并安装 `/32` IPv4 与 `/128` IPv6 接口地址及默认路由。DNS 占位地址 `192.0.2.53`（RFC 5737）路由进入隧道，L3 服务器策略会丢弃特殊目标，因此 DNS 失败关闭而不会回退。Split 捕获只安装配置的非默认路由与匹配的租约地址族，不配置 DNS 服务器。
- 在显式 `clienthost-tun` 路径上，`AndroidTunBinder.EstablishGlobal` 直接根据校验后的 `MobileGlobalTunPlan` 建立 TUN，不等待 L3 OFFER 或租约：双栈 full 捕获、固定本地文档 IPv4 地址 `192.0.2.2/32` 与计划定义的 RFC 4193 文档 ULA IPv6 地址（`/128`）、两条默认路由、DNS 占位 `192.0.2.53`，以及来自 `l3.requestedMtu` 的 MTU（1280–1500）。同样排除应用自身，因此应用自身流量绕过 VPN。
- 应用通过 `AddDisallowedApplication` 把自己排除在 VPN 之外，使其进程内 MsQuic UDP 中继 socket 绕过 TUN，不会回环进入默认路由。服务拥有会话与 TUN，并在 Stop、VPN 撤销与服务销毁时清理。
- 错误配置、握手/认证失败或 TUN 建立失败会立即以错误停止服务，不重连。运行中会话意外故障时有界重连：至多 3 次尝试，指数退避 1 秒、2 秒、4 秒，上限 15 秒。初始启动与重连都会把 `IClientHostTunClient` 交给平台的 `IClientHostTunPlatform` 全局 TUN 方法；若平台未实现该接口则报错，而不会回退到租约 TUN。Stop、撤销与销毁会及时取消进行中的握手、建立或重连，迟到的成功不会发布为运行中的隧道。

## 三承载 ClientHost TUN 数据面接入状态

- `Lingran.Mobile.Core` 现提供平台无关的 `MobileGlobalTunPlan`、`IClientHostTunDispatcher`/`ClientHostTunDispatcher` 与 `ClientHostTunEngine`。全局计划固定双栈捕获、`0.0.0.0/0` 与 `::/0`，以及失败关闭 DNS 占位 `192.0.2.53`；没有 DNS 代理（`DnsProxyImplemented=false`）。守卫测试比较其路由、DNS 占位与 MTU 同 Android full 捕获计划一致。
- `ClientHostTunDispatcher` 仅把 TUN 端点与调用方取消令牌原样转发到共享 `ClientHost.DispatchTunTcpAsync`、`DispatchTunUdpAsync` 与 `DispatchTunIcmpAsync`；不新增策略、DNS、socket、承载或 DIRECT 回退。`ClientHostTunEngine` 解析 IPv4/IPv6，校验 IP 头、传输层校验和、长度、单播、分片与 MTU；按 UDP 五元组映射到有界 `IEntryUdpFlow` 流表并回写完整 IPv4/IPv6+UDP 响应包。对 ICMPv4/ICMPv6 Echo（type 8/128，code 0），先移除 8 字节 Echo 头再调用 `IEntryIcmpFlow.EchoAsync`，随后按请求的 identifier/sequence 与正确校验和构造 Echo Reply。畸形、超限、分片、被拒绝、不可用、超时、回复过大与无回复均失败关闭，计入可观测计数，绝不回退到其它出口。
- **已显式接线，但不会自动启用：** `AndroidL3ClientRuntime` 在共享客户端之前读取 `data-plane.json`，并以 `l3-quic` 为默认。使用 `clienthost-tun` 且 full 捕获时，只有通过 `AndroidL3ClientRuntime.ConfigureClientHostTunDispatcherFactory` 设置的进程内工厂返回非空 dispatcher，才会组合 `ClientHostTunClient`；`LingranVpnService.AndroidVpnServicePlatform` 实现 `IClientHostTunPlatform`，并通过 `AndroidTunBinder.EstablishGlobal` 建立全局 TUN。`VpnServiceController` 在启动与有界重连时都使用该全局平台，并呈现 `ClientHostTunClient` 的 Starting/Running/终止消息。引擎对 TCP 一律以 `TcpUnsupported` 丢弃，不调用 `DispatchTunTcpAsync`，因为共享 TUN TCP 分派仅支持 IPv4，且尚不存在移动三承载 ClientHost 组合/出口注入。
- **本构建未注册生产 dispatcher：** Android 工厂默认为 null，共享侧也没有移动三承载 host/policy/exit 绑定。使用默认工厂时，有效的 full 捕获 `clienthost-tun` 选择会回退到已校验的 QUIC-L3 路径，并在 Starting、Running 与重连状态后追加这条非敏感提示：`ClientHost TUN data plane is unavailable (no shared three-carrier mobile dispatcher is registered); falling back to the configured L3 path.` 这是唯一的回退，且仅针对该显式选择：没有 DIRECT 或 slow 旁路，不会在已安装客户端启动后回退，畸形/超限/不可读开关文件、split 捕获或无效全局计划也不回退。dispatcher 工厂抛出异常会被视为不可用并产生同一提示。
- 移动侧不伪造、不绕过的共享阻塞：生产 exit 中只有 StreamCore 实现 `IClientHostDirectUdpExit`；没有任何生产 exit（包括 `ClientHostCompositeExit`）实现 `IClientHostDirectIcmpExit`，因此真实宿主上的 ICMP 分派以 `Unavailable` 失败关闭；TLS-TCP 与 FastTCP raw 不提供 UDP/ICMP 出口；共享侧也没有移动三承载 host/policy/exit 绑定。Android/iOS 因此仍不能宣称具备生产三承载全局 TUN。默认启用 dispatcher 前需要共享侧补齐 IPv6 TCP 分派、生产 UDP+ICMP 出口与移动宿主组合。
- 离线覆盖使用 fake dispatcher/TUN 与真实数据包字节：IPv4/IPv6 UDP 往返、ICMPv4/ICMPv6 Echo、校验和、MTU/分片/畸形输入、拒绝无回退、有界与空闲回收流表、同五元组并发、停止/释放清理及故障状态/事件。新增托管测试覆盖 `data-plane.json` 解析与失败关闭、解析器的显式回退提示、全局计划校验，以及 Android `ClientHostTunClient` 生命周期（启动、建立中停止、故障、重启、释放、有界重连与所需全局平台）。这些均为使用 fake 的托管代码测试，不构成真机、模拟器或三承载端到端连通性声明。

## 限制

- 这只是 L3 客户端：不提供本地代理监听器或桌面式代理配置；它需要 `l3` 配置与共享的 L3 服务器。
- 默认 Android 客户端仍是 QUIC-L3 单一数据面，不是三承载全局 TUN 客户端。显式 `clienthost-tun` 只有由共享移动宿主提供进程内 dispatcher 时才能运行 `ClientHostTunClient`；本构建未注册任何 dispatcher，因此会带提示回退到 QUIC-L3。引擎内 TCP 失败关闭、无 DNS 代理，且共享侧尚缺 IPv6 TCP 分派、生产 UDP/ICMP 出口与移动宿主组合。由于应用将自身包排除在 VPN 之外，应用自身流量会绕过 VPN。
- 没有通用配置编辑器、二维码引导、Android Keystore 支持的密钥存储或内置凭据；配置与信任根可按上文从文件或剪贴板导入。已声明 `POST_NOTIFICATIONS`，但尚未实现 Android 13+ 的运行时通知权限请求。
- 不提供 DNS 代理：full 捕获使用失败关闭的占位地址，split 捕获继续使用系统 DNS。不支持局域网共享、仅 IPv6 的 OFFER 或系统代理集成。
- APK 使用 debug 签名，没有 Play 商店发布签名、Play 上传准备或应用内更新器。
- Windows、Linux 与 macOS 桌面 L3 配置与网关细节见 [QUIC-L3 宿主](l3-host.md)指南。

## 相关页面

- [iOS 客户端](ios-client.md) 中并行的 iOS 分组隧道客户端。
- [QUIC-L3 宿主](l3-host.md) 中的共享 L3 协议与宿主要求。
- [安装与运行时要求](install.md) 中的便携归档与移动端打包。
- [安全与信任](security.md) 中的密钥与信任边界。

---

**简体中文** | [English](../en/android-client.md)