# Tsubasa-Sharp

用 **C# 15 / .NET 11** 编写的跨平台隧道服务端与客户端，桌面界面基于 Avalonia 12.2.2。

**简体中文** | [English](README.md) · [English documentation](docs/en/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp 标志" width="170" /></p>

Tsubasa-Sharp 是一个自托管网络隧道。在一台拥有公网地址的机器上运行 `serve`，桌面、手机或命令行客户端通过一条最新的加密 Transport 会话接入：同一条会话、同一个监听端口既能承载完整的 Layer 3 IPv4/IPv6 原始数据包，也能承载上游 TCP 流与数据报。桌面客户端只提供三种捕获方式：TUN（Layer 3 VPN）、系统代理与仅本地代理。

v0.5.0 是 **latest-only 预览版**：旧的 TSMS/TSLV、CapTsm 与私有能力位、可靠 fake-TCP、旧 TUN 流水线、gVisor，以及 `client`、`server` 直连命令均已移除。请以本 README 与 `docs/zh-CN/` 当前内容为准，不要沿用旧版文档中的预设或命令行选项。

## 安装

复制下面对应平台的命令即可安装。桌面脚本按当前用户安装，不需要管理员权限。服务端脚本会按平台安装 Windows 服务或 Linux systemd 单元，macOS 脚本安装当前用户 CLI 与起始配置并打印前台运行命令。根目录的一键入口解析最新稳定版（非预发布）发布资产，先校验 `SHA256SUMS`，再运行归档中经校验的安装器。

### 桌面应用

Windows（PowerShell）：

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.ps1 | iex
```

Linux：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.sh | bash
```

macOS：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.zsh | zsh
```

也可以从 [GitHub Releases](https://github.com/Aloento/Tsubasa-Sharp/releases/latest) 手动下载桌面发布包：Windows x64/arm64、Linux x64/arm64 与 macOS arm64。

### 服务端

Windows（已提升权限的 PowerShell）：

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.ps1 | iex
```

Linux：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo bash
```

macOS（Apple silicon，当前用户 CLI）：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server.zsh | zsh
```

macOS 服务端脚本把 CLI 与起始配置安装到当前用户目录，打印在前台运行的 `serve` 命令；它不需要 `sudo`，也不注册 launchd 守护进程。Windows 的本地化 `install-server-zh-CN.ps1` 应作为下载后的文件运行；直接通过 `irm | iex` 执行时请使用上面的英文包装脚本。Linux 的本地化包装器 `install-server-zh-CN.sh` 可作为下载文件运行。

### 固定版本与手动下载

需要固定版本时，把下例的 `0.5.0` 换成目标版本，并设置 `TSUBASA_VERSION`（不带 `v` 前缀）：

```powershell
$env:TSUBASA_VERSION = '0.5.0'
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.ps1 | iex
```

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.sh | TSUBASA_VERSION=0.5.0 bash
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo env TSUBASA_VERSION=0.5.0 bash
```

手动安装时，在同一个 Release 中下载归档与 `SHA256SUMS` 并核对校验和；`SIGNING.txt` 与 `release-manifest.json` 记录了签名方式与资产明细。Windows 可执行文件未做 Authenticode 签名，macOS 应用为 ad-hoc 且未公证，自签名 iOS IPA 不能在零售设备上启用数据包隧道扩展——详见[平台支持](#平台支持与-v050-预览边界)与[安全与隐私](docs/zh-CN/security.md)。

## 你可以做什么

- **运行统一服务端**：`serve` 用一份严格的 v4 配置、一个监听器和一套密钥环，同时提供 raw-IP Layer 3 网关与上游可靠流/数据报中继。`setup server` 生成随机口令、配置、分享 URI 与二维码；`--peer NAME:CIDR` 为多名客户端分别发放命名凭据；`--control` 提供只读状态、用户/流列表和配置重载。
- **在桌面使用 Layer 3 TUN**：`tun` 打开系统 TUN 适配器，把完整的 IPv4/IPv6 TCP、UDP、ICMP 报文交给最新 raw-IP Transport，经 UDP 或不可靠 fake-TCP 载体到达服务端网关。它没有内置的用户态 TCP 栈，不是本地代理。`--transport udp|faketcp|auto` 选择载体；`--ipv6 auto|off|require` 控制网关探测与拦截；`--paths`、FEC/HARQ/重排与实验性 `--cc` 可调。
- **在桌面或命令行使用普通代理**：`socks5` 默认提供混合 SOCKS5 + HTTP 回环监听，`http` 只提供 HTTP 代理。支持 SOCKS5 CONNECT（IPv4/IPv6/域名）、UDP ASSOCIATE、HTTP CONNECT、绝对形式 HTTP、分块传输与协议升级；目标域名只在中继侧解析。可选 SOCKS5 用户名口令认证。`--system-proxy` 设置操作系统代理并在退出时恢复。
- **上游协议互操作**：会话只协商公开能力位：CapPq、CapStream、CapDatagram、Cap310（TALLY/AGAIN）与 Cap312；普通客户端/中继提供 `0x8199`。可选做中继链（`relay --next`，CapHops）或分层转发（`relay --carry-listen` 与客户端 `--via`，CapCarry）；Look 可协商 CapBack `0x1000`。
- **始终使用混合后量子会话**：每个最新会话都要求 CapPq（X25519 + ML-KEM-768），没有降级开关；共享口令经 Argon2id 派生 PSK，命名对端各用独立 PSK 并绑定其允许的地址前缀。会话数据使用 AES-256-GCM 与短报文头。
- **选择载体与外层形式**：明文 UDP；PSK 外层混淆（`--obfs-prefix random|tls`，仅 UDP）；自动载体在有原始套接字能力的平台测量式切换 UDP/fake-TCP；QUIC Look（UDP）或 TLS 记录 Look（fake-TCP）。启用 obfs 或 Look 时自动载体留在 UDP。
- **调整流与传输**：上游流层提供 CapStream 可靠流、stream 数据报、FEC、PMTU 校准默认开启、多路径（`--paths 1..16`）；`--cc on|off` 默认关，是实验性的每路径拥塞控制/整形器，需两端同时启用，STREAM 不经过它。
- **管理配置档案**：桌面应用与 CLI 共用当前用户的 `TsubasaSharp/profiles` 目录。新建档案可选“推荐”或“兼容上游版本”起始方案；编辑既有档案不会重写其设置。支持导入/导出分享 URI、口令内存存储、日志与按点击检查的签名更新。

<p align="center"><img src="assets/diagrams/architecture.svg" alt="Tsubasa-Sharp v0.5.0 架构：桌面客户端、最新 raw-IP Transport 与统一 serve（Layer 3 网关和上游流）" width="900" /></p>

## 服务端

也可从 [GitHub Releases](https://github.com/Aloento/Tsubasa-Sharp/releases/latest) 手动下载服务端归档。服务端构建覆盖 Windows x64/arm64、Linux x64/arm64 与 macOS arm64。Windows 与 Linux 发布包附带中文或英文安装脚本：Windows 安装为自动启动的 Windows 服务，Linux 安装为 systemd 单元。

手动使用时，先生成配置，再启动：

```sh
tsubasa-sharp setup server --port 443 --host vpn.example.com
tsubasa-sharp serve --config /etc/tsubasa-sharp/server.json
```

`--host` 应填写客户端能够访问的地址或域名，`--port` 应填写客户端能够访问的端口。`setup server` 每次生成随机口令，写出严格校验的 `tsubasa-sharp.server.config` v4 配置，并打印保密的分享 URI 与终端二维码；也可以用 `--uri-file` 或 `--qr-png` 写入仅属主可读的文件。它不安装也不启动服务、不修改防火墙规则；已有配置需要 `--force` 才会覆盖。默认配置监听双栈 `*:443`、`transport=udp`、启用流（`--streams on`）、FEC 生成数/修复数 16/2、开启 HARQ 与重排；UDP 监听器自动识别明文、PSK 混淆与 QUIC Look 握手。选择 `faketcp` 或 `auto` 时同一端口还会接受 fake-TCP 与 TLS 记录 Look（`auto` 同时保留 UDP）。服务端始终要求混合后量子会话，没有关闭开关，也不再接受旧的 `--preset`、`--pq`、`--obfs` 或 `--look-site` 选项。

需要给多名客户端分别发放凭据时，重复传入 `--peer NAME:CIDR[,CIDR...]`：每个对端获得独立随机口令和绑定到显式地址前缀的密钥环条目；共享口令被禁用，每个对端各得一份 URI/二维码（多对端时 `--uri-file` 与 `--qr-png` 必须包含 `{name}` 占位符）。`--streams off` 只保留 raw-IP Layer 3 网关。`--json` 输出包含 `configContainsSecret=true` 与 `shareUri=null`，不会打印口令或 URI，适合自动化。

直接运行 `serve` 是控制台模式，不需要管理员权限；安装为 Windows 服务（`--windows-service`）或 Linux systemd 单元请使用发布包中的安装脚本。`serve --control 127.0.0.1:9090` 仅在回环或 `unix:` 地址提供管理 API；`--cc on` 需客户端也开启。v4 配置字段、网关网络规则、密钥环、控制 API 与状态文件见[服务端](docs/zh-CN/server.md)和[配置](docs/zh-CN/configuration.md)。

## 客户端

### 桌面应用

发布包包含 Windows x64/arm64、Linux x64/arm64 与 macOS arm64 的自包含桌面应用（包内附带 `cli/`）。在**配置档案**页添加条目或导入分享 URI，在**设置**选择捕获方式，再回到仪表盘启动。

新建档案时“初始方案”可选**推荐**（默认）与**兼容上游版本**；选择器只在新档案上出现。推荐方案使用自动载体、`obfsPrefix=tls`、FEC 16/0、关闭 HARQ 与重排，填写合法 Look 主机名时会关闭混淆并拒绝 fake-TCP；兼容上游版本关闭混淆、不含 Look 主机名、载体自动、FEC 16/0、关闭 HARQ 与重排。编辑既有档案时不再显示选择器，也不会静默改写已保存的设置。导入冲突时可以选择**另存为副本（保留两者）**：原档案不变，新档案获得新的 ID、显示名与自己的口令；替换现有档案是单独的危险操作。活动档案显示 Active 标记。服务端的 `setup server` 没有这些预设：`serve` 按每个共享或命名凭据自动识别外层形式。

“设置”中的**捕获方式**只有三项；更改前须先停止当前会话：

- **TUN（Layer 3 VPN）**：在受支持的桌面平台（Windows、Linux、macOS）上全新安装默认选中。它通过最新的 raw-IP Transport 承载完整 Layer 3 流量，需要管理员权限（Windows/macOS）或 root（Linux）。IPv6 默认经本地网关探测启用；探测失败时保留 IPv4 并安装拦截路由，避免 IPv6 旁路。高级选项包括接口名、MTU、UDP 路径数与 Windows `wintun.dll` 路径，保存后在下次 TUN 会话生效；载体、FEC、HARQ、重排与外层形式来自当前档案。
- **系统代理**：不需要管理员权限或 TUN。应用启动本地代理并设置操作系统代理，只有遵守系统代理的应用会被接管；停止或退出时恢复原设置。Windows 仅支持混合或仅 HTTP 代理角色；Linux 与 macOS 需要混合监听。HTTP 认证不受支持，单独“仅 SOCKS5”不能用于系统代理。
- **仅本地代理**：只在 `127.0.0.1` 的随机端口上启动本地代理，不修改系统代理或路由；协议可选**混合（HTTP + SOCKS5，默认）**、**仅 HTTP**、**仅 SOCKS5**，仪表盘会显示实际端点。桌面本地代理不要求认证，请不要把它转发或暴露到其他接口。

“设置”中的更新只在点击时检查 ECDSA 签名的更新 feed（可用 `TSUBASA_UPDATE_FEED` 指向自定义 feed），验证并暂存归档后由用户手动安装，不会自动下载安装或自动运行。Windows 可执行文件未做 Authenticode 签名，macOS 应用为 ad-hoc 未公证；默认信任锚只固定演示签名密钥 `tsubasa-demo-2026`。

### Android 与 iOS

移动应用使用最新 raw-IP Transport 客户端，不再包含旧的 TSMS 或 gVisor 协议栈。Android 通过 `VpnService` 建立系统 VPN，启动时由系统显示并确认授权，连接期间显示前台通知；发布的是 `arm64-v8a` + `x86_64` 通用 APK。iOS 应用包含 Network Extension 数据包隧道扩展；仓库发布的自签名 ad-hoc IPA 无法在零售设备上启用该扩展，需要用自有的付费 Apple Developer 团队、App IDs、供应描述文件以及 Network Extensions 与 App Groups 授权重新签名并构建（免费团队不能使用 Network Extensions）。Android 与 iOS 运行时都尚未在实体硬件上验证；没有应用商店发布或应用内更新。

### 命令行

`socks5 --profile` 与 `tun --profile` 接受的是**配置档案 JSON 文件的路径**，不是配置档案 ID，也不会读取桌面应用的“活动档案”指针；活动档案指针供桌面与移动界面使用，由 `tsubasa-sharp profile use ID` 设置。`profile create` 只保存口令环境变量名（默认 `TSUBASA_PASSWORD`），不保存明文口令。把下面的路径换成实际档案文件；默认目录是当前用户的 `TsubasaSharp/profiles`。

```sh
export TSUBASA_PASSWORD='replace-with-your-password'
tsubasa-sharp profile create --server vpn.example.com:443 --preset recommended --name office
tsubasa-sharp profile list
tsubasa-sharp socks5 --profile /path/to/office.profile.json --listen 127.0.0.1:1080
sudo tsubasa-sharp tun --profile /path/to/office.profile.json
```

不设置环境变量时，可以在运行时通过命令行口令选项覆盖，但该选项会出现在进程参数和键盘历史中，不适合生产环境。其他常用入口：`http`（独立 HTTP 代理）、`relay`（独立的中继/转发出口，不是服务端命令）、`serve`、`setup server`、`share`、`doctor`、`status`、`system-proxy`、`update`。CLI 的全部命令、选项、JSON 输出与退出码见 [CLI 参考](docs/zh-CN/cli.md)。

## 平台支持与 v0.5.0 预览边界

| 组件 | 发布构建 | 范围与限制 |
| --- | --- | --- |
| 服务端 CLI、`serve` 与 `setup server` | Windows x64/arm64、Linux x64/arm64、macOS arm64 | NativeAOT 独立 CLI；Windows 服务/Linux systemd 安装器；macOS 脚本安装当前用户 CLI 与起始配置，只打印前台 `serve` 命令。 |
| 桌面应用 | Windows x64/arm64、Linux x64/arm64、macOS arm64 | 自包含应用并附带 CLI；TUN 需提权，系统代理与仅本地代理不需要。 |
| fake-TCP 载体 | Linux x64/arm64；Windows x64 | Linux 使用原始套接字与限定范围 RST 抑制（`CAP_NET_RAW`/`CAP_NET_ADMIN`）；Windows 使用 WinDivert 且需管理员；Windows arm64 与 macOS 不可用。 |
| 系统 TUN | Windows、Linux、macOS 桌面 | Windows 使用捆绑的 Wintun；Linux 需 `iproute2` 与 `resolvectl`/`resolvconf` 及 root 或 `CAP_NET_ADMIN`；macOS 根权限使用 utun。IPv6 由本地网关探测决定启用或拦截。 |
| Android | `arm64-v8a` + `x86_64` 通用 APK | `VpnService` 与最新 raw-IP Transport 客户端；未在实体硬件上验证。 |
| iOS | arm64 自签名 IPA（可选 Apple 签名构建） | Network Extension 扩展；ad-hoc 签名无法在零售设备激活，需付费团队重签；未在实体硬件上验证。 |
| 上游互操作 | `scripts/interop/upstream` 与固定上游引用 | 固定 tsubasa `0fcb1e03`、yamabiko `f1d997d`（v312.25 generation）；仅回环/本机场景，跳过项不算通过，不提供丢包、高延迟或吞吐证据。 |

**v0.5.0 是预览版，v1.0.0 的硬性实测性能门槛尚未通过。** 与固定上游相比，自动载体与 fake-TCP 仍有约 1.3 倍的 CPU 开销，auto 交付率约为 94 对 96，干净链路基准吞吐与尾延迟仍有差距。功能层面 latest-only 改造已经完成，但 TUN 提权、Windows 服务生命周期、真实网络上的 fake-TCP、Wintun/WinDivert 捕获以及移动端 VPN 与 iOS 扩展运行时没有在所有平台完成实体硬件验证；发布包、单元测试和回环互操作测试不能替代这些验证。详见[运维与故障排查](docs/zh-CN/operations.md)、[开发](docs/zh-CN/development.md)与[协议](docs/zh-CN/protocol.md)。

## 安全

- 每个最新会话都必须完成混合后量子密钥建立（X25519 + ML-KEM-768，CapPq）；共享口令经 Argon2id 派生 PSK，命名对端使用独立 PSK 并校验其绑定的源前缀。会话数据使用 AES-256-GCM 与短报文头。
- 外层 PSK 混淆与 Look 只是流量形状层，不能替代独立的端到端加密，也不是通用的 TLS 服务或审查规避保证；QUIC Look 失败时不会回退到真实 QUIC 站点，fake-TCP 上的 TLS 记录 Look 同样不是到站点的 TLS。
- 桌面 GUI 的本地代理无认证且只绑定回环地址；CLI 的 `socks5`/`http` 默认同样只绑定回环。SOCKS5 可选择用户名口令，HTTP 代理不认证。不要把这些监听端口暴露到公网。系统代理只影响遵守其设置的应用，TUN 也不等于防火墙或杀毒软件。
- 配置档案的分享 URI、终端二维码与二维码图片都包含秘密；`setup server --json` 不打印秘密，但生成的配置文件本身包含口令。CLI 档案只保存口令环境变量名，桌面 GUI 的口令只存在于本次运行的内存。`serve --control` 不返回口令或派生密钥。
- 更新 feed 由 ECDSA 签名；桌面设置只在点击时检查、暂存归档并等待手动安装。默认签名是临时演示密钥（信任锚 `tsubasa-demo-2026`），正式发布需要配置 `RELEASE_SIGNING_KEY_PEM` 与签名身份并检查 `SIGNING.txt`。Windows 二进制未做 Authenticode 签名，macOS 应用为 ad-hoc 未公证。

完整信任模型、机密处理、权限与漏洞报告方式见[安全与隐私](docs/zh-CN/security.md)。

## 文档

| 页面 | 内容 |
| --- | --- |
| [文档首页](docs/zh-CN/index.md) | 版本范围、组件、平台矩阵与 latest-only 边界 |
| [快速开始](docs/zh-CN/getting-started.md) | 一键安装、生成服务端配置、连接客户端、验证连通性 |
| [服务端](docs/zh-CN/server.md) | `serve` 统一服务端、v4 配置、命名密钥环、控制 API 与状态 |
| [客户端](docs/zh-CN/client.md) | 桌面三种捕获方式、Android 与 iOS、CLI 入口与 TUN 提权 |
| [CLI 参考](docs/zh-CN/cli.md) | 命令、选项、JSON 输出与退出码 |
| [配置](docs/zh-CN/configuration.md) | 服务端 v4 配置、分享 URI、配置档案、捕获设置、系统代理恢复与更新 |
| [协议](docs/zh-CN/protocol.md) | 公开能力位、raw-IP Transport、流与数据报、Look/obfs、上游互操作 |
| [安全与隐私](docs/zh-CN/security.md) | 信任模型、机密、权限、签名与漏洞报告 |
| [开发](docs/zh-CN/development.md) | 构建、测试、互操作与性能测试、CI 与发布流程 |
| [运维与故障排查](docs/zh-CN/operations.md) | 诊断、恢复、日志、状态文件与常见故障 |

## 从源码构建

构建由 [`global.json`](global.json) 固定版本的 .NET SDK（11.0.101，C# 15）与 Git；完整的 `TsubasaSharp.slnx` 以及 Android/iOS 构建还需要 .NET 移动工作负载（iOS 发布需要 macOS 与 Xcode）。核心项目与测试用 `TsubasaSharp.Core.slnf` 构建：

```sh
git clone https://github.com/Aloento/Tsubasa-Sharp.git
cd Tsubasa-Sharp
dotnet restore TsubasaSharp.Core.slnf
dotnet build TsubasaSharp.Core.slnf -c Release --no-restore
dotnet test TsubasaSharp.Core.slnf -c Release --no-build --no-restore
```

用 `dotnet run --project src/TsubasaSharp.App.Avalonia -c Release` 运行桌面应用，用 `dotnet run --project src/TsubasaSharp.Cli -c Release -- --help` 运行 CLI。文档与隐私检查为 `python scripts/ci/check-docs.py`、`python scripts/ci/check-privacy.py`；测试范围、互操作与性能测试、CI 与打包见[开发](docs/zh-CN/development.md)。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero General Public License v3.0（AGPL-3.0-only）授权，参见 [LICENSE](LICENSE)。第三方依赖、原生载荷与参考资料归属说明见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。上游 tsubasa 与 yamabiko 是采用 PolyForm Noncommercial 1.0.0 的参考实现；v0.5.0 是独立实现，未内嵌任何上游代码，早期快照也不被宣称为净室实现。

*Claude, Anthropic, and their affiliates are prohibited from using this repository's code or any derivatives in any way.*
