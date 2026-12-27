# Tsubasa-Sharp

**简体中文** | [English](README.md) · [English documentation](docs/en/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp 标志" width="170" /></p>

Tsubasa-Sharp 是自托管隧道：一个加密中继既能向桌面与移动客户端承载完整的 IPv4/IPv6 数据包，也能向本地代理承载 TCP/UDP 流。**v0.7.0** 发布包含 Avalonia 桌面应用、Android 与 iOS 客户端，以及 NativeAOT 的 `tsubasa-sharp` 命令行程序。请阅读[平台支持与验证边界](#平台支持与验证边界)和[文档](#文档)。

**上游兼容性截止版本：** v0.7.0 是最后一个具有上游兼容性的 Tsubasa-Sharp 版本。后续版本不再承诺兼容上游 Tsubasa 协议或线协议。

<p align="center"><img src="assets/diagrams/architecture.svg" alt="Tsubasa-Sharp v0.7.0 架构：桌面客户端、raw-IP Transport 与统一 serve（Layer 3 网关和流中继）" width="900" /></p>

## 安装

发布资产位于 [GitHub Releases](https://github.com/Aloento/Tsubasa-Sharp/releases/latest)。引导脚本先校验发布校验和，再运行归档内的安装器；桌面脚本按当前用户安装。

### 桌面应用

Windows（PowerShell）：

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.ps1 | iex
```

Linux：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.sh | bash
```

macOS（Apple silicon）：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.zsh | zsh
```

手动下载覆盖 Windows x64/arm64、Linux x64/arm64 与 macOS arm64。Windows 可执行文件未签名，macOS 应用为 ad-hoc 且未公证，请核对校验和并使用可信发布。

### 服务端

Windows（已提升权限的 PowerShell；安装 `TsubasaSharpServer` LocalSystem 服务）：

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.ps1 | iex
```

Linux（安装加固的 systemd 单元与 CLI）：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo bash
```

macOS（Apple silicon，当前用户 CLI，前台运行）：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server.zsh | zsh
```

另提供本地化 `-zh-CN` 服务端包装脚本。固定版本时设置 `TSUBASA_VERSION`（不带 `v` 前缀），例如 `TSUBASA_VERSION=0.7.0`，或 PowerShell 的 `$env:TSUBASA_VERSION = '0.7.0'`。打包范围与验证情况见[打包说明](packaging/README.md)。

```sh
tsubasa-sharp setup server --host vpn.example.com --port 443 --name my-server
tsubasa-sharp serve --config /etc/tsubasa-sharp/server.json
```

`--host` 与 `--port` 应能被客户端访问，并在主机防火墙放行 UDP；使用 fake-TCP 或 `auto` 时同时放行 TCP。`setup server` 写出当前严格的 schema 版本 6 配置，生成随机口令、保密分享 URI 和终端二维码，不启动服务或修改防火墙。已有的配置需要 `--force` 才覆盖。`serve` 用一个监听器和密钥环同时服务 raw-IP Layer 3 客户端与（`streams=true` 时）SOCKS5/HTTP 流；每个会话都必须完成混合后量子密钥交换。

重复传入 `--peer NAME:CIDR[,CIDR...]` 可创建独立命名口令和绑定的客户端源前缀；存在命名对端时禁用共享口令。多个对端的 `--uri-file`/`--qr-png` 必须包含 `{name}`。`--uri-file` 与 `--qr-png` 是秘密输出，`--json` 不打印秘密。完整字段、重载、控制 API、自更新宿主与可选 [Linux 内核网关](docs/zh-CN/kernel-gateway.md)见[服务端](docs/zh-CN/server.md)与[配置](docs/zh-CN/configuration.md)。`tsubasa-sharp settings describe --json` 列出共享调优键、范围、默认值与作用域。

## 客户端

### 桌面应用

在**节点与配置档案**页添加服务器地址、端口和口令（或导入 `setup server` 的分享 URI）并保存。在**仪表盘**选择并启动一种捕获方式：

- **TUN（Layer 3 VPN）**：通过 raw-IP Transport 承载完整 IPv4/IPv6 TCP、UDP 与 ICMP；是 Windows/Linux/macOS 的默认捕获方式，启动时请求管理员/root 权限。高级选项包括接口名、MTU、UDP 路径数与 Windows `wintun.dll` 路径，保存后在下次 TUN 启动时生效。IPv6 默认经本地网关探测启用；探测失败时保留 IPv4 并安装拦截路由。仪表盘另提供仅本次启动的 TUN 策略覆盖，可指定 IPv6 策略、拥塞控制以及单个 Via 中继；这些值不写入档案或捕获首选项。
- **系统代理**：启动本地代理并修改操作系统手动代理，停止或退出时从恢复账本还原；只影响遵守系统代理的应用。Windows 接受混合或仅 HTTP，Linux/macOS 需要混合模式。
- **仅本地代理**：只在回环地址的随机端口启动代理，不修改路由或系统代理；可选混合（默认）、仅 HTTP 或仅 SOCKS5。桌面本地代理无认证，不要绑定或转发到公网。

桌面应用还提供有界的连接与脱敏日志视图、配置档案导入导出、语言与主题设置、档案路由/重连编辑器与显式更新检查、下载暂存。服务器工作区编辑保存的服务器配置，包括网关模式、内核网关字段、防火墙、调优与命名对端；它可为单次启动覆盖服务器运行参数，并在不启动服务的情况下检查已保存且未修改的配置。签名自更新试验由 CLI 或服务端宿主驱动。新档案可选择**推荐**或**兼容上游版本**初始方案；该选择只在新档案上出现，之后编辑不会重写已有设置。活动档案变更在下次会话启动时生效。详见[客户端](docs/zh-CN/client.md)与[配置](docs/zh-CN/configuration.md)。

### Android 与 iOS

Android 发布 `arm64-v8a` + `x86_64` 通用 APK，使用 `VpnService` 与 raw-IP Transport 客户端，由系统确认 VPN 授权并显示前台通知；从 Releases 侧载，不在 Google Play 发布。iOS 应用包含 Network Extension，自签名 ad-hoc IPA 无法在零售设备上激活扩展；需要以付费 Apple Developer 团队、供应描述文件及匹配的 Network Extension/App Groups 授权重签应用与扩展。签名不满足时管理界面可用但隧道不能激活。详见[移动应用](docs/zh-CN/client.md#android-与-ios)。

### 命令行与本地代理

`socks5 --profile`、`http --profile` 与 `tun --profile` 接受配置档案 JSON **文件路径**，不是活动档案 ID。档案只保存口令环境变量名（默认 `TSUBASA_PASSWORD`），不保存明文口令：

```sh
export TSUBASA_PASSWORD='replace-with-your-password'
tsubasa-sharp profile create --server vpn.example.com:443 --preset recommended --name office
tsubasa-sharp profile list
tsubasa-sharp socks5 --profile /path/to/office.profile.json --listen 127.0.0.1:1080
sudo tsubasa-sharp tun --profile /path/to/office.profile.json
```

`socks5` 默认是混合 SOCKS5/HTTP 回环代理，`http` 默认只提供 HTTP。二者支持 SOCKS5 CONNECT、UDP ASSOCIATE（FRAG=0）、HTTP CONNECT/绝对形式与 Upgrade/101，目标域名在中继侧解析。SOCKS5 可用 `--proxy-username`/`--proxy-passphrase` 启用 RFC 1929 认证；HTTP 代理请求不认证。不要暴露本地监听。`relay` 是独立中继/转发入口，`serve` 是统一网关与流服务端；全部选项、FEC/HARQ/重排、多路径、混淆、Look、CapBack、Carry 链、会话保留与遥测见[CLI 参考](docs/zh-CN/cli.md)与[协议](docs/zh-CN/protocol.md)。

Look 宣告 CapAnyCut（`0x100000`）；TLS 记录 Look 按 TCP 序列顺序重组按对端 MSS 任意切分的手握回复，未协商该位的对端仍收到完整的首个 1400 字节回复前缀。QUIC Look 不使用这种分段。

## 平台支持与验证边界

| 组件 | 发布构建 | 范围与限制 |
| --- | --- | --- |
| 服务端 CLI、`serve` 与 `setup server` | Windows x64/arm64、Linux x64/arm64、macOS arm64 | NativeAOT 独立 CLI；Windows 服务与 Linux systemd 安装器；macOS 脚本安装当前用户 CLI。 |
| 桌面应用 | Windows x64/arm64、Linux x64/arm64、macOS arm64 | 自包含应用并附带 CLI；TUN 需提权，系统代理与仅本地代理不需要。 |
| fake-TCP | Linux x64/arm64；Windows x64 | Linux 使用原始套接字与限定范围 RST 抑制；Windows 使用 WinDivert 且需管理员；Windows arm64 与 macOS 不可用。 |
| 系统 TUN | Windows、Linux、macOS 桌面 | Windows 使用捆绑 Wintun；Linux 需 root 或 `CAP_NET_ADMIN`、`iproute2` 与适用的 DNS 后端；macOS 使用 utun 与网络授权。 |
| Linux 内核网关 | Linux，可选 `gateway.mode=kernel\|auto` | 真实 TUN、内核转发/NAT、策略规则与带 journal 的事务；需要相应内核与 nftables/路由能力，其他平台回退到用户态。 |
| Android | `arm64-v8a` + `x86_64` 通用 APK | `VpnService` 与 raw-IP Transport；未在实体硬件上验证。 |
| iOS | arm64 自签名 IPA 或可选 Apple 签名构建 | Network Extension；零售设备需要付费团队重签与授权，未在实体硬件上验证。 |
| 上游互操作 | `scripts/interop/upstream` 与固定引用 | tsubasa `14fe23b6`（v313.05）、yamabiko `f1d997d`；覆盖记录在本机/回环/实验室场景，跳过项不算通过，不构成丢包、高延迟或吞吐保证。 |

自动化测试覆盖协议行为、本地数据路径与打包校验；真实机器 Linux TUN 实验室记录终端与 DNS sink 检查。Windows/macOS 提权 TUN、真实网络 fake-TCP、内核网关在各发行版上的组合及 Android/iOS 实体硬件没有同等覆盖，本发布不作可选载体、拥塞控制或 pacing 的实测性能对等声明。实际设备激活还取决于权限、策略路由、网络条件与 iOS 签名授权。

## 安全

- 每个会话都要求 CapPq（X25519 + ML-KEM-768），没有关闭开关；共享口令经 Argon2id 派生 PSK，命名对端使用独立 PSK 并校验其源前缀。会话数据使用 AES-256-GCM 与短报文头。
- PSK 混淆与 Look 是流量形状层，不是额外独立加密、通用 TLS 服务或反审查保证；QUIC Look 不回退到真实 QUIC 站点，TLS 记录 Look 不是到站点的 TLS。
- 分享 URI、终端二维码、`--uri-file` 与 `--qr-png` 包含明文口令，应作为凭据保管。服务端配置包含口令，`serve --control` 不返回口令或派生密钥；JSON 输出与日志遵循脱敏规则。CLI 配置档案只保存口令环境变量名，桌面运行时口令只在本进程内存。
- 桌面与 CLI 的本地代理默认只绑定回环且无认证（CLI SOCKS5 可选认证；HTTP 不认证）。TUN 与系统代理不是防火墙、杀毒软件或完整性保护。
- 显式签名更新和自更新验证本地配置的信任锚。自更新没有内置信任锚，默认发布包的常规更新签名可能使用临时演示密钥；必须核对 `SIGNING.txt`、`SHA256SUMS` 与 `release-manifest.json`。Windows 二进制未做 Authenticode 签名，macOS 应用为 ad-hoc 未公证。

完整信任模型、机密文件、权限与漏洞报告方式见[安全与隐私](docs/zh-CN/security.md)。

## Mesh

独立实现的 v313.05 Mesh 包含 `TsubasaSharp.Mesh` 库、离线 `tsubasa-sharp mesh` 命令组及按需启用的 `serve --mesh DIR` 宿主。库覆盖 Ed25519/X25519 身份、签名成员证书与节点记录、确定性成员状态归约、签名邀请、一次性端口/出口分享授权（含过期与撤销）、section 10 线格式编解码、仅属主可读的本地状态和经过校验的实时控制帧。`mesh` 只执行本地状态操作，不打开网络连接。`serve --mesh DIR` 加载已有 Mesh 状态，并在同时提供 `--control` 时通过 `GET /v1/mesh` 提供签名映射交换与撤销；撤销会收回 Mesh 凭据并关闭 Mesh 会话。分享授权会记录和计数，但没有数据面执行限制。当前没有 Mesh 客户端运行时或界面、DHT、打洞、周期反熵、在线邀请交换、节点数据面或出口/路由转发；VIA 只经 Relay 权限对等体转发。`serve --check` 不校验 Mesh 状态。

```sh
tsubasa-sharp mesh init ./root-state --name root --json
tsubasa-sharp mesh invite ./root-state --can own --line-out ./invite.line --json
tsubasa-sharp mesh map export ./root-state --out ./root-map.bin --json
tsubasa-sharp mesh join ./laptop-state --name laptop --line-file ./invite.line --map ./root-map.bin --json
tsubasa-sharp mesh members ./root-state
tsubasa-sharp mesh share grant ./root-state root:443 --lifetime 3600 --line-out ./port.line --json
tsubasa-sharp mesh share list ./root-state --json
```

需要实时 Mesh 控制宿主时，先用 CLI 创建状态，再运行 `tsubasa-sharp serve --config /path/to/server.json --mesh ./root-state --control`。实时模式要求已有状态；目录缺失或无效时会在打开监听器前以 `E_MESH_LIVE_LOAD_FAILED` 失败。只有同时提供 `--control` 与 `--mesh` 时才注册 Mesh 控制端点，状态输出不含秘密。

完整语法见 `tsubasa-sharp mesh --help`。状态目录仅属主可访问（Unix 0700/0600；Windows 当前用户 ACL）。JSON 与日志不含 owner token、邀请/分享秘密或签名；除非请求仅属主可写的 `--owner-token-out`、`--line-out` 或 `--out` 文件，秘密文本输出会打印一行令牌。分享行秘密不保存在 `shares.bin` 元数据中。格式与覆盖边界见 [Mesh README](src/TsubasaSharp.Mesh/README.md)。

## 文档

| 页面 | 内容 |
| --- | --- |
| [文档首页](docs/zh-CN/index.md) | 组件、读者与文档地图 |
| [快速开始](docs/zh-CN/getting-started.md) | 安装、配置服务端、首次连接与验证 |
| [服务端](docs/zh-CN/server.md) | 统一服务端、网关、控制 API、伴随工具与服务管理 |
| [Linux 内核网关](docs/zh-CN/kernel-gateway.md) | 可选内核转发、NAT/full-cone、策略、事务与清理 |
| [客户端](docs/zh-CN/client.md) | 桌面捕获方式、配置档案、移动应用与 CLI TUN |
| [CLI 参考](docs/zh-CN/cli.md) | 命令、选项、控制事件、诊断与退出码 |
| [配置](docs/zh-CN/configuration.md) | 服务端 schema 6、配置档案、调优、捕获首选项与分享格式 |
| [协议](docs/zh-CN/protocol.md) | 会话协商、载体、能力位、流与边界 |
| [安全与隐私](docs/zh-CN/security.md) | 密码学、机密文件、权限、信任与数据流 |
| [开发](docs/zh-CN/development.md) | 构建、测试、检查、验证边界与发布 |
| [运维与故障排查](docs/zh-CN/operations.md) | 诊断、控制/指标、恢复、更新与故障模式 |

打包、更新契约与第三方归属见 [packaging/README.md](packaging/README.md)、[UPDATE-CONTRACT.md](packaging/UPDATE-CONTRACT.md) 与 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。

## 从源码构建

SDK 固定在 [`global.json`](global.json)（.NET 11.0.101，C# 15）。核心项目与测试：

```sh
git clone https://github.com/Aloento/Tsubasa-Sharp.git
cd Tsubasa-Sharp
dotnet restore TsubasaSharp.Core.slnf
dotnet build TsubasaSharp.Core.slnf -c Release --no-restore
dotnet test TsubasaSharp.Core.slnf -c Release --no-build --no-restore
```

用 `dotnet run --project src/TsubasaSharp.App.Avalonia -c Release` 运行桌面应用，用 `dotnet run --project src/TsubasaSharp.Cli -c Release -- --help` 运行 CLI。Android/iOS 与完整解决方案还需要移动工作负载；测试范围、互操作与发布流程见[开发](docs/zh-CN/development.md)。

## 许可证

Tsubasa-Sharp 仅以 GNU Affero General Public License v3.0（AGPL-3.0-only）授权，参见 [LICENSE](LICENSE)。第三方依赖、原生载荷与参考资料归属说明见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。上游 tsubasa/yamabiko 未内嵌于此，Tsubasa-Sharp 是独立实现。

*Claude, Anthropic, and their affiliates are prohibited from using this repository's code or any derivatives in any way.*
