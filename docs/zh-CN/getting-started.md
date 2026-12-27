# 快速开始

**简体中文** | [English](../en/getting-started.md) · [项目 README](../../README.zh-CN.md)

本页带你安装服务端与客户端、生成第一份配置、建立第一条连接并验证它。本页与 `docs/zh-CN/` 描述当前版本 v0.7.0 的选项。

## 一键安装

入口脚本解析最新稳定版（非预发布）发布资产，校验 `SHA256SUMS`，再运行归档中经校验的安装器。桌面应用按当前用户安装，不需要管理员权限。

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

### 服务端

Windows（已提升权限的 PowerShell；安装器注册服务）：

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.ps1 | iex
```

Linux（安装 systemd 单元）：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo bash
```

macOS（Apple silicon，当前用户 CLI 与起始配置；不注册守护进程）：

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server.zsh | zsh
```

Windows 的本地化 `install-server-zh-CN.ps1` 因带 BOM，应作为下载后的文件运行；`irm | iex` 管道请使用英文脚本。Linux 的 `install-server-zh-CN.sh` 也可作为下载文件运行。

### 固定版本

设置 `TSUBASA_VERSION` 可固定版本，值不带 `v` 前缀（示例为 `0.7.0`）：

```powershell
$env:TSUBASA_VERSION = '0.7.0'
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.ps1 | iex
```

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.sh | TSUBASA_VERSION=0.7.0 bash
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo env TSUBASA_VERSION=0.7.0 bash
```

## 环境要求

- 发布构建自带运行时，不需要预先安装 .NET。桌面构建支持 Windows x64/arm64、Linux x64/arm64 与 macOS arm64。
- **TUN（Layer 3 VPN）**：Windows 需要管理员权限（Wintun 库随构建提供，也可在高级选项指定 `wintun.dll`）；Linux 需要 root 或 `CAP_NET_ADMIN`、`iproute2` 与 `resolvectl`/`resolvconf`；macOS 需要提权使用 utun。
- **fake-TCP**：仅 Linux x64/arm64（原始套接字与限定范围 RST 抑制，`CAP_NET_RAW`/`CAP_NET_ADMIN`）与 Windows x64（WinDivert，管理员）。Windows arm64 与 macOS 不可用。
- **服务端**：需要客户端可访问的地址与端口，并自行在防火墙和 NAT 放行。`setup server` 与 `serve` 都不修改防火墙规则。

## 启动服务端

先生成配置，再启动：

```sh
tsubasa-sharp setup server --host vpn.example.com --port 443
tsubasa-sharp serve --config /etc/tsubasa-sharp/server.json
```

`--host` 应填写客户端能够访问的地址或域名，并会写入分享 URI；`--port` 是客户端连接的端口。`setup server` 生成随机口令与严格当前版本（6）配置，并在终端打印**包含明文口令**的分享 URI 与二维码。不要记录或发布它们。请把 URI 或主机、端口、口令交给客户端。

Linux 默认配置路径是 `/etc/tsubasa-sharp/server.json`；Windows 与 macOS 使用当前用户配置目录下的 `TsubasaSharp/server.json`（可用 `--config PATH` 显式指定）。`serve --config PATH` 使用你生成的路径。Linux 上 `/etc` 下的默认文件通常需要相应权限才能读写。

默认 `transport=udp`，监听双栈 `*:443`；也可以 `setup server --transport faketcp` 或 `auto`，后两者在同一数值端口上接受 fake-TCP（`auto` 同时保留 UDP）。若使用 fake-TCP，防火墙必须同时允许该端口的 TCP；UDP 至少允许 UDP。

只想保留 raw-IP Layer 3 网关时加 `--streams off`。需要按客户端分别发凭据时，重复 `--peer NAME:CIDR[,CIDR...]`（例如 `--peer alice:10.111.222.2/32 --peer bob:10.111.222.3/32`）；此时没有共享口令，每个对端各得一份 URI/二维码。详见[服务端](server.md)。

`setup server` 不安装服务，也不启动进程。前台运行 `serve` 用于验证；正式部署可以使用发布包的 Windows 服务或 Linux systemd 安装器。调试时可加 `--control 127.0.0.1:9090`，然后读取 `/v1/status`。

## 连接桌面客户端

1. 用上面的桌面入口安装并打开应用。
2. 在**配置档案**页新建档案，填写服务端主机、端口与口令；也可以直接导入 `setup server` 输出的分享 URI 或二维码。新建档案可从**推荐**或**兼容上游版本**起始方案开始；推荐方案对应服务端自动识别的最常见客户端设置。
3. 在**设置**的**捕获方式**中选择：**TUN（Layer 3 VPN）**（新安装默认，需要管理员/root）、**系统代理**（不需要提权，只影响遵守系统代理的应用）或**仅本地代理**（只在回环地址提供本地代理，不修改系统代理或路由）。
4. 回到仪表盘点击启动。TUN 会创建系统接口并接管 IPv4（IPv6 默认经探测后启用）；系统代理与仅本地代理会显示实际监听端点。仪表盘还可为本次启动覆盖 TUN 的 IPv6 策略、拥塞控制与 Via 中继，这些值不会写入档案或捕获首选项。

修改捕获方式前先停止当前会话。TUN 启动失败时，可以在系统授予所需权限后重试，或切换到系统代理/仅本地代理。更完整的界面说明与平台要求见[客户端](client.md)。

## 使用 CLI 客户端

`profile create` 只保存口令环境变量名，不保存或打印密码。设置好变量，创建档案，再用档案文件的**路径**启动本地代理：

```sh
export TSUBASA_PASSWORD='replace-with-your-password'
tsubasa-sharp profile create --server vpn.example.com:443 --preset recommended --name office
tsubasa-sharp profile list
tsubasa-sharp socks5 --profile /path/to/TsubasaSharp/profiles/office.profile.json
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

把路径换成 `profile list` 中该档案的实际文件；默认目录是当前用户的 `TsubasaSharp/profiles`。`socks5` 默认监听 `127.0.0.1:1080`，混合接受 SOCKS5 与 HTTP；`http` 默认只提供 HTTP。`socks5 --profile` 接受文件路径，不读取桌面应用的“活动档案”指针。

也可以创建并启动命令行 TUN（Linux 需 root）：

```sh
sudo tsubasa-sharp tun --profile /path/to/TsubasaSharp/profiles/office.profile.json
```

`tun` 在前台运行，按 Ctrl+C 停止并恢复系统接口/路由/DNS。它使用档案中的载体、FEC/HARQ/重排与混淆设置；命令行可用 `--transport udp|faketcp|auto`、`--ipv6 auto|off|require`、`--paths N` 等覆盖。无需档案的另一条路径是 `relay`（中继）配合 `socks5 --server HOST:PORT`。全部选项见 [CLI 参考](cli.md)。

## 验证连接

- 桌面本地代理：仪表盘显示本地端点；用 `curl -x http://127.0.0.1:PORT https://example.com`（仅 HTTP/混合）或 `curl --socks5-hostname 127.0.0.1:PORT https://example.com`（混合/仅 SOCKS5）测试。
- CLI 代理：`socks5 --control` 在标准输出给出 `ready` JSONL，其中 `listen` 是实际绑定端点；用 `curl --socks5-hostname` 验证域名访问。
- TUN：用浏览器或 `curl` 访问测试站点；加 `--control` 可读取 `ready` 与 500 ms 周期的 `stats`（含 `ipv6`、`ipv6Status`、`activePaths`、载体与丢包/交付计数），`--metrics 127.0.0.1:9091` 暴露 JSON 与 Prometheus `/metrics`。
- 服务端：`tsubasa-sharp status --json` 读取状态文件；`running` 只说明监听器已绑定且心跳仍新鲜，`health` 固定为 `unknown`，不替代真实连通性测试。加 `--control` 时 `GET /v1/users` 与 `/v1/status` 能显示活动会话与网关计数。
- IPv6：TUN 的 `ready` 中 `ipv6=true` 才表示网关探测成功；`ipv6Status=blocked` 表示 IPv6 被回滚并安装了本地拦截路由，IPv4 仍可用。

移动端从发布页旁加载 APK 或 IPA，并先在桌面上验证同一服务端与凭据。Android 使用系统 VPN 授权；iOS 的自签名 IPA 不能启用扩展，必须重签。移动运行时尚未在实体硬件上验证，详见[客户端](client.md)。

接下来：阅读[服务端](server.md)配置命名对端、自定义网关和安装服务，或阅读[客户端](client.md)选择适合自己的捕获方式。
