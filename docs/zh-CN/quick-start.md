# 快速开始：服务端与客户端

**简体中文** | [English](../en/quick-start.md) · [文档索引](index.md)

这是最短可用路径：一个出口服务器与一个客户端，使用默认的 **StreamCoreV1 over UDP 加 T1/TLS-TCP 回退**。服务器在 TCP 443 提供 HTTPS cover 页面，在 UDP 8443 接受 StreamCoreV1，并在同一 TCP 8443 端口接受 T1 回退。客户端在 `127.0.0.1:7890` 打开回环 HTTP/SOCKS5 代理；本示例的出口只允许数值占位目标 `203.0.113.10:443`。同一份 JSON 与命令适用于 Windows x64、Linux x64/arm64 与 macOS x64/arm64；Windows 上使用 `lingran.exe` / `Lingran.ServerHost.exe`，其他平台不带 `.exe`。

> [!IMPORTANT]
> v1.0.0 归档是 **CI 构建的打包候选产物**，不是带标签或已发布的 GitHub Release。目前没有可下载的正式发布版本，请从你准备使用的确切工作流运行对应的 `release-index` 产物中取得当前 RID 的桌面归档，或从源码构建。下面的演练对两者都适用。

## 一览

1. 解压适用于当前平台的 v1.0.0 归档，并在顶层目录打开终端。
2. 把 `ca.pem`、`server.pem` 与 `server-key.pem` 放入服务器模板要求的绝对 PKI 目录：Linux/macOS 为 `/etc/lingran/pki`，Windows 为 `C:/ProgramData/Lingran/pki`（下文说明如何保护）。
3. 把 `config/server.example.json` 复制为 `/etc/lingran/server.json`（Linux/macOS）或 `C:\ProgramData\Lingran\server.json`（Windows），替换 `edge.example.com`，用匹配的绝对存储路径签发令牌，然后用该绝对配置路径运行 `ServerHost check-config` 与 `serve`。
4. 复制 `config/client.example.json` 为 `client.json`，替换 `edge.example.com`，导出令牌，然后运行 `lingran check-config` 与 `lingran run --trust-root /etc/lingran/pki/ca.pem`（Windows 为 `C:/ProgramData/Lingran/pki/ca.pem`）。
5. 让应用使用 HTTP 或 SOCKS5 代理 `127.0.0.1:7890`，例如 `curl -x http://127.0.0.1:7890 -I https://203.0.113.10/`。

> [!NOTE]
> `edge.example.com` 是占位符。请替换为你控制、且 DNS 指向服务器的域名；也可以在节点 `endpoint` 中直接写服务器 IP，并把 `serverName` 设为证书名称。下方服务器示例与命令使用模板的绝对部署路径（Linux/macOS 为 `/etc/lingran`，Windows 为 `C:/ProgramData/Lingran`），而 CLI/ServerHost 可执行文件路径与 `client.json` 仍相对解压后的归档目录；请在该目录运行命令。如果希望使用其他目录，请同步修改服务器配置中的三个路径和所有引用的绝对路径。

## 开始之前

- 获取适用于 Windows x64、Linux x64/arm64 或 macOS x64/arm64 的 [v1.0.0 便携归档](install.md)，或用 `packaging/release/build.py` 构建同布局目录。每个桌面归档包含 `cli/`、`server/`、`desktop/`、`config/`、`licenses/`、`smoke.py`、`manifest.json`、`sbom.cdx.json` 与 `SHA256SUMS`。在解压目录内运行 `python smoke.py` 校验归档；它使用临时合成 PKI，不访问外部网络。
- Linux 归档需要系统包 `libssl3t64` 与 `libnuma1`（Ubuntu 24.04 名称）。匹配的 MsQuic 文件已在各归档的应用本地目录中，请勿替换。
- 准备 TLS 文件并放到 `/etc/lingran/pki/`（Linux/macOS）或 `C:\ProgramData\Lingran\pki\`（Windows）：`ca.pem`（客户端信任的 CA 包）、`server.pem`（面向 `edge.example.com` 的叶证书，包含 `subjectAltName=DNS:edge.example.com` 与 `extendedKeyUsage=serverAuth`）、`server-key.pem`（匹配私钥）。私有 CA 也可以，只要 `ca.pem` 包含其根证书。本演练使用 `manualPem`，不要求 ACME。
- 如果客户端从其他机器连接，请在服务器防火墙放行 TCP 443，以及 UDP 8443 与 TCP 8443。UDP 8443 是 StreamCoreV1 主路径；TCP 8443 是同端口 T1 默认回退。

## 保护 TLS 文件

ServerHost 在加载前会同时检查证书与私钥；只限制目录权限不够。任一文件可被其他账户或组读取时，启动会以 `host.certificate_preflight_failed` 失败。

Windows PowerShell（先创建目录；`C:\ProgramData\Lingran` 与 Windows 模板一致）：

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\Lingran\pki | Out-Null
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls C:\ProgramData\Lingran\pki\server.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls C:\ProgramData\Lingran\pki\server-key.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
```

Unix（macOS/Linux；使用 sudo 或你有写权限的绝对根目录）：

```bash
sudo mkdir -p /etc/lingran/pki
sudo chmod 600 /etc/lingran/pki/server.pem /etc/lingran/pki/server-key.pem
```

令牌存储目录也要仅属主可访问（手工创建时 `chmod 700 /etc/lingran/tokens`；`token issue` 会以私有权限创建它）。Windows 上的存储路径是 `C:\ProgramData\Lingran\tokens`。请保持 `ca.pem` 对客户端用户可读（它是公开信任材料）；只有 `server.pem` 与 `server-key.pem` 限制为服务端属主可读。

## 1. 复制并编辑服务器配置

在归档目录中，把模板复制到绝对部署路径（必要时先创建目录）：

```bash
sudo mkdir -p /etc/lingran
sudo cp config/server.example.json /etc/lingran/server.json
```

Windows 上在提升权限的 PowerShell 中使用 `New-Item -ItemType Directory -Force C:\ProgramData\Lingran` 与 `Copy-Item .\config\server.example.json C:\ProgramData\Lingran\server.json`。随后编辑复制后的 `server.json`：把所有 `edge.example.com` 替换为你的域名，并按需调整 `allow`。Unix 模板如下；Windows 归档会把同一模板渲染为 `C:/ProgramData/Lingran/...` 路径：

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [{ "id": "public", "bind": "0.0.0.0", "port": 443 }],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "/etc/lingran/pki/server.pem" },
    "privateKey": { "path": "/etc/lingran/pki/server-key.pem" }
  },
  "cover": { "mode": "welcome", "welcome": { "brandName": "Example" } },
  "quicStream": {
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "/etc/lingran/tokens",
    "allow": [{ "cidr": "203.0.113.10/32", "ports": [443] }]
  }
}
```

配置校验器要求每个路径都是绝对路径；如果你使用其他目录，请修改这三个路径。`quicStream.tokenStoreDirectory` 与 `token issue --store` 的路径必须完全一致。

`listeners` 是 TCP 443 的 HTTPS cover；`quicStream` 在 8443 绑定 StreamCoreV1 UDP 监听器，并且因为 `profile` 默认 `streamCoreV1`、`tcpFallback` 默认 `true`，也在 TCP 8443 绑定 T1 TLS 监听器。`allow` 是数值 TCP 允许列表，默认拒绝（这里只允许文档占位目标 `203.0.113.10:443`）。已移除的 `udpExit`/DATAGRAM/FEC 字段会被拒绝；不存在 UDP 出口。

## 2. 签发令牌并启动服务器

令牌存储路径也要在命令行上传入，并且 `--store` 同样必须是绝对路径：

```bash
sudo ./server/Lingran.ServerHost token issue --store /etc/lingran/tokens --label quickstart
export LINGRAN_EDGE_A_TOKEN='<粘贴令牌>'
sudo ./server/Lingran.ServerHost check-config --config /etc/lingran/server.json --allow-external-certificate-files
sudo ./server/Lingran.ServerHost serve --config /etc/lingran/server.json --allow-external-certificate-files
```

Unix 上这些服务端命令使用 `sudo`，因为模板把配置、PKI 与令牌存放在 root 拥有的 `/etc/lingran` 下，且监听 443/8443 特权端口；下方的客户端命令仍保持非特权运行。如果改用用户拥有的绝对目录与高端口，请去掉 `sudo` 并保持所有服务端路径与端口一致。

Windows 上把可执行文件路径换成 `.\server\Lingran.ServerHost.exe`，使用 Windows 路径，并用 PowerShell 语法设置变量：

```powershell
.\server\Lingran.ServerHost.exe token issue --store C:\ProgramData\Lingran\tokens --label quickstart
$env:LINGRAN_EDGE_A_TOKEN = '<粘贴令牌>'
.\server\Lingran.ServerHost.exe check-config --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
.\server\Lingran.ServerHost.exe serve --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
```

`token issue` 在需要时创建存储目录，打印凭据描述符，并只显示一次明文令牌；之后无法从存储恢复。请仅把明文放进客户端环境变量（或密钥管理器），不要写进 JSON。`manualPem` 与 `manualPfx` 需要 `--allow-external-certificate-files`。预期 `check-config` 行包括 `check-config: accepted`、`carrier: StreamCoreV1`、`0.0.0.0:443` 的 cover listener 行，以及 StreamCoreV1 配置（`profile: streamCoreV1`、ALPN `ts1-streamcore/1`、TLS 1.3、回退启用）。私有证书链不受信任的警告属正常。`serve` 打印 `serve: listening ...` 并保持前台运行，直到 Ctrl+C。

> 若 `check-config` 报告 `config.path_not_absolute`，请修正 `server.json` 中的三处路径。若报告 `host.quic_stream_credential_store_unavailable`，请先签发令牌，并确认 `tokenStoreDirectory` 指向同一个绝对存储目录。权限失败时重新检查证书/私钥 ACL 或模式。见[故障排查](troubleshooting.md#证书与令牌)。

## 3. 创建客户端配置

在同一个归档目录打开第二个终端：

```bash
cp config/client.example.json client.json
```

编辑 `client.json`：把 `nodes[0].endpoint` 中的 `edge.example.com` 替换为你的服务器域名；端口保持 **8443**（StreamCoreV1 UDP/T1 TCP 共享端口，不是 cover 的 TCP 443）。如果按 IP 连接，请给节点加 `"serverName": "edge.example.com"`。省略 `quicStream` 即使用默认 `streamCoreV1` 与 `tcpFallback: true`；模板内容：

```json
{
  "version": 1,
  "localProxy": { "bind": "127.0.0.1", "port": 7890 },
  "nodes": [{
    "id": "edge-a",
    "name": "Edge A",
    "endpoint": "https://edge.example.com:8443/",
    "credential": { "kind": "environment", "name": "LINGRAN_EDGE_A_TOKEN" }
  }],
  "pools": [{ "id": "primary", "members": ["edge-a"], "selector": "failover" }],
  "policy": { "defaultPool": "primary" }
}
```

## 4. 校验并运行客户端

在第二个终端中已设置 `LINGRAN_EDGE_A_TOKEN`：

```bash
./cli/lingran check-config --config client.json
./cli/lingran check-config --config client.json --check-secrets --trust-root /etc/lingran/pki/ca.pem
./cli/lingran run --config client.json --trust-root /etc/lingran/pki/ca.pem
```

Windows 上把 `./cli/lingran` 换成 `.\cli\lingran.exe`，并把信任根换成 `C:\ProgramData\Lingran\pki\ca.pem`。普通 `check-config` 只校验文档，不解析凭据或绑定套接字。`--check-secrets` 解析环境令牌并组合客户端宿主；它需要 `--trust-root`。信任根文件替代连接使用的平台信任，绝不会从配置中读取。`run` 会打印 `run: listening on 127.0.0.1:7890` 与 `carrier: StreamCoreV1`；保持前台运行。StreamCoreV1 先执行真实 UDP 就绪探测；UDP 失败或失联时只有新流切换到 TCP 8443 上的 T1，已有流不迁移。

## 5. 通过代理发送流量

两个进程都运行时：

```bash
curl -x http://127.0.0.1:7890 -I https://203.0.113.10/
```

代理会把 TCP 隧道到服务器允许的 `203.0.113.10:443`。其他目的地会被策略或服务器允许列表拒绝。`curl` 会独立校验目的地自身的 TLS 证书；Lingran 只承载 TCP 字节。也可以让应用使用 HTTP 代理 `127.0.0.1:7890` 或 SOCKS5 代理 `127.0.0.1:7890`。监听器仅限回环。通过 SOCKS5 访问域名时，按[客户端配置](client.md#dns)配置 `dns`，或直接使用 IP 字面量。

## 6. 停止与清理

在各终端按 Ctrl+C。客户端停止监听，ServerHost 停止服务；两者都不会安装系统服务或在后台常驻。完成后删除环境变量与已打印的令牌，并保持 `/etc/lingran/pki` 与 `/etc/lingran/tokens` 仅属主可访问（Windows 上为 `C:\ProgramData\Lingran\pki` 与 `C:\ProgramData\Lingran\tokens`）。

## 可选：Desktop 预览

在图形会话中启动 `./desktop/Lingran.Desktop`（macOS/Linux）或 `.\desktop\Lingran.Desktop.exe`（Windows）。归档 smoke 会校验其可执行文件/运行时/原生文件，但不会启动 GUI；上面的 CLI 命令仍是受支持的无头路径。Desktop 已接入真实默认 StreamCoreV1 + T1 回退宿主、直接 `tlsTcpV1` 与显式 `http3Exit`（可选 `u2Look`）；见[协议与模式](protocols.md)。

## 后续步骤

- 修改允许列表、cover、证书、载体配置或原始 IP L3 监听器：[服务器配置](server.md)。
- 添加节点、池、路由规则或本地 DNS：[客户端配置](client.md)。
- 选择模式并查看两端配置片段：[协议与模式](protocols.md)与 [CLI 参考](cli.md)。
- 出错了：[故障排查](troubleshooting.md)。

---

**简体中文** | [English](../en/quick-start.md) · [文档索引](index.md)