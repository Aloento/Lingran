# 快速开始：服务端与客户端

**简体中文** | [English](../en/quick-start.md) · [文档索引](index.md)

这是最短可用路径：一个出口服务器与一个客户端，使用默认 **LegacyV0 TCP** 配置。服务器在 TCP 443 提供欢迎页，并在 UDP 8443 接受 QUIC-STREAM/1。客户端在 `127.0.0.1:7890` 打开回环 HTTP/SOCKS5 代理；本示例的出口只允许 `1.1.1.1:443`。同一份 JSON 与命令适用于 Windows x64、Linux x64/arm64 与 macOS x64/arm64；Windows 上使用 `tsubasa.exe` / `TsubasaSharp.ServerHost.exe`，其他平台不带 `.exe`。

## 一览

1. 解压适用于当前平台的 v1.0.0 归档，并在顶层目录打开终端。
2. 把 `ca.pem`、`server.pem` 与 `server-key.pem` 放入 `pki/`（下文说明如何保护）。
3. 复制 `config/server.example.json` 为 `server.json`，替换 `edge.example.com`，签发令牌，然后运行 `ServerHost check-config` 与 `serve`。
4. 复制 `config/client.example.json` 为 `client.json`，替换 `edge.example.com`，导出令牌，然后运行 `tsubasa check-config` 与 `tsubasa run --trust-root pki/ca.pem`。
5. 让应用使用 HTTP 或 SOCKS5 代理 `127.0.0.1:7890`，例如 `curl -x http://127.0.0.1:7890 -I https://1.1.1.1/`。

> [!NOTE]
> `edge.example.com` 是占位符。请替换为你控制、且 DNS 指向服务器的域名；也可以在节点 `endpoint` 中直接写服务器 IP，并把 `serverName` 设为证书名称。下文相对路径都相对解压后的归档目录，因此请在该目录运行命令。

## 开始之前

- 使用 [Windows x64、Linux x64/arm64 或 macOS x64/arm64 的 v1.0.0 便携归档](install.md)，或用 `packaging/release/build.py` 生成的同布局目录。每个桌面归档包含 `cli/`、`server/`、`desktop/`、`config/`、`licenses/`、`smoke.py`、`manifest.json`、`sbom.cdx.json` 与 `SHA256SUMS`。可先运行 `python smoke.py`；它使用临时合成 PKI，不访问外部网络。
- Linux 归档需要系统包 `libssl3t64` 与 `libnuma1`（Ubuntu 24.04 名称）。匹配的 MsQuic 文件已在各归档的应用本地目录中，请勿替换。
- 准备 `pki/` 下的 TLS 文件：`ca.pem`（客户端信任的 CA 包）、`server.pem`（面向 `edge.example.com` 的叶证书，包含 `subjectAltName=DNS:edge.example.com` 与 `extendedKeyUsage=serverAuth`）、`server-key.pem`（匹配私钥）。私有 CA 也可以，只要 `ca.pem` 包含其根证书。本演练使用 `manualPem`，不要求 ACME。
- 如果客户端从其他机器连接，请在服务器防火墙放行 TCP 443 与 UDP 8443。

## 保护 TLS 文件

ServerHost 在加载前会同时检查证书与私钥；只限制目录权限不够。任一文件可被其他账户或组读取时，启动会以 `host.certificate_preflight_failed` 失败。

Windows PowerShell（在归档目录运行；如有需要把 `C:\tsubasa` 换为实际路径）：

```powershell
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls .\pki\server.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls .\pki\server-key.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
```

Unix（macOS/Linux）：

```bash
chmod 600 pki/server.pem pki/server-key.pem
```

令牌存储目录也要仅属主可访问（手工创建时 `chmod 700 example-tokens`；`token issue` 会以私有权限创建它）。

## 1. 复制服务器配置

在归档目录：

```bash
cp config/server.example.json server.json
```

PowerShell 中改用 `Copy-Item .\config\server.example.json .\server.json`。随后编辑 `server.json`：把所有 `edge.example.com` 替换为你的域名，并按需调整 `allow`。模板结构如下：

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [{ "id": "public", "bind": "0.0.0.0", "port": 443 }],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "pki/server.pem" },
    "privateKey": { "path": "pki/server-key.pem" }
  },
  "cover": { "mode": "welcome", "welcome": { "brandName": "Example" } },
  "quicStream": {
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "example-tokens",
    "allow": [{ "cidr": "1.1.1.1/32", "ports": [443] }]
  }
}
```

`listeners` 是 TCP 443 的 HTTPS cover；`quicStream` 是 UDP 8443 的 QUIC-STREAM/1 监听器。`allow` 是数值 TCP 允许列表，默认拒绝（这里只允许 `1.1.1.1:443`）。省略 `udpExit` 即关闭 UDP 出口。

## 2. 签发令牌并启动服务器

```bash
./server/TsubasaSharp.ServerHost token issue --store example-tokens --label quickstart
export TSUBASA_EDGE_A_TOKEN='<粘贴令牌>'
./server/TsubasaSharp.ServerHost check-config --config server.json --allow-external-certificate-files
./server/TsubasaSharp.ServerHost serve --config server.json --allow-external-certificate-files
```

Windows 上把可执行文件路径换成 `.\server\TsubasaSharp.ServerHost.exe`，并用 PowerShell 语法设置变量：

```powershell
.\server\TsubasaSharp.ServerHost.exe token issue --store example-tokens --label quickstart
$env:TSUBASA_EDGE_A_TOKEN = '<粘贴令牌>'
.\server\TsubasaSharp.ServerHost.exe check-config --config server.json --allow-external-certificate-files
.\server\TsubasaSharp.ServerHost.exe serve --config server.json --allow-external-certificate-files
```

`token issue` 会打印凭证描述符，并只显示一次明文令牌；之后无法从存储恢复。请仅把它放进客户端环境变量（或密钥管理器），不要写进 JSON。`manualPem` 与 `manualPfx` 需要 `--allow-external-certificate-files`。预期 `check-config` 行包括 `check-config: accepted`、`carrier: QUIC-STREAM/1`、`0.0.0.0:443` 的 listener 行，以及 `port=8443 alpn=ts1-quic-stream/1 tls=TLS 1.3` 的 `quic-stream:` 行。私有证书链不受信任的警告属正常。`serve` 打印 `serve: listening ...` 并保持前台运行，直到 Ctrl+C。

> 若 `check-config` 报告 `host.quic_stream_credential_store_unavailable`，先运行 `token issue`。权限失败时重新检查证书/私钥 ACL 或模式。见[故障排查](troubleshooting.md#certificates-and-tokens)。

## 3. 复制客户端配置

在同一个归档目录打开第二个终端：

```bash
cp config/client.example.json client.json
```

编辑 `client.json`：把 `nodes[0].endpoint` 中的 `edge.example.com` 替换为你的服务器域名；端口保持 **8443**（QUIC UDP 端口，不是 cover 的 TCP 443）。如果按 IP 连接，请给节点加 `"serverName": "edge.example.com"`。模板内容：

```json
{
  "version": 1,
  "localProxy": { "bind": "127.0.0.1", "port": 7890 },
  "nodes": [{
    "id": "edge-a",
    "name": "Edge A",
    "endpoint": "https://edge.example.com:8443/",
    "credential": { "kind": "environment", "name": "TSUBASA_EDGE_A_TOKEN" }
  }],
  "pools": [{ "id": "primary", "members": ["edge-a"], "selector": "failover" }],
  "policy": { "defaultPool": "primary" }
}
```

## 4. 验证并运行客户端

在第二个终端中已设置 `TSUBASA_EDGE_A_TOKEN`：

```bash
./cli/tsubasa check-config --config client.json
./cli/tsubasa check-config --config client.json --check-secrets --trust-root pki/ca.pem
./cli/tsubasa run --config client.json --trust-root pki/ca.pem
```

Windows 上把 `./cli/tsubasa` 换成 `.\cli\tsubasa.exe`。普通 `check-config` 只校验文档，不解析凭据或绑定套接字。`--check-secrets` 解析环境令牌并组合客户端宿主；它需要 `--trust-root`。信任根文件替代 QUIC 连接使用的平台信任，绝不会从配置中读取。`run` 会打印 `run: listening on 127.0.0.1:7890` 与 `carrier: QUIC-STREAM/1`；保持前台运行。

## 5. 通过代理发送流量

两个进程都运行时：

```bash
curl -x http://127.0.0.1:7890 -I https://1.1.1.1/
```

代理会把 TCP 隧道到服务器允许的 `1.1.1.1:443`。其他目的地会被策略或服务器允许列表拒绝。`curl` 会独立校验目的地自身的 TLS 证书；Tsubasa-Sharp 只承载 TCP 字节。也可以让应用使用 HTTP 代理 `127.0.0.1:7890` 或 SOCKS5 代理 `127.0.0.1:7890`。监听器仅限回环。通过 SOCKS5 访问域名时，按[客户端配置](client.md#dns)配置 `dns`，或直接使用 IP 字面量。

## 6. 停止与清理

在各终端按 Ctrl+C。客户端停止监听，ServerHost 停止服务；两者都不会安装系统服务或在后台常驻。完成后删除环境变量与已打印的令牌，并保持 `pki/` 与 `example-tokens/` 仅属主可访问。

## 可选：Desktop 预览

在图形会话中启动 `./desktop/TsubasaSharp.Desktop`（macOS/Linux）或 `.\desktop\TsubasaSharp.Desktop.exe`（Windows）。归档 smoke 会校验其可执行文件/运行时/原生文件，但不会启动 GUI；上面的 CLI 命令仍是受支持的无头路径。Desktop 使用同一客户端运行时；未接入 Desktop 的功能见[客户端配置](client.md)。

## 后续步骤

- 修改允许列表、cover、证书、UDP 显式启用或 HTTP/3 配置：[服务器配置](server.md)。
- 添加节点、池、路由规则、本地 DNS 或 UDP：[客户端配置](client.md)。
- 了解各配置的保证：[协议与功能](protocols.md)。
- 出错了：[故障排查](troubleshooting.md)。

---

**简体中文** | [English](../en/quick-start.md) · [文档索引](index.md)
