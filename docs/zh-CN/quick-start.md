# 快速开始：服务端与客户端

[English](../en/quick-start.md) | **简体中文** · [文档索引](index.md)

本演练在 Windows x64 上使用默认的 **LegacyV0 TCP** 配置运行一个出口服务器和一个客户端。服务端在 TCP 443 上提供 cover 页面，在 UDP 8443 上接受 QUIC-STREAM/1。客户端在回环地址 `127.0.0.1:7890` 上提供 HTTP/SOCKS5 代理；在本示例中只能经服务端连接 `1.1.1.1:443`。同一份 JSON 配置也适用于 Linux 与 macOS，只需改用 POSIX 路径和匹配的固定 MsQuic 运行时。

> [!NOTE]
> 示例使用占位主机名 `edge.example.com`。请替换为你控制且 DNS 指向该服务器的主机名，或用服务器 IP 作为节点 endpoint 并把 `serverName` 设为证书中的名称。将示例中的 `C:\tsubasa\...` 路径替换为机器上的绝对路径。

## 开始之前

- 安装 [Windows x64 参考包或自包含二进制文件](install.md)。本演练在类似参考包布局的工作目录 `C:\tsubasa` 中运行：包含 `cli\tsubasa.exe` 与 `server\TsubasaSharp.ServerHost.exe`（各自旁边有对应的原生 DLL），并在根目录加入 `pki\` 和 JSON 文件。如果从源码发布，请把 `out\cli` 与 `out\server` 复制到该目录。在 Linux 或 macOS 上使用 Unix 二进制文件名、POSIX 绝对路径及匹配的暂存运行时（`libmsquic.so.2` 或 `libmsquic.dylib`）。
- 在 `C:\tsubasa\pki\` 中准备好以下 TLS 文件（创建该目录，并按下方说明保护两个文件）：
  - `ca.pem` —— 客户端要信任的 CA 证书（或证书包）。
  - `server.pem` —— 为 `edge.example.com` 签发的叶子证书，包含 `subjectAltName=DNS:edge.example.com` 与 `extendedKeyUsage=serverAuth`。
  - `server-key.pem` —— 与之匹配的私钥。
- 使用自己的 CA 或公共 CA 签发的证书。本演练使用手动 PEM 文件，不需要 ACME。用于实验时，请用常用 PKI 工具生成短期测试 CA 和叶子证书；只要客户端在 `ca.pem` 中提供私有 CA 根证书即可。
- 让 TLS 文件与令牌存储仅所有者可访问。ServerHost 会直接检查两个 TLS 文件的 ACL，仅限制文件夹并不够；见下文[保护 TLS 文件](#保护-tls-文件)。
- 如果客户端从其他机器连接，请在服务器防火墙放行 TCP 443 和 UDP 8443。

## 保护 TLS 文件

ServerHost 在加载前会分别检查证书和私钥两个文件。仅限制文件夹权限并不够。任一文件可被其他账户或组读取时，服务器会以 `host.certificate_preflight_failed` 拒绝；即使权限过宽的是证书文件，错误也可能提到私钥。

在 Windows 上，运行以下 PowerShell 命令，将两个文件的继承 ACL 替换为仅允许你的账户、`SYSTEM` 和 `Administrators` 访问：

```powershell
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls C:\tsubasa\pki\server.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls C:\tsubasa\pki\server-key.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
```

在 Unix 上，请将 `/path/to/tsubasa` 替换为实际工作目录后执行：

```bash
chmod 700 /path/to/tsubasa
chmod 600 /path/to/tsubasa/pki/server.pem /path/to/tsubasa/pki/server-key.pem
```

另见[安装：TLS 材料与权限](install.md#tls-材料与权限)与[故障排查：证书与令牌](troubleshooting.md#证书与令牌)。

## 1. 创建服务端配置

创建 `C:\tsubasa\server.json`：

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [
    { "id": "public", "bind": "0.0.0.0", "port": 443 }
  ],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "C:\\tsubasa\\pki\\server.pem" },
    "privateKey": { "path": "C:\\tsubasa\\pki\\server-key.pem" }
  },
  "cover": {
    "mode": "welcome",
    "welcome": { "brandName": "Example" }
  },
  "quicStream": {
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
    "allow": [
      { "cidr": "1.1.1.1/32", "ports": [443] }
    ]
  }
}
```

`listeners` 是 TCP 443 上的 HTTPS cover。`quicStream` 是 UDP 8443 上独立的 QUIC-STREAM/1 监听器。`allow` 是数值 TCP 允许列表，默认拒绝：这里只允许 `1.1.1.1:443`。省略 `udpExit` 时 UDP 出口保持关闭。

## 2. 签发 bearer 令牌并启动服务端

在 `ServerHost check-config` 或 `serve` 之前，令牌存储目录必须存在。当父目录允许应用私有权限时，令牌命令会自动创建它：

```powershell
.\server\TsubasaSharp.ServerHost.exe token issue `
  --store C:\tsubasa\example-tokens --label quickstart
```

命令会打印凭据描述、一次性明文令牌，以及无法从存储中恢复明文的提示。把令牌复制到将运行客户端的终端环境变量中（这里使用真实令牌，而不是占位符）：

```powershell
$env:TSUBASA_EDGE_A_TOKEN = '<paste-token>'
```

```bash
export TSUBASA_EDGE_A_TOKEN='<paste-token>'
```

先校验再启动服务。`manualPem` 与 `manualPfx` 证书必须带 `--allow-external-certificate-files`：

```powershell
.\server\TsubasaSharp.ServerHost.exe check-config `
  --config C:\tsubasa\server.json --allow-external-certificate-files
.\server\TsubasaSharp.ServerHost.exe serve `
  --config C:\tsubasa\server.json --allow-external-certificate-files
```

`check-config` 的预期输出包括 `check-config: accepted`、`carrier: QUIC-STREAM/1`、一行 `0.0.0.0:443` 监听器信息，以及 `quic-stream:` 行中的 `port=8443 alpn=ts1-quic-stream/1 tls=TLS 1.3`。提示私有证书链不受信任属于预期警告，并非错误。随后 `serve` 打印 `serve: listening ...`，前台运行直到 Ctrl+C。

> 如果 `check-config` 报 `host.quic_stream_credential_store_unavailable`，说明令牌存储目录尚不存在——先签发令牌。如果提示权限问题，请检查证书与私钥的 ACL 或文件模式。见[故障排查](troubleshooting.md#证书与令牌)。

## 3. 创建客户端配置

创建 `C:\tsubasa\client.json`：

```json
{
  "version": 1,
  "localProxy": {
    "bind": "127.0.0.1",
    "port": 7890
  },
  "nodes": [
    {
      "id": "edge-a",
      "name": "Edge A",
      "endpoint": "https://edge.example.com:8443/",
      "credential": {
        "kind": "environment",
        "name": "TSUBASA_EDGE_A_TOKEN"
      }
    }
  ],
  "pools": [
    {
      "id": "primary",
      "members": ["edge-a"],
      "selector": "failover"
    }
  ],
  "policy": {
    "defaultPool": "primary"
  }
}
```

节点 `endpoint` 的端口是 **8443**，即服务端的 `quicStream` UDP 端口，而不是 cover 端口 443。endpoint 中的主机名会与服务器证书核对；如果按 IP 连接，请在节点中添加 `"serverName": "edge.example.com"`。

## 4. 校验并运行客户端

在第二个终端中（该终端已设置 `TSUBASA_EDGE_A_TOKEN`）：

```powershell
.\cli\tsubasa.exe check-config --config C:\tsubasa\client.json
.\cli\tsubasa.exe check-config --config C:\tsubasa\client.json `
  --check-secrets --trust-root C:\tsubasa\pki\ca.pem
.\cli\tsubasa.exe run --config C:\tsubasa\client.json `
  --trust-root C:\tsubasa\pki\ca.pem
```

普通 `check-config` 只校验文档，不解析凭据也不绑定套接字。`--check-secrets` 会解析环境变量令牌并组合客户端宿主，它需要 `--trust-root`。信任根文件会替换 QUIC 连接使用的平台信任，绝不会从配置中读取。

`run` 会打印 `run: listening on 127.0.0.1:7890` 与 `carrier: QUIC-STREAM/1`。保持前台运行。

## 5. 通过代理发送流量

在两个进程都运行后，让 `curl` 使用本地 HTTP 代理：

```powershell
curl.exe -x http://127.0.0.1:7890 -I https://1.1.1.1/
```

代理会把 TCP 隧道到服务端允许的 `1.1.1.1:443`。其他目标会被客户端策略或服务端允许列表拒绝。`curl` 会独立校验目标站点的 TLS 证书；Tsubasa-Sharp 只承载 TCP 字节。

也可以把应用配置为使用 HTTP 代理 `127.0.0.1:7890` 或 SOCKS5 代理 `127.0.0.1:7890`。监听器仅限回环。若要通过 SOCKS5 访问域名，请按[客户端配置](client.md#dns)配置 `dns`，或直接使用 IP 字面量。

## 6. 停止

在每个终端按 Ctrl+C。`tsubasa` 停止监听；`TsubasaSharp.ServerHost` 停止服务。两个进程都不会安装系统服务，也不会在后台驻留。

## 下一步

- 修改允许列表、cover、证书、UDP 显式启用或 HTTP/3 配置：[服务端配置](server.md)。
- 添加节点、池、路由规则、本地 DNS 或 UDP：[客户端配置](client.md)。
- 了解各配置的保证与限制：[协议与功能](protocols.md)。
- 遇到问题：[故障排查](troubleshooting.md)。

---

[English](../en/quick-start.md) | **简体中文** · [文档索引](index.md)
