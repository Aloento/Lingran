# 快速开始：服务端与客户端

**简体中文** | [English](../en/quick-start.md) · [文档索引](index.md)

这是最短的可用路径：一个出口服务器和一个客户端，使用默认的单节点三承载链 **StreamCore over UDP → FastTCP raw → TLS-TCP 回退**。三种承载都承载 TCP、UDP 与 ICMPv4/ICMPv6 echo：StreamCore 与 FastTCP raw 使用原生不可靠数据报路径，TLS-TCP 成为活跃承载时在 TLS 流内使用有界流。服务器在 TCP 443 上提供 HTTPS cover 页面，在 UDP 8443 上接受 StreamCore，在 TCP 8443 上接受 TLS-TCP 回退；当共享准入密钥与 raw 设备可用时，还在 TCP 8444 上接受 FastTCP raw。客户端在 `127.0.0.1:7890` 上打开回环 HTTP/SOCKS5 代理；本例中只允许数值占位目标 `203.0.113.10:443` 通过出口。FastTCP raw 需要两端使用相同准入密钥并具备 raw 访问权限；缺少任一项时，该中间层会记录清晰警告并被跳过，流量继续使用 StreamCore 与 TLS-TCP。相同的 JSON 与命令适用于 Windows x64、Linux x64/arm64 与 macOS x64/arm64；Windows 上使用 `lingran.exe`/`Lingran.ServerHost.exe`，其他平台不带 `.exe`。

## 一览

1. 解压对应平台的便携归档，或[从源码构建](install.md)，并在顶层目录打开终端。
2. 把 `ca.pem`、`server.pem` 与 `server-key.pem` 放入服务端模板的绝对 PKI 目录：Linux/macOS 为 `/etc/lingran/pki`，Windows 为 `C:/ProgramData/Lingran/pki`（权限保护见下文）。
3. 复制 `config/server.example.json` 为 `/etc/lingran/server.json`（Linux/macOS）或 `C:\ProgramData\Lingran\server.json`（Windows），替换 `edge.example.com`，在对应的绝对存储路径签发令牌，设置共享的 `LINGRAN_FASTTCP_ADMISSION_KEY`，然后用绝对配置路径运行 `ServerHost check-config` 与 `serve`。
4. 复制 `config/client.example.json` 为 `client.json`，替换 `edge.example.com`，导出令牌与相同的 `LINGRAN_FASTTCP_ADMISSION_KEY`，然后运行 `lingran check-config` 与 `lingran run --trust-root /etc/lingran/pki/ca.pem`（Windows 为 `C:/ProgramData/Lingran/pki/ca.pem`）。
5. 把应用指向 HTTP 或 SOCKS5 代理 `127.0.0.1:7890`，例如 `curl -x http://127.0.0.1:7890 -I https://203.0.113.10/`。

> [!NOTE]
> `edge.example.com` 是占位值。请替换为你能控制、DNS 指向服务器的域名；或在节点 `endpoint` 中使用服务器 IP，并把 `serverName` 设为证书中的名称。下面的服务器示例与命令使用模板的绝对部署路径（Linux/macOS 为 `/etc/lingran`，Windows 为 `C:/ProgramData/Lingran`），而 CLI/ServerHost 可执行文件路径与 `client.json` 仍然相对于解压目录；请从该目录运行命令。如果使用其他目录，请同步修改三个服务器路径与所有引用的绝对路径。

## 开始之前

- 从[安装与运行时要求](install.md)获取 Windows x64、Linux x64/arm64 或 macOS x64/arm64 的便携归档，或用 `packaging/release/build.py` 构建同样的布局。每个桌面归档包含 `cli/`、`server/`、`desktop/`、`config/`、`licenses/`、`smoke.py`、`manifest.json`、`sbom.cdx.json` 与 `SHA256SUMS`。在解压目录运行 `python smoke.py` 校验归档；它使用临时合成 PKI，不发起外部网络请求。
- Linux 归档需要系统包 `libssl3t64` 与 `libnuma1`（Ubuntu 24.04 名称）。匹配的本地 MsQuic 文件已随每个归档提供，不要替换。
- 在 `/etc/lingran/pki/`（Linux/macOS）或 `C:\ProgramData\Lingran\pki\`（Windows）准备 TLS 文件：`ca.pem`（客户端信任的 CA 包）、`server.pem`（覆盖 `edge.example.com` 的叶证书，带 `subjectAltName=DNS:edge.example.com` 与 `extendedKeyUsage=serverAuth`）以及 `server-key.pem`（匹配私钥）。私有 CA 也可以，只要 `ca.pem` 包含其根证书。本教程使用 `manualPem`，不需要 ACME。
- 如果客户端从其他机器连接，请在服务器防火墙放行 TCP 443、UDP 8443、TCP 8443 与 TCP 8444。UDP 8443 承载 StreamCore 的 TCP、UDP 与 ICMP 流；TCP 8443 是三类流量共用的 TLS-TCP 回退，TCP 8444 是模板的 FastTCP raw 端口。仅当 raw 监听器实际启用时才需要 TCP 8444；缺少密钥或设备时 raw 会被警告跳过，服务仍使用 443/8443。
- FastTCP raw 是默认中间层，但需要两端具备前置条件：两端在 `LINGRAN_FASTTCP_ADMISSION_KEY` 中设置相同准入密钥（至少 16 字节，例如用 `openssl rand -base64 32` 生成），并在两端具备已有 Linux TUN 接口加 CAP_NET_ADMIN/root，或 Windows 上随包的 WinDivert 2.2.2 x64 DLL 与驱动及提升权限（可通过 `fastTcpRaw.winDivertDllPath` 覆盖位置）。缺少密钥、设备或权限时会产生警告并自动回退到 StreamCore/TLS-TCP；证书、主机名与令牌校验绝不放松。

## 保护 TLS 文件

ServerHost 在加载前检查证书与私钥；只限制目录权限不够。如果任一文件对其他账户或组可读，启动会以 `host.certificate_preflight_failed` 失败。

Windows PowerShell（先创建目录；`C:\ProgramData\Lingran` 与 Windows 模板一致）：

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\Lingran\pki | Out-Null
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls C:\ProgramData\Lingran\pki\server.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls C:\ProgramData\Lingran\pki\server-key.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
```

Unix（macOS/Linux；使用 sudo 或你可写的绝对根目录）：

```bash
sudo mkdir -p /etc/lingran/pki
sudo chmod 600 /etc/lingran/pki/server.pem /etc/lingran/pki/server-key.pem
```

令牌存储目录也要仅属主可访问（手工创建时执行 `chmod 700 /etc/lingran/tokens`；`token issue` 会以私有权限创建）。Windows 上的存储目录是 `C:\ProgramData\Lingran\tokens`。`ca.pem` 应保持客户端用户可读（它是公开信任材料）；只有 `server.pem` 与 `server-key.pem` 限制给服务器属主。

## 1. 复制并编辑服务端配置

在归档目录中，把模板复制到绝对部署路径（必要时先创建目录）：

```bash
sudo mkdir -p /etc/lingran
sudo cp config/server.example.json /etc/lingran/server.json
```

在 Windows 的提升 PowerShell 中，使用 `New-Item -ItemType Directory -Force C:\ProgramData\Lingran` 与 `Copy-Item .\config\server.example.json C:\ProgramData\Lingran\server.json`。然后编辑复制后的 `server.json`：把所有 `edge.example.com` 替换为你的主机名，并把 `allow` 调整为你允许的目标。Unix 模板如下；Windows 归档使用同样的模板，只是把路径渲染为 `C:/ProgramData/Lingran/...`：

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
    "profile": "streamCore",
    "tcpFallback": true,
    "fastTcpRaw": {
      "port": 8444,
      "protocolProfile": "lossyWan",
      "admissionKeyEnv": "LINGRAN_FASTTCP_ADMISSION_KEY"
    },
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "/etc/lingran/tokens",
    "allow": [{ "cidr": "203.0.113.10/32", "ports": [443] }]
  }
}
```

配置校验器要求每个路径都是绝对路径；如果使用其他目录，请修改这三个路径。`quicStream.tokenStoreDirectory` 与 `token issue --store` 必须一致。

`listeners` 是 TCP 443 上的 HTTPS cover；`quicStream` 在 8443 上绑定 StreamCore UDP 监听器与 TCP 8443 上的 TLS-TCP 监听器。`fastTcpRaw` 块在 TCP 8444 上使用默认 `lossyWan` 配置，并从 `LINGRAN_FASTTCP_ADMISSION_KEY` 读取准入密钥；服务器使用已配置的令牌存储在真实 cover 监听器上挂载 bootstrap 端点。省略 `fastTcpRaw` 块与 `tcpFallback` 会得到相同的默认值，而 `fastTcpRaw.enabled: false` 显式关闭 raw 监听器。若准入密钥或 raw 设备/权限不可用，`check-config` 与 `serve` 会打印警告，并在没有 raw 的情况下启动 cover/StreamCore/TLS-TCP。`allow` 是三类流量共用、默认拒绝的数值允许列表：TCP 与 UDP 必须同时匹配目标 CIDR 与列出的端口，ICMPv4/ICMPv6 echo 没有端口，允许发往已配置 CIDR 内的任意地址（这里仅允许文档占位地址 `203.0.113.10` 的 443 端口，以及发往该地址的 ICMP echo）。出口不进行任何 DNS 解析。

## 2. 签发令牌并启动服务器

令牌存储路径也在命令行上传入，`--store` 同样必须是绝对路径：

```bash
sudo ./server/Lingran.ServerHost token issue --store /etc/lingran/tokens --label quickstart
export LINGRAN_EDGE_A_TOKEN='<paste-token>'
export LINGRAN_FASTTCP_ADMISSION_KEY='<shared-admission-key>'
sudo --preserve-env=LINGRAN_FASTTCP_ADMISSION_KEY ./server/Lingran.ServerHost check-config --config /etc/lingran/server.json --allow-external-certificate-files
sudo --preserve-env=LINGRAN_FASTTCP_ADMISSION_KEY ./server/Lingran.ServerHost serve --config /etc/lingran/server.json --allow-external-certificate-files
```

在 Unix 上，服务器命令使用 `sudo`，因为模板把配置、PKI 与令牌存放在 root 所有的 `/etc/lingran` 下，且 443/8443/8444 是特权端口；`--preserve-env=LINGRAN_FASTTCP_ADMISSION_KEY` 转发共享准入密钥。下面的客户端命令保持非特权；客户端上的 FastTCP raw 需要 Linux TUN 接口加 CAP_NET_ADMIN/root（或 Windows 上提升权限的 WinDivert），否则会警告并跳过。如果改用用户自有的绝对目录与高端口，就去掉 `sudo`，并保持所有服务器路径与端口一致。

Windows 上把可执行文件路径改为 `.\server\Lingran.ServerHost.exe`，使用 Windows 路径，并以 PowerShell 语法设置两个变量：

```powershell
.\server\Lingran.ServerHost.exe token issue --store C:\ProgramData\Lingran\tokens --label quickstart
$env:LINGRAN_EDGE_A_TOKEN = '<paste-token>'
$env:LINGRAN_FASTTCP_ADMISSION_KEY = '<shared-admission-key>'
.\server\Lingran.ServerHost.exe check-config --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
.\server\Lingran.ServerHost.exe serve --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
```

`token issue` 在需要时创建存储目录，打印凭据描述符，并只显示一次明文令牌；之后无法从存储中恢复。明文只放在客户端环境变量（或密钥管理器）中，绝不写入 JSON。用 `openssl rand -base64 32` 生成一次共享准入密钥，并在两个终端中使用相同值；它只从环境读取，绝不写入 JSON。`manualPem` 与 `manualPfx` 需要 `--allow-external-certificate-files`。`check-config` 的预期输出包含 `check-config: accepted`、描述 StreamCore → FastTCP raw → TLS-TCP 回退链的 `carrier:` 行、`0.0.0.0:443` 的 cover 监听器行、StreamCore 配置（`profile: streamCore`、标准 ALPN `h3`、TLS 1.3、启用回退），以及 raw 可启动时的 `fasttcp-raw:` 行（`port=8444 protocolProfile=lossy-wan`，并伴随显示 raw 目标端口的 `fasttcp-bootstrap:` 行）。如果准入密钥、raw 设备或权限不可用，`check-config` 会改为打印警告：raw FastTCP 监听器被跳过，StreamCore/TLS-TCP 仍可用。私有证书链不受信任的警告是预期行为。`serve` 打印 `serve: listening ...`、相同的载体/raw 状态或跳过警告，并保持前台运行，直到 Ctrl+C。

> 如果 `check-config` 报告 `config.path_not_absolute`，修复 `server.json` 中的三个路径。如果报告 `host.quic_stream_credential_store_unavailable`，先签发令牌，并确保 `tokenStoreDirectory` 指向同一个绝对存储目录。权限失败时重新检查证书/私钥 ACL 或模式。见[故障排查](troubleshooting.md)。

## 3. 创建客户端配置

在归档目录中打开第二个终端：

```bash
cp config/client.example.json client.json
```

编辑 `client.json`：把 `nodes[0].endpoint` 中的 `edge.example.com` 替换为你的服务器主机名；保留端口 **8443**（共享的 StreamCore UDP/TLS-TCP TCP 端口，不是 cover TCP 端口 443）。如果按 IP 连接，请在节点中加入 `"serverName": "edge.example.com"`。模板包含显式默认链：`streamCore`、`tcpFallback: true`、`fastTcpFallback: true`，以及与服务器匹配的 8444 端口 `lossyWan` FastTCP raw 块。省略 `quicStream` 会推导相同的三级默认值，包括由端点端口 8443 得到 raw 端口 8444、由端点 authority 得到 cover URI、服务器/源地址，以及 `LINGRAN_FASTTCP_ADMISSION_KEY` 密钥变量：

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
  "policy": { "defaultPool": "primary" },
  "quicStream": {
    "profile": "streamCore",
    "tcpFallback": true,
    "fastTcpFallback": true,
    "fastTcpRaw": {
      "serverPort": 8444,
      "protocolProfile": "lossyWan",
      "admissionKeyEnv": "LINGRAN_FASTTCP_ADMISSION_KEY"
    }
  }
}
```

## 4. 校验并运行客户端

在第二个终端中已设置 `LINGRAN_EDGE_A_TOKEN` 与相同的 `LINGRAN_FASTTCP_ADMISSION_KEY` 值的情况下：

```bash
./cli/lingran check-config --config client.json
./cli/lingran check-config --config client.json --check-secrets --trust-root /etc/lingran/pki/ca.pem
./cli/lingran run --config client.json --trust-root /etc/lingran/pki/ca.pem
```

Windows 上用 `.\cli\lingran.exe` 代替 `./cli/lingran`，信任根使用 `C:\ProgramData\Lingran\pki\ca.pem`。普通 `check-config` 校验文档，不解析凭据或绑定 socket。`--check-secrets` 解析环境变量令牌并组合客户端宿主；它需要 `--trust-root`。信任根文件替代平台信任用于 StreamCore、FastTCP raw 与 TLS-TCP 连接，且不会从配置中读取。`run` 打印 `run: listening on 127.0.0.1:7890` 与描述 StreamCore → FastTCP raw → TLS-TCP 回退链的 `carrier:` 行；请保持前台运行。如果准入密钥、raw 设备或权限不可用，`--check-secrets`/`run` 会打印 `cli.fasttcp_raw_skipped` 警告，并继续使用 StreamCore → TLS-TCP；在没有 TUN 接口的非特权 Linux 客户端上，这是快速开始的常见结果。StreamCore 会执行真实的 UDP 就绪探测；如果 UDP 失败或失联，只有新流会切到 TCP 8443 上的 TLS-TCP，已有流不迁移。新的 UDP 关联与 ICMP echo 之后使用 TLS-TCP 的有界流。若要捕获系统流量而不是把应用指向回环代理，请加入 `mode` 为 `split` 或 `full` 的 `tun` 配置段；`run` 会自动启动 TUN 宿主，可用可选的 `--tun-state-dir` 以及 Windows 专用的 `--tun-adapter`/`--tun-create`/`--tun-wintun-dll` 调整。见 [TUN 与 VPN](tun.md)。

## 5. 通过代理发送流量

两个进程都在运行时：

```bash
curl -x http://127.0.0.1:7890 -I https://203.0.113.10/
```

代理把 TCP 隧道到 `203.0.113.10:443`，该目标已被服务器允许。其他目标会被策略或服务器允许列表拒绝。`curl` 会独立校验目标自己的 TLS 证书；Lingran 只承载 TCP 字节。把应用配置为使用 HTTP 代理 `127.0.0.1:7890` 或 SOCKS5 代理 `127.0.0.1:7890` 即可。监听器仅限回环。通过 SOCKS5 访问域名时，请按[客户端配置](client.md)配置 `dns`，或使用 IP 字面量。

## 6. 停止与清理

在每个终端按 Ctrl+C。客户端停止监听，ServerHost 停止服务；除非你显式安装服务（见[服务器配置](server.md)），否则不会安装服务或在后台运行。完成后删除环境变量与打印出的令牌，并保持 `/etc/lingran/pki` 与 `/etc/lingran/tokens` 仅属主可访问（Windows 上为 `C:\ProgramData\Lingran\pki` 与 `C:\ProgramData\Lingran\tokens`）。

## 可选桌面应用

在图形会话中启动 `./desktop/Lingran.Desktop`（macOS/Linux）或 `.\desktop\Lingran.Desktop.exe`（Windows）。桌面端使用相同的默认三级链 StreamCore → FastTCP raw → TLS-TCP 回退，并会在 raw 层被跳过时报告；它也支持直接 `tlsTcp` 以及用于全局或分流捕获的结构化 TUN 编辑器。见[协议与模式](protocols.md)与 [TUN 与 VPN](tun.md)。

## 后续步骤

- 修改允许列表、cover、证书或载体配置：[服务器配置](server.md)。
- 添加节点、池、路由规则或本地 DNS：[客户端配置](client.md)。
- 选择模式并查看两端配置片段：[协议与模式](protocols.md)与 [CLI 参考](cli.md)。
- 出现故障：[故障排查](troubleshooting.md)。

---

**简体中文** | [English](../en/quick-start.md) · [文档索引](index.md)
