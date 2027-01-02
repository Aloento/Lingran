# Quick start: server and client

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)

This is the shortest working path: one exit server and one client using the default single-node three-carrier chain **StreamCore over UDP → FastTCP raw → TLS-TCP fallback**. All three carriers carry TCP, UDP and ICMPv4/ICMPv6 echo: StreamCore and FastTCP raw use native unreliable datagram paths, and TLS-TCP uses bounded streams inside its TLS flows when it is the active carrier. The server serves an HTTPS cover page on TCP 443, accepts StreamCore on UDP 8443, TLS-TCP fallback on TCP 8443 and, when the shared admission key and a raw device are available, FastTCP raw on TCP 8444. The client opens a loopback HTTP/SOCKS5 proxy on `127.0.0.1:7890` and, in this example, only the numeric placeholder `203.0.113.10:443` is allowed through the exit. FastTCP raw needs the same admission key and raw access on both ends; if either is unavailable, that tier is skipped with a clear warning and traffic continues over StreamCore and TLS-TCP. The same JSON and commands apply on Windows x64, Linux x64/arm64 and macOS x64/arm64; use `lingran.exe` / `Lingran.ServerHost.exe` on Windows and the names without `.exe` elsewhere.

## At a glance

1. Extract the portable archive for your platform or [build from source](install.md), and open a terminal in its top-level folder.
2. Put `ca.pem`, `server.pem` and `server-key.pem` in the server template's absolute PKI directory: `/etc/lingran/pki` on Linux/macOS or `C:/ProgramData/Lingran/pki` on Windows (protect them below).
3. Copy `config/server.example.json` to `/etc/lingran/server.json` on Linux/macOS or `C:\ProgramData\Lingran\server.json` on Windows, replace `edge.example.com`, issue a token at the matching absolute store path, set the shared `LINGRAN_FASTTCP_ADMISSION_KEY`, then run `ServerHost check-config` and `serve` with that absolute config path.
4. Copy `config/client.example.json` to `client.json`, replace `edge.example.com`, export the token and the same `LINGRAN_FASTTCP_ADMISSION_KEY`, then run `lingran check-config` and `lingran run --trust-root /etc/lingran/pki/ca.pem` (or `C:/ProgramData/Lingran/pki/ca.pem` on Windows).
5. Point an application at HTTP or SOCKS5 proxy `127.0.0.1:7890`, for example `curl -x http://127.0.0.1:7890 -I https://203.0.113.10/`.

> [!NOTE]
> `edge.example.com` is a placeholder. Replace it with a hostname you control whose DNS points to the server, or use the server IP in the node `endpoint` and set `serverName` to the certificate name. The server example and commands below use the template's absolute deployment paths (`/etc/lingran` on Linux/macOS, `C:/ProgramData/Lingran` on Windows), while the CLI/ServerHost executable paths and `client.json` remain relative to the extracted archive folder; run the commands from that folder. If you prefer another directory, update the three server paths and every referenced absolute path together.

## Before you start

- Get the portable archive for Windows x64, Linux x64/arm64 or macOS x64/arm64 from [Install and runtime requirements](install.md), or build the same layout with `packaging/release/build.py`. Every desktop archive contains `cli/`, `server/`, `desktop/`, `config/`, `licenses/`, `smoke.py`, `manifest.json`, `sbom.cdx.json` and `SHA256SUMS`. Run `python smoke.py` inside the extracted folder to verify the bundle; it uses temporary synthetic PKI and makes no external network request.
- Linux archives need the system packages `libssl3t64` and `libnuma1` (Ubuntu 24.04 names). The matching app-local MsQuic files are already in each archive; do not replace them.
- Have TLS files ready under `/etc/lingran/pki/` (Linux/macOS) or `C:\ProgramData\Lingran\pki\` (Windows): `ca.pem` (the CA bundle the client trusts), `server.pem` (leaf certificate for `edge.example.com`, with `subjectAltName=DNS:edge.example.com` and `extendedKeyUsage=serverAuth`), and `server-key.pem` (matching private key). A private CA is fine as long as `ca.pem` contains its root. This walkthrough uses `manualPem` and does not require ACME.
- Open TCP 443, UDP 8443, TCP 8443 and TCP 8444 on the server firewall if clients connect from another machine. UDP 8443 carries StreamCore TCP, UDP and ICMP flows; TCP 8443 is the TLS-TCP fallback for all three flow types and TCP 8444 is the template's FastTCP raw port. TCP 8444 is only needed while the raw listener is active; if its key or device is unavailable, the raw listener is skipped with a warning and the service still works on 443/8443.
- FastTCP raw is the default middle tier but activates only with prerequisites on both ends: the same admission key (at least 16 bytes, for example generated with `openssl rand -base64 32`) in `LINGRAN_FASTTCP_ADMISSION_KEY`, plus on both ends an existing Linux TUN interface with CAP_NET_ADMIN/root or the bundled WinDivert 2.2.2 x64 DLL and driver on Windows with elevated privileges (override the location with `fastTcpRaw.winDivertDllPath`). Missing key, device or permission produces a warning and an automatic fallback to StreamCore/TLS-TCP; certificate, hostname and token checks are never relaxed.

## Protect the TLS files

ServerHost checks both the certificate and the key before loading them; restricting only the folder is not enough. If either file is readable by another account or group, startup fails with `host.certificate_preflight_failed`.

Windows PowerShell (create the directory first; `C:\ProgramData\Lingran` matches the Windows template):

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\Lingran\pki | Out-Null
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls C:\ProgramData\Lingran\pki\server.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls C:\ProgramData\Lingran\pki\server-key.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
```

Unix (macOS/Linux; use sudo or a writable absolute root you own):

```bash
sudo mkdir -p /etc/lingran/pki
sudo chmod 600 /etc/lingran/pki/server.pem /etc/lingran/pki/server-key.pem
```

Keep the token store directory owner-only too (`chmod 700 /etc/lingran/tokens` if you create it manually; `token issue` creates it with private permissions). On Windows the store is `C:\ProgramData\Lingran\tokens`. Keep `ca.pem` readable by the client user (it is public trust material); only `server.pem` and `server-key.pem` are restricted to the server owner.

## 1. Copy and edit the server configuration

From the archive folder, copy the template to the absolute deployment path (create the directory first if needed):

```bash
sudo mkdir -p /etc/lingran
sudo cp config/server.example.json /etc/lingran/server.json
```

In an elevated PowerShell on Windows use `New-Item -ItemType Directory -Force C:\ProgramData\Lingran` and `Copy-Item .\config\server.example.json C:\ProgramData\Lingran\server.json`. Then edit the copied `server.json`: replace every `edge.example.com` with your hostname and adjust `allow` to the destinations you want to permit. The Unix template has this shape; the Windows archive renders the same template with `C:/ProgramData/Lingran/...` paths:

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

The config validator requires every path to be absolute; edit these three paths if you use another directory. The `quicStream.tokenStoreDirectory` and the `token issue --store` path must be identical.

`listeners` is the HTTPS cover on TCP 443; `quicStream` binds the StreamCore UDP listener on 8443 and the TLS-TCP listener on TCP 8443. The `fastTcpRaw` block uses the default `lossyWan` profile on TCP 8444 and reads the admission key from `LINGRAN_FASTTCP_ADMISSION_KEY`; the server mounts its bootstrap endpoint on the real cover listener with the configured token store. Omitting the `fastTcpRaw` block and `tcpFallback` gives the same defaults, while `fastTcpRaw.enabled: false` opts out of the raw listener. If the admission key or raw device/permission is unavailable, `check-config` and `serve` print a warning and start cover/StreamCore/TLS-TCP without raw. `allow` is a numeric allowlist shared by the three flow types and default-deny: TCP and UDP require both a destination CIDR and a listed port, while ICMPv4/ICMPv6 echo has no port and is allowed to any address inside a configured CIDR (here only the documentation placeholder `203.0.113.10` on port 443, plus ICMP echo to that address). No DNS lookup happens at the exit.

## 2. Issue a token and start the server

The token store path is passed on the command line too, and `--store` must also be absolute:

```bash
sudo ./server/Lingran.ServerHost token issue --store /etc/lingran/tokens --label quickstart
export LINGRAN_EDGE_A_TOKEN='<paste-token>'
export LINGRAN_FASTTCP_ADMISSION_KEY='<shared-admission-key>'
sudo --preserve-env=LINGRAN_FASTTCP_ADMISSION_KEY ./server/Lingran.ServerHost check-config --config /etc/lingran/server.json --allow-external-certificate-files
sudo --preserve-env=LINGRAN_FASTTCP_ADMISSION_KEY ./server/Lingran.ServerHost serve --config /etc/lingran/server.json --allow-external-certificate-files
```

On Unix the server commands use `sudo` because the template stores configuration, PKI and tokens under root-owned `/etc/lingran` and listeners 443/8443/8444 are privileged ports; `--preserve-env=LINGRAN_FASTTCP_ADMISSION_KEY` forwards the shared admission key. The client commands below stay unprivileged; FastTCP raw on the client needs a Linux TUN interface plus CAP_NET_ADMIN/root (or WinDivert with elevation on Windows), otherwise it is skipped with a warning. If you use a user-owned absolute directory and high ports instead, drop `sudo` and keep every server path and port consistent.

On Windows replace the executable path with `.\server\Lingran.ServerHost.exe`, use the Windows paths, and set both variables with PowerShell syntax:

```powershell
.\server\Lingran.ServerHost.exe token issue --store C:\ProgramData\Lingran\tokens --label quickstart
$env:LINGRAN_EDGE_A_TOKEN = '<paste-token>'
$env:LINGRAN_FASTTCP_ADMISSION_KEY = '<shared-admission-key>'
.\server\Lingran.ServerHost.exe check-config --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
.\server\Lingran.ServerHost.exe serve --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
```

`token issue` creates the store directory if needed, prints the credential descriptor, and shows the plaintext token once; it cannot be recovered from the store later. Put the plaintext only in the client environment (or your secret manager), never in JSON. Generate the shared admission key once with `openssl rand -base64 32` and use the same value in both terminals; it is read only from the environment and never written to JSON. `--allow-external-certificate-files` is required for `manualPem` and `manualPfx`. Expected `check-config` lines include `check-config: accepted`, a `carrier:` line describing the StreamCore → FastTCP raw → TLS-TCP fallback chain, a cover listener line for `0.0.0.0:443`, the StreamCore configuration (`profile: streamCore`, standard ALPN `h3`, TLS 1.3, fallback enabled) and, when raw can start, a `fasttcp-raw:` line with `port=8444 protocolProfile=lossy-wan` plus `fasttcp-bootstrap:` showing the raw target port. If the admission key, raw device or permission is unavailable, `check-config` prints a warning that the raw FastTCP listener was skipped and StreamCore/TLS-TCP remain available instead. A warning that a private certificate chain is untrusted is expected. `serve` prints `serve: listening ...`, the same carrier/raw status or skip warning, and stays in the foreground until Ctrl+C.

> If `check-config` reports `config.path_not_absolute`, fix the three paths in `server.json`. If it reports `host.quic_stream_credential_store_unavailable`, issue the token first and make sure `tokenStoreDirectory` points at that same absolute store directory. For permission failures, recheck the certificate/key ACL or mode. See [Troubleshooting](troubleshooting.md).

## 3. Create the client configuration

Open a second terminal in the same archive folder:

```bash
cp config/client.example.json client.json
```

Edit `client.json`: replace `edge.example.com` in `nodes[0].endpoint` with your server hostname; keep port **8443** (the shared StreamCore UDP/TLS-TCP TCP port, not the cover TCP port 443). If you connect by IP, add `"serverName": "edge.example.com"` to the node. The template contains the explicit default chain: `streamCore`, `tcpFallback: true`, `fastTcpFallback: true` and a `lossyWan` FastTCP raw block on port 8444 matching the server. Omitting `quicStream` derives the same three-tier defaults, including raw port 8444 from endpoint port 8443, cover URI from the endpoint authority, server/source addresses, and the `LINGRAN_FASTTCP_ADMISSION_KEY` key variable:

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

## 4. Validate and run the client

With `LINGRAN_EDGE_A_TOKEN` and the same `LINGRAN_FASTTCP_ADMISSION_KEY` value set in the second terminal:

```bash
./cli/lingran check-config --config client.json
./cli/lingran check-config --config client.json --check-secrets --trust-root /etc/lingran/pki/ca.pem
./cli/lingran run --config client.json --trust-root /etc/lingran/pki/ca.pem
```

On Windows use `.\cli\lingran.exe` in place of `./cli/lingran` and `C:\ProgramData\Lingran\pki\ca.pem` for the trust root. Plain `check-config` validates the document without resolving credentials or binding sockets. `--check-secrets` resolves the environment token and composes the client host; it requires `--trust-root`. The trust-root file replaces platform trust for StreamCore, FastTCP raw and TLS-TCP connections and is never read from the config. `run` prints `run: listening on 127.0.0.1:7890` and a `carrier:` line for the StreamCore → FastTCP raw → TLS-TCP fallback chain; keep it in the foreground. If the admission key, raw device or permission is unavailable, `--check-secrets`/`run` print a `cli.fasttcp_raw_skipped` warning and continue over StreamCore → TLS-TCP; on an unprivileged Linux client without a TUN interface this is the normal quickstart outcome. StreamCore runs a real UDP readiness probe; if UDP fails or is lost, only new flows move to TLS-TCP on TCP 8443, and existing flows never migrate. New UDP associations and ICMP echo then use TLS-TCP's bounded streams. To capture system traffic instead of pointing applications at the loopback proxy, add a `tun` section with `mode: split` or `full`; `run` starts the TUN host automatically and optional `--tun-state-dir`, plus Windows-only `--tun-adapter`/`--tun-create`/`--tun-wintun-dll`, adjust it. See [TUN and VPN](tun.md).

## 5. Send traffic through the proxy

With both processes running:

```bash
curl -x http://127.0.0.1:7890 -I https://203.0.113.10/
```

The proxy tunnels TCP to `203.0.113.10:443`, which the server allows. Any other destination is refused by policy or the server allowlist. `curl` validates the destination's own TLS certificate independently; Lingran only carries TCP bytes. Configure an application to use HTTP proxy `127.0.0.1:7890` or SOCKS5 proxy `127.0.0.1:7890` in the same way. The listener is loopback-only. For a domain name through SOCKS5, configure `dns` as shown in [Client configuration](client.md), or use an IP literal.

## 6. Stop and clean up

Press Ctrl+C in each terminal. The client stops its listener and ServerHost stops listening; neither installs a service or keeps running in the background unless you explicitly install one (see [Server configuration](server.md)). Delete the environment variable and the printed token when finished, and keep `/etc/lingran/pki` and `/etc/lingran/tokens` owner-only (on Windows `C:\ProgramData\Lingran\pki` and `C:\ProgramData\Lingran\tokens`).

## Optional Desktop app

Start `./desktop/Lingran.Desktop` (macOS/Linux) or `.\desktop\Lingran.Desktop.exe` (Windows) from a graphical session. Desktop uses the same default three-carrier StreamCore → FastTCP raw → TLS-TCP chain for TCP, UDP and ICMP and reports when the raw tier is skipped; it also supports direct `tlsTcp` and a structured TUN editor for full or split global capture. See [Protocols and modes](protocols.md) and [TUN and VPN](tun.md).

## Next steps

- Change the allowlist, cover, certificate or carrier profiles: [Server configuration](server.md).
- Add nodes, pools, routing rules or local DNS: [Client configuration](client.md).
- Choose a mode and see both sides' config fragments: [Protocols and modes](protocols.md) and the [CLI reference](cli.md).
- Something failed: [Troubleshooting](troubleshooting.md).

---

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)
