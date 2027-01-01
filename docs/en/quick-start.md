# Quick start: server and client

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)

This is the shortest working path: one exit server and one client using the default **StreamCoreV1 over UDP with T1/TLS-TCP fallback**. The server serves an HTTPS cover page on TCP 443 and accepts StreamCoreV1 on UDP 8443 plus T1 fallback on the same TCP 8443 port. The client opens a loopback HTTP/SOCKS5 proxy on `127.0.0.1:7890` and, in this example, only the numeric placeholder `203.0.113.10:443` is allowed through the exit. The same JSON and commands apply on Windows x64, Linux x64/arm64 and macOS x64/arm64; use `lingran.exe` / `Lingran.ServerHost.exe` on Windows and the names without `.exe` elsewhere.

> [!IMPORTANT]
> The v1.0.0 archives are **packaging candidates built by CI**, not a tagged or published GitHub Release. With no release download available yet, take the desktop archive for your RID from the `release-index` artifact of the exact workflow run you intend to use, or build it from source. The walkthrough below works with either.

## At a glance

1. Extract the v1.0.0 archive for your platform and open a terminal in its top-level folder.
2. Put `ca.pem`, `server.pem` and `server-key.pem` in the server template's absolute PKI directory: `/etc/lingran/pki` on Linux/macOS or `C:/ProgramData/Lingran/pki` on Windows (protect them below).
3. Copy `config/server.example.json` to `/etc/lingran/server.json` on Linux/macOS or `C:\ProgramData\Lingran\server.json` on Windows, replace `edge.example.com`, issue a token at the matching absolute store path, then run `ServerHost check-config` and `serve` with that absolute config path.
4. Copy `config/client.example.json` to `client.json`, replace `edge.example.com`, export the token, then run `lingran check-config` and `lingran run --trust-root /etc/lingran/pki/ca.pem` (or `C:/ProgramData/Lingran/pki/ca.pem` on Windows).
5. Point an application at HTTP or SOCKS5 proxy `127.0.0.1:7890`, for example `curl -x http://127.0.0.1:7890 -I https://203.0.113.10/`.

> [!NOTE]
> `edge.example.com` is a placeholder. Replace it with a hostname you control whose DNS points to the server, or use the server IP in the node `endpoint` and set `serverName` to the certificate name. The server example and commands below use the template's absolute deployment paths (`/etc/lingran` on Linux/macOS, `C:/ProgramData/Lingran` on Windows), while the CLI/ServerHost executable paths and `client.json` remain relative to the extracted archive folder; run the commands from that folder. If you prefer another directory, update the three server paths and every referenced absolute path together.

## Before you start

- Get the [v1.0.0 portable archive](install.md) for Windows x64, Linux x64/arm64 or macOS x64/arm64, or build the same layout with `packaging/release/build.py`. Every desktop archive contains `cli/`, `server/`, `desktop/`, `config/`, `licenses/`, `smoke.py`, `manifest.json`, `sbom.cdx.json` and `SHA256SUMS`. Run `python smoke.py` inside the extracted folder to verify the bundle; it uses temporary synthetic PKI and makes no external network request.
- Linux archives need the system packages `libssl3t64` and `libnuma1` (Ubuntu 24.04 names). The matching app-local MsQuic files are already in each archive; do not replace them.
- Have TLS files ready under `/etc/lingran/pki/` (Linux/macOS) or `C:\ProgramData\Lingran\pki\` (Windows): `ca.pem` (the CA bundle the client trusts), `server.pem` (leaf certificate for `edge.example.com`, with `subjectAltName=DNS:edge.example.com` and `extendedKeyUsage=serverAuth`), and `server-key.pem` (matching private key). A private CA is fine as long as `ca.pem` contains its root. This walkthrough uses `manualPem` and does not require ACME.
- Open TCP 443, plus UDP 8443 and TCP 8443 on the server firewall if clients connect from another machine. UDP 8443 is the StreamCoreV1 primary; TCP 8443 is the default T1 fallback on the same port.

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
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "/etc/lingran/tokens",
    "allow": [{ "cidr": "203.0.113.10/32", "ports": [443] }]
  }
}
```

The config validator requires every path to be absolute; edit these three paths if you use another directory. The `quicStream.tokenStoreDirectory` and the `token issue --store` path must be identical.

`listeners` is the HTTPS cover on TCP 443; `quicStream` binds the StreamCoreV1 UDP listener on 8443 and, because `profile` defaults to `streamCoreV1` and `tcpFallback` defaults to `true`, the T1 TLS listener on TCP 8443 as well. `allow` is a numeric TCP allowlist and default-deny (here only the documentation placeholder `203.0.113.10:443`). Removed `udpExit`/DATAGRAM/FEC fields are rejected; there is no UDP exit.

## 2. Issue a token and start the server

The token store path is passed on the command line too, and `--store` must also be absolute:

```bash
sudo ./server/Lingran.ServerHost token issue --store /etc/lingran/tokens --label quickstart
export LINGRAN_EDGE_A_TOKEN='<paste-token>'
sudo ./server/Lingran.ServerHost check-config --config /etc/lingran/server.json --allow-external-certificate-files
sudo ./server/Lingran.ServerHost serve --config /etc/lingran/server.json --allow-external-certificate-files
```

On Unix the server commands use `sudo` because the template stores configuration, PKI and tokens under root-owned `/etc/lingran` and listeners 443/8443 are privileged ports; the client commands below stay unprivileged. If you use a user-owned absolute directory and high ports instead, drop `sudo` and keep every server path and port consistent.

On Windows replace the executable path with `.\server\Lingran.ServerHost.exe`, use the Windows paths, and set the variable with PowerShell syntax:

```powershell
.\server\Lingran.ServerHost.exe token issue --store C:\ProgramData\Lingran\tokens --label quickstart
$env:LINGRAN_EDGE_A_TOKEN = '<paste-token>'
.\server\Lingran.ServerHost.exe check-config --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
.\server\Lingran.ServerHost.exe serve --config C:\ProgramData\Lingran\server.json --allow-external-certificate-files
```

`token issue` creates the store directory if needed, prints the credential descriptor, and shows the plaintext token once; it cannot be recovered from the store later. Put the plaintext only in the client environment (or your secret manager), never in JSON. `--allow-external-certificate-files` is required for `manualPem` and `manualPfx`. Expected `check-config` lines include `check-config: accepted`, `carrier: StreamCoreV1`, a cover listener line for `0.0.0.0:443`, and the StreamCoreV1 configuration (`profile: streamCoreV1`, ALPN `ts1-streamcore/1`, TLS 1.3, fallback enabled). A warning that a private certificate chain is untrusted is expected. `serve` prints `serve: listening ...` and stays in the foreground until Ctrl+C.

> If `check-config` reports `config.path_not_absolute`, fix the three paths in `server.json`. If it reports `host.quic_stream_credential_store_unavailable`, issue the token first and make sure `tokenStoreDirectory` points at that same absolute store directory. For permission failures, recheck the certificate/key ACL or mode. See [Troubleshooting](troubleshooting.md#certificates-and-tokens).

## 3. Create the client configuration

Open a second terminal in the same archive folder:

```bash
cp config/client.example.json client.json
```

Edit `client.json`: replace `edge.example.com` in `nodes[0].endpoint` with your server hostname; keep port **8443** (the shared StreamCoreV1 UDP/T1 TCP port, not the cover TCP port 443). If you connect by IP, add `"serverName": "edge.example.com"` to the node. Omitting `quicStream` uses the default `streamCoreV1` profile and `tcpFallback: true`; the template contains:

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

## 4. Validate and run the client

With `LINGRAN_EDGE_A_TOKEN` set in the second terminal:

```bash
./cli/lingran check-config --config client.json
./cli/lingran check-config --config client.json --check-secrets --trust-root /etc/lingran/pki/ca.pem
./cli/lingran run --config client.json --trust-root /etc/lingran/pki/ca.pem
```

On Windows use `.\cli\lingran.exe` in place of `./cli/lingran` and `C:\ProgramData\Lingran\pki\ca.pem` for the trust root. Plain `check-config` validates the document without resolving credentials or binding sockets. `--check-secrets` resolves the environment token and composes the client host; it requires `--trust-root`. The trust-root file replaces platform trust for the QUIC connection and is never read from the config. `run` prints `run: listening on 127.0.0.1:7890` and `carrier: StreamCoreV1`; keep it in the foreground. StreamCoreV1 runs a real UDP readiness probe; if UDP fails or is lost, only new flows move to T1 on TCP 8443, and existing flows never migrate.

## 5. Send traffic through the proxy

With both processes running:

```bash
curl -x http://127.0.0.1:7890 -I https://203.0.113.10/
```

The proxy tunnels TCP to `203.0.113.10:443`, which the server allows. Any other destination is refused by policy or the server allowlist. `curl` validates the destination's own TLS certificate independently; Lingran only carries TCP bytes. Configure an application to use HTTP proxy `127.0.0.1:7890` or SOCKS5 proxy `127.0.0.1:7890` in the same way. The listener is loopback-only. For a domain name through SOCKS5, configure `dns` as shown in [Client configuration](client.md#dns), or use an IP literal.

## 6. Stop and clean up

Press Ctrl+C in each terminal. The client stops its listener and ServerHost stops listening; neither installs a service or keeps running in the background. Delete the environment variable and the printed token when finished, and keep `/etc/lingran/pki` and `/etc/lingran/tokens` owner-only (on Windows `C:\ProgramData\Lingran\pki` and `C:\ProgramData\Lingran\tokens`).

## Optional Desktop preview

Start `./desktop/Lingran.Desktop` (macOS/Linux) or `.\desktop\Lingran.Desktop.exe` (Windows) from a graphical session. The archive smoke verifies its executable/runtime/native files but does not launch the GUI; the CLI commands above remain the supported headless path. Desktop supports the real default StreamCoreV1 + T1 fallback host, direct `tlsTcpV1` and explicit `http3Exit` (optionally `u2Look`); see [Protocols and modes](protocols.md).

## Next steps

- Change the allowlist, cover, certificate, carrier profiles or raw-IP L3 listener: [Server configuration](server.md).
- Add nodes, pools, routing rules or local DNS: [Client configuration](client.md).
- Choose a mode and see both sides' config fragments: [Protocols and modes](protocols.md) and the [CLI reference](cli.md).
- Something failed: [Troubleshooting](troubleshooting.md).

---

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)