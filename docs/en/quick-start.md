# Quick start: server and client

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)

This is the shortest working path: one exit server and one client using the default **LegacyV0 TCP** profile. The server serves an HTTPS cover page on TCP 443 and accepts QUIC-STREAM/1 on UDP 8443. The client opens a loopback HTTP/SOCKS5 proxy on `127.0.0.1:7890` and, in this example, only `1.1.1.1:443` is allowed through the exit. The same JSON and commands apply on Windows x64, Linux x64/arm64 and macOS x64/arm64; use `tsubasa.exe` / `TsubasaSharp.ServerHost.exe` on Windows and the names without `.exe` elsewhere.

> [!IMPORTANT]
> The v1.0.0 archives are **packaging candidates built by CI**, not a tagged or published GitHub Release. With no release download available yet, take the desktop archive for your RID from the `release-index` artifact of the exact workflow run you intend to use, or build it from source. The walkthrough below works with either.

## At a glance

1. Extract the archive for your platform and open a terminal in its top-level folder.
2. Put `ca.pem`, `server.pem` and `server-key.pem` in `pki/` and protect them.
3. Copy `config/server.example.json` to `server.json`, replace `edge.example.com`, replace the relative template paths with absolute paths, issue a token using an absolute `--store`, then validate and serve.
4. Copy `config/client.example.json` to `client.json`, replace `edge.example.com`, export the token, then validate and run the client.
5. Point an application at HTTP or SOCKS5 proxy `127.0.0.1:7890`, for example with the `curl` command below.

> [!NOTE]
> `edge.example.com` is a placeholder. Replace it with a hostname you control whose DNS points to the server, or use the server IP in the node `endpoint` and set `serverName` to the certificate name. Paths **inside JSON** must be absolute; relative paths in the shipped template are placeholders and are rejected with `config.path_not_absolute`.

## Before you start

- Get the [v1.0.0 portable archive](install.md) for Windows x64, Linux x64/arm64 or macOS x64/arm64, or build the same layout with `packaging/release/build.py`. Every desktop archive contains `cli/`, `server/`, `desktop/`, `config/`, `licenses/`, `smoke.py`, `manifest.json`, `sbom.cdx.json` and `SHA256SUMS`. Run `python smoke.py` inside the extracted folder to verify the bundle; it uses temporary synthetic PKI and makes no external network request.
- Linux archives need the system packages `libssl3t64` and `libnuma1` (Ubuntu 24.04 names). The matching app-local MsQuic files are already in each archive; do not replace them.
- Have TLS files ready in `pki/`: `ca.pem` (the CA bundle the client trusts), `server.pem` (leaf certificate for `edge.example.com` with `subjectAltName=DNS:edge.example.com` and `extendedKeyUsage=serverAuth`), and `server-key.pem` (matching private key). A private CA is fine as long as `ca.pem` contains its root. This walkthrough uses `manualPem` and does not require ACME.
- Open TCP 443 and UDP 8443 on the server firewall if clients connect from another machine.

## Protect the TLS files

ServerHost checks both the certificate and the key before loading them; restricting only the folder is not enough. If either file is readable by another account or group, startup fails with `host.certificate_preflight_failed`.

Windows PowerShell (run from the archive folder; replace `C:\tsubasa` with its actual path if needed):

```powershell
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls .\pki\server.pem /inheritance:r /grant:r "$($me):F" '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls .\pki\server-key.pem /inheritance:r /grant:r "$($me):F" '*S-1-5-18:F' '*S-1-5-32-544:F'
```

Unix (macOS/Linux):

```bash
chmod 600 pki/server.pem pki/server-key.pem
```

Keep the token store directory owner-only too (`chmod 700` on Unix if you create it manually; `token issue` creates it with private permissions when possible).

## 1. Copy and edit the server configuration

From the archive folder:

```bash
cp config/server.example.json server.json
```

In PowerShell use `Copy-Item .\config\server.example.json .\server.json`. Then edit `server.json`:

- Replace every `edge.example.com` with your hostname.
- Replace the template's relative paths (`pki/server.pem`, `pki/server-key.pem`, and `example-tokens`) with absolute paths under your extracted folder. On Windows use an escaped drive path such as `C:\\tsubasa\\...`; on macOS/Linux use `/opt/tsubasa/...` or your own absolute path.
- Adjust `allow` to the destinations you want to permit.

The resulting configuration has this shape:

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [{ "id": "public", "bind": "0.0.0.0", "port": 443 }],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "/ABS/PATH/TO/TSUBASA/pki/server.pem" },
    "privateKey": { "path": "/ABS/PATH/TO/TSUBASA/pki/server-key.pem" }
  },
  "cover": { "mode": "welcome", "welcome": { "brandName": "Example" } },
  "quicStream": {
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "/ABS/PATH/TO/TSUBASA/example-tokens",
    "allow": [{ "cidr": "1.1.1.1/32", "ports": [443] }]
  }
}
```

`listeners` is the HTTPS cover on TCP 443; `quicStream` is the QUIC-STREAM/1 listener on UDP 8443. `allow` is a numeric TCP allowlist and default-deny (here only `1.1.1.1:443`). Omitting `udpExit` disables the UDP exit.

## 2. Issue a token and start the server

The token store path is passed on the command line too, and `--store` must also be absolute:

```bash
ABS=/abs/path/to/tsubasa
./server/TsubasaSharp.ServerHost token issue --store "$ABS/example-tokens" --label quickstart
export TSUBASA_EDGE_A_TOKEN='<paste-token>'
./server/TsubasaSharp.ServerHost check-config --config server.json --allow-external-certificate-files
./server/TsubasaSharp.ServerHost serve --config server.json --allow-external-certificate-files
```

On Windows replace the executable path with `.\server\TsubasaSharp.ServerHost.exe` and set the variable with PowerShell syntax:

```powershell
$abs = 'C:\tsubasa'
.\server\TsubasaSharp.ServerHost.exe token issue --store "$abs\example-tokens" --label quickstart
$env:TSUBASA_EDGE_A_TOKEN = '<paste-token>'
.\server\TsubasaSharp.ServerHost.exe check-config --config server.json --allow-external-certificate-files
.\server\TsubasaSharp.ServerHost.exe serve --config server.json --allow-external-certificate-files
```

`token issue` creates the store directory if needed, prints the credential descriptor, and shows the plaintext token once; it cannot be recovered from the store later. Put the plaintext only in the client environment (or your secret manager), never in JSON. `--allow-external-certificate-files` is required for `manualPem` and `manualPfx`. Expected `check-config` lines include `check-config: accepted`, `carrier: QUIC-STREAM/1`, a listener line for `0.0.0.0:443`, and a `quic-stream:` line with `port=8443 alpn=ts1-quic-stream/1 tls=TLS 1.3`. A warning that a private certificate chain is untrusted is expected. `serve` prints `serve: listening ...` and stays in the foreground until Ctrl+C.

> If `check-config` reports `config.path_not_absolute`, fix the three paths in `server.json`. If it reports `host.quic_stream_credential_store_unavailable`, issue the token first and make sure `tokenStoreDirectory` points at that same absolute store directory. For permission failures, recheck the certificate/key ACL or mode. See [Troubleshooting](troubleshooting.md#certificates-and-tokens).

## 3. Create the client configuration

Open a second terminal in the same archive folder:

```bash
cp config/client.example.json client.json
```

Edit `client.json`: replace `edge.example.com` in `nodes[0].endpoint` with your server hostname; keep port **8443** (the QUIC UDP port, not the cover TCP port 443). If you connect by IP, add `"serverName": "edge.example.com"` to the node. The template contains:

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

## 4. Validate and run the client

With `TSUBASA_EDGE_A_TOKEN` set in the second terminal:

```bash
./cli/tsubasa check-config --config client.json
./cli/tsubasa check-config --config client.json --check-secrets --trust-root pki/ca.pem
./cli/tsubasa run --config client.json --trust-root pki/ca.pem
```

On Windows use `.\cli\tsubasa.exe` in place of `./cli/tsubasa`. Plain `check-config` validates the document without resolving credentials or binding sockets. `--check-secrets` resolves the environment token and composes the client host; it requires `--trust-root`. The trust-root file replaces platform trust for the QUIC connection and is never read from the config. `run` prints `run: listening on 127.0.0.1:7890` and `carrier: QUIC-STREAM/1`; keep it in the foreground.

## 5. Send traffic through the proxy

With both processes running:

```bash
curl -x http://127.0.0.1:7890 -I https://1.1.1.1/
```

The proxy tunnels TCP to `1.1.1.1:443`, which the server allows. Any other destination is refused by policy or the server allowlist. `curl` validates the destination's own TLS certificate independently; Tsubasa-Sharp only carries TCP bytes. Configure an application to use HTTP proxy `127.0.0.1:7890` or SOCKS5 proxy `127.0.0.1:7890` in the same way. The listener is loopback-only. For a domain name through SOCKS5, configure `dns` as shown in [Client configuration](client.md#dns), or use an IP literal.

## 6. Stop and clean up

Press Ctrl+C in each terminal. The client stops its listener and ServerHost stops listening; neither installs a service or keeps running in the background. Delete the environment variable and the printed token when finished, and keep `pki/` and `example-tokens/` owner-only.

## Optional Desktop preview

Start `./desktop/TsubasaSharp.Desktop` (macOS/Linux) or `.\desktop\TsubasaSharp.Desktop.exe` (Windows) from a graphical session. The archive smoke verifies its executable/runtime/native files but does not launch the GUI; the CLI commands above remain the supported headless path. Desktop supports the LegacyV0 TCP profile and explicit `http3Exit` (optionally `u2Look`) only; see [Protocols and modes](protocols.md#desktop-preview).

## Next steps

- Change the allowlist, cover, certificate, UDP opt-in, FEC, HTTP/3 profile or raw-IP L3 listener: [Server configuration](server.md).
- Add nodes, pools, routing rules, local DNS or UDP: [Client configuration](client.md).
- Choose a mode and see both sides' config fragments: [Protocols and modes](protocols.md) and the [CLI reference](cli.md).
- Something failed: [Troubleshooting](troubleshooting.md).

---

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)