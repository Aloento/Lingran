# Quick start: server and client

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)

This walkthrough runs one exit server and one client on Windows x64 using the default **LegacyV0 TCP** profile. The server serves a cover page on TCP 443 and accepts QUIC-STREAM/1 on UDP 8443. The client opens a loopback HTTP/SOCKS5 proxy on `127.0.0.1:7890` and may connect only to `1.1.1.1:443` through this example. The same JSON configurations apply on Linux and macOS with POSIX paths and the matching pinned MsQuic runtime.

> [!NOTE]
> The example uses a placeholder hostname, `edge.example.com`. Replace it with a hostname you control whose DNS points to the server, or use the server IP as the node endpoint and set `serverName` to the certificate name. Replace all `C:\tsubasa\...` paths with absolute paths on your machine.

## Before you start

- Install the [Windows x64 reference bundle or self-contained binaries](install.md). This walkthrough runs from a working folder `C:\tsubasa` laid out like the reference bundle: `cli\tsubasa.exe` and `server\TsubasaSharp.ServerHost.exe` (each beside its own native DLLs), with `pki\` and the JSON files added at the root. If you published from source, copy `out\cli` and `out\server` into that folder. On Linux or macOS, use the Unix binary names, POSIX absolute paths, and the matching staged runtime (`libmsquic.so.2` or `libmsquic.dylib`).
- Have these TLS files ready in `C:\tsubasa\pki\` (create the folder; protect both files as shown below):
  - `ca.pem` — the CA certificate (or bundle) the client will trust.
  - `server.pem` — a leaf certificate issued for `edge.example.com`, with `subjectAltName=DNS:edge.example.com` and `extendedKeyUsage=serverAuth`.
  - `server-key.pem` — the matching private key.
- Use a certificate from your own CA or a public CA. This walkthrough uses manual PEM files and does not require ACME. For a lab, generate a short-lived test CA and leaf with your usual PKI tooling (for example, OpenSSL or the CA tooling your organization provides); a private CA is fine as long as the client passes its root in `ca.pem`.
- Keep the TLS files and token store owner-only. ServerHost checks the ACLs of both TLS files directly, not just the folder; see [Protect the TLS files](#protect-the-tls-files) below.
- Open TCP 443 and UDP 8443 in the server firewall if clients connect from another machine.

## Protect the TLS files

ServerHost checks both the certificate and key before loading them. Restricting the folder alone is not enough. If either file is readable by another account or group, the server refuses it with `host.certificate_preflight_failed`; the error can name the private key even when the certificate file is the one with broad access.

On Windows, run these PowerShell commands to replace inherited ACLs on both files with access for your account, `SYSTEM`, and `Administrators` only:

```powershell
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls C:\tsubasa\pki\server.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
icacls C:\tsubasa\pki\server-key.pem /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F'
```

On Unix, from the working folder (replace `/path/to/tsubasa` with its actual path):

```bash
chmod 700 /path/to/tsubasa
chmod 600 /path/to/tsubasa/pki/server.pem /path/to/tsubasa/pki/server-key.pem
```

See [Install: TLS assets and permissions](install.md#tls-assets-and-permissions) and [Troubleshooting: certificates and tokens](troubleshooting.md#certificates-and-tokens).

## 1. Create the server configuration

Create `C:\tsubasa\server.json`:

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

The `listeners` entry is the HTTPS cover on TCP 443. `quicStream` is the separate QUIC-STREAM/1 listener on UDP 8443. The `allow` list is a numeric TCP allowlist and is default-deny: here only `1.1.1.1:443` is permitted. Omitting `udpExit` leaves the UDP exit disabled.

## 2. Issue a bearer token and start the server

The token store directory must exist before `ServerHost check-config` or `serve`. The token command creates it when the parent directory lets it apply private permissions:

```powershell
.\server\TsubasaSharp.ServerHost.exe token issue `
  --store C:\tsubasa\example-tokens --label quickstart
```

The command prints the credential descriptor, the plaintext token once, and a note that it cannot be recovered from the store. Copy the token into an environment variable in the terminal that will run the client (use a real token here, not the placeholder):

```powershell
$env:TSUBASA_EDGE_A_TOKEN = '<paste-token>'
```

```bash
export TSUBASA_EDGE_A_TOKEN='<paste-token>'
```

Validate and then serve. `--allow-external-certificate-files` is required for `manualPem` and `manualPfx` certificates:

```powershell
.\server\TsubasaSharp.ServerHost.exe check-config `
  --config C:\tsubasa\server.json --allow-external-certificate-files
.\server\TsubasaSharp.ServerHost.exe serve `
  --config C:\tsubasa\server.json --allow-external-certificate-files
```

Expected `check-config` lines include `check-config: accepted`, `carrier: QUIC-STREAM/1`, a listener line for `0.0.0.0:443`, and a `quic-stream:` line with `port=8443 alpn=ts1-quic-stream/1 tls=TLS 1.3`. A warning that a private certificate chain is untrusted is expected and is not an error. Then `serve` prints `serve: listening ...` and stays in the foreground until Ctrl+C.

> If `check-config` says `host.quic_stream_credential_store_unavailable`, the token store directory does not exist yet — issue the token first. If it complains about permissions, recheck the certificate/key ACL or mode. See [Troubleshooting](troubleshooting.md#certificates-and-tokens).

## 3. Create the client configuration

Create `C:\tsubasa\client.json`:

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

The node `endpoint` port is **8443**, the server's `quicStream` UDP port — not the cover port 443. The hostname in the endpoint is checked against the server certificate; if you connect by IP, add `"serverName": "edge.example.com"` to the node.

## 4. Validate and run the client

In a second terminal, with `TSUBASA_EDGE_A_TOKEN` set in that terminal:

```powershell
.\cli\tsubasa.exe check-config --config C:\tsubasa\client.json
.\cli\tsubasa.exe check-config --config C:\tsubasa\client.json `
  --check-secrets --trust-root C:\tsubasa\pki\ca.pem
.\cli\tsubasa.exe run --config C:\tsubasa\client.json `
  --trust-root C:\tsubasa\pki\ca.pem
```

Plain `check-config` validates the document without resolving credentials or binding sockets. `--check-secrets` resolves the environment token and composes the client host; it requires `--trust-root`. The trust-root file replaces platform trust for the QUIC connection and is never read from the config.

`run` prints `run: listening on 127.0.0.1:7890` and `carrier: QUIC-STREAM/1`. Keep it in the foreground.

## 5. Send traffic through the proxy

With both processes running, ask `curl` to use the local HTTP proxy:

```powershell
curl.exe -x http://127.0.0.1:7890 -I https://1.1.1.1/
```

The proxy tunnels TCP to `1.1.1.1:443`, which the server allows. Any other destination is refused by the policy or the server allowlist. `curl` validates the destination's own TLS certificate independently; Tsubasa-Sharp only carries the TCP bytes.

You can also configure an application to use HTTP proxy `127.0.0.1:7890` or SOCKS5 proxy `127.0.0.1:7890`. The listener is loopback-only. For a domain name through SOCKS5, configure `dns` as shown in [Client configuration](client.md#dns), or use an IP literal.

## 6. Stop

Press Ctrl+C in each terminal. `tsubasa` stops its listener; `TsubasaSharp.ServerHost` stops listening. Neither process installs a service or keeps running in the background.

## Next steps

- Change the allowlist, cover, certificate, UDP opt-in, or HTTP/3 profile: [Server configuration](server.md).
- Add nodes, pools, routing rules, local DNS, or UDP: [Client configuration](client.md).
- Learn what each profile guarantees: [Protocols and features](protocols.md).
- Something failed: [Troubleshooting](troubleshooting.md).

---

**English** | [简体中文](../zh-CN/quick-start.md) · [Documentation index](index.md)
