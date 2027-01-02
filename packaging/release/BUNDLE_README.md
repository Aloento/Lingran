# Lingran {{VERSION}} portable archive ({{RID}})

This is an unsigned, self-contained portable archive built from source commit `{{COMMIT}}`.
It contains the CLI, ServerHost and Desktop preview for **{{RID}}** built from the same commit.
It is not a signed installer, MSI/DEB/RPM package, signed application or tagged release. Optional
ServerHost service management is documented under `service/README.md` and is not installed by the archive.
Android and iOS builds are published as separate CI preview artifacts; they are not in this archive.

## Contents

- `cli/{{CLI_FILE}}` - `lingran` client CLI: loopback HTTP/SOCKS5 proxy over StreamCoreV1 (UDP) with T1/TLS-TCP fallback.
- `server/{{SERVER_FILE}}` - ServerHost: HTTPS cover listener plus optional StreamCoreV1 (UDP) exit with same-port T1/TLS-TCP fallback.
- Optional third carrier (explicit opt-in only): FastTCP raw packets via `quicStream.fastTcpRaw` (raw-only with `tcpFallback=false`, or the three-tier StreamCoreV1 → FastTCP → T1 chain with `fastTcpFallback=true`, `tcpFallback` enabled, a distinct `fastTcpRaw.serverPort` and server `--fasttcp-raw-port`). It needs Linux TUN/CAP_NET_ADMIN or operator-supplied WinDivert, is not qualified and is off by default; `protocolProfile: lossyWan` is a further explicit opt-in on both ends. The packaged server and client templates explicitly keep the default two-tier `streamCoreV1` + `tcpFallback: true` path and contain no `fastTcpRaw` block; smoke exercises that default path.
- `desktop/{{DESKTOP_FILE}}` - Desktop preview GUI (same client runtime as the CLI).
- `config/server.example.json` and `config/client.example.json` - starting templates. The server
  template uses absolute deployment paths under `{{SERVER_ROOT}}`; replace the example hostname,
  `edge.example.com`, and provide your own certificate/token material.
- `service/` - `README.md` documents the optional ServerHost service management built into the C#
  ServerHost command (systemd on Linux, launchd on macOS, Service Control Manager on Windows).
  No shell or PowerShell helper is bundled; nothing is installed or started automatically.
- `licenses/` - AGPL-3.0-only license, third-party notices and native provenance.
- `manifest.json`, `sbom.cdx.json`, `SHA256SUMS` - inventory, CycloneDX SBOM and checksums.
- `smoke.py` - portable verification and local loopback smoke script (Python 3.10+).
{{EXTRA_TOOL}}
## Verify before running

From this extracted folder:

```
python smoke.py
```

`python smoke.py --skip-loopback` performs the checksum, manifest, SBOM, native-file, config-template,
CLI help, ServerHost help and CLI `check-config` checks without starting a local tunnel. The full
smoke uses only temporary synthetic PKI and tokens and makes no external network request.

## Quick checks

```
{{CLI_HELP}}
{{SERVER_HELP}}
```

Launch the Desktop preview with `{{DESKTOP_LAUNCH}}` from a graphical session on {{RID}}.
Desktop packaging verifies the executable and its runtime files; this archive smoke does not
open the GUI and no installer or desktop integration is provided.

## Minimal server and client flow

The bundled server template uses absolute paths under `{{SERVER_ROOT}}`: the certificate and key
are expected at `{{PKI_DIR}}/server.pem` and `{{PKI_DIR}}/server-key.pem`, and the token store is
`{{TOKEN_STORE}}`. If you place those files elsewhere, change all three paths in the server
configuration to your own absolute paths and use the same paths in the commands below.{{UNIX_SUDO_NOTE}}

1. Keep this folder as your working directory. Create `{{PKI_DIR}}` and put `ca.pem`,
   `server.pem` and the matching `server-key.pem` there. The leaf certificate must cover the
   hostname clients use and be issued by the CA in `ca.pem`. Restrict `server.pem` and
   `server-key.pem` to the owner (on Unix run `chmod 600 {{PKI_DIR}}/server.pem {{PKI_DIR}}/server-key.pem`;
   on Windows allow only your account, SYSTEM and Administrators).
2. Copy `config/server.example.json` to `{{SERVER_CONFIG}}`; replace `edge.example.com` with your
   hostname and adjust `allow` (the example permits only `1.1.1.1:443`). Issue a token (the store
   path must match `quicStream.tokenStoreDirectory`{{UNIX_SERVER_SUDO_NOTE}}):
   `{{TOKEN_ISSUE}}`
3. Validate and start the server using the absolute configuration path:
   `{{SERVER_CHECK}}`
   `{{SERVER_SERVE}}`
4. Put the printed token in an environment variable for the client, for example
   `LINGRAN_EDGE_A_TOKEN`. Copy `config/client.example.json` to `client.json`; replace
   `edge.example.com` with your server hostname and adjust `endpoint` if needed.
5. Validate and start the client against the CA at `{{CA_FILE}}`, then point an application at
   HTTP or SOCKS5 proxy `127.0.0.1:7890`:
   `{{CLIENT_CHECK}}`
   `{{CLIENT_RUN}}`

{{PLATFORM_NOTES}}

Nothing is installed automatically by this archive: no service is registered or started and no TUN
adapter, firewall rule, OS proxy mutation or DNS-change is applied. The optional `ServerHost service`
commands must be run explicitly (see `service/README.md`) and are not exercised by `smoke.py`
beyond CLI help and static README checks. Windows TUN is opt-in and requires an elevated
terminal and a compatible `wintun.dll` (staged beside the Windows apps but not exercised by smoke).
Linux network tuning requires root plus explicit consent. QUIC-L3 client/server modes are explicit
opt-ins with separate requirements. Use the repository handbook in `docs/` for certificates, tokens,
configuration and troubleshooting.

## License and provenance

Lingran is licensed under AGPL-3.0-only. See `licenses/Lingran-LICENSE.txt` and
`licenses/THIRD-PARTY-NOTICES.md`; native MsQuic/OpenSSL and Wintun notices are in `licenses/`.
