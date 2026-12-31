# Tsubasa-Sharp {{VERSION}} portable archive ({{RID}})

This is an unsigned, self-contained portable archive built from source commit `{{COMMIT}}`.
It contains the CLI, ServerHost and Desktop preview for **{{RID}}** built from the same commit.
It is not an installer, MSI/DEB/RPM package, OS service, signed application or tagged release.
Android and iOS builds are published as separate CI preview artifacts; they are not in this archive.

## Contents

- `cli/{{CLI_FILE}}` - `tsubasa` client CLI: loopback HTTP/SOCKS5 proxy over QUIC.
- `server/{{SERVER_FILE}}` - ServerHost: HTTPS cover listener plus optional QUIC-STREAM/1 exit.
- `desktop/{{DESKTOP_FILE}}` - Desktop preview GUI (same client runtime as the CLI).
- `config/server.example.json` and `config/client.example.json` - starting templates. Replace the
  example hostname, `edge.example.com`, and provide your own certificate/token material.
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

1. Keep this folder as your working directory. Create `pki/` and put `ca.pem`, `server.pem` and
   the matching `server-key.pem` there. The leaf certificate must cover the hostname clients use
   and be issued by the CA in `ca.pem`. Restrict `server-key.pem` to the owner.
2. Copy `config/server.example.json` to `server.json`; replace `edge.example.com` with your
   hostname and adjust `allow` (the example permits only `1.1.1.1:443`). Issue a token:
   `{{TOKEN_ISSUE}}`
3. Validate and start the server:
   `{{SERVER_CHECK}}`
   `{{SERVER_SERVE}}`
4. Put the printed token in an environment variable for the client, for example
   `TSUBASA_EDGE_A_TOKEN`. Copy `config/client.example.json` to `client.json`; replace
   `edge.example.com` with your server hostname and adjust `endpoint` if needed.
5. Validate and start the client against `ca.pem`, then point an application at HTTP or SOCKS5
   proxy `127.0.0.1:7890`:
   `{{CLIENT_CHECK}}`
   `{{CLIENT_RUN}}`

{{PLATFORM_NOTES}}

No system service, TUN adapter, firewall rule, OS proxy mutation or DNS-change is installed by
this archive. Windows TUN is opt-in and requires an elevated terminal and a compatible `wintun.dll`
(staged beside the Windows apps but not exercised by smoke). Linux network tuning requires root
plus explicit consent. QUIC-L3 client/server modes are explicit opt-ins with separate requirements.
Use the repository handbook in `docs/` for certificates, tokens, configuration and troubleshooting.

## License and provenance

Tsubasa-Sharp is licensed under AGPL-3.0-only. See `licenses/Tsubasa-Sharp-LICENSE.txt` and
`licenses/THIRD-PARTY-NOTICES.md`; native MsQuic/OpenSSL and Wintun notices are in `licenses/`.
