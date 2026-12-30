# Status and limits

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)

> [!IMPORTANT]
> This documentation describes the current source tree. At the time of writing there is **no tagged v1.0.0 release, installer, MSI/package, service, or production qualification**. The project is a source-built pre-release. QUIC-STREAM/1 is the only carrier; there is no legacy-carrier compatibility promise.

## Status words

| Word | Meaning |
| :--- | :--- |
| **Wired** | Composed into a runnable host along the documented path, but still development-grade. |
| **Explicit opt-in** | Off by default; enabled only by a named configuration field or CLI flag with its own validation. |
| **Schema/library only** | Code or schema exists but no documented CLI/host uses it for delivery. |
| **Unverified** | Not exercised by evidence in this tree; do not rely on it as a production guarantee. |
| **Not delivered** | Deliberately absent; requests fail closed or the capability simply does not exist. |

## Capability map

| Capability | State | Evidence and boundary |
| :--- | :--- | :--- |
| **LegacyV0 QUIC-STREAM/1 TCP exit** | Wired in CLI, ServerHost, and Desktop preview | QUIC v1 + TLS 1.3, ALPN `ts1-quic-stream/1`, bearer admission, numeric allowlist, no direct fallback. Native tests are environment-gated loopback tests; recorded local execution evidence is Windows x64 only. Remote-node, Linux/macOS/ARM64 native, lossy-network, and production qualification are not claimed. |
| **UDP DATAGRAM exit** | Wired, explicit opt-in on both ends (CLI + ServerHost) | LegacyV0 only; client `quicStream.enableDatagrams: true` and server `quicStream.udpExit.allow`. Independent UDP allowlist. Best effort without ordering, retransmission, deduplication, FEC, fragmentation, or reliable fallback. Disabled in Desktop; rejected by `http3Exit`. |
| **HTTP/3 cover profile** | Wired, explicit opt-in on both ends (CLI + ServerHost) | `profile: http3Exit` on a matching public cover listener/port; TCP exits only; no WebTransport, 0-RTT, or HTTP/3 datagrams; no production/anti-detection qualification; Kestrel transport defaults. |
| **Loopback proxy entry** | Wired | HTTP CONNECT and SOCKS5 CONNECT on loopback. SOCKS5 UDP ASSOCIATE is advertised only when DATAGRAM was negotiated; otherwise UDP fails closed. LAN sharing is rejected. |
| **Custom DNS** | Wired CLI in-process path; system mode is default | UDP, TCP, DoH, and DoT upstreams; encrypted DNS requires `--dns-trust-root`; each resolved address is re-evaluated by policy. Hostname-based DoH/DoT upstreams fail closed (`bootstrap_required`) because the CLI schema has no bootstrap field; use IP literals. No OS-resolver fallback, no DNS listener. Fake-IP exists in schema only and is rejected by the CLI. |
| **Policy, pools, and rule sets** | Wired into client and CLI | Ordered first-match rules, built-in protection floor, fail-closed defaults, no direct fallback. Embedded catalog release `v20261227` with 16 rule sets; offline bootstrap, read-only store option, and GitHub HTTPS + digest feed. Adopted feed updates apply on next start; no hot reload; no offline publisher signature or pinned signing key. |
| **Windows TUN** | Wired as an explicit foreground CLI slice | Numeric IPv4 TCP only; requires `run --tun-adapter ... --tun-state-dir ...`, Wintun 0.14.1, elevation, IPv4 split/full config with `includeIpv6: false`. Rejects custom DNS, system proxy, and rule-set store. All automated TUN tests use injected doubles; no live Wintun, route mutation, system capture, or remote-node TUN session is verified. No service or crash auto-restore. |
| **System proxy transaction** | Wired, explicit opt-in CLI commands | Client `systemProxy.enabled: true` plus per-run consent and app-data flags; restore/recover commands. Real OS proxy mutation is not verified. |
| **Linux network tuning** | Wired, explicit administrator CLI | Root and `--consent` required; changes only `net.ipv4.tcp_wmem`/`tcp_rmem` maxima up to 32 MiB; never `net.core.*`; no automatic restore; fake-filesystem tests only. |
| **Desktop** | Developer preview, not packaged | Avalonia shell sharing `Desktop.Runtime`; LegacyV0/TCP only, DATAGRAM disabled; no HTTP/3, TUN, system proxy, Fake-IP, LAN sharing, or persistence. Run from source. |
| **Native runtime and platforms** | Windows x64 reference bundle; Linux x64 source/CI support; macOS managed-only | Pinned MsQuic 2.6.5 OpenSSL artifacts are staged for win-x64, win-arm64, linux-x64, and linux-arm64; no macOS native dylib exists. ARM64 is cross-built without execution. See [Install](install.md) and [Development](development.md). |
| **ACME lifecycle** | Wired opt-in in ServerHost; unqualified against public CAs | With explicit `certificate.kind: acme` consent settings, ServerHost composes the host-owned ACME lifecycle. Public-CA issuance and live DNS verification are not qualified; there is no dedicated ACME CLI management. `manualPem`/`manualPfx` with certificates you obtain is the documented practical path; `selfSigned` is ephemeral and high risk. |
| **L3 gateway and Relay runtimes** | Not delivered | Older forwarding runtimes and adapters were retired. Remaining models, helpers, or tests do not form a deployable L3 VPN or Relay hop. |
| **Installer, release, service** | Not delivered | No tagged v1.0.0 release, installer, package, or service. A Windows x64 reference bundle exists as a packaging slice only. |
| **Mobile apps / macOS native client** | Not delivered | No Android, iOS, or OpenWrt apps. macOS has no pinned native MsQuic dylib and is managed build/test only. |
| **LAN sharing and Fake-IP** | Not supported by the CLI | `lanShare.enabled` is rejected; `fakeIp` is schema-only and rejected with `cli.dns_fakeip_unsupported`. |

## How to recheck this page

The repository does not hard-code test counts here because they change between commits. Re-run the checks on your revision:

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/check-privacy.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

See [Development and testing](development.md) for native-gated test setup and CI coverage. See [Security and trust](security.md) for threat boundaries and known limitations.

## Related pages

[Protocols and features](protocols.md) · [Quick start](quick-start.md) · [Troubleshooting](troubleshooting.md) · [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)
