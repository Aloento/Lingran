# Lingran.Cli

`lingran` is the foreground client entry host. It parses strict version-1 JSON configuration, resolves policy, credentials and trust roots, composes the current carrier stack, and exposes loopback SOCKS5 / HTTP CONNECT entry listeners. Optional TUN, L3, system-proxy and Linux network-tuning paths run only when explicitly configured and flagged.

This project is also referenced by `Lingran.Desktop.Runtime`; the desktop preview uses the same in-process client runtime rather than a separate fake carrier.

## Current profile model (main, 2027-01-02)

| `quicStream.profile` | Status | Transport |
| --- | --- | --- |
| `streamCoreV1` (default) | Current default | UDP StreamCoreV1; with omitted/null `tcpFallback` (default `true`) a T1/TLS-TCP fallback listener shares the same bind IP and numeric port. New flows only: no migration or replay. |
| `tlsTcpV1` | Current, direct opt-in | T1/TLS-TCP only, ALPN `ts1-tls-tcp/1`. |
| `http3Exit` | Current, explicit opt-in | HTTP/3 cover TCP exits, optionally with client-side `lookProfile: u2Look`; no WebTransport, 0-RTT or HTTP/3 DATAGRAM. |

`LUC/1`, `QUIC-FEC/1`, `QUIC-UDP-FEC/1`, `LegacyV0`, thin-QUIC/`QUIC-STREAM/1` and its legacy window/congestion-control fields were removed in `bc0d059e`; removed or unknown fields fail validation. FastTCP is not a `quicStream.profile` or default carrier; raw FastTCP is an explicit opt-in via `fastTcpRaw` (raw-only, or three-tier with `fastTcpFallback=true` and a dedicated raw port), off by default and unqualified. See [Protocols and modes](../../docs/en/protocols.md).

## Commands

```text
lingran help
lingran check-config --config <file> [options]
lingran simulate-policy --config <file> --facts <file> [--rule-set-store <directory>]
lingran run --config <file> [options]
lingran system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]
lingran rule-sets-bootstrap --store <directory>
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
```

- `check-config` validates schema and policy. `--check-secrets` additionally resolves credentials and composes the real host without binding a listener; StreamCoreV1/T1/http3Exit require `--trust-root <pem>` for composition or `run`.
- `check-config --check-secrets --config <file> --trust-root <pem>` prints `check-config: accepted` followed by the resolved carrier line (for example `carrier: StreamCoreV1 + T1/TLS-TCP fallback (UDP unavailable)` or `carrier: StreamCoreV1`).
- `run --config <file> --trust-root <pem>` prints `run: listening on 127.0.0.1:<port>`, `carrier: StreamCoreV1`, and per-exit lines such as `exit: edge-a state=Connected carrier=StreamCoreV1 health=Healthy`.

Optional flags (all must match the configuration): `--streamcore-rate-control <fate|brutal|bbr>` (default `fate`), `--streamcore-rate-mbps <n>` (Brutal only), `--streamcore-udp-offload` (Linux GSO/GRO on owned StreamCoreV1 sockets, default off), `--tun-adapter`/`--tun-state-dir`/`--tun-create`/`--tun-wintun-dll` (Windows TUN slice), `--l3 --l3-state-dir` (QUIC-L3/1), and the system-proxy consent flags. The full table lives in [CLI reference](../../docs/en/cli.md).

## Boundaries

- Loopback SOCKS5/HTTP CONNECT is the default entry. There is no DNS listener, no Fake-IP, no OS-wide kill switch and no LAN sharing; UDP exit associations fail closed because no current profile carries UDP exits.
- Windows TUN is a foreground slice with injected-double tests only: live Wintun/route mutation and auto-restore remain unverified. QUIC-L3/1 is an explicit opt-in raw-IP tunnel; per-platform privileged paths are not all re-verified.
- System proxy mutation and Linux TCP autotuning require explicit consent and remain opt-in; OS service installation is not automatic.

## Related documentation

- [Client configuration and operation](../../docs/en/client.md)
- [CLI reference](../../docs/en/cli.md)
- [TLS/TCP T1](../../docs/en/tls-tcp.md), [Windows TUN](../../docs/en/windows-tun.md), [L3 host](../../docs/en/l3-host.md)
- [Current status and evidence boundaries](../../docs/en/status.md)
- [HTTP/3 cover project](../Lingran.QuicStreams/README.md) and [desktop runtime](../Lingran.Desktop.Runtime/README.md)

Build: `dotnet build src/Lingran.Cli/Lingran.Cli.csproj -c Release` with the .NET SDK pinned in `global.json` (11.0.101).