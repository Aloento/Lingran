# Lingran.ServerHost

**Configuration-driven HTTPS cover server and optional exit service for the current Lingran carrier stack.**

`Lingran.ServerHost serve --config <file>` starts Kestrel HTTPS cover listeners and, when the `quicStream` section is present, the selected TCP-exit carrier. `check-config` validates the strict schema, certificate material, token store, cover settings and profile rules without binding listeners. A separate `l3` section selects the opt-in QUIC-L3/1 raw-IP gateway instead and is mutually exclusive with `quicStream`.

## FastTCP bootstrap front door

`--fasttcp-bootstrap-port <port> --fasttcp-bootstrap-key-env <name>` attaches the
`POST /api/fasttcp/bootstrap` route to the real Kestrel HTTPS cover listener. The authority key is read from the named
environment variable (base64, base64url or hex, at least 32 bytes) and is never printed. Optional
`--fasttcp-bootstrap-token-store <dir>` shares the durable Bearer token directory with the token command; it is
distinct from the short-lived bootstrap tokens, which stay in process memory. The option requires the default
TLS 1.3-only listener and is rejected together with `--tls12-compatibility`; the endpoint itself still rejects
TLS 1.2 and `Early-Data`. `ClientHost.FastTcpBootstrap` consumes the midpoint token over HTTPS Bearer through a
caller-supplied `IClientHostFastTcpCarrier`; see [FastTCP bootstrap wiring](../../docs/en/fasttcp-bootstrap-wiring.md).

## Current profiles

| `quicStream.profile` | Behavior |
| --- | --- |
| `streamCoreV1` (default) | StreamCoreV1 UDP exit listener on `bind:port`. With default `tcpFallback: true` (omitted or null), a T1/TLS-TCP fallback listener shares the same bind IP and numeric port. Fallback applies to new flows only; UDP exits fail closed. |
| `tlsTcpV1` | Direct T1/TLS-TCP listener, ALPN `ts1-tls-tcp/1`. |
| `http3Exit` | Explicit TCP-exit cover sharing one HTTPS cover listener's bind and port (HTTP/1.1+HTTP/2 TCP and HTTP/3 UDP); no WebTransport, 0-RTT or HTTP/3 datagrams. |

`LUC/1`, `QUIC-FEC/1`, `QUIC-UDP-FEC/1`, `LegacyV0`, thin-QUIC/`QUIC-STREAM/1` and the legacy `quicStream` window/`congestionControl` fields were removed in `bc0d059e`. Current builders must not emit those fields; strict validation rejects them. Server output identifies the resolved carrier, for example `carrier: StreamCoreV1`, `streamcore: address=<ip> port=<port> alpn=ts1-streamcore/1 tls=TLS 1.3` and `tcp-fallback: carrier=T1/TLS-TCP ...` or `tcp-fallback: disabled`.

FastTCP is not a `quicStream.profile` and remains unqualified. Current main includes an explicit opt-in raw FastTCP carrier (`ServerHostOptions.FastTcpRaw`, CLI `--fasttcp-raw-*` / `--fasttcp-raw-port`) for the default profile; raw-only uses `tcpFallback=false`, while three-tier client fallback is opt-in via `fastTcpFallback=true` with `fastTcpRaw.serverPort` matching the dedicated server port and different from `quicStream.port`; `fastTcpFallback=false` is the kill switch. It is not enabled by default.

## Commands

```text
Lingran.ServerHost check-config --config <file> [--allow-external-certificate-files] [--secret-file-root <dir>]
Lingran.ServerHost serve --config <file> [options]
Lingran.ServerHost token issue --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

Additional serve/check options are listed in [CLI reference](../../docs/en/cli.md). `--tls12-compatibility` is for legacy/test HTTPS only and is rejected with `quicStream` or `l3`. TLS 1.3 is required for StreamCoreV1/T1 admission; token descriptors are stored in `<tokenStoreDirectory>/bearer-tokens.json`.

## Boundaries

- Foreground process only. Service install/status management is optional and not auto-installed; real systemd/launchd/SCM runtime is not qualified.
- Cover modes `welcome`, `static`, `mirror` and certificates (`manualPem`, `manualPfx`, `selfSigned`, `acme`) are documented in [Server](../../docs/en/server.md).
- Official MsQuic 2.6.5 OpenSSL binaries are not committed to the repository. Release packaging stages the pinned RID-specific runtime into the archive; an ordinary build needs the operator to supply the matching library.
- No signed installer, auto-update channel, store submission, DNS takeover or OS-wide kill switch is provided.

## Related documentation

- [Server configuration and operation](../../docs/en/server.md)
- [CLI reference](../../docs/en/cli.md)
- [T1/TLS-TCP](../../docs/en/tls-tcp.md), [L3 host](../../docs/en/l3-host.md)
- [Current status and evidence boundaries](../../docs/en/status.md)
- [Auth project](../Lingran.Auth/README.md), [TunnelCore](../Lingran.TunnelCore/README.md), [MsQuic hosting](../Lingran.MsQuic.Hosting/README.md)

Build: `dotnet build src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release` with the repository's pinned SDK (11.0.101).