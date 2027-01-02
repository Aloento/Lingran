# Lingran.QuicStreams

**Explicit opt-in HTTP/3 cover exit profile and legacy-named composition/session helpers.**

On current main (2027-01-02) the product TCP-exit carriers are `streamCoreV1` (default, UDP StreamCoreV1 with T1/TLS-TCP fallback), `tlsTcpV1` and the explicit opt-in `http3Exit` profile. This project owns the HTTP/3 cover/u2Look implementation and residual composition helpers whose type names retain the historical `QuicStream` prefix.

## What remains in this project

| File | Role |
| --- | --- |
| `Http3ExitClient.cs`, `Http3ExitTunnelHandler.cs` | Explicit `http3Exit` TCP-exit client/server path layered on HTTPS/HTTP/3 cover and existing `TcpExit` policy/connector seams. TCP exits only; no WebTransport, 0-RTT or HTTP/3 datagrams. |
| `LookHttp3ExitClient.cs` | Client adapter for the client-only `lookProfile: u2Look` quic-look HTTP/3 transport. |
| `QuicStreamExitSession.cs`, `QuicStreamExitErrors.cs` | Exit session and status mapping used by the cover exit path. |
| `QuicStreamClientHostComposer.cs`, `QuicStreamClientOptions.cs`, `QuicStreamServerOptions.cs` | Composition/options helpers shared by current host builders. They never open connections during validation and never store credential material in bindings. |

The former default thin-QUIC/`QUIC-STREAM/1` data plane, `LUC/1`, `QUIC-FEC/1`, `QUIC-UDP-FEC/1`, `LegacyV0`, TS1-only exit services and their direct native tests were removed in `bc0d059e`. There is no fallback to a removed profile and no hidden QUIC-STREAM/1 default. Current defaults and removed-profile rules are listed in [Protocols and modes](../../docs/en/protocols.md). Raw FastTCP is a separate explicit opt-in raw carrier (`fastTcpRaw`; raw-only or three-tier with `fastTcpFallback=true`), not a `quicStream.profile`, off by default and unqualified.

## HTTP/3 cover profile

- Opt in with `quicStream.profile: http3Exit`; `bind`/`port` must match one HTTPS cover listener so TCP exits ride the existing cover endpoint. `lookProfile: u2Look` is client-only and optional.
- The cover listener serves HTTP/1.1+HTTP/2 on TCP and HTTP/3 on UDP. TLS 1.3 with the cover certificate and TS1Q bearer admission inside TLS apply; admission failures fail closed.
- `http3Exit` cannot be combined with `--tls12-compatibility` or removed profiles, and does not provide UDP or raw-IP exits. UDP exit association requests fail closed.

## Related documentation

- [Protocols and modes](../../docs/en/protocols.md)
- [Client configuration](../../docs/en/client.md) and [Server configuration](../../docs/en/server.md)
- [Current status and evidence boundaries](../../docs/en/status.md)
- [TunnelCore](../Lingran.TunnelCore/README.md), [MsQuic hosting](../Lingran.MsQuic.Hosting/README.md), [ClientHost](../Lingran.ClientHost/README.md)
- [Third-party notices](../../THIRD-PARTY-NOTICES.md)

Build: `dotnet build src/Lingran.QuicStreams/Lingran.QuicStreams.csproj -c Release` with the repository's pinned SDK (11.0.101).