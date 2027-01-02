# Lingran.Config

**Strict version-1 configuration contract, validation, deterministic serialization and secret-safe display for the current Lingran hosts.**

`Lingran.Config` contains the JSON document model shared by the client, server and desktop runtime. Parsing is strict: unknown fields, unsupported schema versions, removed profile names and invalid combinations are rejected with diagnostics rather than ignored. The library never changes runtime defaults or starts a host.

## Current profiles and settings (main, 2027-01-02)

- `quicStream.profile` accepts `streamCoreV1` (default), `tlsTcpV1` and `http3Exit`. `LUC/1`, `QUIC-FEC/1`, `QUIC-UDP-FEC/1`, `LegacyV0`, thin-QUIC/`QUIC-STREAM/1` and their removed settings fail validation.
- For `streamCoreV1`, `tcpFallback` omitted or null means `true`: T1/TLS-TCP shares the StreamCore bind IP and port. `false` disables fallback. `tlsBackend` accepts `auto`, `platform` or `portable`.
- The legacy `quicStream` thin-QUIC fields (`congestionControl`, `streamReceiveWindowBytes`, `streamReceiveBufferBytes`, `connectionFlowControlWindowBytes` and similar) are no longer part of the schema. StreamCoreV1 rate control is selected per run with the CLI `--streamcore-rate-control` / `--streamcore-rate-mbps` options (default `fate`), not through `quicStream`; the JSON shapes are documented in [Server](../../docs/en/server.md) and [Client](../../docs/en/client.md).
- StreamCore's current internal defaults include `RateControlMode = Fate`, `SymbolBytes = 1412`, `EnableWireV3 = true`, `EnableSharedBatchReceive = true`, `BaseParityRows = 12` and `InitialRateMbps = 50`. Wire v3 is announced on the reserved-sequence v2 KeepAlive and switches the per-flow header once the peer announces capability; v2 peers keep the 40-byte header.
- Optional sections cover `l3` (QUIC-L3/1), `tun` (Windows TUN slice), `dns` (client-side upstreams; Fake-IP schema is rejected as `cli.dns_fakeip_unsupported`), `systemProxy` and `rules` / rule-set stores. Their constraints and defaults are in the docs, not duplicated here.
- FastTCP is not a `quicStream.profile`; raw FastTCP is an explicit opt-in under `fastTcpRaw` (raw-only or three-tier with `fastTcpFallback=true`), off by default and unqualified.

## What the library owns

- Strict JSON reading and typed document models for client and server configuration.
- Validation of schema version, field ranges, profile combinations, certificates and secret references, paths, CIDRs, DNS and policy/rule-set inputs.
- Deterministic serialization, redaction/secret-safe display and planning helpers used by `check-config`, the server host and the desktop preflight.

## Related documentation

- [Server configuration and operation](../../docs/en/server.md)
- [Client configuration and operation](../../docs/en/client.md)
- [Protocols and modes](../../docs/en/protocols.md)
- [CLI reference](../../docs/en/cli.md)
- [Current status and evidence boundaries](../../docs/en/status.md)
- [Security model](../../docs/en/security.md)

Build: `dotnet build src/Lingran.Config/Lingran.Config.csproj -c Release` with the repository's pinned SDK (11.0.101).