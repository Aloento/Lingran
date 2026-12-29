# TsubasaSharp.MsQuic.Hosting

**Shared MsQuic host helpers used by the QUIC-STREAM/1 thin profile.**

`TsubasaSharp.MsQuic.Hosting` is an internal-facing helper library. In v1 the legacy TS1 hosts and
composition APIs (`ClientHostComposer`, `ServerOptions`, `SessionServer`, `MsQuicAuthenticationGate`,
`CarrierFactory`, `HostConnection`, `NodeBinding`, datagram drain, shared initialization, and silent
shutdown) were removed together with their tests. Five helper files remain, exposed to the thin
profile and server host through `InternalsVisibleTo`:

| Helper | Purpose |
| --- | --- |
| `MsQuicStrictCertificateValidator` | TLS 1.3 leaf validation against caller trust roots, exact hostname, validity time, serverAuth EKU, and no revocation fallback |
| `MsQuicHostProtocol` | Bounded `TS1Q` admission preamble codec, legacy direct-MsQuic ALPN names/close codes, and read/write helpers |
| `MsQuicHostRuntime` | Requires the loaded MsQuic runtime version `2.6.5`; throws `MsQuicHostRuntimeException` with `msquic_host.runtime_unavailable` or `msquic_host.runtime_unsupported` |
| `MsQuicHostTimeouts` | Bounded handshake, authentication, connect, and cleanup defaults used by the direct host paths |
| `MsQuicHostBindingException` | Stable `client_host.msquic.*` binding/validation error codes |

Thin QUIC-STREAM/1 servers, clients, and admission live in
[TsubasaSharp.QuicStreams](../TsubasaSharp.QuicStreams/README.md); the direct host implementations
that previously used the removed types are gone. `MsQuicHostProtocol.AlpnText`
(`ts1-msquic-direct/1`) is retained only for compatibility constants and negative ALPN-fallback
tests; the thin profile negotiates `ts1-quic-stream/1`.

## Runtime requirement

Native calls use the operator-supplied **MsQuic 2.6.5 OpenSSL x64** runtime beside the
application. The repository does not commit the DLL. `MsQuicHostRuntime.EnsureSupported()` checks
the loaded library version before a native host starts. The optional Windows x64 reference packaging
script (`packaging/windows-x64/build.ps1`) validates the operator-supplied DLL and stages it
app-locally in the generated bundle; ordinary builds and tests require the operator to place the
DLL beside the executable.

## Verification

There is no standalone test project for this library in v1. Its helpers are exercised through
`tests/TsubasaSharp.QuicStreams.Tests` and `tests/TsubasaSharp.ServerHost.Tests`, which include
gated native loopback tests (set `TSUBASHARP_MSQUIC_INTEGRATION=1` and build with
`-p:MsQuicNativeDll=<path>`).

## Attribution

See the repository [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) and
[`../TsubasaSharp.MsQuic/README.md`](../TsubasaSharp.MsQuic/README.md) for Meziantou and MsQuic
license references. The native runtime is supplied by the operator and is not committed; `packaging/windows-x64/build.ps1` stages that operator-supplied DLL only into the generated Windows x64 reference bundle and copies the MsQuic license texts into its `licenses/` directory.