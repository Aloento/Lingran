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
| `MsQuicHostProtocol` | Bounded `TS1Q` admission preamble codec and read/write helpers |
| `MsQuicHostRuntime` | Requires the loaded MsQuic runtime version `2.6.5`; throws `MsQuicHostRuntimeException` with `msquic_host.runtime_unavailable` or `msquic_host.runtime_unsupported` |
| `MsQuicHostTimeouts` | Bounded handshake, authentication, connect, and cleanup defaults used by the direct host paths |
| `MsQuicHostBindingException` | Stable `client_host.msquic.*` binding/validation error codes |

Thin QUIC-STREAM/1 servers, clients, and admission live in
[TsubasaSharp.QuicStreams](../TsubasaSharp.QuicStreams/README.md); the direct host implementations
that previously used the removed types are gone; the thin profile negotiates `ts1-quic-stream/1`.

## Runtime requirement

Native calls use the pinned **MsQuic 2.6.5 OpenSSL** runtime beside the application for the
selected RID. The repository does not commit native binaries. `MsQuicHostRuntime.EnsureSupported()`
checks the loaded library version before a native host starts. The release packaging pipeline
(`packaging/release/build.py`) validates the pinned runtime and stages its app-local copies in the
generated desktop archive; ordinary builds and tests require the operator to place the matching
native library beside the executable.

## Verification

There is no standalone test project for this library in v1. Its helpers are exercised through
`tests/TsubasaSharp.QuicStreams.Tests` and `tests/TsubasaSharp.ServerHost.Tests`, which include
gated native loopback tests (set `TSUBASHARP_MSQUIC_INTEGRATION=1` and build with
`-p:MsQuicNativeDll=<path>`).

## Attribution

See the repository [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) and
[`../TsubasaSharp.MsQuic/README.md`](../TsubasaSharp.MsQuic/README.md) for Meziantou and MsQuic
license references. Native runtimes are supplied from the pinned supply and are not committed; `packaging/release/build.py` stages the selected RID's library into the generated desktop archive and copies the MsQuic license texts into its `licenses/` directory.
