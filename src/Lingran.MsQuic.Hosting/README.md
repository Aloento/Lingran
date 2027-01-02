# Lingran.MsQuic.Hosting

**Shared MsQuic host helpers used by the current QUIC-based hosts and the explicit HTTP/3 cover path.**

`Lingran.MsQuic.Hosting` is an internal-facing helper library. The former legacy TS1 hosts and composition APIs were removed; the remaining helpers are exposed to the current host implementations through `InternalsVisibleTo`.

| Helper | Purpose |
| --- | --- |
| `MsQuicStrictCertificateValidator` | TLS 1.3 leaf validation against caller trust roots, exact hostname, validity time, serverAuth EKU, and no revocation fallback |
| `MsQuicHostProtocol` | Bounded `TS1Q` bearer admission preamble codec and read/write helpers used by current carriers |
| `MsQuicHostRuntime` | Requires the loaded MsQuic runtime version `2.6.5`; throws `MsQuicHostRuntimeException` with `msquic_host.runtime_unavailable` or `msquic_host.runtime_unsupported` |
| `MsQuicHostTimeouts` | Bounded handshake, authentication, connect and cleanup defaults |
| `MsQuicHostBindingException` | Stable `client_host.msquic.*` binding/validation error codes |

Current product defaults (`streamCoreV1` with T1 fallback, direct `tlsTcpV1`, explicit `http3Exit` and QUIC-L3/1) and their admission rules are documented in [Protocols and modes](../../docs/en/protocols.md) and [Security model](../../docs/en/security.md). Removed thin-QUIC/`QUIC-STREAM/1` hosts and TS1 legacy carriers are not provided here.

## Runtime requirement

Native calls use the pinned **MsQuic 2.6.5 OpenSSL** runtime beside the application for the selected RID. The repository does not commit native binaries. `MsQuicHostRuntime.EnsureSupported()` checks the loaded library version before a native host starts. The release packaging pipeline (`packaging/release/build.py`) validates the pinned runtime and stages its app-local copies in the generated archive; ordinary builds and tests require the operator to place the matching native library beside the executable.

## Verification

There is no standalone test project for this library. Its helpers are exercised through the current host and carrier test projects (StreamCore, TunnelCore, ServerHost and related suites) plus gated native loopback tests when enabled by the test project's documented environment switches. Native MsQuic binaries are supplied from the pinned manifest and are not committed.

## Attribution

See [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) and [`../Lingran.MsQuic/README.md`](../Lingran.MsQuic/README.md) for Meziantou and MsQuic license references. `packaging/release/build.py` stages the selected RID's library into the generated archive and copies the MsQuic license texts into its `licenses/` directory.