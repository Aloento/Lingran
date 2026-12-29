# Third-party notices — TsubasaSharp.MsQuic.Hosting

This candidate references TsubasaSharp.MsQuic, which references the vendored (modified)
Meziantou.Framework.MsQuic 1.0.4 source in `src/Meziantou.Framework.MsQuic/`. The third-party
components, attribution and verbatim license copies are the same as for that project; see
[`../TsubasaSharp.MsQuic/THIRD-PARTY-NOTICES.md`](../TsubasaSharp.MsQuic/THIRD-PARTY-NOTICES.md)
and [`../TsubasaSharp.MsQuic/LICENSES/`](../TsubasaSharp.MsQuic/LICENSES/).

| Component | Version | Publisher | License | Use |
|---|---|---|---|---|
| Meziantou.Framework.MsQuic | 1.0.4 (vendored source fork, modified) | Gérald Barré / Meziantou | MIT | P/Invoke binding source in `src/Meziantou.Framework.MsQuic`, referenced through TsubasaSharp.MsQuic |
| MsQuic (official OpenSSL native runtime, operator-supplied; not committed) | 2.6.5 (pinned; never 2.5.12) | Microsoft Corporation | MIT; bundled third-party notices | Native QUIC/TLS 1.3 implementation loaded at runtime |
| OpenSSL | as shipped with the MsQuic 2.6.5 OpenSSL runtime | OpenSSL Software Foundation et al. | Apache-2.0 and bundled notices | Cryptography inside the runtime |

- Upstream source: https://www.nuget.org/packages/Meziantou.Framework.MsQuic/1.0.4 —
  https://github.com/meziantou/Meziantou.Framework (commit
  10d1514a62e375d7ce0c259085506734648cf18c), license expression MIT; a modified copy is
  vendored in `src/Meziantou.Framework.MsQuic/` with its upstream LICENSE.
- MsQuic: https://github.com/microsoft/msquic — NuGet package
  Microsoft.Native.Quic.MsQuic.OpenSSL 2.6.5 for the Windows x64 test runtime.
- The Windows runtime DLL used for the local loopback proof was 4,196,136 bytes, SHA-256
  7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9 (not committed).
