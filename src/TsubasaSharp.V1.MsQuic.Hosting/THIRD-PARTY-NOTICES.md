# Third-party notices — TsubasaSharp.V1.MsQuic.Hosting

This candidate references TsubasaSharp.V1.MsQuic and directly references the pinned package
Meziantou.Framework.MsQuic 1.0.4. The third-party components, attribution and verbatim license
copies are the same as for that project; see
[`../TsubasaSharp.V1.MsQuic/THIRD-PARTY-NOTICES.md`](../TsubasaSharp.V1.MsQuic/THIRD-PARTY-NOTICES.md)
and [`../TsubasaSharp.V1.MsQuic/LICENSES/`](../TsubasaSharp.V1.MsQuic/LICENSES/).

| Component | Version | Publisher | License | Use |
|---|---|---|---|---|
| Meziantou.Framework.MsQuic | 1.0.4 (pinned) | Gérald Barré / Meziantou | MIT | P/Invoke binding referenced by this project and its TsubasaSharp.V1.MsQuic dependency |
| MsQuic (official OpenSSL native runtime, operator-supplied; not committed) | 2.6.5 (pinned; never 2.5.12) | Microsoft Corporation | MIT; bundled third-party notices | Native QUIC/TLS 1.3 implementation loaded at runtime |
| OpenSSL | as shipped with the MsQuic 2.6.5 OpenSSL runtime | OpenSSL Software Foundation et al. | Apache-2.0 and bundled notices | Cryptography inside the runtime |

- Package/source: https://www.nuget.org/packages/Meziantou.Framework.MsQuic/1.0.4 — source
  https://github.com/meziantou/Meziantou.Framework (commit
  10d1514a62e375d7ce0c259085506734648cf18c), license expression MIT.
- MsQuic: https://github.com/microsoft/msquic — NuGet package
  Microsoft.Native.Quic.MsQuic.OpenSSL 2.6.5 for the Windows x64 test runtime.
- The Windows runtime DLL used for the local loopback proof was 4,196,136 bytes, SHA-256
  7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9 (not committed).
