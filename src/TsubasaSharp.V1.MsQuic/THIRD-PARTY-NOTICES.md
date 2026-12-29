# Third-party notices — TsubasaSharp.V1.MsQuic

This candidate project relies on the following third-party components. The full verbatim license
texts are under [LICENSES/](LICENSES/).

| Component | Version | Publisher | License | Use |
|---|---|---|---|---|
| Meziantou.Framework.MsQuic | 1.0.4 (pinned) | Gérald Barré / Meziantou | MIT | P/Invoke binding used directly by this project |
| MsQuic (official OpenSSL x64 native runtime, `Microsoft.Native.Quic.MsQuic.OpenSSL`) | 2.6.5 (pinned; never 2.5.12) | Microsoft Corporation | MIT; bundled third-party notices | Native QUIC/TLS 1.3 implementation loaded at runtime |
| OpenSSL | as shipped inside the MsQuic 2.6.5 OpenSSL package | OpenSSL Software Foundation et al. | Apache-2.0 and bundled notices | Cryptography inside the MsQuic runtime |

References:
- Meziantou.Framework.MsQuic: https://www.nuget.org/packages/Meziantou.Framework.MsQuic/1.0.4 ,
  source https://github.com/meziantou/Meziantou.Framework (nuspec commit
  10d1514a62e375d7ce0c259085506734648cf18c), license expression MIT.
- MsQuic: https://github.com/microsoft/msquic , NuGet package
  `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5.
- Runtime binary used for loopback proof: `msquic.dll` 4,196,136 bytes,
  SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9` (not committed).

License files copied verbatim from the respective NuGet packages:
- [LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt](LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt)
- [LICENSES/MsQuic-LICENSE.txt](LICENSES/MsQuic-LICENSE.txt)
- [LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt](LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt)
