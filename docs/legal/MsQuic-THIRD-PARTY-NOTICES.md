# Third-party notices — Lingran.MsQuic

`Lingran.MsQuic` uses the following third-party components. The vendored license texts are under [LICENSES/](../../src/Lingran.MsQuic/LICENSES/); the OpenSSL license shipped with the runtime is [native/msquic/OPENSSL-LICENSE.txt](../../native/msquic/OPENSSL-LICENSE.txt).

| Component | Version | Publisher | License | Use |
| --- | --- | --- | --- | --- |
| Meziantou.Framework.MsQuic | 1.0.4 (modified vendored source) | Gérald Barré / Meziantou | MIT | P/Invoke binding source in `src/Meziantou.Framework.MsQuic`, including receive-window settings |
| MsQuic (`Microsoft.Native.Quic.MsQuic.OpenSSL`) | 2.6.5 | Microsoft Corporation | MIT and bundled third-party notices | Native QUIC and TLS 1.3 implementation loaded at runtime |
| OpenSSL | as shipped in the MsQuic 2.6.5 OpenSSL package | OpenSSL Software Foundation and contributors | Apache-2.0 and bundled notices | Cryptography inside the MsQuic runtime |

## Attribution and upstream sources

- Meziantou.Framework.MsQuic 1.0.4: [NuGet package](https://www.nuget.org/packages/Meziantou.Framework.MsQuic/1.0.4), [upstream source](https://github.com/meziantou/Meziantou.Framework), license expression MIT. Lingran uses a modified copy of that source under `src/Meziantou.Framework.MsQuic/` with its upstream license.
- MsQuic 2.6.5: [upstream project](https://github.com/microsoft/msquic), distributed as NuGet package `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5. Runtime pins and build details are in [msquic-PROVENANCE.md](msquic-PROVENANCE.md).
- OpenSSL: [upstream project](https://www.openssl.org/); the runtime's bundled notices are copied verbatim as [MsQuic-THIRD-PARTY-NOTICES.txt](../../src/Lingran.MsQuic/LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt) and [native/msquic/THIRD-PARTY-NOTICES.txt](../../native/msquic/THIRD-PARTY-NOTICES.txt).

## License files

- [Meziantou.Framework.MsQuic-LICENSE.txt](../../src/Lingran.MsQuic/LICENSES/Meziantou.Framework.MsQuic-LICENSE.txt)
- [MsQuic-LICENSE.txt](../../src/Lingran.MsQuic/LICENSES/MsQuic-LICENSE.txt)
- [MsQuic-THIRD-PARTY-NOTICES.txt](../../src/Lingran.MsQuic/LICENSES/MsQuic-THIRD-PARTY-NOTICES.txt)
- [OPENSSL-LICENSE.txt](../../native/msquic/OPENSSL-LICENSE.txt)
