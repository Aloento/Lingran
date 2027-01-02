# Third-party notices — Lingran.MsQuic.Hosting

`Lingran.MsQuic.Hosting` uses `Lingran.MsQuic`, which uses the modified vendored Meziantou.Framework.MsQuic 1.0.4 source under `src/Meziantou.Framework.MsQuic/`. The third-party components, attribution and verbatim license copies are the same as for that component; see [MsQuic third-party notices](MsQuic-THIRD-PARTY-NOTICES.md) and [LICENSES/](../../src/Lingran.MsQuic/LICENSES/).

| Component | Version | Publisher | License | Use |
| --- | --- | --- | --- | --- |
| Meziantou.Framework.MsQuic | 1.0.4 (modified vendored source) | Gérald Barré / Meziantou | MIT | P/Invoke binding source in `src/Meziantou.Framework.MsQuic`, referenced through `Lingran.MsQuic` |
| MsQuic (`Microsoft.Native.Quic.MsQuic.OpenSSL`) | 2.6.5 | Microsoft Corporation | MIT and bundled third-party notices | Native QUIC and TLS 1.3 implementation loaded at runtime |
| OpenSSL | as shipped with the MsQuic 2.6.5 OpenSSL runtime | OpenSSL Software Foundation and contributors | Apache-2.0 and bundled notices | Cryptography inside the runtime |

## Attribution and upstream sources

- Meziantou.Framework.MsQuic 1.0.4: [NuGet package](https://www.nuget.org/packages/Meziantou.Framework.MsQuic/1.0.4), [upstream source](https://github.com/meziantou/Meziantou.Framework), license expression MIT. The modified copy is vendored under `src/Meziantou.Framework.MsQuic/` with its upstream license.
- MsQuic 2.6.5: [upstream project](https://github.com/microsoft/msquic), NuGet package `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5. Runtime pins and build details are in [msquic-PROVENANCE.md](msquic-PROVENANCE.md).
- OpenSSL: [upstream project](https://www.openssl.org/), under Apache-2.0 with the notices bundled in the runtime and recorded in [native/msquic/THIRD-PARTY-NOTICES.txt](../../native/msquic/THIRD-PARTY-NOTICES.txt).

The vendored license texts are under [LICENSES/](../../src/Lingran.MsQuic/LICENSES/), and the OpenSSL license is [native/msquic/OPENSSL-LICENSE.txt](../../native/msquic/OPENSSL-LICENSE.txt).
