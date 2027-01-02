# WinDivert authorization and verified supply facts (paused)

Status: **distribution authorization recorded; packaging implementation paused on 2027-01-01.** The operator/lead confirmed that WinDivert is license-compatible with Lingran's AGPL-3.0-only distribution and may be bundled with Windows packages if T2 is later qualified. The user subsequently directed that T2 has no real carrier-performance evidence yet, so Windows packaging, UI work and extra abstraction must not be added now; this record preserves the authorization conclusion and the supply facts already checked. It is a provenance note, not legal advice and not a claim that WinDivert is packaged.

## Authorization conclusion

- WinDivert is dual-licensed upstream under `LGPL-3.0-only OR GPL-2.0-only`. Lingran selects **LGPL-3.0-only** if distribution is resumed.
- Distribution with Windows packages was approved in principle on 2027-01-01 (subject to the paused T2 qualification and the normal license obligations: ship the license text and notice, state modifications, provide corresponding source or a written offer, and do not restrict reverse engineering or replacement of the dynamically loaded library).
- **Current implementation state:** no WinDivert packaging, manifest/SBOM pin, bundled notice/license change, smoke change or runtime supply-metadata change is landed by this docs-only record. `packaging/release/inputs.json`, `build.py`, `assemble.py`, `smoke.py` and the `releaseApproved` metadata remain as on main `89e235a0`; WinDivert is not delivered by the current packaging pipeline and no archive smoke result is claimed. This paused record must be superseded before packaging work resumes.
- T2/FastTCP remains an experimental prototype without real carrier-performance evidence and has not passed a same-field elimination gate. The default product path remains StreamCoreV1 over UDP with T1/TLS-TCP fallback; WinDivert is not a default carrier dependency.

## Verified official supply (checked 2027-01-01)

The official archive was downloaded into ignored `tmp/windivert-supply-cache/` on the packaging host, outside Git, and extracted for verification. No downloaded binary was committed.

| Item | Verified value |
| --- | --- |
| Upstream project | https://github.com/basil00/WinDivert |
| Release | https://github.com/basil00/WinDivert/releases/tag/v2.2.2 |
| Source tag | `v2.2.2` = `1789526ecfb9ff5397c94f9f54c1a3dc2fb60440` (verified with `git ls-remote --tags`) |
| Corresponding source | https://github.com/basil00/WinDivert/archive/refs/tags/v2.2.2.tar.gz (not copied into this repository) |
| Windows archive | https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip |
| Archive size | 405,137 bytes |
| Archive SHA-256 | `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15` |
| Official `LICENSE` | 61,349 bytes; SHA-256 `14A0CB5214D536E4FDAE6AA3F5696F981EEDA106CD026E9794BBA489EE79D628`; begins with the dual-license statement and contains LGPLv3, GPLv3 and GPLv2 texts (not committed) |

| Candidate x64 file | Bytes | SHA-256 | Observed metadata |
| --- | ---: | --- | --- |
| `WinDivert.dll` | 47,616 | `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2` | PE x64; `Get-AuthenticodeSignature` status **NotSigned** |
| `WinDivert64.sys` | 94,144 | `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` | PE x64 kernel driver; `Get-AuthenticodeSignature` status **Valid**; subject `CN=成都密思听科技有限公司, O=成都密思听科技有限公司, S=四川省, C=CN, SERIALNUMBER=91510107MA7E8Y2876`; signer certificate SHA-1 thumbprint `043589F75FCE2795E7F2CC3E526D46784D5DDAB3` (certificate validity ended 2023-05-26; status is the timestamped signature status reported by Windows) |

Authenticode is recorded as independent evidence about the upstream files, not a Lingran signature. The SHA-256 pins above are the values to use if packaging is resumed.

## Runtime and implementation notes (not landed)

- Existing FastTcp WinDivert supply metadata on main records the prototype's distribution gate; the transport agent confirmed that `WinDivertHandle(dllDirectory, filter)` resolves `Path.Combine(dllDirectory, "WinDivert.dll")` and expects `WinDivert64.sys` in the same directory. There is no implicit `AppContext.BaseDirectory` default, and experimental commands require an explicit `--dll-dir`.
- If T2 earns a real performance case and the operator reauthorizes packaging, the future change would need one reviewed commit covering `inputs.json` source/hash/license pins, build staging from an external verified directory, manifest/SBOM/SHA256SUMS entries, license/notice/source-offer files, smoke validation, tests and runtime supply metadata. None of that is included here.
- An earlier local trial archive built during this paused work was not accepted: the then-existing `smoke.py` still targeted the removed QUIC-STREAM/1 config (including removed `quicStream.congestionControl` and flow-window fields), so loopback smoke failed. That trial output was discarded. On 2027-01-02 the release-audit branch at commit `5671bd3f` repaired the generic packaging smoke/templates for StreamCoreV1 and verified a local win-x64 archive on Windows; WinDivert itself remains paused, not staged, not in any template, manifest or SBOM, and was not part of that archive. This does not change the pause direction and no WinDivert package was built.
- Older `tmp/v1.0.0-run` reports and frozen bundles were lost during the disk-full rebuild; this record does not rely on or resurrect them.
