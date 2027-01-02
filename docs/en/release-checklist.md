# v1.0.0 release checklist

**English** | [简体中文](../zh-CN/release-checklist.md) · [Documentation index](index.md) · [Release notes](release-notes.md)

> [!IMPORTANT]
> Status: **not ready to tag or publish v1.0.0.** Evaluated on 2027-01-02 against main `e5dfbe80` and the `v1/agent/release-prep` cleanup branch. See [Status and limits](status.md) and [Release notes](release-notes.md).

## Gate summary

| Area | State | Evidence and next action |
| :--- | :--- | :--- |
| Version metadata | Met for candidate | `Directory.Build.props`, mobile display versions, `global.json` and `packaging/release/inputs.json` agree on 1.0.0 and SDK 11.0.101. No v1.0.0 tag or Release exists. |
| Repository guards | Met on release-prep | `check-v1-tree.py`: 112 projects; `check-docs.py`: 33 paired pages; checker self-tests: 17 passed; packaging unit tests: 20/20; `privacy-scan.py --tracked`: 0 findings; pinned MsQuic manifest: 10 targets. Re-run on the frozen commit. |
| Local win-x64 archive | Recorded on clean e5dfbe80; rebuild required after this cleanup | The prior read-only audit recorded a local build and 8/8 smoke passes: 1,256 files, 80 SBOM components, zip 189,842,168 bytes, SHA-256 `ca1f2c9860c88e79e2ea191094ef7b48988cc66a479aa844839eafb5c8038a59`. The release-prep template/documentation edits postdate that archive; rebuild from the final commit. |
| Hosted CI | Open | No `ci.yml` run exists for `e5dfbe80`; only CodeQL completed successfully (run `53268674120`). The most recent hosted `ci.yml` runs (`53166745466`, `53141864976`) failed or predate the convergence. Obtain a green matrix on the frozen candidate or an explicitly approved documented matrix; release-prep did not trigger CI. |
| Other desktop RIDs and release index | Open | linux-x64, linux-arm64, osx-x64 and osx-arm64 builds/smoke, the seven-archive `release_index.py` aggregate and the hosted packaging matrix were not revalidated at this candidate. Windows ARM64 is not distributed. |
| Signing, installers and updates | Open | Only unsigned portable archives and clearly labeled Android debug-signed / unsigned iOS simulator previews exist. No Authenticode, notarization, Apple/Google release signing, MSI/DEB/RPM/PKG, desktop app bundle, auto-update channel or store upload exists. |
| Real network and OS features | Open | Real Linux TUN / elevated Windows WinDivert `lossyWan` end-to-end, more same-window UDP cond2 evidence, T1 auto high/low-bandwidth A1, Windows/macOS privileged L3 revalidation and TCP/UDP-only nftables isolation remain unverified. No OS-wide kill switch, DNS listener/system DNS takeover or Fake-IP exists; system proxy mutation, Linux tuning and real OS service installation/runtime are not qualified. |
| Mobile previews | Open | Android and iOS are build/preview only. No device/emulator runtime, VPN consent, native library load, DNS proxy, Keystore, App Group runtime, provisioning or store signing is verified. Mobile archives need a separate NuGet/license pass. |
| Desktop native acceptance | Open | Recorded Desktop.Tests 98/0/0 and headless frames are not real-window, DPI/font-scaling, multi-monitor, IME or screen-reader evidence. Live GUI outbound StreamCoreV1 and archive smoke that launches the GUI remain unverified. |
| Performance, fairness and anti-detection | Open | No gate-eligible evidence passes the hard requirements; C1 is not passed (the low-spec smoke is not a gate and there is no approved capture, custodian, model, R1/R2 adjudication or blind holdout); no qualified same-stack Tsubasa, Hysteria2 or VLESS/REALITY comparison exists. FastTCP, `lossyWan` and T1 auto remain explicit opt-ins. |
| Legal and compliance | Open | No release-owner/legal sign-off. Review AGPL-3.0-only distribution, LGPL-2.1-only obligations (including VpnHood), third-party notices, desktop SBOM/licenses and mobile preview notices. WinDivert 2.2.2 remains paused, not vendored, not packaged and absent from manifest/SBOM. |
| Tag and publish | Open | No v1.0.0 tag or GitHub Release exists; `release_index.py` records `taggedRelease=false` and `publishedRelease=false`. Tag/Release creation is a maintainer action after all gates close. |

## Required before tag and publish

1. Freeze the final commit and confirm `inputs.json`, version metadata and both documented templates agree; keep the default two-tier `streamCoreV1` + `tcpFallback: true` configuration.
2. Obtain a green hosted `ci.yml` matrix on that commit, or record an explicit release-owner-approved matrix with every exception. Do not treat local win-x64 evidence as hosted CI.
3. Build and smoke all five desktop archives, package Android/iOS previews and run `release_index.py` over all seven assets; retain archives, sidecars, manifests, SBOMs and logs in durable hash-addressed storage.
4. On the frozen commit rerun `check-v1-tree.py`, `check-docs.py`, `test_check_docs.py`, `privacy-scan.py --tracked`, packaging unit tests, `stage-msquic.py --check-manifest` and `git diff --check`.
5. Close or explicitly scope the real-network, desktop-native, mobile runtime/signing and legal/compliance items; verify that WinDivert remains absent unless its notices/source-offer obligations and T2 qualification are completed.
6. After release-owner approval, manually create the v1.0.0 tag and GitHub Release using the candidate limitations above; do not let `release_index.py` or a branch push create either.

## Evidence limits

- Release-prep reran repository guards, packaging unit tests and static checks only. It did not run the full product test suites, hosted CI, native GUI, real TUN/WinDivert/L3 tests or a full archive rebuild.
- The local clean `e5dfbe80` win-x64 archive is useful evidence of the packaging path before this cleanup, not qualification of the final branch commit. The template/documentation edits require a fresh archive and smoke.
- The low-spec C1 smoke, headless Desktop frames, mobile builds and recorded delivery-commit test counts are supporting records only; they do not close the gates above.

---

**English** | [简体中文](../zh-CN/release-checklist.md) · [Documentation index](index.md) · [Release notes](release-notes.md)
