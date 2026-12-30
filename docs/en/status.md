# Status and limits

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)

> [!IMPORTANT]
> This documentation describes the current source tree. At the time of writing there is **no tagged v1.0.0 release, installer, MSI/package, service, or production qualification**. The project is a source-built pre-release. QUIC-STREAM/1 is the only carrier wired into the CLI and ServerHost; the QUIC-L3/1 core and loopback session libraries (M1) are in the tree but are not wired to those hosts or Windows TUN. An Android client foundation is also in the tree as a build-verified scaffold only: it is not runtime-verified on Android, and its VPN Start fails closed until shared L3 configuration lands. There is no legacy-carrier compatibility promise.

## Status words

| Word | Meaning |
| :--- | :--- |
| **Wired** | Composed into a runnable host along the documented path, but still development-grade. |
| **Explicit opt-in** | Off by default; enabled only by a named configuration field or CLI flag with its own validation. |
| **Schema/library only** | Code or schema exists but no documented CLI/host uses it for delivery. |
| **Unverified** | Not exercised by evidence in this tree; do not rely on it as a production guarantee. |
| **Not delivered** | Deliberately absent; requests fail closed or the capability simply does not exist. |

## Capability map

| Capability | State | Evidence and boundary |
| :--- | :--- | :--- |
| **LegacyV0 QUIC-STREAM/1 TCP exit** | Wired in CLI, ServerHost, and Desktop preview | QUIC v1 + TLS 1.3, ALPN `ts1-quic-stream/1`, bearer admission, numeric allowlist, no direct fallback. Native tests are environment-gated loopback tests. CI runs native-gated groups on Windows x64, Ubuntu 24.04 x64, and macOS 15 arm64/Intel; the macOS-native job selects QuicStreams 73, CLI 119, and the ServerHost native group 4 (196 tests per architecture). ARM64 is cross-built without native execution. Remote-node, lossy-network, and production qualification are not claimed. |
| **UDP DATAGRAM exit** | Wired, explicit opt-in on both ends (CLI + ServerHost) | LegacyV0 only; client `quicStream.enableDatagrams: true` and server `quicStream.udpExit.allow`. Independent UDP allowlist. Best effort without ordering, retransmission, deduplication, FEC, fragmentation, or reliable fallback. Disabled in Desktop; rejected by `http3Exit`. |
| **HTTP/3 cover profile** | Wired, explicit opt-in on both ends (CLI + ServerHost + Desktop) | `profile: http3Exit` on a matching public cover listener/port; TCP exits only; no WebTransport, 0-RTT, or HTTP/3 datagrams; no production/anti-detection qualification. ServerHost uses Kestrel transport defaults; CLI/Desktop clients default to platform MsQuic, while client-only `lookProfile: u2Look` selects the managed QuicLook stack (M3). Native H3 ServerHost and Cover test groups run on the Windows/Ubuntu x64 native CI legs only. |
| **Loopback proxy entry** | Wired | HTTP CONNECT and SOCKS5 CONNECT on loopback. SOCKS5 UDP ASSOCIATE is advertised only when DATAGRAM was negotiated; otherwise UDP fails closed. LAN sharing is rejected. |
| **Custom DNS** | Wired CLI in-process path; system mode is default | UDP, TCP, DoH, and DoT upstreams; encrypted DNS requires `--dns-trust-root`; each resolved address is re-evaluated by policy. Hostname-based DoH/DoT upstreams fail closed (`bootstrap_required`) because the CLI schema has no bootstrap field; use IP literals. No OS-resolver fallback, no DNS listener. Fake-IP exists in schema only and is rejected by the CLI. |
| **Policy, pools, and rule sets** | Wired into client and CLI | Ordered first-match rules, built-in protection floor, fail-closed defaults, no direct fallback. Embedded catalog release `v20261227` with 16 rule sets; offline bootstrap, read-only store option, and GitHub HTTPS + digest feed. Adopted feed updates apply on next start; no hot reload; no offline publisher signature or pinned signing key. |
| **Windows TUN** | Wired as an explicit foreground CLI slice | Numeric IPv4 TCP only; requires `run --tun-adapter ... --tun-state-dir ...`, Wintun 0.14.1, elevation, IPv4 split/full config with `includeIpv6: false`. Rejects custom DNS, system proxy, and rule-set store. All automated TUN tests use injected doubles; no live Wintun, route mutation, system capture, or remote-node TUN session is verified. No service or crash auto-restore. |
| **System proxy transaction** | Wired, explicit opt-in CLI commands | Client `systemProxy.enabled: true` plus per-run consent and app-data flags; restore/recover commands. Real OS proxy mutation is not verified. |
| **Linux network tuning** | Wired, explicit administrator CLI | Root and `--consent` required; changes only `net.ipv4.tcp_wmem`/`tcp_rmem` maxima up to 32 MiB; never `net.core.*`; no automatic restore; fake-filesystem tests only. |
| **Desktop** | Developer preview, not packaged | Avalonia shell sharing `Desktop.Runtime`; LegacyV0/TCP default plus explicit `quicStream.profile: http3Exit` (optionally `lookProfile: u2Look`), DATAGRAM disabled; no TUN, system proxy, Fake-IP, LAN sharing, or persistence. Run from source. |
| **Native runtime and platforms** | Windows x64 reference bundle; source/publish on Linux x64 and macOS arm64/x64; ARM64 cross-build only | Pinned MsQuic 2.6.5 OpenSSL artifacts exist for win-x64, win-arm64, linux-x64, linux-arm64, osx-arm64, and osx-x64. macOS dylibs are self-built pinned release assets with a macOS 13 deployment target. CI covers Windows x64, Ubuntu 24.04 x64, and macOS 15 arm64/Intel native groups; H3 ServerHost/Cover native groups run on Windows/Ubuntu only. The workflow also contains `android-build` on `ubuntu-24.04` (Android workload/SDK/JDK, managed mobile tests, `TsubasaSharp.Mobile.slnx` APK build, and signature/16 KB alignment/badging/managed-runtime-entry checks; no device, emulator, or Android native library load) and `packaging-windows-x64` on `windows-latest` (pinned MsQuic 2.6.5 NuGet package, Windows x64 CLI+ServerHost reference bundle build, full `smoke.ps1`, manifest/sidecar verification, and 14-day ZIP/sidecar/manifest/SBOM artifact upload; not a signed release, installer, Desktop bundle, TUN or service validation). See [Install](install.md) and [Development](development.md). |
| **ACME lifecycle** | Wired opt-in in ServerHost; unqualified against public CAs | With explicit `certificate.kind: acme` consent settings, ServerHost composes the host-owned ACME lifecycle. Public-CA issuance and live DNS verification are not qualified; there is no dedicated ACME CLI management. `manualPem`/`manualPfx` with certificates you obtain is the documented practical path; `selfSigned` is ephemeral and high risk. |
| **QUIC-L3/1 libraries (M1)** | Library and loopback-session slice; not wired into CLI/ServerHost/Windows TUN | `TsubasaSharp.L3` provides the deterministic QUIC-L3/1 core (control/data codecs, IPv4/IPv6 validation, lease manager, reassembly, credit buckets); `TsubasaSharp.L3.Quic` adds strict TLS 1.3 MsQuic loopback client/server sessions with TS1Q admission, QUIC DATAGRAM, leases, and an in-memory TUN seam. The Android foundation's `Mobile.Core` wraps these sessions in `L3QuicTunClient` with a fd-backed POSIX TUN device, but is not runtime-verified on Android and its VPN Start fails closed without shared L3 configuration. CLI, ServerHost, and Windows TUN do not wire L3; there is no live L3 OS TUN path, routing/NAT/firewall/forwarding runtime, or deployable gateway. |
| **Gateway, Relay, and forwarding runtimes** | Not delivered | Legacy Gateway, KernelGateway, Firewall, and Relay projects and tests were removed; no gateway, forwarding, or Relay runtime or adapter is delivered. |
| **Installer, release, service** | Not delivered | No tagged v1.0.0 release, installer, package, or service. A Windows x64 reference bundle exists as a packaging slice only. |
| **Android client foundation** | Unverified (build-verified scaffold) | Source-built APK/AAB builds and passes recorded signature, 16 KB alignment, manifest, and managed runtime checks; shared mobile core has 64 managed unit tests plus 2 host-side native-gated loopback tests. The app has not been launched on a device or emulator, Android native `libmsquic.so` has not been loaded, and no VPN session has been established on Android. Shared L3 configuration is not wired, so VPN Start fails closed. No iOS or OpenWrt app. See [Android client foundation](android-client.md). |
| **macOS native runtime** | Wired via source build and pinned dylib | macOS arm64/x64 hosts run LegacyV0 QUIC-STREAM/1 with the pinned MsQuic 2.6.5 dylib; CI covers QuicStreams, CLI, and selected ServerHost native groups. No macOS app bundle or installer; H3 ServerHost/Cover native groups are Windows/Ubuntu only. |
| **LAN sharing and Fake-IP** | Not supported by the CLI | `lanShare.enabled` is rejected; `fakeIp` is schema-only and rejected with `cli.dns_fakeip_unsupported`. |

## Verified in this tree

These figures are a dated snapshot (2026-12-30) of the merged tree at main `adbc72cc` (L3 M1, platform M1, QuicLook M3, the Android client foundation, and restored macOS provenance); counts change with later commits.

- Repository checks: `check-v1-tree.py` reports **93 projects** (50 source, 43 test: 90 in `TsubasaSharp.slnx` and 3 in `TsubasaSharp.Mobile.slnx`) and no removed legacy project references; `check-docs.py` reports **14 paired pages** with links resolving; `privacy-scan.py --tracked` reports 0 findings.
- Local Windows x64 Release tests of this tree: `TsubasaSharp.slnx` restored and built with 0 warnings and 0 errors; its ungated test run (no app-local MsQuic staged; native-gated cases skipped) recorded **3,699 passed, 133 skipped, 0 failed of 3,832** across 42 assemblies on the latest full-suite rerun. An initial run of the same build hit two transient loopback timeouts (DNS DoT and QuicLook handshake); both passed in isolation and on the full-suite rerun. The separate `TsubasaSharp.Mobile.Core.Tests` project recorded **64 passed, 2 skipped, 0 failed of 66**; no Android device or emulator run is claimed.
- CI job evidence: `android-build` passed in run `52685677953` (head `f84e7be1`; managed Android build/APK checks only, no device or emulator). `packaging-windows-x64` passed all eight steps in run `52685302420` (head `e35bfe91`, before the Android/docs merge): pinned MsQuic 2.6.5 NuGet package verified, 752 payload files, ZIP SHA-256 `6e04e8d12f3a6a290216830f8b8097e043ccdfeb0e262ae2e2e0bcb1b7a25702`, manifest/sidecar verified, full smoke including the 8,193-byte loopback QUIC-STREAM/1 echo, artifact `18214195631` uploaded. That run also passed repository checks, Windows x64 native, macOS managed, both ARM64 cross-builds, and both macOS-native jobs (196 tests each: QuicStreams 73 + CLI 119 + ServerHost native group 4); the Ubuntu 24.04 native leg failed two unrelated load-sensitive loopback tests, so no full-suite green claim is made. No full native-gated run of the merged 93-project tree is claimed.
- Historical CI: Platform M1's final run `52659208154` (pre-cleanup tree) succeeded in all eight jobs, including both macOS-native jobs (195/195 tests each: QuicStreams 72 + CLI 119 + selected ServerHost native group 4, with no skips in those groups), the Windows/Ubuntu native legs (pre-cleanup suite: 3,802 total, 3,790 passed, 12 skipped), the managed macOS leg, and both ARM64 cross-build jobs. H3 ServerHost/Cover native groups run only on Windows/Ubuntu. That run predates cleanup, L3 M1, QuicLook M3, and the Android foundation, so it is historical evidence only, not a current-tree CI result. The earlier native-gated local snapshot at main `7f16fe6b` (also before QuicLook M3 and Android) recorded 3,754 passed, 12 skipped, 0 failed of 3,766 across 41 assemblies (QuicStreams 72/72, CLI 119/119, Config 310/310, L3 68/68, L3.Quic 42/42, ServerHost 133 passed/1 skipped, Tun.Host 17/17); no full native-gated run of the current tree is claimed.

## How to recheck this page

Run these checks on your revision:

```powershell
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/ci/stage-msquic.py --check-manifest
python scripts/v1/privacy-scan.py --tracked
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

See [Development and testing](development.md) for native-gated test setup and CI coverage. See [Security and trust](security.md) for threat boundaries and known limitations.

## Related pages

[Protocols and features](protocols.md) · [Quick start](quick-start.md) · [Troubleshooting](troubleshooting.md) · [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)
