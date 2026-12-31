# Status and limits

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

This page records the current state of the tree. **It is not a v1.0.0 completion claim and does not declare the six product requirements met.** The v1.0.0 version metadata and packaging candidate exist, but performance superiority, anti-detection qualification, full six-platform delivery, and production readiness remain open. See [Protocols and modes](protocols.md) and [Security and trust](security.md) for the contracts behind these boundaries.

## Status at a glance

| Area | Current state | Boundary |
| :--- | :--- | :--- |
| **CLI and ServerHost core** | Wired: LegacyV0 TCP exit, loopback HTTP/SOCKS5 proxy, policy/pools, bearer tokens, strict JSON, fail-closed allowlists | Foreground processes; no installer, service manager, or production qualification |
| **UDP DATAGRAM** | Wired opt-in on both ends in LegacyV0 | Best effort only; Linux high-throughput use needs operator-set `net.core.rmem_max >= 32 MiB` |
| **QUIC-FEC/1 TCP** | Wired opt-in in CLI/ServerHost; ALPN `ts1-quic-fec/1` | TCP only; UDP CDF fails closed; not wired into Desktop; no speed/anti-detection superiority claim |
| **QUIC-UDP-FEC/1** | Experimental opt-in in CLI/ServerHost; modes `tail`, `block`, `both` | Best-effort repair, no reports yet, no benchmark claim |
| **HTTP/3 cover profile** | Wired in CLI, ServerHost, and Desktop; optional client `u2Look` | TCP exits only; no WebTransport/0-RTT/H3 datagrams; loopback `u2Look` throughput about 2× slower than native MsQuic; anti-detection evaluation not passed |
| **QUIC-L3/1 raw IP** | Explicit opt-in in CLI/ServerHost | Platform-specific evidence and gaps below; not accepted as a universal L3 implementation |
| **Legacy Windows TUN** | Explicit foreground CLI slice (numeric IPv4 TCP only) | Injected-double tests only; no live Wintun or real route mutation verified |
| **Desktop** | Unsigned Avalonia developer preview in portable archives | LegacyV0 TCP and explicit `http3Exit` only; no FEC, TUN, system proxy, Fake-IP, LAN sharing, L3, or persistence |
| **Android** | Debug-signed preview APK build-verified | No device/emulator runtime, native library load, VPN consent, DNS proxy, Keystore credential store, or release signing verified |
| **iOS** | Unsigned simulator build with static MsQuic/OpenSSL and 55 managed tests | No device/simulator runtime, signing, provisioning, or configuration UI verified |
| **Packaging** | Version `v1.0.0` metadata; unsigned portable archives and labeled mobile previews | No tagged GitHub Release, signed installer/MSI/DEB/RPM/PKG, OS service, or production qualification |

## CI and local checks

- The tree has **102 projects** across two solutions: 95 in `TsubasaSharp.slnx` (51 source, 44 test) and 7 in the mobile solutions (5 source, 2 test).
- There are **19 paired documentation pages** under `docs/en` and `docs/zh-CN`, plus the two READMEs. `scripts/ci/check-docs.py` checks links, anchors, and English/Chinese structural alignment; `scripts/ci/check-v1-tree.py` checks the project/tree boundaries; `scripts/v1/privacy-scan.py --tracked` scans tracked files for private data.
- The CI workflow (`.github/workflows/ci.yml`) has **nine job definitions that expand to seventeen jobs**, including Windows/Ubuntu/macOS native legs, ARM64 cross-builds, mobile previews, packaging for five desktop RIDs, and the aggregate release index.
- The last all-green hosted CI run recorded for `origin/main` is **52965820860 at commit `4c610085`**, covering all jobs including iOS, privacy, macOS gates, and CodeQL.
- Local main **`d1094982`** is two merges ahead of `origin/main`: `54e15f4e` (Windows dual-stack L3 client plus WinDivert gateway E2E gates) and `d1094982` (test-only UDP-FEC tail flake fix). It passed local docs/tree/privacy/build checks but **has not had a hosted CI run**.
- Packaging run **52912422508 at `00f51fe1`** passed 17/17, including five native smokes, previews, and the release index. These artifacts are unsigned portable archives and previews, not installers.

## L3 evidence by platform

| Platform / path | Evidence | What remains open |
| :--- | :--- | :--- |
| Linux client full path | Real client TUN + `L3TunHost` + QUIC + kernel gateway + TCP/UDP/ICMP targets passed at reviewed tip `0b99e044` on 2026-12-30, including clean `StopAsync` rollback (journal `RolledBack`, 265 entries) | Not a claim for every Linux kernel/host; operator must use a supported gateway setup |
| Linux and macOS 14+ server gateways | Kernel gateway paths handle IPv4/IPv6 NAT and ICMP/ICMPv6 errors; gated in CI and reviewed runs | macOS LaunchDaemon packaging/signing unproven; some platform firewall/route details are test-scoped |
| Windows client (Wintun) | Elevated real-Wintun address/route transaction gate passed; Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4/IPv6 socket-level E2E in CI `52966391122` (tip `afe19e14`) and CI `52969721498` after merge | Windows client to Windows WinDivert server same topology unproven; Windows full-tunnel routes plan/fake-system only |
| Windows WinDivert server gateway | Real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` (tip `10541758`) and CI `52969721541`; operator supplies WinDivert 2.2.2 | Not WFP kernel NAT; no synthetic ICMP; release/LGPL approval pending; same-host Windows client→server unproven |
| macOS client (utun) | Privileged real-utun address/route transaction gate passed (CI `52734662828`: 157/157 unprivileged + 3/3 privileged tests, rerun `52740444092` at main `650bcc98`) | Routed `L3TunHost` client + gateway E2E on one macOS host blocked by the single XNU FIB; macOS full-tunnel routes plan/fake-system only |
| macOS server gateway | Dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run `52879994546`); live server gateway + MsQuic client-session raw-packet slice passed run `52956904443` | Not accepted M2-M; routed single-host E2E and LaunchDaemon packaging/signing unproven |

## Packaging and platform previews

- Portable archives exist for `win-x64`, `linux-x64`, `linux-arm64`, `osx-x64`, and `osx-arm64`. They include CLI, ServerHost, and Desktop preview, and are unsigned.
- Android is a **debug-signed preview APK** built from the shared mobile core (106 managed + 4 native-gated = 110 tests in the recorded build; CI run `52746219529` at `e7e0beae`, 11/11 jobs). It has no device/emulator runtime, VPN consent, DNS proxy, Keystore credential store, or release signing evidence.
- iOS is an **unsigned simulator preview** using static pinned MsQuic/OpenSSL, with 55 managed tests (CI run `52771984168` at `9db1e6a4`, 12 jobs). It has no device/simulator runtime, signing, provisioning, or configuration UI evidence.
- There is no tagged GitHub Release and no signed installer, MSI, DEB, RPM, PKG, or OS service. A packaging candidate is not a deliverable release.

## Requirements not yet met

- **Beat VLESS in TCP mode across loss and latency:** no such benchmark evidence is recorded; `u2Look` loopback throughput is about 2× slower than native MsQuic on large transfers.
- **Beat Hysteria2 in fair UDP mode:** UDP DATAGRAM is best effort and QUIC-UDP-FEC/1 is experimental; no fair-mode win is established.
- **Stay at or above upstream Tsubasa:** no completed comparative qualification is recorded in this tree.
- **Complete L3:** Linux full-path, Windows dual-stack client, and WinDivert/Linux gateway slices have evidence, but Windows client→Windows server same-topology, Windows/macOS full-tunnel routes, production gateway packaging/signing, and WinDivert release approval remain open.
- **Anti-detection superiority:** explicitly not passed; `u2Look` hardening is incomplete and final evaluation is not claimed.
- **Six-platform delivery:** build/publish coverage exists for five desktop RIDs, plus Android and iOS previews with their runtime gaps above; signed installers, services, and release publication are absent.
- **v1 completion:** not claimed. The v1.0.0 version metadata is a packaging candidate only.

## Reproduce local checks

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
python scripts/ci/check-v1-tree.py
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
```

Build and native test requirements are in [Development and testing](development.md) and [Install and runtime requirements](install.md). For operational gaps see [CLI reference](cli.md), [Server configuration](server.md), [Client configuration](client.md), [QUIC-L3/1 host opt-in](l3-host.md), [Windows TUN opt-in](windows-tun.md), and [Troubleshooting](troubleshooting.md).

---

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)