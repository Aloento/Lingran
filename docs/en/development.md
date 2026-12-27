# Development

**English** | [简体中文](../zh-CN/development.md) · [Project README](../../README.md)

The repository is a C# 15 / .NET 11 solution targeting the authenticated v2 wire generation plus Python tooling for documentation, packaging and release checks. [Configuration](configuration.md) defines product files; [packaging/README.md](../../packaging/README.md) describes archives and installers; the [update contract](../../packaging/UPDATE-CONTRACT.md) defines feed/rollout verification.

## Prerequisites and layout

- **.NET SDK 11.0.101**, pinned in [`global.json`](../../global.json) with `latestFeature` roll-forward and prerelease disabled. [`Directory.Build.props`](../../Directory.Build.props) sets `net11.0`, C# 15, nullable enabled, warnings as errors and deterministic builds.
- **Python 3.12** (or a compatible `python3`) for `scripts/ci` and `scripts/release`. The docs and privacy checkers use the standard library; use `python` on Windows or `python3` on Unix.
- **Native payloads.** AWS-LC under `native/<rid>` is the preferred AES-256-GCM backend, with managed fallback where appropriate. Wintun 0.14.1 is bundled for Windows x64/arm64; WinDivert 2.2.2 only for Windows x64. Desktop and mobile workloads are needed only for those heads.

| Area | Main projects |
| --- | --- |
| CLI and session core | `src/TsubasaSharp.Cli`, `src/TsubasaSharp.Client.Core`, `src/TsubasaSharp.TunnelHost` |
| Raw-IP path | `src/TsubasaSharp.Client.Transport` (raw-IP client), `src/TsubasaSharp.Transport`, `src/TsubasaSharp.Crypto`, `src/TsubasaSharp.DatagramCarrier` |
| Outer fronts and recovery | `src/TsubasaSharp.FakeTcp`, `src/TsubasaSharp.Obfs`, `src/TsubasaSharp.Look`, `src/TsubasaSharp.RelayPaths`, `src/TsubasaSharp.Carrier` |
| Proxy and streams | `src/TsubasaSharp.Client.Relay`, `src/TsubasaSharp.Client.Net`, `src/TsubasaSharp.Streams`, `src/TsubasaSharp.UpstreamStreams`, `src/TsubasaSharp.Socks5`, `src/TsubasaSharp.RelayRuntime` |
| OS capture | `src/TsubasaSharp.Tun`, `src/TsubasaSharp.Tun.Runtime`, `src/TsubasaSharp.SystemProxy`, `src/TsubasaSharp.Dns` |
| UI, sharing and ops | `src/TsubasaSharp.Presentation`, `src/TsubasaSharp.App.Avalonia`, the Android/iOS heads, `TsubasaSharp.Share`, `Qr`, `Update`, `Rollout`, `Telemetry`, `SelfUpdate` |
| Mesh and shared settings | `src/TsubasaSharp.Mesh` (wire codecs, owner-only ledger store and offline CLI; opt-in transport seams), `src/TsubasaSharp.Presentation/Settings` |

The shipped `tun` path goes through `LatestRawIpTunnelClient` and the v2 transport. `serve` uses `LatestLayer3Gateway` and the stream service on one listener.

## Build and run

Restore without a configuration switch (NuGet restore does not accept `-c`), then build/test the restored configuration:

```bash
dotnet restore TsubasaSharp.Core.slnf
dotnet build TsubasaSharp.Core.slnf -c Release --no-restore
dotnet test TsubasaSharp.Core.slnf -c Release --no-build --no-restore
```

`TsubasaSharp.Core.slnf` covers the core projects and cross-platform tests used for server/client work; the desktop head is built separately. The Android and iOS contract test projects live outside this filter and run only in their own client CI jobs, so a client-only edit does not start the core matrix. CI sets `TSUBASA_AEAD_REQUIRE_NATIVE=1` on Linux and Windows x64 so a missing expected AWS-LC backend fails instead of silently falling back. The full `TsubasaSharp.slnx` additionally needs the .NET Android and iOS workloads. Desktop sanity:

```bash
dotnet build src/TsubasaSharp.App.Avalonia/TsubasaSharp.App.Avalonia.csproj -c Release
dotnet run --project src/TsubasaSharp.Cli -c Release -- --help
dotnet run --project src/TsubasaSharp.App.Avalonia -c Release
```

NativeAOT CLI smoke checks belong in packaging tests; `dotnet run` does not prove AOT compatibility. The pinned SDK version is newer than typical installed SDKs: if restore fails, check `dotnet --list-sdks` and the roll-forward rules in `global.json`.

## Tests and what they prove

Focused projects cover Argon2id/AES/HKDF/hybrid KEM vectors, v2 session/capabilities/short framing, FEC/HARQ/reorder and reorder/incomplete generations, UDP/fake-TCP/datagram carriers, obfs, QUIC/TLS-record Look/shape, CapAnyCut segmentation/reassembly, relay multipath/CapHops/CC, raw-IP validation and gateway policy, upstream streams, SOCKS5/HTTP parsing, profiles/capture config, share/QR, DNS, system-proxy restore, TUN restore/runtime logic with injected hosts, tunnel host/config strictness, telemetry/control, update/rollout signing, signed self-update trials and recovery, kernel-gateway planners, mesh codecs/ledger/transport seams, the shared settings catalog, presentation and mobile static checks.

Run an affected test project first, then the core filter for regressions. Tests use loopback sockets, in-memory carriers and fake platform hosts unless a test explicitly says otherwise. They do **not** prove live OS prompts, route/DNS mutation on every OS, fake-TCP behaviour across real networks, privileged service installation, physical Android/iOS tunnel operation or live third-party interoperability. See [Operations](operations.md#validation-status) for the release's validation statement.

## Local checks

From the repository root:

```bash
python scripts/ci/check-docs.py
python scripts/ci/check-privacy.py
python scripts/ci/check-release.py
python scripts/ci/check-package.py
python scripts/ci/check-mobile-metadata.py
python scripts/ci/test-affected.py
```

- `check-docs.py` enforces exactly ten English and ten Simplified Chinese pages with matching names, exact H1 titles, a language switch and README link near the top of each page, README doc links and the [architecture diagram](../../assets/diagrams/architecture.svg), relative links/anchors, balanced code fences and the required final README license statement. Both languages must change together.
- `check-privacy.py` scans tracked text for private paths, hostnames and credential-shaped literals, reporting categories rather than secret values. Do not paste real keys, tokens, mesh addresses, share URIs or local absolute paths into docs, fixtures or commit messages that get tracked.
- Packaging/release checks validate archive layout, Linux unit hardening, installer shell/self-test fixtures, workflow contracts and update/rollout schemas. Some require Bash, PowerShell or YAML tooling; skipped checks are reported and are not substitutes for platform validation. Follow [packaging/README.md](../../packaging/README.md) for build and installer prerequisites.

## Validation boundaries

Commands and configuration in this guide describe the current release. Derive command syntax from `src/TsubasaSharp.Cli/CommandLine.cs` and current help.

**Validation is not a performance-parity claim.** Automated tests cover protocol behavior, local data paths, strict configuration, gateway planners, settings metadata, offline mesh and signed self-update state transitions; they do not establish measured performance parity. TLS-record Look CapAnyCut segmentation and out-of-order reassembly have deterministic loopback coverage; optional carriers, Look, obfs, fake-TCP, multipath, carry chains, CC/pacing and automatic switching have automated coverage, not universal physical validation. Real-machine Linux lab evidence records userspace TUN terminal and DNS-sink checks in isolated network namespaces; kernel-gateway activation, Windows/macOS TUN, fake-TCP across real networks, client-to-client traffic, mobile devices and iOS signing entitlements are not validated by that lab. No privacy, anonymity or censorship-resistance guarantee follows from passing tests.

## CI and release

Workflows under `.github/workflows` are the authority for current job matrices. In general CI evaluates affected projects, runs docs/privacy/package/release checks, builds/tests the core filter on Windows and Ubuntu, and runs desktop/mobile sanity jobs when their inputs change. Privileged network integration and real mobile hardware are not part of ordinary unit CI.

Release packaging builds CLI, desktop and mobile assets, then assembles signed checksums/update feed/rollout manifests. Release examples use `0.7.0`. Desktop update feed v1 uses ECDSA P-256 signatures; Linux signed rollout uses signed manifests and an operator-local trust key. Demo signing keys are not publisher identity; do not commit signing material. See [packaging/README.md](../../packaging/README.md), [UPDATE-CONTRACT.md](../../packaging/UPDATE-CONTRACT.md), and [Security & Privacy](security.md#authentication-updates-and-signing).

The feed/staging commands (`update download` and desktop Settings) and signed Linux `upgrade`/`rollback`/`rollout` do not launch installers themselves. The explicit `self-update` trial is a separate opt-in path: after an operator-configured trigger and supervisor restart, it runs health evaluation, one-time-ticket keep confirmation or rollback and crash recovery. It requires operator-supplied feed and trust material; packaging units do not enable it automatically.

## Changing the code or docs

1. Wire changes go through the raw-IP/stream transport and public capabilities. The v0.7.0 reference target is upstream `tsubasa` `14fe23b6` / `yamabiko` `f1d997d` (v313.05); this release is an independent implementation and vendors no upstream source. Do not copy upstream implementation code into the project.
2. Update known-answer/protocol tests, affected-project checks and both language pages. Never document an option or file field without reading the parser/model that accepts it.
3. Keep cryptographic/signing dependencies and native payloads' provenance notices in [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md); update required hashes/packaging checks when a binary payload changes.
4. Keep security claims and validation or performance limitations explicit. Missing physical-hardware validation belongs in the release notes, not something a unit test can erase.
