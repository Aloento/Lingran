# Development

**English** | [简体中文](../zh-CN/development.md) · [Project README](../../README.md)

The repository is a C# 15 / .NET 11 solution targeting the latest-v2 generation plus Python tooling for documentation, packaging and release checks. [Configuration](configuration.md) defines product files; [packaging/README.md](../../packaging/README.md) describes archives and installers; the [update contract](../../packaging/UPDATE-CONTRACT.md) defines feed/rollout verification.

## Prerequisites and layout

- **.NET SDK 11.0.101**, pinned in [`global.json`](../../global.json) with `latestFeature` roll-forward and prerelease disabled. [`Directory.Build.props`](../../Directory.Build.props) sets `net11.0`, C# 15, nullable enabled, warnings as errors and deterministic builds.
- **Python 3.12** (or a compatible `python3`) for `scripts/ci` and `scripts/release`. The docs and privacy checkers use the standard library; use `python` on Windows or `python3` on Unix.
- **Native payloads.** AWS-LC under `native/<rid>` is the preferred AES-256-GCM backend, with managed fallback where appropriate. Wintun 0.14.1 is bundled for Windows x64/arm64; WinDivert 2.2.2 only for Windows x64. Desktop and mobile workloads are needed only for those heads.

| Area | Main projects |
| --- | --- |
| CLI and session core | `src/TsubasaSharp.Cli`, `src/TsubasaSharp.Client.Core`, `src/TsubasaSharp.TunnelHost` |
| Latest raw-IP path | `src/TsubasaSharp.Client.Transport` (raw-IP client), `src/TsubasaSharp.Transport`, `src/TsubasaSharp.Crypto`, `src/TsubasaSharp.DatagramCarrier` |
| Outer fronts and recovery | `src/TsubasaSharp.FakeTcp`, `src/TsubasaSharp.Obfs`, `src/TsubasaSharp.Look`, `src/TsubasaSharp.RelayPaths`, `src/TsubasaSharp.Carrier` |
| Proxy and streams | `src/TsubasaSharp.Client.Relay`, `src/TsubasaSharp.Client.Net`, `src/TsubasaSharp.Streams`, `src/TsubasaSharp.UpstreamStreams`, `src/TsubasaSharp.Socks5`, `src/TsubasaSharp.RelayRuntime` |
| OS capture | `src/TsubasaSharp.Tun`, `src/TsubasaSharp.Tun.Runtime`, `src/TsubasaSharp.SystemProxy`, `src/TsubasaSharp.Dns` |
| UI, sharing and ops | `src/TsubasaSharp.Presentation`, `src/TsubasaSharp.App.Avalonia`, the Android/iOS heads, `TsubasaSharp.Share`, `Qr`, `Update`, `Rollout`, `Telemetry` |

The shipped `tun` path goes through `LatestRawIpTunnelClient` and the latest-v2 transport, not the former managed TUN pipeline or gVisor. `serve` uses `LatestLayer3Gateway` and the latest stream service on one listener. Some retired legacy projects/files (for example the old `L3Vpn` framing and managed TcpStack code) still exist in the tree for archival tests or dependencies, but are not wired into v0.5.0 commands or configuration. Do not treat their presence as supported wire/CLI surface.

## Build and run

Restore without a configuration switch (NuGet restore does not accept `-c`), then build/test the restored configuration:

```bash
dotnet restore TsubasaSharp.Core.slnf
dotnet build TsubasaSharp.Core.slnf -c Release --no-restore
dotnet test TsubasaSharp.Core.slnf -c Release --no-build --no-restore
```

`TsubasaSharp.Core.slnf` covers the core projects and tests used for server/client work; the desktop head is built separately. CI sets `TSUBASA_AEAD_REQUIRE_NATIVE=1` on Linux and Windows x64 so a missing expected AWS-LC backend fails instead of silently falling back. The full `TsubasaSharp.slnx` additionally needs the .NET Android and iOS workloads. Desktop sanity:

```bash
dotnet build src/TsubasaSharp.App.Avalonia/TsubasaSharp.App.Avalonia.csproj -c Release
dotnet run --project src/TsubasaSharp.Cli -c Release -- --help
dotnet run --project src/TsubasaSharp.App.Avalonia -c Release
```

NativeAOT CLI smoke checks belong in packaging tests; `dotnet run` does not prove AOT compatibility. The pinned SDK version is newer than typical installed SDKs: if restore fails, check `dotnet --list-sdks` and the roll-forward rules in `global.json`.

## Tests and what they prove

Focused projects cover Argon2id/AES/HKDF/hybrid KEM vectors, latest-v2 session/capabilities/short framing, FEC/HARQ/reorder and reorder/incomplete generations, UDP/fake-TCP/datagram carriers, obfs, Look/shape, relay multipath/CapHops/CC, raw-IP validation and latest gateway policy, upstream streams, SOCKS5/HTTP parsing, profiles/capture config, share/QR, DNS, system-proxy restore, TUN restore/runtime logic with injected hosts, tunnel host/config strictness, telemetry/control, update/rollout signing, presentation and mobile static checks.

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

## v0.5.0 preview boundaries

The latest-only rewrite is intentional: previous TSMS/1/TSLV/1 formats, CapTsm/private capabilities, reliable fake-TCP, the old normal TUN pipeline, gVisor, rule sets/fake-IP and the private Layer 3 relay datagram extension are not supported surfaces. Do not add docs that depend on removed flags (`client`, `server`, `--rules`, `--dns`, `--l3-vpn`, `--hop-limit`, `--fec fixed`, old TUN `--dns-*` options) or removed server fields (`preset`, `postQuantum`, stream tuning fields). Derive command syntax from `src/TsubasaSharp.Cli/CommandLine.cs` and current help, not prior release notes.

**The v1.0.0 measured-performance gate has not passed.** Residual fake-TCP/automatic-mode CPU is about 1.3×, automatic delivery is 94 versus 96, and clean-path baseline throughput and tail measurements remain short of target. Functional tests green is not a performance release. Look, obfs, fake-TCP, multipath, carry chains, CC/pacing and automatic switching remain experimental/preview; mobile is not hardware-validated and iOS ad-hoc builds cannot activate the extension without signed entitlements. No privacy/anonymity/censorship-resistance guarantee follows from passing tests.

## CI and release

Workflows under `.github/workflows` are the authority for current job matrices. In general CI evaluates affected projects, runs docs/privacy/package/release checks, builds/tests the core filter on Windows and Ubuntu, and runs desktop/mobile sanity jobs when their inputs change. Privileged network integration and real mobile hardware are not part of ordinary unit CI.

Release packaging builds CLI, desktop and mobile assets, then assembles signed checksums/update feed/rollout manifests. v0.5.0 examples use `0.5.0`. Desktop update feed v1 uses ECDSA P-256 signatures; Linux signed rollout uses signed manifests and an operator-local trust key. Demo signing keys are not publisher identity; do not commit signing material. See [packaging/README.md](../../packaging/README.md), [UPDATE-CONTRACT.md](../../packaging/UPDATE-CONTRACT.md), and [Security & Privacy](security.md#authentication-updates-and-signing). `upgrade`, `rollback`, `rollout`, and `update download` verify but never auto-install in v0.5.0.

## Changing the code or docs

1. Wire changes through the latest raw-IP/stream transport and public capabilities. The v0.5.0 protocol targets upstream `tsubasa` `0fcb1e0` / `yamabiko` `f1d997d` (v312.25 generation); this release is an independent implementation and vendors no upstream source. Prior releases/historical snapshots are not claimed clean-room. Do not copy upstream implementation code into the project.
2. Update known-answer/protocol tests, affected-project checks and both language pages. Never document an option or file field without reading the parser/model that accepts it.
3. Keep cryptographic/signing dependencies and native payloads' provenance notices in [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md); update required hashes/packaging checks when a binary payload changes.
4. Keep security claims and preview/performance limits explicit; missing physical-hardware validation is a release note, not something a unit test can erase.
