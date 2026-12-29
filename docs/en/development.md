# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

> [!NOTE]
> Tsubasa-Sharp is source-first and pre-release. The commands below build and test the repository; none of them produces an installable v1.0.0 package or a supported deployment.

## Overview

The repository is a .NET solution of libraries, two command-line development hosts (the `tsubasa` CLI and `ServerHost`), an Avalonia desktop client shell with the `Desktop.Runtime` controller behind it, and their test projects. Managed product code is C# on .NET. There is no auxiliary-language helper process and no Go toolchain requirement. The separate experimental MsQuic library loads an operator-supplied native runtime only when a caller uses it.

Development is organised around bounded slices. A change should make a small contract precise, test it, and state what the test does and does not exercise. The same principle applies to documentation: claims should be as limited as the evidence behind them.

## Requirements

- **.NET SDK 11.0.101**, pinned by `global.json` with `rollForward: latestFeature`. The solution targets `net11.0`.
- **Python 3** for the repository documentation, privacy and tree checks. It is not a runtime dependency of the product.
- A desktop session only when launching the Avalonia shell. A normal library, CLI or ServerHost build does not need one.
- No external service, database or network account is needed for the default loopback test suite.
- The default suite needs no native runtime. Three lower-level native MsQuic integration tests and two MsQuic.Hosting native integration tests are opt-in: they require Windows x64 with an operator-supplied, approved app-local MsQuic 2.6.5 OpenSSL DLL plus `TSUBASHARP_MSQUIC_INTEGRATION=1` and `-p:MsQuicNativeDll=<path>`. Without all conditions they are discovered and skipped. MsQuic.Hosting also has 19 ungated unit tests. The `TsubasaSharp.QuicStreams` suite has 11 ungated unit tests and 34 environment-gated Windows x64 cases (27 raw loopback plus 7 client and composer tests) that are gated the same way. The CLI suite's six thin cases (including the real server-CLI/client-CLI end-to-end test) and ServerHost's two thin cases use the same gate. The older 2.5.12 runtime from the shared .NET runtime is not an acceptable substitute.

## Build and test

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

Some platform or privilege-dependent checks are opt-in and skip when their prerequisites are absent. The ordinary suite uses loopback sockets, local fixtures and fakes. Read the test output rather than assuming a skipped test ran.

To invoke the CLI from source, put its arguments after `--`:

```bash
dotnet run --project src/TsubasaSharp.Cli -- check-config --config client.json --check-secrets --trust-root ./trust-root.pem
dotnet run --project src/TsubasaSharp.Cli -- run --config client.json --trust-root ./trust-root.pem
```

`--trust-root <file>` is required for `run` and for `check-config --check-secrets`, and is never read from configuration. The PEM file (1–64 CERTIFICATE blocks, at most 1 MiB) replaces platform trust; `--secret-file-root` and the other credential options keep their existing rules. Both `run` and `check-config --check-secrets` compose the thin QUIC-STREAM/1 host (`QuicStreamClientHostComposer.CreateHost`); there is no protocol selector and no legacy TS1 fallback. Optional client `quicStream` tuning defaults to a 16 MiB stream window, 64 KiB stream buffer, 64 MiB connection window and CUBIC congestion control. UDP exit is not available on this path, so SOCKS5 UDP ASSOCIATE is unavailable.

Evaluate a policy what-if offline with strict synthetic facts (version 1, at most 256 flows and 262,144 bytes):

```bash
dotnet run --project src/TsubasaSharp.Cli -- simulate-policy --config client.json --facts flow-facts.json
```

This command prints the real compiled decision and ordered explanation, never starts a host or listener, and opens no socket, resolves no name, reads no secret or changes a setting. It accepts only `--config`, `--facts` and optional `--rule-set-store` (read-only). Credentials and trust-root inputs are not resolved or validated; runtime-only `systemProxy.enabled` is reported as ignored, and configuration shapes the CLI cannot represent are still rejected.

The separate Linux-only administrator command group is never invoked by `check-config` or `run`:

```bash
tsubasa network-tuning status
sudo tsubasa network-tuning apply --consent [--persist]
sudo tsubasa network-tuning restore --consent
```

Apply and restore require effective-root Linux and explicit consent; status is read-only. Only the current network namespace is addressed (so TCP changes are host-global there) and only the `net.ipv4.tcp_wmem`/`tcp_rmem` maximum can rise, up to 32 MiB. The manager records a SHA-256-sealed journal, verifies read-back, rolls back on failure and can own the `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf` drop-in. It never touches `net.core.*`, has no daemon, watchdog, automatic restore or cross-process lock, and its unit/CLI tests use an injected file system only. The physical Linux adapter has not been live-validated.

The built assembly is named `tsubasa`. A server configuration can be validated the same way:

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
```

Launch the desktop shell from a desktop-capable environment with `dotnet run --project src/TsubasaSharp.Desktop`. The Avalonia UI shares a real in-process `Desktop.Runtime` controller: it can load a strictly validated configuration, connect, cancel, disconnect, retry and refresh over TLS 1.3 HTTP/2 through one loopback SOCKS5/HTTP entry. Desktop has not migrated to QUIC-STREAM/1 and remains on that HTTP/2 path. Nodes, Policy and Tools inspect the same runtime: live configured TS1 exits and real health (carrier/health only for a verified connected exit), the compiled snapshot with fingerprint, pools, selectors and ordered rules, and all 25 diagnostic results when config-derived checks are explicitly run. Those checks include the rule-set snapshot; unavailable or indeterminate states stay explicit and no network or OS probe or enforcement runs. Settings labels schema validity separately from runtime gates, and a runtime rejection clears Valid. Refresh clears stale Connected/carrier state, aggregate health is healthy only when every exit is Healthy, cancelled validation disposes its composition and late operations after disposal are rejected or typed disposed. The runtime scope excludes HTTP/3, QUIC-STREAM/1, TUN, system-proxy mutation, Fake-IP, LAN sharing, traffic or latency measurements and persisted settings; GUI trust-root and rule-set-store selection and awaited window-exit cleanup remain deferred. A real outbound connection has not succeeded on the local Windows 10 host because Schannel lacks TLS 1.3; failed startup and lifecycle transitions are tested without claiming live connectivity.

## Repository layout

| Path | Contents |
| :--- | :--- |
| `src/` | Libraries, the CLI, `ServerHost`, the desktop shell and supporting projects. Each project README is its engineering note. |
| `tests/` | Test projects, including loopback and composition tests. |
| `docs/en/`, `docs/zh-CN/` | This handbook, in paired English and Simplified Chinese pages. |
| `scripts/ci/`, `scripts/v1/` | Documentation, privacy and solution-boundary checks. |
| `.github/workflows/` | Continuous integration definitions. |
| `assets/` | Brand assets used by the READMEs. |

Project names group by layer: `TS1`, `Session`, `HttpLane` and `HttpLane.Hosting` for legacy transport (still retained and used by Desktop and the legacy server path), plus the lower-level experimental `TsubasaSharp.MsQuic` native carrier, its opt-in `TsubasaSharp.MsQuic.Hosting` library-host composition, `TsubasaSharp.QuicStreams` QUIC-STREAM/1 thin TCP-exit profile (the CLI's only carrier and the server's optional `quicStream` listener) and the experimental `TsubasaSharp.HttpLane.Bond` grouped lanes; `Entry`, `ClientHost` and `Cli` for the client path; `ServerHost`, `Cover`, `Auth`, `Exit` and `Acme` for the server edge; `Policy` and `RuleSets*` for routing data; `Dns*`, `Config`, `Nodes` and `Identity` for supporting contracts; `Tun*`, `SplitTun`, `SystemProxy.Host` and `SystemTuning` for platform boundaries; `Diagnostics*` and `Desktop*` for local insight. See the [module reference](modules.md) for every project.

## What the tests cover

- **Protocol and library tests.** In-memory fakes and loopback sockets exercise TS1 sessions and flows, the session runtime, HTTP/2 lane framing, policy evaluation, rule-set compilation and updates, configuration, DNS, exit services, auth, ACME, relay and platform planners. Transport tests cover HTTP/2 window and queue defaults, propagation of tuned configuration, immediate batching and buffer lifetime, TS1 reliable-flow window and budget defaults with lazy allocation, and the experimental MsQuic wrapper's datagram and stream boundaries, the opt-in MsQuic.Hosting binding/admission and local loopback tests, the QuicStreams `ts1-quic-stream/1` admission, open-header, status, relay, half-close, reset, flow-cap and shutdown cases, grouped HTTP/2 Bond carrier bounds and fail-closed behavior, and TCP-autotune planning, journal, read-back, rollback and conflict cases over an injected file system.
- **Host composition tests.** CLI tests exercise strict configuration validation, required `--trust-root` and credential file handling, loopback SOCKS5 and HTTP CONNECT, explicit custom DNS, rule-set store and feed scheduling, token lifecycle, and the thin QUIC-STREAM/1 path: `check-config --check-secrets` parsing and disposing the composed host, thin check-config composition with environment/owner-only file credentials, multiple nodes and custom DNS, and a real `ServerHost serve` + `Cli run --trust-root` SOCKS5→QUIC-STREAM/1→TCP-exit end-to-end case. The old CLI HTTP/2 and UDP end-to-end paths were removed. ServerHost tests cover `quicStream` validation and token-store existence without binding on `check-config`, rejection of `quicStream` combined with `httpLane` or `--tls12-compatibility`, and the legacy server path without `quicStream`; native thin tests start `QuicStreamServerHost` from config and release ports/certificates on dispose, and drive `serve` starting the thin listener beside the cover site and stopping on cancellation. Lower-layer tests still exercise loopback SOCKS5/HTTP CONNECT, numeric TCP/UDP exits for legacy TS1 lanes, and token lifecycle; thin direct exits carry no UDP. Tests for offline `simulate-policy` cover explicit rules, the built-in catalog and an active store bundle, honest block/reject/route/default/fail-closed decisions, strict facts rejection, deterministic output and read-only no-fallback store handling. A socket-event observer confirms that simulation opens no network resources; it does not create a host, resolve names, read secrets or connect. Host tests do not reach a real remote node. MsQuic.Hosting adds ungated unit tests and two environment-gated Windows x64 local-loopback integration tests; the latter are skipped by default. QuicStreams adds 11 ungated wire/options/composer unit tests plus 34 environment-gated Windows x64 raw and ClientHost loopback cases, including thin-only startup failure on a `no_application_protocol` refusal without any legacy carrier or bearer activity; these are skipped by default. Grouped-lane tests include h2 loopback and environment-gated real TLS 1.3 cases, pending Ubuntu CI confirmation at `ecaf27a9`. Linux TCP-autotune CLI tests use an injected clock/filesystem and never read or change a host sysctl.
- **Post-merge thin-QUIC verification.** On local Windows x64 Release runs with the native gate enabled, `TsubasaSharp.QuicStreams.Tests` passed 45 tests (11 ungated unit plus 34 native), `TsubasaSharp.Cli.Tests` passed 110 (including the real server-CLI/client-CLI end-to-end case), `TsubasaSharp.ServerHost.Tests` passed 145 with 11 unrelated skips, and `TsubasaSharp.Config.Tests` passed 332. Without the gate the native cases are skipped. These are bounded local results, not production, remote-node, anti-detection or throughput qualification.
- **Platform boundaries.** Windows TUN route handling runs against a fake PowerShell runner; a read-only snapshot probe parses real command output. System-proxy adapters run against injected backends. Live Windows route mutation, Linux kernel round-trips and elevated adapter tests are opt-in and not part of the default suite.
- **Desktop.** Automated checks cover the Fluent 2 Light/Dark palettes, contrast, accessibility metadata and 46 headless Skia renders of the real Avalonia window. Those renders cover the seven pages in both languages, a narrow layout, loaded-runtime and invalid-config states; they predate the new inspection cards. A recorded native Windows 10 walkthrough on the default-size window exposed seven navigation entries, theme radios and the language control through the real accessibility tree, and pointer/Invoke actions changed light/dark visuals and switched the Dashboard to English. That walkthrough also predates the new Nodes, Policy and Tools cards, and no native screenshot of them is recorded. Targeted local Release runs at bc506cfb passed 51 Desktop.Runtime tests and 84 Desktop tests, including real-runtime inspection bindings, config-derived diagnostics and lifecycle guards. Only the default-size window was captured, and this is not a full keyboard, screen-reader or DPI audit; no successful real TLS 1.3 connection is claimed on Windows 10.
- **Earlier recorded verification at 9949f874.** CI passed all three jobs at that checkpoint; privacy gate run `52425775084` succeeded. A full local Release run completed 4,182 tests across 46 assemblies: 4,144 passed, 38 skipped and 0 failed. Targeted local Release runs passed TS1 (98), Session (59) and ClientHost (128); the three native MsQuic loopback tests passed separately with the approved 2.6.5 OpenSSL runtime. HTTP/2 tuning measurements came from an in-process Kestrel and HttpClient over raw h2c loopback: with 4,096 frames of 16,384 bytes per direction, upload/download medians were 2,581.74/2,038.12 Mbps at the prior defaults, 4,263.10/5,232.85 Mbps with batching alone and smaller windows, and 5,589.80/5,082.91 Mbps at the full tuned defaults. The full settings recorded 0.123–0.155 allocated bytes per payload byte, with about 7–10 CPU-seconds per GiB upload and 4.25–4.5 download. A separate 60 ms one-way-delay, 32 MiB downlink measured 262.5 and 271.7 Mbps with the TS1 defaults against 93.6 and 93.2 Mbps with the old budget. The native MsQuic loopback harness recorded about 1,406 Mbps raw, 480 Mbps through a full TS1 session initially and 1,010.8 Mbps aggregate through a full TS1 session on one connection after TS1 fast paths. These are descriptive local observations on one noisy host, not a production, lossy-network, cross-platform or gated performance result.
- **Verification at e4e79f1b and 100 current projects.** Recorded CI at `e4e79f1b` succeeded in workflow run `52523108551` and its privacy gate run `52523108605`. That revision contained 102 projects (53 source and 49 tests). After removing the unreferenced legacy Crypto projects and AWS-LC payloads, the current tree contains 100 projects (51 source and 48 tests). Local repository checks pass for 100 projects and six paired documentation pages with resolving links; the privacy scan reports 0 findings, the Release solution build completes without warnings or errors, and the focused TS1 suite passes 99 tests. MsQuic.Hosting records 19 ungated unit tests plus two environment-gated Windows x64 native loopback tests (skipped by default); TCP-autotune tests use an injected file system only and the physical Linux adapter has not been live-validated. The recorded CI revision includes grouped HTTP/2 lanes and a privacy-scan fixture in a successful Ubuntu build, but predates this cleanup. These are job-level and bounded results, not production qualification.
- **Documentation.** The link checker verifies every local Markdown link and the English/Chinese page pairing. These checks do not prove that a claim is true; that remains a review responsibility.

## Documentation and repository checks

Run these before opening a pull request:

```bash
python scripts/ci/check-docs.py
python scripts/v1/privacy-scan.py --tracked
python scripts/ci/check-v1-tree.py
```

`check-docs.py` checks local links and requires the `docs/en` and `docs/zh-CN` page sets to match. `privacy-scan.py --tracked` scans for private identifiers, credentials and sensitive artifacts; do not weaken its allowlist to silence a finding. `check-v1-tree.py` protects the v1 solution boundary and rejects removed legacy projects from returning. CI also runs the build and test solution; the workflow files are the source of truth for exact steps. Use `git diff --check` to catch whitespace errors.

## Contributing

- **Change one boundary at a time.** Add or update tests that demonstrate the new behaviour, and name the environment they use: fake, loopback or real.
- **Do not overstate the result.** A passing fake-runner test is not live OS verification; a loopback test is not a remote-node test. Keep the [status matrix](status.md) and [security model](security.md) aligned with the evidence.
- **Documentation is paired.** Update both the English and Simplified Chinese page for any handbook change, keep reciprocal language links, and keep module links on their existing README paths. Use reserved example names and loopback or documentation addresses only.
- **Keep managed code in C#.** Managed product code is .NET/C#. Do not add another managed language or auxiliary-language helper process. The experimental MsQuic carrier's third-party native runtime is an externally supplied dependency, not a new implementation language.
- **Do not commit secrets or personal data.** Use placeholders, never real endpoints, credentials, keys, captures or personal paths. Do not add exclusions to the privacy allowlist to bypass a finding.
- **Keep the licence intact.** Changes are contributed under AGPL-3.0-only. Third-party material needs an appropriate notice.

## Related documentation

- [Architecture](architecture.md) — how the slices fit together
- [Module reference](modules.md) — project-level engineering notes
- [Security model](security.md) — trust boundaries and verification limits
- [Project status](status.md) — capability matrix and non-goals
- [Documentation index](index.md) · [README](../../README.md)

---

**English** | [简体中文](../zh-CN/development.md)
