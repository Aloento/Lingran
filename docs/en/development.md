# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

> [!NOTE]
> Tsubasa-Sharp is source-first and pre-release. The commands below build and test the repository; none of them produces an installable v1.0.0 package or a supported deployment.

## Overview

The repository is a .NET solution of libraries, two command-line development hosts (the `tsubasa` CLI and `ServerHost`), an Avalonia desktop client shell with the `Desktop.Runtime` controller behind it, and their test projects. All product code is C# on .NET. There is no auxiliary-language helper process and no Go toolchain requirement.

Development is organised around bounded slices. A change should make a small contract precise, test it, and state what the test does and does not exercise. The same principle applies to documentation: claims should be as limited as the evidence behind them.

## Requirements

- **.NET SDK 11.0.101**, pinned by `global.json` with `rollForward: latestFeature`. The solution targets `net11.0`.
- **Python 3** for the repository documentation, privacy and tree checks. It is not a runtime dependency of the product.
- A desktop session only when launching the Avalonia shell. A normal library, CLI or ServerHost build does not need one.
- No external service, database or network account is needed for the default loopback test suite.

## Build and test

```bash
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

Some platform or privilege-dependent checks are opt-in and skip when their prerequisites are absent. The ordinary suite uses loopback sockets, local fixtures and fakes. Read the test output rather than assuming a skipped test ran.

To invoke the CLI from source, put its arguments after `--`:

```bash
dotnet run --project src/TsubasaSharp.Cli -- check-config --config client.json
dotnet run --project src/TsubasaSharp.Cli -- run --config client.json
```

Evaluate a policy what-if offline with strict synthetic facts (version 1, at most 256 flows and 262,144 bytes):

```bash
dotnet run --project src/TsubasaSharp.Cli -- simulate-policy --config client.json --facts flow-facts.json
```

This command prints the real compiled decision and ordered explanation, never starts a host or listener, and opens no socket, resolves no name, reads no secret or changes a setting. It accepts only `--config`, `--facts` and optional `--rule-set-store` (read-only). Credentials and trust-root inputs are not resolved or validated; runtime-only `systemProxy.enabled` is reported as ignored, and configuration shapes the CLI cannot represent are still rejected.

The built assembly is named `tsubasa`. A server configuration can be validated the same way:

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
```

Launch the desktop shell from a desktop-capable environment with `dotnet run --project src/TsubasaSharp.Desktop`. The Avalonia UI shares a real in-process `Desktop.Runtime` controller: it can load a strictly validated configuration, connect, cancel, disconnect, retry and refresh over TLS 1.3 HTTP/2 through one loopback SOCKS5/HTTP entry. Nodes, Policy and Tools inspect the same runtime: live configured TS1 exits and real health (carrier/health only for a verified connected exit), the compiled snapshot with fingerprint, pools, selectors and ordered rules, and all 25 diagnostic results when config-derived checks are explicitly run. Those checks include the rule-set snapshot; unavailable or indeterminate states stay explicit and no network or OS probe or enforcement runs. Settings labels schema validity separately from runtime gates, and a runtime rejection clears Valid. Refresh clears stale Connected/carrier state, aggregate health is healthy only when every exit is Healthy, cancelled validation disposes its composition and late operations after disposal are rejected or typed disposed. The runtime scope excludes HTTP/3 and QUIC, TUN, system-proxy mutation, Fake-IP, LAN sharing, traffic or latency measurements and persisted settings; GUI trust-root and rule-set-store selection and awaited window-exit cleanup remain deferred. A real outbound connection has not succeeded on the local Windows 10 host because Schannel lacks TLS 1.3; failed startup and lifecycle transitions are tested without claiming live connectivity.

## Repository layout

| Path | Contents |
| :--- | :--- |
| `src/` | Libraries, the CLI, `ServerHost`, the desktop shell and supporting projects. Each project README is its engineering note. |
| `tests/` | Test projects, including loopback and composition tests. |
| `docs/en/`, `docs/zh-CN/` | This handbook, in paired English and Simplified Chinese pages. |
| `scripts/ci/`, `scripts/v1/` | Documentation, privacy and solution-boundary checks. |
| `.github/workflows/` | Continuous integration definitions. |
| `assets/` | Brand assets used by the READMEs. |

Project names group by layer: `TS1`, `Session`, `HttpLane` and `HttpLane.Hosting` for transport; `Entry`, `ClientHost` and `Cli` for the client path; `ServerHost`, `Cover`, `Auth`, `Exit` and `Acme` for the server edge; `Policy` and `RuleSets*` for routing data; `Dns*`, `Config`, `Nodes` and `Identity` for supporting contracts; `Tun*`, `SplitTun` and `SystemProxy.Host` for platform boundaries; `Diagnostics*` and `Desktop*` for local insight. See the [module reference](modules.md) for every project.

## What the tests cover

- **Protocol and library tests.** In-memory fakes and loopback sockets exercise TS1 sessions and flows, the session runtime, HTTP/2 lane framing, policy evaluation, rule-set compilation and updates, configuration, DNS, exit services, auth, ACME, relay and platform planners.
- **Host composition tests.** The CLI and ServerHost are exercised through strict configuration validation, loopback SOCKS5 and HTTP CONNECT, numeric TCP/UDP exits, explicit custom DNS, rule-set store and feed scheduling, and token lifecycle. Tests for offline `simulate-policy` cover explicit rules, the built-in catalog and an active store bundle, honest block/reject/route/default/fail-closed decisions, strict facts rejection, deterministic output and read-only no-fallback store handling. A socket-event observer confirms that simulation opens no network resources; it does not create a host, resolve names, read secrets or connect. Host tests do not reach a real remote node.
- **Platform boundaries.** Windows TUN route handling runs against a fake PowerShell runner; a read-only snapshot probe parses real command output. System-proxy adapters run against injected backends. Live Windows route mutation, Linux kernel round-trips and elevated adapter tests are opt-in and not part of the default suite.
- **Desktop.** Automated checks cover the Fluent 2 Light/Dark palettes, contrast, accessibility metadata and 46 headless Skia renders of the real Avalonia window. Those renders cover the seven pages in both languages, a narrow layout, loaded-runtime and invalid-config states; they predate the new inspection cards. A recorded native Windows 10 walkthrough on the default-size window exposed seven navigation entries, theme radios and the language control through the real accessibility tree, and pointer/Invoke actions changed light/dark visuals and switched the Dashboard to English. That walkthrough also predates the new Nodes, Policy and Tools cards, and no native screenshot of them is recorded. Targeted local Release runs at bc506cfb passed 51 Desktop.Runtime tests and 84 Desktop tests, including real-runtime inspection bindings, config-derived diagnostics and lifecycle guards. Only the default-size window was captured, and this is not a full keyboard, screen-reader or DPI audit; no successful real TLS 1.3 connection is claimed on Windows 10.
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
- **Do not add another implementation language.** The product is .NET/C#. A change that introduces another runtime or helper language is out of bounds.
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
