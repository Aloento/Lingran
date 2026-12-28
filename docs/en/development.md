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

The built assembly is named `tsubasa`. A server configuration can be validated the same way:

```bash
dotnet run --project src/TsubasaSharp.ServerHost -- check-config --config server.json
dotnet run --project src/TsubasaSharp.ServerHost -- serve --config server.json
```

Launch the desktop shell from a desktop-capable environment with `dotnet run --project src/TsubasaSharp.Desktop`. The Avalonia UI shares a real in-process `Desktop.Runtime` controller: it can load a strictly validated configuration, show configuration diagnostics and node/policy snapshots, and attempt to connect over TLS 1.3 HTTP/2 through one loopback SOCKS5/HTTP entry. It exposes connect, cancel, disconnect, retry, refresh and redacted local state such as uptime while connected. The runtime scope excludes HTTP/3 and QUIC, TUN, system-proxy mutation, Fake-IP, LAN sharing, traffic or latency measurements, diagnostics execution in the UI and persisted settings. A real outbound connection has not succeeded on the local Windows 10 host because Schannel lacks TLS 1.3; failed startup and lifecycle transitions are tested without claiming live connectivity.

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
- **Host composition tests.** The CLI and ServerHost are exercised through strict configuration validation, loopback SOCKS5 and HTTP CONNECT, numeric TCP/UDP exits, explicit custom DNS, rule-set store and feed scheduling, and token lifecycle. They do not reach a real remote node.
- **Platform boundaries.** Windows TUN route handling runs against a fake PowerShell runner; a read-only snapshot probe parses real command output. System-proxy adapters run against injected backends. Live Windows route mutation, Linux kernel round-trips and elevated adapter tests are opt-in and not part of the default suite.
- **Desktop.** Automated checks cover the Fluent 2 Light/Dark palettes, contrast, accessibility metadata and 46 headless Skia renders of the real Avalonia window. Those renders cover the seven pages in both languages, a narrow layout, and loaded-runtime and invalid-config states. A recorded native Windows 10 walkthrough on the default-size window then exposed the seven navigation entries, Light/Dark/System theme radios and the language control through the real accessibility tree; pointer and Invoke interactions changed the light/dark visuals and switched the Dashboard to English. Only the default-size window was captured and exercised, and this is not a full keyboard, screen-reader or DPI audit. The System/Light/Dark choice is session-scoped and not persisted. Runtime tests cover strict validation, failed-startup cleanup against a refused loopback endpoint and fake-service success/error/cancel transitions; no successful real TLS 1.3 connection is claimed on Windows 10.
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
