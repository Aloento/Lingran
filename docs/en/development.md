# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

> This page explains how to build the source tree and exercise its bounded development host slices. It is not installation or deployment guidance: no installable product, complete supported host or end-user configuration exists.

## Requirements

- .NET SDK **11.0.101**, pinned by `global.json`. The solution targets `net11.0` and C# 15, with nullable reference types enabled and warnings treated as errors.
- Go **1.27.5**, only for the separate HTTP/3 edge module under `src/TsubasaSharp.V1.Edge.H3`.
- Platform-specific modules need their corresponding OS facilities. A complete six-platform support matrix has not been validated.

## Build and run the tests

From the repository root:

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

`TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list the same 71 projects: 37 source projects and 34 test projects. The solution includes the v1 libraries, bounded host slices, shared supporting libraries and tests; it does not include the Go edge. That edge is a separate Go module; see [its README](../../src/TsubasaSharp.V1.Edge.H3/README.md) and its own build and check scripts. From its directory:

```sh
./build.sh
./check.sh
```

Some ACME tests are opt-in and need a local ACME test server and challenge server; the default suite uses mock implementations. See the [ACME README](../../src/TsubasaSharp.Acme/README.md). Do not point these tests at public infrastructure.

At the time of writing, a local Windows Release run of the .NET solution recorded **3,071 passed, 8 skipped and 0 failed** tests. This is a point-in-time development observation, not a committed test log, a cross-platform result or production evidence. The Go edge has separate checks.

## What the tests establish — and do not

The test suites are unit and loopback tests using generated keys and certificates, synthetic data, and loopback or documentation addresses. Host tests exercise bounded slices: V1.ClientHost drives its real TS1 runtime, Policy and Entry loopback path with a test-only carrier and gate; V1.ServerHost tests its Kestrel Cover slice with generated certificates and loopback listeners, including a smoke path explicitly opting into TLS 1.2 compatibility on a recorded Windows 10 host; V1.HttpLane.Hosting uses actual loopback Kestrel over h2c through an internal evidence seam; RuleSets.Update uses a loopback HTTPS feed with a self-signed test certificate and injected time; Builtin and Policy.RuleSets compile and evaluate the embedded 16-set catalog. Gateway and kernel-gateway tests use in-memory sessions, injected packet sinks and fake or injected command runners.

These tests do not demonstrate a production deployment, public-CA issuance, a successful TLS 1.3 lane handshake, a complete end-to-end host, or external protocol interoperability. A successful build or test run is not a release. The benchmark utilities (`NetemBench` and `UdpIoBench`) are tools, not evidence of production throughput, and no six-platform validation exists.

## Continuous integration

The GitHub Actions workflows run repository checks. `.github/workflows/ci.yml` runs the privacy, documentation-link and solution-graph checks; builds and tests `TsubasaSharp.slnx` in Release on Windows and Ubuntu; and runs the Go edge's `./check.sh` on Ubuntu. `.github/workflows/v1-privacy.yml` runs the privacy-scanner tests, the tracked scan and diff/commit checks. These are source-level checks, not production acceptance tests: they do not demonstrate throughput, anti-detection, six-platform support, usability or interoperability, and they do not produce an installable artifact.

## Running the development slices

There is no supported deployment, desktop app, service, installer or packaged release. Two bounded host slices can be exercised locally:

- **V1.ServerHost** is an executable with `serve --config <server.json>` and `check-config --config <server.json>` commands. It loads a strictly validated ServerConfig and runs a Kestrel HTTPS Cover listener for a welcome, static or mirror site. See [its README](../../src/TsubasaSharp.V1.ServerHost/README.md) for certificate modes, required risk acknowledgements and secret-resolver options. The host contains no TS1 data plane, Auth, ACME, gateway, TUN, hot reload, management listener or OS service; `check-config` binds no listener.
- **V1.ClientHost** is a library with no executable or CLI. A .NET caller builds a plan from validated ClientConfig, resolves node secrets explicitly and supplies per-node carrier factories and admission gates. It then drives the real TS1 session runtime, policy evaluation and loopback Entry server for SOCKS5/HTTP CONNECT TCP flows with numeric destinations only. It bundles no production carrier factory and does not implement DNS, UDP, TUN, system proxy, LAN sharing or HTTP/3.

The Go edge is built separately and is not connected to either .NET host. See [Project status](status.md) for the current boundaries and missing validation.

## Documentation and contributions

- Documentation is maintained in paired sets under `docs/en` and `docs/zh-CN`, with matching topics and links. Keep both languages aligned in the same change.
- Use only loopback or documentation addresses, example domains and synthetic credentials in documentation, tests and fixtures. Do not contribute real node addresses, domains, credentials or personal paths.
- `python scripts/v1/privacy-scan.py --tracked` checks tracked files for common sensitive content. It is one automated check, not a guarantee.

## License

Tsubasa-Sharp is licensed under AGPL-3.0-only. See [LICENSE](../../LICENSE) and [Third-Party Notices](../../THIRD-PARTY-NOTICES.md). The Go edge has its own notices and SBOM.
