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

`TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list the same 85 projects: 44 source projects and 41 test projects. The solution includes the v1 libraries, bounded host slices, partial desktop projects, shared supporting libraries and tests; it does not include the Go edge. That edge is a separate Go module; see [its README](../../src/TsubasaSharp.V1.Edge.H3/README.md) and its own build and check scripts. From its directory:

```sh
./build.sh
./check.sh
```

An optional cross-language loopback check is available with `./integration.sh`. It builds the test-only `TsubasaSharp.V1.H3Bridge.IntegrationHost` and runs the tagged Go test for signed introspection and authenticated TS1 echo datagrams against real Kestrel introspection and .NET listener code. It uses an ephemeral trust key, synthetic credentials and loopback only; see the [edge README](../../src/TsubasaSharp.V1.Edge.H3/README.md).

Some ACME tests are opt-in and need a local ACME test server and challenge server; the default suite uses mock implementations. See the [ACME README](../../src/TsubasaSharp.Acme/README.md). Do not point these tests at public infrastructure.

A local Windows Release run of the .NET solution at the earlier `a16bbc5` snapshot recorded **3,262 passed, 12 skipped and 0 failed** tests. This is a point-in-time development observation, not a committed test log, a cross-platform result or production evidence. The later V1.Tun ordinary test project recorded **90 passed and 1 skipped** (the opt-in Linux real-kernel test); it is not included in the 3,262-test snapshot. The Go edge has separate checks. The V1.H3Bridge project recorded 28 passing tests locally; the separate Go edge check and the optional local .NET-to-quic-go integration check also passed. CI at a28b895 passed all workflow jobs on Windows and Ubuntu, including the Ubuntu real-host TLS 1.3 HTTP/2 tests and five loopback numeric TCP exit end-to-end tests. These are development observations, not production evidence; no current solution-wide local total is claimed.

## What the tests establish — and do not

The test suites are unit and loopback tests using generated keys and certificates, synthetic data, and loopback or documentation addresses. Host tests exercise bounded slices: V1.ClientHost drives its real TS1 runtime, Policy and Entry loopback path with a test-only carrier and gate, including the numeric TCP exit request/reply; V1.ClientHost.Http2 composition tests use no network I/O. V1.ServerHost tests its Kestrel Cover slice with generated certificates and loopback listeners, plus the opt-in authenticated HTTP/2 TS1 lane; real-host TLS 1.3 tests are skipped on the recorded Windows 10 host and ran in Ubuntu CI. Five loopback end-to-end tests compose ClientHost, ServerHost's opt-in HTTP lane, Exit.Hosting and TcpExitService with an explicit test authorizer and connector; CLI tests use synthetic and loopback inputs and a test-injected real ClientHost, and the desktop shell recorded only an automated launch with no interactive or visual validation. V1.H3Bridge tests use a real loopback h2c Kestrel endpoint and loopback TCP peers with synthetic trust keys; the separately recorded cross-language check composes the Go edge with a test-only .NET bridge and Auth host over loopback for signed introspection and authenticated TS1 datagrams. V1.HttpLane.Hosting uses actual loopback Kestrel over h2c through an internal evidence seam; RuleSets.Update uses a loopback HTTPS feed with a self-signed test certificate and injected time; Builtin and Policy.RuleSets compile and evaluate the embedded 16-set catalog. Gateway and kernel-gateway tests use in-memory sessions, injected packet sinks and fake or injected command runners. V1.Tun's ordinary tests use scripted native calls and a fake `ip` runner; its opt-in Linux-kernel round-trip test is skipped unless explicitly enabled in an isolated user and network namespace.

These tests do not demonstrate a production deployment, public-CA issuance, a production-qualified TLS 1.3 carrier, a complete end-to-end host, or external protocol interoperability. A successful build or test run is not a release. The benchmark utilities (`NetemBench` and `UdpIoBench`) are tools, not evidence of production throughput, and no six-platform validation exists.

## Continuous integration

The GitHub Actions workflows run repository checks. `.github/workflows/ci.yml` runs the privacy, documentation-link and solution-graph checks; builds and tests `TsubasaSharp.slnx` in Release on Windows and Ubuntu; and runs the Go edge's `./check.sh` on Ubuntu. `.github/workflows/v1-privacy.yml` runs the privacy-scanner tests, the tracked scan and diff/commit checks. CI at a28b895 passed all workflow jobs on Windows and Ubuntu: repository checks, both build/test jobs and HTTP/3 sidecar checks. The Ubuntu job ran bounded real-host TLS 1.3 HTTP/2 tests for the opt-in ServerHost lane and all five loopback numeric TCP exit end-to-end tests; local Windows 10 still skips TLS 1.3 tests because Schannel lacks it. These are source-level checks, not production acceptance tests: they do not demonstrate throughput, anti-detection, six-platform support, usability or interoperability, and they do not produce an installable artifact.

## Running the development slices

There is no supported deployment, service, installer or packaged release. The bounded development hosts, libraries, partial desktop shell and test-only integration host can be exercised locally:

- **V1.ServerHost** is an executable with `serve --config <server.json>` and `check-config --config <server.json>` commands. It loads a strictly validated ServerConfig and runs a Kestrel HTTPS Cover listener for a welcome, static or mirror site. See [its README](../../src/TsubasaSharp.V1.ServerHost/README.md) for certificate modes, required risk acknowledgements and secret-resolver options. The default `serve` and `check-config` path is Cover-only. Through library-only `ServerHostOptions.HttpLane`, a .NET caller may add an authenticated TLS 1.3-only HTTP/2 TS1 lane on the same listener, with a caller-supplied handler and caller-owned bearer-token store; this option is not in ServerConfig or the CLI, and the lane's bound credential is revalidated while active. Explicit ACME settings and typed lifecycle APIs add host-managed account-key import, persistent state and leases, HTTP-01 and manual DNS-01 handling, stored-certificate adoption, renewal checks and certificate reload/rollback through Cover; there are no ACME CLI commands, only a mock CA and local Pebble CA have been tested, and Cloudflare DNS-01/TLS-ALPN-01 host wiring is untested. The host has no bundled application handler, Identity, gateway, TUN, general configuration hot reload, management listener or OS service; `check-config` binds no listener and contacts no CA.
- **V1.ClientHost** is the library used by V1.Cli; it is not itself an executable. A .NET caller builds a plan from validated ClientConfig, resolves node secrets explicitly and supplies per-node carrier factories and admission gates. It then drives the real TS1 session runtime, policy evaluation and loopback Entry server for SOCKS5/HTTP CONNECT TCP flows with numeric destinations only. It sends V1.Exit's strict numeric TCP request and waits for the two-byte status reply before handing a flow to Entry; non-success or malformed replies reset the flow without legacy fallback. It bundles no production carrier factory and does not implement DNS, UDP, TUN, system proxy, LAN sharing or HTTP/3.
- **V1.ClientHost.Http2** explicitly composes one HTTP/2 carrier and authentication gate per plan node using the existing client host. It requires HTTPS endpoints and a live matching credential per node, does no network I/O during composition, and is not transport qualification.
- **V1.Exit** defines the strict numeric-only TCP exit request/reply protocol over a TS1 reliable-byte flow. Its service requires caller-supplied authorizer and connector hooks, with the deny-all authorizer as the explicit safe default, and has no DNS, domain, UDP, TUN or ICMP support. It is not an executable. **V1.Exit.Hosting** provides the handler adapter for an admitted ServerHost HTTP lane session: it creates a single-use exit service per invocation, follows lane cancellation, and adds no DNS, UDP, NAT, firewall, tenant isolation or authentication of its own.
- **V1.Cli** provides a bounded foreground client host, `tsubasa`, with `check-config`, `run` and `help`. `check-config` validates a strict client configuration and, with `--check-secrets`, composes the real HTTP/2 client composition without opening a listener. `run` serves loopback SOCKS5 and HTTP CONNECT only for numeric IPv4/IPv6 TCP, using operator-supplied environment or file secrets, one terminal route to the configured default pool and a configured TS1 exit over the real HTTP/2 client. Nodes are treated as healthy with unknown latency. It rejects rule-set and store secret references and has no health probe, cross-node retry/supervisor, DNS/domain or UDP, TUN, system proxy, installer, service, ACME command or GUI. A run against a real remote node has not been exercised locally; see [its README](../../src/TsubasaSharp.V1.Cli/README.md).
- **V1.Desktop** and **V1.Desktop.Core** are a partial Avalonia desktop shell and its local core. They have seven navigation views (Dashboard, Network, Nodes, Policy, Insights, Tools, Settings) and only four local slices: strict workspace configuration validation/diagnostics with redacted JSON, read-only local TS1 node snapshots, manifest/config import preview without token persistence, and a diagnostics catalog without probes. Other views are empty states. There is no runtime connection, TUN or proxy work, and only automated launch was recorded, with no interactive or visual validation. This is not a packaged product.
- **V1.Tun** is a Linux-only library for the `/dev/net/tun` boundary and SplitTun route transactions. Its ordinary suite uses scripted native calls and a fake `ip` runner; the recorded Windows run passed 90 tests and skipped the one opt-in real-kernel round-trip test. That test requires an isolated Linux user and network namespace with `/dev/net/tun` and iproute2 available; never weaken host security settings or expose the host network to run it. See [its README](../../src/TsubasaSharp.V1.Tun/README.md) for limits, including the non-durable in-memory journal and unresolved missing-link state. The library is not wired into ClientHost or ServerHost.
- **V1.H3Bridge.IntegrationHost** is a test-only host used by the optional cross-language check, not a deployable host. It composes the real .NET bridge and Auth listener with an ephemeral loopback trust key and synthetic credentials for `./integration.sh`; it is neither a production host nor a V1.Session composition.

The Go edge is built separately and is not connected to the ServerHost or ClientHost slices; only the test-only integration host composes it for the optional loopback check. See [Project status](status.md) for the current boundaries and missing validation.

## Documentation and contributions

- Documentation is maintained in paired sets under `docs/en` and `docs/zh-CN`, with matching topics and links. Keep both languages aligned in the same change.
- Use only loopback or documentation addresses, example domains and synthetic credentials in documentation, tests and fixtures. Do not contribute real node addresses, domains, credentials or personal paths.
- `python scripts/v1/privacy-scan.py --tracked` checks tracked files for common sensitive content. It is one automated check, not a guarantee.

## License

Tsubasa-Sharp is licensed under AGPL-3.0-only. See [LICENSE](../../LICENSE) and [Third-Party Notices](../../THIRD-PARTY-NOTICES.md). The Go edge has its own notices and SBOM.
