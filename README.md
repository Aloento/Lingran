# Tsubasa-Sharp

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp is a codebase for a v1 network transport and routing foundation. **It is in the foundation stage of independent v1 work, not a released v1.0.0, and not installable or deployable.** The repository contains independent libraries, partial prototypes, a bounded foreground client CLI, a partial desktop shell and development host slices, not a complete end-to-end system, product client or installer.

## Project status

The current development line includes the TS1 protocol core, the versioned V1.Config contract and modules including Cover, Auth, ACME, Policy, RuleSets, DNS, Nodes, Identity, Entry, H3Bridge, Diagnostics and Session. V1.Gateway and KernelGateway provide partial gateway building blocks. V1.HttpLane.Hosting supplies an HTTP/2 lane carrier adapter and session host, V1.Exit defines a strict numeric TCP exit request protocol, and V1.ClientHost.Http2 is an explicit composition helper for per-node HTTP/2 lane carriers. V1.Exit.Hosting adapts admitted HTTP lane sessions to the numeric TCP exit service; V1.Cli supplies a bounded foreground client CLI; and the partial V1.Desktop / V1.Desktop.Core Avalonia shell exposes only local configuration, node-snapshot, import-preview and diagnostic-catalog slices. RuleSets.Builtin, Policy.RuleSets and RuleSets.Update cover built-in rule data, a policy adapter and data-only updates. V1.Tun supplies a standalone Linux-only native `/dev/net/tun` device and route-transaction backend library; it is not wired into a host.

Existing pieces consume V1.Config and can be composed in bounded slices, but do not form a complete or packaged host. The executable V1.ServerHost serves Kestrel HTTPS Cover by default; library options can opt into one authenticated TS1 HTTP/2 lane on the same listener with a caller-owned bearer-token store and handler. That option is not in ServerConfig or the ServerHost CLI. ServerHost can also manage opt-in ACME certificates through explicit server settings and typed host lifecycle APIs, including HTTP-01 and manual DNS-01 flows, stored-certificate adoption, renewal and Cover certificate rollover; ACME has no CLI commands and has only been tested against a mock service and a local Pebble CA, never a public CA or live DNS. V1.Exit.Hosting adapts an admitted session to TcpExitService only when the caller supplies a TCP exit authorizer and connector; the available deny-all authorizer provides no open relay. V1.ClientHost remains a library for Policy, Entry and TS1 sessions with caller-injected carriers and gates. V1.ClientHost.Http2 binds one HTTP/2 lane carrier and authentication gate per configured node. The V1.Cli executable exposes `tsubasa check-config` and foreground `tsubasa run`: it accepts only strict client configuration, operator-supplied environment or file credentials, one terminal route to the configured default pool, and loopback SOCKS5/HTTP CONNECT numeric-IP TCP flows. Both commands accept optional `--trust-root <file>`, a strict UTF-8 PEM bundle of 1–64 CERTIFICATE anchors up to 1 MiB that replaces platform trust for every node while still requiring HTTPS, HTTP/2, TLS 1.3, certificate validity and hostname checks; an invalid or unreadable file fails closed before secret lookup. Compiled CLI child-process loopback tests cover SOCKS5 with an environment credential, HTTP CONNECT with an owner-only file credential and this trust root, and DNS-configuration rejection before listening against a real ServerHost TLS 1.3 HTTP/2 lane and TCP exit. It has no health probing, domain or UDP support, installer, service or GUI. The V1.Desktop Avalonia application is a partial local shell with configuration validation, node snapshots, import preview and diagnostic catalog slices; it hosts no runtime connection and has not been validated interactively. The Go HTTP/3 edge remains separate and is not wired to the session runtime. A per-launch 256-bit HMAC key authenticates its loopback introspection and fabric hops, and single-use capabilities authorize individual lanes; both hops remain unencrypted, so this mitigates rather than closes local trust concerns. After admission, the edge revalidates each active subject/token group by signed polling of the introspection endpoint (default one second; configurable from 50 milliseconds to five minutes): a token-specific rejection closes that group's lanes and other introspection failures close all active groups. Detection is not instantaneous, there is no per-datagram authentication, and already-admitted datagrams may still arrive. A recorded local integration check uses synthetic data to cover revocation, rotation and expiry of open lanes.

No production QUIC or TCP throughput target, anti-detection property, six-platform support or usability acceptance has been demonstrated. CI at 597a14f passed all workflow jobs. Its Ubuntu job recorded bounded real-host TLS 1.3 HTTP/2 tests for the opt-in ServerHost HTTP lane, five loopback end-to-end numeric TCP exit tests over TLS 1.3, HTTP/2, TS1 and TcpExitService, and all three compiled CLI child-process end-to-end tests; local Windows 10 TLS 1.3 tests are skipped. These loopback integration checks are not a production qualification. Some modules are experimental and have been tested only over loopback or with synthetic data. See [Project status](docs/en/status.md) for the detailed boundary.

v1 is a new design: it does not offer compatibility with earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats, and has no legacy mode or migration importer.

## Documentation

- [Documentation index](docs/en/index.md)
- [Architecture](docs/en/architecture.md)
- [Module reference](docs/en/modules.md)
- [Security model](docs/en/security.md)
- [Project status](docs/en/status.md)
- [Development and testing](docs/en/development.md)

## Build the source

The .NET SDK pinned by `global.json` (11.0.101) is required. `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list the same 85 projects: 44 source projects and 41 test projects, including v1 modules, bounded host and desktop projects, shared supporting libraries and tests. From the repository root:

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

The separate Go HTTP/3 edge under `src/TsubasaSharp.V1.Edge.H3` is not part of the .NET solution. See [Development and testing](docs/en/development.md) for requirements, the Go module and what the tests do not establish.

Building or testing this source does not produce an installable product or a production validation result.

## License

Tsubasa-Sharp is licensed under the GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE), [Third-Party Notices](THIRD-PARTY-NOTICES.md) and the [documentation index](docs/en/index.md).
