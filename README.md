# Tsubasa-Sharp

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp is a codebase for a v1 network transport and routing foundation. **It is in the foundation stage of independent v1 work, not a released v1.0.0, and not installable or deployable.** The repository contains independent libraries, partial prototypes and two bounded development host slices, not a complete end-to-end system, product client or installer.

## Project status

The current development line includes the TS1 protocol core, the versioned V1.Config contract and modules including Cover, Auth, ACME, Policy, RuleSets, DNS, Nodes, Identity, Entry, H3Bridge, Diagnostics and Session. V1.Gateway and KernelGateway provide partial gateway building blocks. V1.HttpLane.Hosting supplies an HTTP/2 lane carrier adapter and session host, while RuleSets.Builtin, Policy.RuleSets and RuleSets.Update cover built-in rule data, a policy adapter and data-only updates.

Two bounded host slices consume V1.Config: the executable V1.ServerHost serves Kestrel HTTPS Cover only, and the V1.ClientHost library can drive Policy, Entry and a TS1 session runtime with caller-injected carriers and security gates. They are not one complete host and are not a product. ServerHost has no TS1 data plane, Auth or ACME integration; ClientHost has no executable or bundled production carrier and supports only loopback TCP proxy flows. The Go HTTP/3 edge remains separate and is not wired to the session runtime.

No production QUIC or TCP throughput target, anti-detection property, six-platform support or usability acceptance has been demonstrated. No recorded test has completed a TLS 1.3 handshake. Some modules are experimental and have been tested only over loopback or with synthetic data. See [Project status](docs/en/status.md) for the detailed boundary.

v1 is a new design: it does not offer compatibility with earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats, and has no legacy mode or migration importer.

## Documentation

- [Documentation index](docs/en/index.md)
- [Architecture](docs/en/architecture.md)
- [Module reference](docs/en/modules.md)
- [Security model](docs/en/security.md)
- [Project status](docs/en/status.md)
- [Development and testing](docs/en/development.md)

## Build the source

The .NET SDK pinned by `global.json` (11.0.101) is required. `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list the same 71 projects: 37 source projects and 34 test projects, including v1 modules, the bounded host projects, shared supporting libraries and tests. From the repository root:

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

The separate Go HTTP/3 edge under `src/TsubasaSharp.V1.Edge.H3` is not part of the .NET solution. See [Development and testing](docs/en/development.md) for requirements, the Go module and what the tests do not establish.

Building or testing this source does not produce an installable product or a production validation result.

## License

Tsubasa-Sharp is licensed under the GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE), [Third-Party Notices](THIRD-PARTY-NOTICES.md) and the [documentation index](docs/en/index.md).
