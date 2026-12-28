# Tsubasa-Sharp

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp is a codebase for a v1 network transport and routing foundation. **It is in the foundation stage of independent v1 work, not a released v1.0.0, and not installable or deployable.** The repository contains independent libraries and partial prototypes, not a complete runnable host, client, server, CLI product or installer.

## Project status

The current development line centres on the TS1 protocol core, the versioned V1.Config contract, and independent modules including Cover, Auth, ACME, Policy, DNS, Nodes, Identity, Entry, H3Bridge, Diagnostics and Session. V1.Gateway and KernelGateway add partial gateway building blocks. They are not yet composed into a complete runnable host.

No production QUIC or TCP throughput target, anti-detection property, six-platform support or usability acceptance has been demonstrated. Some modules are experimental and have been tested only over loopback or with synthetic data. See [Project status](docs/en/status.md) for the detailed boundary.

v1 is a new design: it does not offer compatibility with earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats, and has no legacy mode or migration importer.

## Documentation

- [Documentation index](docs/en/index.md)
- [Architecture](docs/en/architecture.md)
- [Module reference](docs/en/modules.md)
- [Security model](docs/en/security.md)
- [Project status](docs/en/status.md)
- [Development and testing](docs/en/development.md)

## Build the source

The .NET SDK pinned by `global.json` (11.0.101) is required. `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list the same 59 projects: 31 source projects and 28 test projects, including the v1 libraries, shared supporting libraries and tests. From the repository root:

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

The separate Go HTTP/3 edge under `src/TsubasaSharp.V1.Edge.H3` is not part of the .NET solution. See [Development and testing](docs/en/development.md) for requirements, the Go module and what the tests do not establish.

Building or testing this source does not produce an installable product or a production validation result.

## License

Tsubasa-Sharp is licensed under the GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE), [Third-Party Notices](THIRD-PARTY-NOTICES.md) and the [documentation index](docs/en/index.md).
