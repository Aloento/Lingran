# Development and testing

**English** | [简体中文](../zh-CN/development.md) · [Documentation index](index.md)

> This page explains how to build the source tree. It is not installation or deployment guidance: no installable product, supported host or end-user configuration exists.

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

`TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` list the same 53 projects: 28 source projects and 25 test projects. The solution includes the v1 libraries, shared supporting libraries and tests; it does not include the Go edge. That edge is a separate Go module; see [its README](../../src/TsubasaSharp.V1.Edge.H3/README.md) and its own build and check scripts. From its directory:

```sh
./build.sh
./check.sh
```

Some ACME tests are opt-in and need a local ACME test server and challenge server; the default suite uses mock implementations. See the [ACME README](../../src/TsubasaSharp.Acme/README.md). Do not point these tests at public infrastructure.

## What the tests establish — and do not

The test suites are unit and loopback tests using generated keys and certificates, synthetic data, and loopback or documentation addresses. They exercise library behaviour in isolation. They do not demonstrate a production deployment, public-CA issuance, a successful TLS 1.3 lane handshake, end-to-end host integration or external protocol interoperability.

The benchmark utilities (`NetemBench` and `UdpIoBench`) are tools, not evidence of production throughput. No six-platform validation exists.

## Running

There is no supported runtime to start. This tree has no CLI product, desktop app, service, installer, configuration schema or packaged release. The libraries need a host that does not yet exist.

## Documentation and contributions

- Documentation is maintained in paired sets under `docs/en` and `docs/zh-CN`, with matching topics and links. Keep both languages aligned in the same change.
- Use only loopback or documentation addresses, example domains and synthetic credentials in documentation, tests and fixtures. Do not contribute real node addresses, domains, credentials or personal paths.
- `python scripts/v1/privacy-scan.py --tracked` checks tracked files for common sensitive content. It is one automated check, not a guarantee.

## License

Tsubasa-Sharp is licensed under AGPL-3.0-only. See [LICENSE](../../LICENSE) and [Third-Party Notices](../../THIRD-PARTY-NOTICES.md). The Go edge has its own notices and SBOM.
