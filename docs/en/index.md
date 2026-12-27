# Tsubasa-Sharp Documentation

**English** | [简体中文](../zh-CN/index.md) · [Project README](../../README.md)

Tsubasa-Sharp is at the start of its v1.0.0 rewrite. This branch contains the Phase 0 cleanup and the first core subset that builds without the removed protocol implementation. It is a development tree, not a released VPN or proxy product.

## What can be built

`TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` currently list only:

- `src/TsubasaSharp.Crypto`, `Client.Net`, `Dns`, `Firewall`, `Qr`, `Rollout`, `Socks5`, `TcpStack`, `Telemetry`, `Tun`
- `src/TsubasaSharp.NetemBench` and `src/TsubasaSharp.UdpIoBench`
- the corresponding `tests/TsubasaSharp.*.Tests` projects for Crypto, Client.Net, Dns, Firewall, Qr, Rollout, Socks5, TcpStack, Telemetry and Tun

Build and test from the repository root:

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

## Compatibility and support

v1.0.0 is not compatible with earlier servers, clients, configuration files, share links, APIs or wire protocols. There is no legacy mode. Existing deployments should not be upgraded to this branch; new deployment and operating guides will be published only as the replacement components and the v1 protocol are specified, implemented and verified.

The product capabilities retained for migration include Mesh identity and sharing, Layer 3 VPN and kernel gateway, local/system proxies, client profiles and presentation, CLI/desktop/mobile shells, update/self-update and release packaging. They remain in the source tree but are excluded from the current solution; some do not compile until migrated. They are not available in this branch.

See the [project README](../../README.md) for the current status and [Third-Party Notices](../../THIRD-PARTY-NOTICES.md) for dependencies and provenance status. Detailed internal ledgers and migration reports are not part of the user-facing documentation.
