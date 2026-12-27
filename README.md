# Tsubasa-Sharp

**English** | [简体中文](README.zh-CN.md) · [简体中文文档](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

## Project status

Tsubasa-Sharp is undergoing a v1.0.0 rewrite around a new protocol design. This branch is at **Phase 0**: the v1 development line has been created, old protocol implementations and compatibility material have been removed, and the buildable core has been separated from product modules that still need migration. **This is not a finished or installable release.** No release artifacts or installers are produced from this branch.

v1.0.0 is not compatible with earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire protocols. There is no compatibility switch, fallback path or migration importer for the old wire format.

Earlier project documents described an independent implementation and upstream protocol compatibility. Those claims are withdrawn for this branch: the source and provenance review is still in progress, and no clean-room, non-infringement, feature-parity or performance-parity claim is made here. See [Third-Party Notices](THIRD-PARTY-NOTICES.md).

## Current buildable subset

`TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf` contain the same 20 projects that build and test without the removed protocol code:

- **Libraries:** Crypto (managed AES-256-GCM wrapper and native AWS-LC backend), Client.Net, Dns, Firewall, Qr, Rollout, Socks5, TcpStack and Tun.
- **Standalone utilities:** NetemBench and UdpIoBench.
- **Tests:** one unit-test project for each of Crypto, Client.Net, Dns, Firewall, Qr, Rollout, Socks5, TcpStack and Tun.

Requirements: the .NET SDK pinned by `global.json`, on Windows or Linux. From the repository root:

```sh
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
```

On Windows and Linux x64, AES-GCM tests can require the checked-in AWS-LC backend with `TSUBASA_AEAD_REQUIRE_NATIVE=1`.

## Preserved capabilities under migration

The rewrite keeps the product goals, but not every old source module. The modules below are intentionally outside the current solution and are not built, tested as a product, packaged or supported at this commit. Some still depend on removed protocol APIs or legacy schemas and will not compile until they are migrated to new specifications.

- **Removed completely; rebuild from new specifications:** Mesh identity, keys, invitations, sharing grants and ledger (`TsubasaSharp.Mesh` and tests); the Layer 3 VPN protocol, gateway and peer control plane (`TsubasaSharp.L3Vpn` and tests); and legacy sharing/export with its URI, JSON and preset formats (`TsubasaSharp.Share` and tests). No source from these modules is retained in this tree.
- Kernel gateway, TUN runtime (excluding the removed Layer 3 VPN module) and Windows TUN driver assets.
- Client profiles and presets (legacy transport fields still need redesign), presentation layer (still references the removed sharing module and legacy fields), system proxy, update and self-update.
- The CLI, Avalonia desktop app and mobile heads with their retained commands, screens and platform glue; several files still reference removed protocol, Mesh, Layer 3 VPN or sharing APIs and need migration.
- Telemetry, health reporting and the management/control API: the retained code still mirrors upstream yamabiko-style routes and field names and needs a v1 re-specification.
- Release, signing and packaging scripts: the previous release workflow was removed and this pre-v1 pipeline is not run by CI or the current build. It still checks removed compatibility payloads (WinDivert) and packages old product assumptions; treat it as un-migrated source until rewritten and validated for v1.

Each excluded or removed project and the reason it cannot enter the current build, including legacy APIs or schema fields that must not be carried forward, is tracked in the project's v1 run ledger (not shipped in this repository). New v1 modules must not reintroduce old protocol projects, namespaces, fixtures or compatibility switches.

## License

Tsubasa-Sharp is licensed under the GNU Affero General Public License v3.0 only. See [LICENSE](LICENSE), [Third-Party Notices](THIRD-PARTY-NOTICES.md) and the [documentation index](docs/en/index.md).
