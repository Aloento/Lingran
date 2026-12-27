# Packaging and release tooling (migration status)

The v1.0.0 tree is at Phase 0. The previous release workflow and its CI packaging checks were removed because they built product heads that depend on deleted protocol code. No installer, archive or signed release should be produced from this branch.

The installer, release, signing and self-update tooling under this directory and `scripts/release/` is retained for migration and is not exercised by the current CI. Its old project names, artifact expectations and checks must not be treated as a working v1 contract. It will be re-audited and wired back only when the preserved CLI, desktop, mobile and update modules build on v1 specifications.

Current build and test instructions are in the [project README](../README.md) and [documentation index](../docs/en/index.md).
