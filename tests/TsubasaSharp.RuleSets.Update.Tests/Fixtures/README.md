# Canonical v5 update test fixtures

This directory is a test-only snapshot of the canonical v5 rule-data fixture
`canonical-v5-v20261227`. It contains the 16 `.srs` files (1,950,339 bytes total, 38 top-level
rules), copied unchanged from that fixture's output. The upstream `LICENSE` and `NOTICE.md` are
copied verbatim beside them; keep both with the data.

## Contents

| Path | Purpose |
| --- | --- |
| `canonical-v5-v20261227/*.srs` | 16 canonical SRS v5 rule sets used by Update tests |
| `canonical-v5-v20261227/LICENSE`, `NOTICE.md` | Upstream attribution copied verbatim |
| `canonical-v5-v20261227.update.json` | Separately authored, URL-free v1 update manifest for `TsubasaSharp.RuleSets.Update` |

The update manifest uses schema `tsubasa.ruleset-v5-update` v1. It is not the canonical project's
manifest and is not a distribution channel. Its `bundleVersion` `2` and `publishedAt`
`2026-12-27` are test metadata. The canonical manifest itself was deliberately not copied here.

## Scope

Only the Update test project reads these files. No product project references this fixture
directory or depends on source data from it. To exercise the suite:

```bash
dotnet test tests/TsubasaSharp.RuleSets.Update.Tests/TsubasaSharp.RuleSets.Update.Tests.csproj
```

See [the Update library documentation](../../../src/TsubasaSharp.RuleSets.Update/README.md)
for the manifest contract and verification workflow.
