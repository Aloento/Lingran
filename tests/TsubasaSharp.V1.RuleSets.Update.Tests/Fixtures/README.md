# Canonical v5 test fixtures

This directory is a test-only snapshot of the canonical v5 rule-data fixture named
`canonical-v5-v20261227`. It contains the 16 `.srs` files (1,950,339 bytes total, 38
top-level rules), copied unchanged from that fixture's output. The upstream `LICENSE` and
`NOTICE.md` are copied verbatim beside them; keep both with the data.

`canonical-v5-v20261227.update.json` is a **separately authored, URL-free update manifest**
for `TsubasaSharp.V1.RuleSets.Update` (schema `tsubasa.ruleset-v5-update` v1). It is not the
canonical project's manifest and is not a distribution channel. Its `bundleVersion` 2 and
`publishedAt` 2026-12-27 are test metadata. The canonical manifest itself was deliberately
not copied here.

Only the update test project reads these files. No product project references this fixture
directory or depends on the main repository's `tmp` data.
