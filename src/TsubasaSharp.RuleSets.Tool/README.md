# TsubasaSharp.RuleSets.Tool

**A deterministic, network-free build and conversion utility for canonical rule-set data.**

TsubasaSharp.RuleSets.Tool has two stages: it validates a pinned JSON source bundle into a
self-owned `RuleDocument` model, then converts that model in memory into canonical SRS version 5
data assets. It has no third-party rule parser, encoder, CLI or SDK dependency, and it never
executes rule-set code or an external binary.

## Overview

### At a glance

| Area | Detail |
| --- | --- |
| Type | Command-line build tool for repository rule data |
| Stages | `document` (intermediate model) and `build-v5` (canonical data bundle) |
| Output | Pure data assets: 16 `.srs` files, attribution files and a manifest |
| Network / process access | None |
| Input window | One pinned source snapshot; no release selector or URL option |

> [!NOTE]
> This is an independent build utility, not part of the product runtime. Client builds do not
> depend on it or on source JSON. Consumers load only SRS v5 through their own `TsubasaSharp.RuleSets`
> codec, never the intermediate JSON, source JSON or older `.srs` files.

## Capabilities

- **Strict source validation.** Only the fixed source bundle layout and the five condition keys
  present in the snapshot are accepted. Unknown properties, duplicate names and non-profile
  content fail closed.
- **Intermediate model.** `document` writes a deterministic `RuleDocument` bundle for inspection
  and review.
- **Canonical v5 output.** `build-v5` encodes 16 canonical `.srs` files with the original
  `LICENSE` and `NOTICE.md` and a reproducible manifest.
- **Reproducible bytes.** Input bytes and the release label determine every output document and
  manifest byte. No timestamp, host name, absolute path, temporary name or random value is
  serialized.
- **Safe output.** Validation, conversion, encoding and manifest construction finish in memory
  before the first write. Output files are written through temporary siblings and moved into place;
  the manifest is written last.

## Usage

Build and test from the repository root with the .NET 11 SDK:

```text
dotnet build src/TsubasaSharp.RuleSets.Tool/TsubasaSharp.RuleSets.Tool.csproj
dotnet test tests/TsubasaSharp.RuleSets.Tool.Tests/TsubasaSharp.RuleSets.Tool.Tests.csproj
```

The commands are:

```text
TsubasaSharp.RuleSets.Tool document --source <dir> --output <dir> --release <label>
TsubasaSharp.RuleSets.Tool build-v5 --source <dir> --output <dir>
```

Both commands accept long options as `--option value` or `--option=value`. `--help` prints usage;
`--version` prints the tool name and version. Exit codes are `0` for success, `1` for source
validation or I/O failure, and `2` for invalid command usage. A successful run prints counts and
the generated manifest SHA-256.

- `document` writes the intermediate bundle to `--output`. `--release` is a non-empty label of at
  most 128 characters with no whitespace or control characters and is recorded verbatim in the
  generated manifest.
- `build-v5` accepts only `--source` and `--output`. The release, rule hashes and attribution
  hashes are compiled-in constants. There is no release selector, arbitrary URL, archive
  extraction, network mode or signing option.

## How it works

### Accepted source profile

The converter accepts the fixed source bundle layout and only the five single-rule condition keys
present in that snapshot.

- `manifest.json` is a UTF-8 JSON object with exactly `version`, `generatedAt`, `formats` and
  `sets`. Unknown properties and duplicate property names are rejected. `version` is `1`;
  `generatedAt` is a timestamp string; `formats` is a non-empty array of unique strings including
  `json`.
- Each set has exactly `id`, `displayName`, `entries`, `sources` and `files`. `id` is a lowercase
  ASCII identifier using letters, digits and internal hyphens (at most 64 characters) and is
  unique. `entries` and `sources` are non-negative integers; `displayName` is non-blank.
- Every `files` member is an object containing only a lowercase 64-character `sha256` string. Only
  `files.json.sha256` selects an input. The converter never opens or validates a non-JSON asset,
  including legacy SRS, MRS, YAML or list assets. A file merely present in the source directory is
  not an input.
- For each set, `<id>.json` is opened, its SHA-256 is computed from its exact bytes, and it must
  equal `files.json.sha256`.
- Source JSON has exactly `version` (integer `1` or `3` only) and a non-empty `rules` array, with
  no duplicate property names. Each rule is a non-empty object of condition groups. Only
  `domain`, `domain_suffix`, `domain_keyword`, `domain_regex` and `ip_cidr` are recognized; any
  other property, including logical, action, modifier or future condition keys, is rejected.
- A condition value is either a JSON string or a non-empty array of strings. A single string
  becomes a one-element array and is counted in `singleValueFieldsNormalized`. Empty or
  whitespace-only strings, empty arrays, non-string values and NUL are rejected. Source values are
  never trimmed, case-folded, deduplicated, normalized, expanded or compiled at this stage; order,
  spelling, duplicates, wildcard characters and regex text are retained.
- `ip_cidr` values must be dotted-quad IPv4 or IPv6 CIDR text with an explicit prefix length (0–32
  for IPv4, 0–128 for IPv6). The intermediate model retains their exact spelling; canonicalization
  happens only when encoding the binary.

The source manifest's `entries` value and the parsed count are distinct observations. The former
becomes `manifestEntries` in the output manifest; `entries` is computed from expanded source
values. They are not assumed equal: in the pinned snapshot the declared total is 320,131 and the
expanded total is 320,135, with differences of 1, 2 and 1 entries in `airlane-ads`,
`airlane-streaming` and `airlane-private` respectively. Neither value is silently rewritten into
the other.

### Intermediate RuleDocument

The public model lives in namespace `TsubasaSharp.RuleSets.Documents`; its discriminator is
`tsubasa.rules-document`, format version `1`.

- A `RuleDocument` holds an ordered list of rules that are alternatives (logical OR).
- Each rule has `AnyOf`: the condition groups from admitted source keys in canonical order
  `domain`, `domainSuffix`, `domainKeyword`, `domainRegex`, `ipCidr`. Groups are alternatives, not
  an implicit AND. No action-layer evaluation is implied.
- Each group carries raw `values` in source order and is present only when the source supplied it.
  The model contains no action, target, routing, protocol, port, source-IP, logical, inversion or
  other modifier fields.
- `sourceFormatVersion` records the input source JSON version.

`document` writes `documents/<set-id>.json` for each source set (in manifest order) and a
`manifest.json` written last. Documents are compact UTF-8 JSON with fixed property order and a
trailing LF. The manifest uses `format: tsubasa.ruleset-document-manifest`, `formatVersion: 1`,
`stage: rule-document-intermediate`, generator identity, release label, source manifest facts and
per-set summaries. This manifest is not a v5 manifest and must not be published as one.

### Canonical SRS v5 output

`build-v5` applies profile `tsubasa.rules-v5-canonical/1` and writes `<set-id>.srs` for the 16
`airlane-*` sets, `LICENSE` and `NOTICE.md` byte-for-byte, and a `manifest.json` written last.
The generated manifest uses `format: tsubasa.ruleset-v5-manifest`, `formatVersion: 1` and
`stage: canonical-srs-v5`. It binds the generator, source release identity and hashes, attribution
hashes and lengths, and per-set source and output facts. It contains no source rule data, local
absolute path or run timestamp.

The output uses ASCII `SRS`, version byte `0x05` and a complete RFC 1950 zlib stream. The encoder
is self-owned and the complete canonical wire profile — domain matcher, keyword and regex,
IP-range merge, trie bitmaps, canonical LEB128 and strict UTF-8 — is documented in the
[RuleSets wire profile](../TsubasaSharp.RuleSets/README.md#wire-profile). Build-specific rules
include:

- Exact domains and suffixes must already be lowercase ASCII; the encoder rejects other values
  instead of rewriting them. The only coverage-based deduplication is removing an exact domain
  identical to a dot-less suffix in the same rule. A suffix without a leading dot uses the `0x0A`
  terminal marker; a leading dot adds the strict `0x0D` marker.
- Keywords must already be lowercase ASCII. Regex values are preserved verbatim, in source order
  and with duplicates. They are neither compiled nor simplified.
- IP prefixes become masked inclusive intervals, ordered IPv4 then IPv6 by ascending start, with
  overlapping and adjacent intervals merged. IPv4-mapped IPv6 ranges inside `::ffff:0:0/96` at
  prefix lengths of at least 96 become IPv4 equivalents. Private, reserved, multicast and other
  special-purpose addresses are not filtered.
- A literal `*` in a domain or suffix is retained as an ordinary trie byte. The producer does not
  expand it as a glob, convert it or silently drop it. No wildcard matching semantics are defined
  by the data or this tool.

## Provenance and legal files

The release and its complete source and attribution hashes are pinned in `V5/V5BuildModels.cs`.
Changing the upstream snapshot requires a reviewed code change and new vectors, not a command-line
override. The manifest also records the hash and length of a release API response captured during
provenance collection. That response contains mutable fields and is provenance only: the build
never requires or reads it. It supplies no rules or executable content.

`LICENSE`, `NOTICE.md` and the copyright notice are copied from verified original bytes as legal
provenance. The aggregation license is MIT; the notice identifies upstream data sources and states
that upstream terms continue to apply. The pinned archive does not contain the full license text
of every upstream source named in the notice. Keeping these files is not legal advice and does not
establish that every redistribution obligation is satisfied; release packaging needs its own
legal review and any additional license texts those terms require. The tool fetches no licenses
from the network.

## Security and boundaries

- **No execution and no network.** Production code never opens a URL, launches a process, downloads
  data or evaluates rule sets. No third-party rule engine is used.
- **Source and output directories must be disjoint.** Existing files are replaced only at the
  named output paths; unrelated or stale files are not pruned. Use a new or dedicated output
  directory.
- **Completion marker.** SRS assets and legal files precede the manifest; a successful command and
  manifest verification are required before consuming a bundle. An I/O interruption can leave
  partial new files.
- **Data only.** The tool does not install or embed sets into the client, sign them, publish them,
  generate a v5 update index or channel, or update existing installations.
- **Not proof of all semantics.** Tests and fixed vectors establish deterministic encoding and
  source/wire round trips. Compatibility with the official sing-box implementation is scoped to
  the exercised canonical fields and data; it is not a full conformance certification. Wildcard
  runtime semantics and legal clearance for redistribution are not established here.
- The stage-1 `document` command remains useful for model inspection. It is not production input
  to clients, and its manifest is not interchangeable with the v5 manifest.

## Verification and current status

The build and test commands appear under [Usage](#usage). The test project uses local synthetic
inputs, embedded canonical vectors and temporary directories; it never contacts the network.
Tests cover source-profile rejection, deterministic intermediate output, canonical v5 encoding,
range merging and round trips, manifest invariants and fail-closed output handling. No built-in
v5 asset is generated into `src/` or `tests/` by this tool; build outputs and source data stay
outside version control.

## Related documentation

- [TsubasaSharp.RuleSets](../TsubasaSharp.RuleSets/README.md) — parser, matcher and wire profile.
- [TsubasaSharp.RuleSets.Builtin](../TsubasaSharp.RuleSets.Builtin/README.md) — release embedded in
  the client for offline use.
- [TsubasaSharp.RuleSets.Update](../TsubasaSharp.RuleSets.Update/README.md) — manifest-based
  verification and activation.
- [TsubasaSharp.RuleSets.Feed](../TsubasaSharp.RuleSets.Feed/README.md) — host-driven feed that
  calls the same conversion pipeline.
- [Documentation index](../../docs/en/index.md).
