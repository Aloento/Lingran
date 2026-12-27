# TsubasaSharp.V1.RuleSets.Tool

An independent, deterministic, network-free converter from a pinned source JSON rule-set bundle to the self-owned `RuleDocument` intermediate model. The tool performs no rule evaluation and contains no third-party rule parser, encoder, CLI, SDK, or library.

> Stage 1 only. This tool does **not** produce or read SRS v5 binaries, generate built-in client assets, build a canonical feed, or update feeds. It writes only the JSON intermediate representation described below. No client behavior should consume its output as a rule-set binary.

## Build and test

From the repository root with the .NET 11 SDK available:

```text
dotnet build src/TsubasaSharp.V1.RuleSets.Tool/TsubasaSharp.V1.RuleSets.Tool.csproj
dotnet test tests/TsubasaSharp.V1.RuleSets.Tool.Tests/TsubasaSharp.V1.RuleSets.Tool.Tests.csproj
```

The test project uses only local, synthetic fixtures or temporary directories; it never contacts the network. The tool has no package dependencies.

## Command

```text
TsubasaSharp.V1.RuleSets.Tool document --source <dir> --output <dir> --release <label>
```

- `--source`: directory containing the source `manifest.json` and one `<set-id>.json` file per set.
- `--output`: destination directory for `documents/<set-id>.json` and the generated `manifest.json`.
- `--release`: non-empty release label of at most 128 characters with no whitespace or control characters. It is recorded verbatim in the generated manifest.
- `--help` prints usage; `--version` prints the tool name and version. Long options also accept the `--option=value` spelling.

Exit codes are `0` for success, `1` for source validation or I/O failure, and `2` for invalid command usage. The summary printed on success includes counts and the generated manifest SHA-256.

## Accepted source profile

The converter is deliberately narrower than any general-purpose JSON parser. It accepts the pinned source bundle layout and only the single-condition source JSON formats needed for that bundle.

Source bundle:

- `manifest.json` is a UTF-8 JSON object with exactly `version`, `generatedAt`, `formats`, and `sets`. Unknown properties and duplicate JSON property names are rejected. `version` must be `1`; `generatedAt` must be a timestamp string; `formats` must be a non-empty array of unique strings that includes `json`.
- Every set has exactly `id`, `displayName`, `entries`, `sources`, and `files`. `id` is a lowercase ASCII identifier using letters, digits, and internal hyphens (at most 64 characters) and must be unique. `entries` and `sources` are non-negative integers; `displayName` is a non-blank string.
- Each `files` member is an object containing only a lowercase 64-character `sha256` string. Only `files.json.sha256` is used. The converter never opens any non-JSON asset (SRS, MRS, YAML, list, or otherwise) and never verifies non-JSON hashes against files.
- For each set the converter opens `<id>.json`, computes its SHA-256 from the exact bytes, and requires equality with `files.json.sha256`. The parsed rule entries must also equal the set `entries` count.

Source JSON:

- The top level is an object with exactly `version` (integer `1` or `3` only) and `rules` (non-empty array), with no duplicate property names. Other versions are rejected rather than guessed at.
- Each rule is a non-empty object whose properties are condition groups. Only `domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, and `ip_cidr` are recognized. Any other property, including logical, action, modifier, or future condition keys, is rejected.
- Each condition value is either a JSON string or a non-empty array of JSON strings. A single string is normalized to a one-element array and counted in `singleValueFieldsNormalized`. Arrays must not contain empty or whitespace-only strings.
- Empty rule arrays, empty condition arrays, non-string values, and NUL in values are rejected. Values are never trimmed, case-folded, deduplicated, normalized, or regex-compiled. Source value order is preserved, including duplicates. For the pinned data, domain patterns are kept exactly as written.
- `ip_cidr` values must be valid dotted-quad IPv4 or IPv6 CIDR text with an explicit `/prefix` (0–32 for IPv4, 0–128 for IPv6). The exact spelling is retained; no address canonicalization is performed.

## RuleDocument semantics

The public model lives in namespace `TsubasaSharp.V1.RuleSets.Documents` and the format discriminator is `tsubasa.rules-document`, format version `1`.

- A `RuleDocument` holds an ordered list of rules. The rules are alternatives (logical OR); rule order is preserved.
- Each rule is `AnyOf`: the condition groups that remain after selecting the five admitted source keys, in canonical kind order `domain`, `domainSuffix`, `domainKeyword`, `domainRegex`, `ipCidr`. These groups are alternatives (logical OR), matching the source default-rule group semantics. There is no implicit AND between groups.
- Each group carries its raw `values`, which are also alternatives (logical OR), in source order. A group is present only when the source rule supplied that property.
- The model has no action, target, protocol, port, source-IP, logical, inversion, or other modifier fields. Inputs needing such semantics are out of profile and rejected. The intermediate model records no-match sets as source data only; it has no client routing behavior.
- The source format version is retained in `sourceFormatVersion`.

## Output layout and determinism

```text
<output>/
  documents/
    <set-id>.json       canonical RuleDocument for each source set, in manifest order
  manifest.json         generated bundle manifest, written last
```

Each document is compact UTF-8 JSON with fixed property order, canonical condition-kind order, and one trailing LF. It contains `format`, `formatVersion`, `setId`, `sourceFormatVersion`, and `rules`; each rule contains `anyOf`; each condition contains `kind` and `values`. The strict reader accepts only this canonical shape and validates identifiers, source version, kinds, kind order, non-empty collections, and value syntax.

The generated manifest is also compact UTF-8 JSON with one trailing LF. Its fixed top-level fields are:

- `format`: `tsubasa.ruleset-document-manifest`; `formatVersion`: `1`; `stage`: `rule-document-intermediate`.
- `generator`: tool name and constant tool version.
- `source`: `releaseLabel`, `manifestPath` (`manifest.json`), `manifestSha256`, `manifestFormatVersion`, and `manifestGeneratedAt` (copied from the source manifest).
- `totals`: set, rule, condition, entry, and declared-manifest-entry counts; `entriesByKind` for all five kinds; `singleValueFieldsNormalized`; and `distinctEntries`, the number of unique `(kind, value)` pairs across the bundle.
- `sets`: in source manifest order, each set has `id` and `source` / `document` blocks. Both blocks carry relative path, byte SHA-256, byte length, source/document format version, and counts (`rules`, `conditions`, `entries`, `entriesByKind` for all five kinds, `singleValueFieldsNormalized`, `distinctEntries`). The `source` block also carries the declared `manifestEntries`.

No timestamp of the run, host name, absolute path, temporary name, random value, or machine-specific ordering is serialized. The same source bytes and same `--release` label produce byte-identical document and manifest bytes. Counts and hashes are computed from exact UTF-8 bytes. The generated manifest never contains or embeds the source rule data or legal notices.

## Output safety

- Validation and conversion finish in memory before the first output write. Any missing file, manifest/JSON schema error, hash mismatch, entry-count mismatch, or unsupported declaration fails with exit code `1` and leaves output untouched.
- The output directory must neither equal nor overlap the source directory (in either direction). This prevents overwriting source inputs or writing into an ancestor layout that collides with the source tree.
- Each file is written to a temporary sibling in the destination directory, flushed, and atomically moved into place. All document files are replaced first; the generated `manifest.json` is replaced last.
- The writer overwrites only the specific generated file names. It does not prune unrelated or stale files in a reused output directory, so use a fresh or dedicated output directory when producing a bundle.
- No command in this stage deletes source data, reads `.srs` files, invokes another binary, or uses the network.

## Non-goals for this stage

- No SRS v5 (or any SRS/other binary) encoder, decoder, reader, or generator.
- No built-in v5 asset, client integration, canonical feed, signature, or feed updater.
- No evaluation or routing engine, no third-party executable invocation, and no bundled third-party code.
- Legal attribution files for upstream data are not bundled in this tool; provenance decisions remain with the pipeline owner.
