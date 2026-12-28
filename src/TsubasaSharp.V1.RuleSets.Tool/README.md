# TsubasaSharp.V1.RuleSets.Tool

An independent, deterministic, network-free build tool for rule-set data. It has no third-party rule parser, encoder, CLI, SDK, or library dependency and never executes rule-set code or an external binary.

The tool has two stages:

1. `document` validates a pinned JSON source bundle and produces a self-owned `RuleDocument` intermediate model.
2. `build-v5` converts that intermediate model in memory into a self-owned canonical SRS v5 data bundle for the fixed release snapshot: 16 `.srs` files, the original legal attribution files, and a reproducible manifest.

This produces **pure data assets**, not a built-in client asset, signing key, update service, or evaluation engine. A client build must not depend on this tool or on the source JSON. Consumers must load only SRS v5 through the self-owned client codec, never the intermediate JSON, source JSON, or older `.srs` files.

## Build and test

From the repository root with the .NET 11 SDK available:

```text
dotnet build src/TsubasaSharp.V1.RuleSets.Tool/TsubasaSharp.V1.RuleSets.Tool.csproj
dotnet test tests/TsubasaSharp.V1.RuleSets.Tool.Tests/TsubasaSharp.V1.RuleSets.Tool.Tests.csproj
```

The tool and test project use no third-party runtime or test-time rule engine dependencies. Tests use local synthetic inputs, embedded canonical vectors, or temporary directories; they never contact the network. Production code never opens a URL or launches a process.

## Commands

```text
TsubasaSharp.V1.RuleSets.Tool document --source <dir> --output <dir> --release <label>
TsubasaSharp.V1.RuleSets.Tool build-v5 --source <dir> --output <dir>
```

Both commands accept long options in either `--option value` or `--option=value` form. `--help` prints usage; `--version` prints the tool name and version. Exit codes are `0` for success, `1` for source validation or I/O failure, and `2` for invalid command usage. A successful run prints counts and the generated manifest SHA-256.

- `document` writes its intermediate bundle to `--output`. `--release` is a non-empty label of at most 128 characters with no whitespace or control characters, recorded verbatim in the generated manifest.
- `build-v5` accepts only `--source` and `--output`. The release, rules and attribution hashes are compiled-in constants; there is no release selector, arbitrary URL, archive extraction, network mode, or signing option.

## Accepted source profile

The converter is deliberately narrower than a general-purpose JSON parser. It accepts the fixed source bundle layout and only the five single-rule condition keys present in that snapshot.

Source bundle:

- `manifest.json` is a UTF-8 JSON object with exactly `version`, `generatedAt`, `formats`, and `sets`. Unknown properties and duplicate property names are rejected. `version` is `1`; `generatedAt` is a timestamp string; `formats` is a non-empty array of unique strings including `json`.
- Each set has exactly `id`, `displayName`, `entries`, `sources`, and `files`. `id` is a lowercase ASCII identifier using letters, digits, and internal hyphens (at most 64 characters) and is unique. `entries` and `sources` are non-negative integers; `displayName` is a non-blank string.
- Every `files` member is an object containing only a lowercase 64-character `sha256` string. Only `files.json.sha256` selects an input. The converter never opens or validates a non-JSON asset, including any older SRS, MRS, YAML, or list asset. A file merely present in the source directory is not an input.
- For each set, `<id>.json` is opened, its SHA-256 is computed from its exact bytes, and it must equal `files.json.sha256`.
- The source manifest's `entries` value and the parsed count are distinct observations. The former is copied as `manifestEntries`, while `entries` is computed from expanded source values. They are not assumed equal: in the fixed snapshot the declared total is 320131 and the expanded total is 320135, with differences of 1, 2, and 1 entries in `airlane-ads`, `airlane-streaming`, and `airlane-private` respectively. Neither number is silently rewritten into the other.

Source JSON:

- The top level is an object with exactly `version` (integer `1` or `3` only) and `rules` (non-empty array), with no duplicate property names. Other versions are rejected.
- Each rule is a non-empty object whose properties are condition groups. Only `domain`, `domain_suffix`, `domain_keyword`, `domain_regex`, and `ip_cidr` are recognized. Any other property, including logical, action, modifier, or future condition keys, is rejected.
- Each condition value is either a JSON string or a non-empty array of JSON strings. A single string becomes a one-element array and is counted in `singleValueFieldsNormalized`.
- Empty rule and condition arrays, empty or whitespace-only strings, non-string values, and NUL in values are rejected. The intermediate model never trims, case-folds, deduplicates, normalizes, expands, or compiles source values. Original order, spelling, duplicates, wildcard characters, and regex text are retained.
- `ip_cidr` values must be dotted-quad IPv4 or IPv6 CIDR text with an explicit `/prefix` (0–32 for IPv4, 0–128 for IPv6). The intermediate model retains their exact spelling. Canonicalization happens only when encoding the binary (see below).

## RuleDocument semantics

The public model is in namespace `TsubasaSharp.V1.RuleSets.Documents`; its discriminator is `tsubasa.rules-document`, format version `1`.

- A `RuleDocument` holds an ordered list of rules, which are alternatives (logical OR).
- Each rule has `AnyOf`: the condition groups from the admitted source keys in canonical order `domain`, `domainSuffix`, `domainKeyword`, `domainRegex`, `ipCidr`. The groups are alternatives (logical OR), not an implicit AND. There is no action-layer evaluation implication in this data model.
- Each group carries its raw `values`, alternatives in source order. A group is present only when the source rule supplied that property.
- The model contains no action, target, routing, protocol, port, source-IP, logical, inversion, or other modifier fields. Inputs requiring them are out of profile and rejected.
- `sourceFormatVersion` records the input source JSON version.

## Stage 1: intermediate output

`document` writes:

```text
<output>/
  documents/
    <set-id>.json       canonical RuleDocument for each source set, in manifest order
  manifest.json         generated bundle manifest, written last
```

Each document is compact UTF-8 JSON with fixed property order, a trailing LF, `format`, `formatVersion`, `setId`, `sourceFormatVersion`, and `rules`; each rule has `anyOf`; each condition has `kind` and `values`. The strict reader accepts only that canonical shape and validates identifiers, version, kinds, kind order, non-empty collections, and value syntax.

The stage 1 manifest is also compact UTF-8 JSON with one trailing LF. It has `format: tsubasa.ruleset-document-manifest`, `formatVersion: 1`, `stage: rule-document-intermediate`, generator name/version, release label, source manifest path/hash/version/timestamp, totals, and per-set source and document summaries. Per-set summaries include relative path, SHA-256, length, format version, rules, conditions, expansions, `entriesByKind`, `singleValueFieldsNormalized`, and `distinctEntries`. The source block includes the declared `manifestEntries`. This manifest is not a v5 manifest and must not be published as one.

No timestamp, host name, absolute path, temporary name, random value, or machine-specific ordering is serialized. Input bytes and `--release` determine every document and manifest byte.

## Canonical SRS v5 output

`build-v5` applies the profile `tsubasa.rules-v5-canonical/1` and writes exactly:

```text
<output>/
  <set-id>.srs           16 pure-data rule sets (airlane-*), in manifest order
  LICENSE                original aggregation license, byte-for-byte
  NOTICE.md              original upstream-source attribution notice, byte-for-byte
  manifest.json          generated v5 manifest, written last
```

The generated manifest (`tsubasa.ruleset-v5-manifest`, version `1`, stage `canonical-srs-v5`) binds the generator name/version/profile, the source provider/release URL/label/manifest hash/generated timestamp, the original license/notice/release-metadata hashes and lengths, and the attribution copyright notice. For each set it records the source JSON antecedent (path, SHA-256, bytes, source version, rules, groups, expanded and distinct counts, and declared `manifestEntries`) and the output (path, SHA-256, bytes, format, version, rules, groups, entries). Totals cover all 16 sets. It contains no source rule data, local absolute path, or run timestamp.

### Wire rules

The generated wire matches independently implemented canonical test vectors. The encoder is self-owned and shares no code with any third-party rule engine.

- The output starts with ASCII `SRS` and one version byte `0x05`; the remainder is a complete standard RFC 1950 zlib stream (not raw DEFLATE). Canonical output uses the fixed .NET 11 `ZLibStream` with `CompressionLevel.SmallestSize`. A standard decoder accepts the stream; the exact compressed bytes are reproducible for the pinned bytes and build profile.
- The decompressed payload begins with a canonical unsigned LEB128 rule count, followed by exactly that many default rules. No bytes may remain after the last rule.
- Each default rule starts with type byte `0x00`, followed by item tags in strictly ascending order and terminated by `0xFF` with a final zero invert byte. This producer emits no logical rules and applies no inversion.

### Conditions and canonicalization

- `domain` and `domain_suffix` share the succinct domain matcher item (`0x02`). Its entries are ordinary rules of this producer, combined as alternatives with the other condition groups in the rule.
- Exact domains are lowercase ASCII keys in reverse label order. A suffix without a leading dot is represented by the reversed text plus a `0x0A` terminal marker (suffix match). A suffix beginning with a dot is represented by the reversed text including its dot plus a `0x0D` marker (strict-dot suffix match). The encoder rejects non-lowercase-ASCII domain and suffix values instead of rewriting them.
- When an exact domain is identical to a dotless suffix in the same rule, its redundant exact terminal is omitted: the suffix-any terminal already includes the apex. This is the only coverage-based deduplication. It does not remove arbitrary subdomains covered by a suffix, does not alter suffixes, and does not remove an exact name merely because a dot-led strict suffix has a related spelling.
- The trie contains all byte prefixes of all emitted keys, breadth-first with siblings ordered by edge byte. The label bitmap stores, for each node in that order, one zero bit per child followed by a one bit; labels are the child edge bytes in the same order. Leaf bits use the same node indices. Bitmaps are least-significant-bit first within each little-endian `UInt64` value; words are serialized big-endian. Both bitmaps use the exact capacity-derived word count, never trim zero high words, and require zero padding bits.
- `domain_keyword` (`0x03`) and `domain_regex` (`0x04`) are length-prefixed UTF-8 string lists: a count, then each byte length and its bytes. Keywords must already be lowercase ASCII. Regex values are preserved verbatim, in source order and with duplicates; they are neither compiled nor simplified. Values are not trimmed, reordered, or case-folded.
- `ip_cidr` (`0x06`) is an IP range set: version byte `0x01`, a big-endian `UInt64` count, then inclusive `from`/`to` byte endpoints preceded by their length varints. Prefixes become masked intervals; host bits do not alter the interval. Intervals are ordered IPv4 first and then IPv6, by ascending start, with overlapping and adjacent intervals merged. IPv4-mapped IPv6 ranges wholly inside `::ffff:0:0/96` with prefix length at least 96 become their IPv4 equivalents; other IPv6 ranges, including NAT64, remain IPv6. Private, reserved, multicast, and other special-purpose addresses are **not filtered**: they remain part of the encoded matching set.
- `'*'` occurring in a domain or suffix, as present in the pinned input, is retained as an ordinary literal byte in the trie. The producer does not expand it as a glob, convert it to another condition, reject it, or silently drop the entry. Neither the input data nor this tool defines wildcard matching semantics; resolving that separate matching question is required before claiming complete runtime equivalence for those patterns.
- The encoder requires well-formed `RuleDocument` input: supported format version, non-empty identifier and rules, known condition kinds in canonical ascending order without duplicate groups, and non-empty valid values. It fails closed on unsupported source versions, keys, modifiers, empty values, malformed CIDRs, or malformed canonical documents.

## Provenance and retained legal files

The release and its complete source/attribution hashes are pinned in `V5/V5BuildModels.cs`; changing the upstream snapshot requires a reviewed code change and new vectors, not a command-line override. The manifest also records the hash and length of the release API response captured during provenance collection. That response contains mutable fields such as download counts, so it is provenance only: the build neither requires nor reads the response file, and a refreshed or absent API response cannot invalidate an otherwise pinned bundle. It never supplies rules or executable content. Only each set's source JSON is converted, together with the verified `LICENSE` and `NOTICE.md`.

`LICENSE`, `NOTICE.md`, and the copyright notice are retained as legal provenance, not as product endorsement or promotional material. They are copied from verified original bytes into the data bundle. The aggregation license is MIT; the notice identifies upstream data sources and states that upstream terms continue to apply. The pinned archive does **not** contain the full license text of every upstream source named in the notice. Retaining these files is not legal advice and does not establish that all upstream redistribution obligations are satisfied; release packaging needs its own legal review and any additional upstream license texts required by those terms. The tool does not fetch licenses from the network.

## Output safety and reproducibility

- All source validation, conversion, encoding, and manifest construction finish in memory before the first write. Missing required files, schema errors, unsupported content, mismatched hashes, or failed invariants fail without writing.
- Source and output directories must be disjoint (neither equal nor an ancestor/descendant of the other). Existing files are replaced only at the named output paths; unrelated or stale files are not pruned, so use a new or dedicated output directory.
- Each output is written to a temporary sibling, flushed, and atomically moved into place. SRS assets and legal files precede the manifest; the manifest written last is the completion marker. An I/O interruption can leave partial new files, so require successful command completion and verify the manifest hash before consuming a bundle.
- The tool writes its own data formats only. It deletes no source data, reads no old `.srs` as input, invokes no third-party binary, downloads nothing, and has no network or evaluation mode.

## Limitations and deliberately absent pieces

- This repository tool produces data bundles only; it does not install or embed them into the client, sign them, publish them, or update existing installations.
- No canonical v5 update index, hosting channel, automatic update, rollback, or key management is implemented here. Those require a separately owned release channel and follow-up integration.
- Tests and fixed vectors establish deterministic encoding and source/wire round trips. They do not by themselves establish a claim about every wildcard pattern's intended runtime matching semantics or provide legal clearance for redistribution.
- The stage 1 `document` command remains available for model inspection. It is not the production input to clients and its manifest is not interchangeable with the v5 manifest.
- No built-in v5 asset is generated into `src/` or `tests/` by this tool; build outputs and downloaded source data stay outside version control.