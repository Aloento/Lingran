# TsubasaSharp.RuleSets

**A strict, in-process SRS version 5 rule compiler and matcher.**

TsubasaSharp.RuleSets loads a complete SRS v5 byte stream, validates it under configurable resource limits, compiles it into an immutable rule set and evaluates flows against facts supplied by the caller. It is library-only: it performs no network, DNS or file I/O, invokes no external compiler and has no third-party runtime dependency.

## Overview

### At a glance

| Area | Detail |
| --- | --- |
| Target framework | `net11.0` |
| Runtime dependencies | .NET BCL only; independent of `TsubasaSharp.Dns` |
| Input | Caller-owned SRS v5 bytes and caller-supplied `MatchFacts` |
| Output | Immutable `CompiledRuleSet` and `RuleSetMatchResult` |
| Evaluation | Three-valued matching: `Matched`, `NotMatched` or `Skipped` |
| Operations | None; the caller owns transport, files, DNS and policy decisions |

> [!IMPORTANT]
> **Compatibility is limited to the fields and data that have been exercised.** This repository
> implements a strict SRS v5 wire profile that it owns and tests. Canonical release data and
> black-box checks against the official sing-box implementation cover the exercised canonical
> fields and data only; they do not certify the complete v5 format. Fields or encodings not
> established by that evidence remain provisional. Unknown tags are rejected, and AdGuard tag 16
> is rejected by default unless a caller explicitly opts in to its provisional implementation.

## Capabilities

- **Strict, all-or-nothing loading.** `SrsV5.Load` validates the header, zlib stream, wire
  structure, field payloads, regexes and budgets before returning a `CompiledRuleSet`. Invalid
  input throws `RuleSetFormatException`; a partial or partially validated set is never returned.
- **Immutable, thread-safe matching.** A compiled set has no mutable match state and may be shared
  across threads. Matching is synchronous and side-effect free.
- **Three-valued logic.** Missing facts produce `Skipped` results rather than false negatives, so a
  caller can distinguish "no match" from "not enough information".
- **Broad condition coverage.** The compiler handles standard domain matchers, keywords, regular
  expressions, destination and source IP sets, ports and ranges, process and package fields,
  Wi-Fi fields and network attributes. See the [wire profile](#wire-profile) for the exact tag set.
- **Bounded resources.** Compressed and decompressed sizes, rule and string counts, matcher size,
  regex count, memory charge and elapsed time are bounded by `RuleSetLimits`.
- **Deterministic semantics.** Normalization, range merging, tie-breaking and result reporting are
  defined by this library and covered by tests.

## Usage

### Load and match

```csharp
using System.Net;
using TsubasaSharp.RuleSets;

ReadOnlyMemory<byte> encoded = File.ReadAllBytes("rules.srs");
RuleSetLimits limits = RuleSetLimits.Default with { MaxCompressedBytes = 8 * 1024 * 1024 };
CompiledRuleSet set = SrsV5.Load(encoded, limits); // all-or-nothing validation and compilation

MatchFacts facts = new()
{
    Domain = "www.example.com",
    DestinationAddress = IPAddress.Parse("2001:db8::10"),
    DestinationPort = 443,
    SourceAddress = IPAddress.Parse("10.0.0.4"),
    ProcessPath = "C:\\bin\\app.exe",
    NetworkType = NetworkType.Wifi,
    NetworkIsExpensive = false,
    // Leave properties null when the caller does not know the fact.
};
RuleSetMatchResult result = set.Match(facts);
if (result.Outcome == MatchOutcome.Matched)
{
    int matchedTopLevelRule = result.RuleIndex!.Value; // first match wins
}
```

Only the caller's example reads a file; `SrsV5.Load` itself accepts bytes. Pass every fact the
caller knows, including both `Domain` and `DestinationAddress` when appropriate. A rule that depends
on a missing fact is `Skipped`, not treated as a negative match.

### Results and diagnostics

`SrsV5.Load` throws `RuleSetFormatException` on any invalid or over-budget set and never returns a
partial object. Its `Code` is a stable `RuleSetErrorCode`; `RuleIndex` is zero-based among top-level
rules; `Field` names the rule item (for example `domain`, `port_range`, `adguard` or
`package_name_regex`); and `ByteOffset` is the offset in decompressed data where the failure was
detected (null when the failure occurs before parsing). Messages contain diagnostic text, not whole
attacker-controlled strings. Invalid `RuleSetLimits` raises `ArgumentOutOfRangeException` rather
than clamping.

`CompiledRuleSet` is immutable after construction. `Rules` lists only top-level compiled rules; each
`CompiledRule.Match(in MatchFacts)` returns `Matched`, `NotMatched` or `Skipped` and exposes its
kind, inversion, child count and the number of compiled default condition groups. `CompiledRuleSet.Match`
evaluates top-level rules in order. If none matches and at least one was skipped, the result is
`Skipped`; missing information is never turned into a negative policy decision. `SkippedRules`
counts skipped rules strictly before the matched rule (or all skipped rules when no rule matched).

### Statistics

`RuleSetStatistics` describes the compiled structure, not the source-JSON condition count.

| Member | Meaning |
| --- | --- |
| `RuleCount` | All AST nodes, including default rules nested inside logical nodes. `DefaultRuleCount + LogicalRuleCount == RuleCount`. |
| `Rules.Count` | Number of top-level nodes. |
| `MaxObservedDepth` | Zero for a flat set; increments for each logical node. A default rule inside one logical node has depth 1. |
| `SetEntries` | Validated wire entries as read, before deterministic IP and port range merging. |
| `MatcherKeys` | Validated wire leaves. |
| `Strings` | Decoded list slots, including repeated values. |
| `Regexes` | Compiled regex objects. |

## How it works

### Three-valued matching

- Each optional fact is `null` when unknown. A condition that needs an unknown fact is `Skipped`; a
  known mismatch is `NotMatched`; a known match is `Matched`.
- A default rule groups its condition groups with AND. Inversion swaps `Matched` and `NotMatched`
  but leaves `Skipped` unchanged.
- False dominates AND and true dominates OR. Empty AND is true; empty OR is false. Inverting an
  empty group swaps that identity. Consequently, unknown AND false is false, unknown OR true is
  true, and unknown without a decisive sibling remains unknown.
- Within a default rule, these fields form one OR group: standard domain matcher keys (exact and
  suffix), `domain_keyword`, `domain_regex`, destination `ip_cidr`, and `adguard` when explicitly
  enabled. Destination ports and ranges form one AND group. Source IP CIDRs, source ports and
  ranges, query types, network names, process fields, package fields, SSID/BSSID, path and package
  regexes, network type, expensive and constrained flags, interface-address maps and
  default-interface prefixes are separate AND groups. An empty list is neutral, as is an empty
  domain matcher.
- Duplicate field tags are rejected. A repeated value inside a field list is harmless and is
  retained. Fields may appear in unsorted but unique order on the wire; canonical encoders should
  sort by tag. Unknown tags, enums and flags, and trailing bytes reject the entire set.
- A regex predicate that times out produces `Skipped`, never a silent false. Another known-false AND
  group can still make the rule `NotMatched`, and inversion still preserves `Skipped`.

### Domain matching

- `MatchFacts.Domain` is normalized on every match. Null, empty, input longer than 1024 UTF-16 code
  units, or syntactically unusable input makes a domain predicate unknown. Exactly one final ASCII
  `.` is removed; two dots and empty labels are invalid. Non-ASCII input is converted with
  `IdnMapping.GetAscii`, then ASCII-lowercased with invariant casing. The result must be at most
  253 characters; each dot-separated label must be 1 to 63 characters and contain only `a-z`,
  `0-9`, `-`, `_` or `*`. Punycode (`xn--...`) is already normalized as lowercase. LDH hyphen-position
  rules are intentionally not enforced. IDNA behavior is the .NET implementation and its bundled
  Unicode tables, not a separately pinned table. Matching is case-insensitive through this
  canonicalization.
- Standard matcher keys are ASCII bytes in reverse label order. A bare reversed key is exact; a
  final `0x0A` (LF) is a suffix match that includes the apex and label-boundary subdomains; a final
  `0x0D` (CR) after a leading dot in forward form is a strict dotted suffix that matches subdomains
  only. Exact `example.com` does not match `sub.example.com`; LF suffix `example.com` matches both;
  strict `.example.com` matches `sub.example.com` but not `example.com`. None matches
  `badexample.test` or `example.test.invalid`. Only label boundaries are consulted, never an
  arbitrary substring.
- `*` (`0x2A`) in standard domain or matcher data is a literal character, never a glob. A real DNS
  fact normally cannot contain `*`, so such a key is deliberately not expanded.
- Keywords are UTF-8 decoded and invariant-lowercased during compilation; matching is an ordinal
  substring test against the normalized domain. Regex patterns are used exactly as stored, with no
  implicit case folding or lowercasing, and target the normalized lowercase domain without a root
  dot. Use inline options such as `(?i)` when required. Keyword and regex matching never substitute
  for destination-IP matching.

### IP addresses

- IPv4 and IPv6 addresses are compared as unsigned network values. A fully IPv4-mapped IPv6 address
  (`::ffff:a.b.c.d`) in a fact is normalized to IPv4. A fully mapped IPv6 wire range or prefix (a
  `/96` to `/128` prefix inside `::ffff:0:0/96`) also becomes the corresponding IPv4 range. Ordinary
  IPv6 addresses that merely end in a similar bit pattern are not unmapped; ranges crossing the
  mapped boundary stay IPv6. This mapped behavior is a project choice.
- Prefix lists mask host bits and cover the inclusive prefix interval. IP-set wire ranges have
  explicit big-endian endpoints; the length must be 4 or 16, both endpoints must use the same
  family, and start must not exceed end. Host bits in range endpoints are meaningful.
- After validation, the decoder sorts and merges overlapping or adjacent ranges deterministically,
  IPv4 separately from IPv6. Wire order and overlap are therefore accepted as equivalent input and
  never influence match order. Binary search handles containment. An absent or null address fact is
  unknown; a known address outside the set is false.
- `InterfaceAddresses` is a map keyed by `NetworkType`. The condition holds if any address for any
  included known type matches. A missing map or a missing requested type is unknown, while another
  requested type may still match. An empty known list for a requested type is false.
  `DefaultInterfaceAddresses` is a caller-provided list checked against the default-interface prefix
  condition; an absent list is unknown and an empty list is false.

### Ports and other fields

- Ports are inclusive from 0 to 65535. Port lists and ranges are merged. Range text is `start:end`
  with ASCII decimal bounds, no whitespace or sign and at most one colon. An omitted left bound is
  0; an omitted right bound is 65535; `:` alone is invalid. Start must not exceed end. A null or
  out-of-range port fact makes that port predicate unknown.
- `query_type` values are unsigned 16-bit integers compared with `MatchFacts.QueryType`.
- `network` accepts only the lowercase wire strings `tcp` and `udp` (the matcher never performs
  transport itself). The fact is invariant-lowercased before comparison. Other strings, including
  `icmp`, are rejected at decode rather than mapped to a guessed enum value.
- `process_name`, `process_path`, `package_name` and `wifi_ssid` use ordinal, case-sensitive exact
  comparison against the caller's string. `package_name_regex` and `process_path_regex` are
  case-sensitive unless the pattern opts into inline flags; they do not normalize separators or
  case. `wifi_bssid` patterns and facts are invariant-lowercased for comparison without rewriting
  separators or format. A null string fact is unknown; an empty known string is an ordinary value
  and normally fails nonempty patterns.
- `network_type` is the numeric enum `Wifi = 0`, `Cellular = 1`, `Ethernet = 2`, `Other = 3`.
  `network_is_expensive` and `network_is_constrained` require the corresponding known `true`; a
  known `false` is false and null is unknown. The flags carry no payload on the wire.

### AdGuard tag 16: provisional and off by default

Tag 16 has no verified public stored-key or runtime semantics. `SrsV5.Load` rejects any tag 16 rule
with `UnsupportedFeature` before reading its payload unless the caller explicitly sets
`RuleSetLimits.AllowProvisionalAdGuard = true`. That property defaults to `false`.

> [!WARNING]
> Enabling `AllowProvisionalAdGuard` selects a clearly provisional approximation, not verified
> upstream-compatible behavior. Do not base production policy on this mode.

When enabled, tag 16 is interpreted as reversed ASCII host or glob keys: an optional leading
`0x08` means a floating start; an optional final `0x0A` means a right label boundary; an optional
final `0x0D` means no right boundary; no marker means an exact reversed host; and interior `*` is an
ASCII glob with consecutive stars collapsed. Floating means a match may start inside the reversed
host. `0x0D` without `0x08` is approximated as a suffix of the reversed host (the original prefix).
The matcher is bounded and has no mutable per-call state. Policy code should leave this option
disabled and treat such a set as unsupported.

### Wire profile

Only the four-byte header `53 52 53 05` (ASCII `SRS`, version 5) followed by exactly one RFC 1950
zlib stream is accepted. Any valid zlib compression level or header is accepted; compressed bytes
are not part of matching semantics and this library exposes no encoder. Truncated streams, bad
DEFLATE data or checksums, unconsumed trailing compressed bytes, payloads that expand beyond the
budget and trailing decompressed bytes are rejected. The Adler-32 trailer and exact stream
consumption are checked independently, because `ZLibStream` alone can report EOF for a stream
truncated at the source boundary. A version 5 header does not prove compiler provenance: the raw
body has no compiler or version signature, and this library validates bytes but cannot prove who
produced them.

All multi-byte integers are big-endian unless described as uvarint. An unsigned 64-bit uvarint is
canonical unsigned LEB128: seven data bits per byte, low group first, no overlong encoding, at most
10 bytes, and a tenth byte of at most `1`. Strings are a uvarint byte length followed by strict UTF-8
(no overlong, surrogate or invalid sequences). Lists are a uvarint element count. The root is a
uvarint rule count followed by that many rules and no remaining raw bytes. A zero rule count is
accepted as an empty set by this project; this is not a claim about official behavior.

```text
rule        := 00 defaultItems ff invertByte
             | 01 modeByte uvarint(childCount) rule{childCount} invertByte
modeByte    := 00 AND | 01 OR
invertByte  := 00 | 01                 # any other byte rejects
defaultItems := unique item(tag byte + payload)*
```

Zero and one are the only booleans. Default items may be unique but unsorted on input; an encoder
should sort ascending. Rule type and item tag are distinct namespaces. No unknown item is ignored.

| Tag | Field | Payload |
| ---: | --- | --- |
| 0 | `query_type` | uvarint count, then `uint16` values |
| 1 | `network` | string list; only `tcp` and `udp` |
| 2 | domain matcher | canonical succinct trie (below) |
| 3 | `domain_keyword` | string list |
| 4 | `domain_regex` | string list, compiled to linear regexes |
| 5 | `source_ip_cidr` | IP set (below) |
| 6 | `ip_cidr` | IP set (destination, below) |
| 7 | `source_port` | uvarint count, then `uint16` values |
| 8 | `source_port_range` | string list of ranges |
| 9 | `port` | uvarint count, then `uint16` values |
| 10 | `port_range` | string list of ranges |
| 11 | `process_name` | string list |
| 12 | `process_path` | string list |
| 13 | `package_name` | string list |
| 14 | `wifi_ssid` | string list |
| 15 | `wifi_bssid` | string list |
| 16 | `adguard` | same matcher bytes; rejected unless provisional opt-in is set |
| 17 | `process_path_regex` | string list, compiled to linear regexes |
| 18 | `network_type` | uvarint count, then byte values 0 to 3 |
| 19 | `network_is_expensive` | no payload |
| 20 | `network_is_constrained` | no payload |
| 21 | `network_interface_address` | interface map (below) |
| 22 | `default_interface_address` | prefix list (below) |
| 23 | `package_name_regex` | string list, compiled to linear regexes |

An empty string, number, byte or prefix list normalizes to the absent neutral condition. An empty
matcher and an empty interface map are neutral as well. An interface map entry with zero prefixes
is rejected as a malformed present condition, and duplicate map keys are rejected.

#### Standard matcher encoding

The matcher starts with `00` kind, then a uvarint leaf-word count and `uint64` words, a uvarint
label-word count and `uint64` words, and a uvarint labels length with label bytes. Words are packed
least-significant-bit first; the unary degree stream uses `0` for each child followed by `1` per node
in breadth-first node order. Labels appear in the same breadth-first child order. A nonempty trie has
`N = labels length + 1` nodes. Leaf words must be exactly `ceil(N / 64)` and label words exactly
`ceil((2N - 1) / 64)`. All bits after the used bits in both bitmaps must be zero. Sibling edge labels
are strictly increasing unsigned bytes; duplicate or descending siblings reject. The degree stream,
label consumption and node count must agree. There is at least one leaf and every key is 1 to 4096
decoded bytes. The only empty matcher is `00 0000` (kind followed by three zero counts); other
zero-node forms reject. Trie keys compile to immutable exact and suffix sets; matching needs no
re-encoding.

#### IP sets and prefixes

An IP-set payload is byte version `1`, a big-endian `uint64` range count, and that many ranges. Each
range is a uvarint `fromLength` (4 or 16), `from` bytes, a uvarint `toLength` (4 or 16, equal to
`fromLength`) and `to` bytes. A prefix list is a uvarint prefix count, then each prefix as a uvarint
address length (4 or 16), address bytes and one prefix-length byte (0 to 32 for IPv4, 0 to 128 for
IPv6). An interface map is a uvarint entry count, then each entry as one `NetworkType` byte (0 to 3)
and a prefix list. Range counts are checked against budgets before allocation; host bits in prefixes
are masked.

#### Logical depth and empty sets

Logical nodes nest recursively with a hard depth ceiling of 100; each logical node adds one. A rule's
invert byte follows its items or children. A rule is counted as soon as its type is accepted,
including nodes in a subtree. Unknown results remain unknown under inversion. The depth bound also
bounds recursion depth, so deeper input rejects instead of overflowing the stack.

### Regex policy

Compilation always uses `RegexOptions.NonBacktracking | RegexOptions.CultureInvariant` plus a
per-match timeout. `RuleSetLimits.RegexMatchTimeout` defaults to 2 seconds and has a hard maximum of
30 seconds. The .NET non-backtracking engine provides linear-time evaluation and rejects constructs
it cannot evaluate without backtracking; lookahead, lookbehind, backreferences and other unsupported
constructs raise `UnsupportedRegex`. Syntax errors raise `InvalidRegex`. Nested quantifiers such as
`(a+)+$` and simple named captures are regular and accepted. No other regex engine is implemented or
bundled. A timeout is unknown, as described above, and is converted inside every regex predicate.
Regex count, pattern length and the deterministic memory estimate are decode limits. There is no
`RegexOptions.Compiled` and no per-call dynamic regex creation.

## Resource limits

All limits are positive `init` properties on `RuleSetLimits`. Values above their fixed hard caps
raise an argument error; they are never silently clamped.

| Property | Default | Hard cap |
| --- | ---: | ---: |
| `MaxCompressedBytes` | 32 MiB | 256 MiB |
| `MaxDecompressedBytes` | 64 MiB | 512 MiB |
| `MaxRules` (all AST nodes) | 1,000,000 | 4,000,000 |
| `MaxLogicalDepth` | 100 | 100 |
| `MaxStringLength` (UTF-8 bytes) | 64 KiB | 1 MiB |
| `MaxStrings` | 4,000,000 | 16,000,000 |
| `MaxSetEntries` | 4,000,000 | 16,000,000 |
| `MaxMatcherKeys` | 1,500,000 | 4,000,000 |
| `MaxMatcherNodes` | 4,000,000 | 16,000,000 |
| `MaxRegexes` | 100,000 | 500,000 |
| `MaxRegexLength` (UTF-16 chars) | 16 KiB | 64 KiB |
| `MaxDecompressionRatio` | 256 | 10,000 |
| `MaxAccountedMemoryBytes` | 128 MiB | 1 GiB |
| `MaxAdGuardWildcardPatterns` (opt-in only) | 1,024 | 65,536 |
| `MaxAdGuardWildcardCharacters` (opt-in only) | 64 KiB | 1,000,000 |
| `MaxElapsed` (decode and compile) | 10 s | 120 s |
| `RegexMatchTimeout` (per evaluation) | 2 s | 30 s |

The decompression ratio is checked only after output exceeds 64 KiB, against decompressed bytes
divided by compressed payload bytes (excluding the four-byte header), so ordinary small inputs do
not trip it. Output is streamed into a bounded buffer and checked before growth.

`MaxAccountedMemoryBytes` is a deterministic cumulative charge for major decode allocations:
decompression buffers (initial and every growth round-up), rule nodes and child arrays, string,
list and set entries, matcher nodes, bitmap words, leaf key bytes and a conservative regex estimate
(`512 + 32` bytes per pattern character). It is not a CLR heap limit: runtime object headers, JIT
and stack, temporary GC copies and internal regex state are implementation-dependent. Charges are
released when the decode attempt ends, leaving only the compiled immutable objects. Work is rejected
before a charged allocation where the decoder can predict it; a capacity round-up is reconciled
immediately after the runtime call. Memory budgets do not bound regex evaluation against very large
caller-supplied fact strings; the per-regex timeout bounds that case.

Elapsed decoding time is checked while processing input, decompression chunks, rules, sets, matcher
nodes and compilation. The stopwatch is per load. It is cooperative wall-clock policy, not a hard
preemption guarantee for a single large regex compilation or an operating-system scheduling pause.
An expired budget fails with `LimitExceeded`. A failed decode discards the complete attempt. This
library performs no network or update I/O and never swaps an active set in place; callers can
publish a returned `CompiledRuleSet` atomically.

## Security and boundaries

- **Strict rejection.** Unknown tags, enums and flags, duplicate field tags, bad varints, invalid
  UTF-8, malformed matchers, invalid IP ranges, bad regexes and trailing data reject the entire set.
- **No ambient I/O or execution.** Loading never resolves DNS, opens files, makes network requests
  or invokes external binaries. Facts come only from the caller; the caller owns their accuracy.
- **Policy decisions stay outside this library.** It classifies matching outcomes and conditions.
  It does not choose routes, resolve names, update rule data or encode SRS streams. No default
  action is invented here.
- **No provenance proof.** Structural and semantic validation cannot establish who compiled a
  header-5 payload. There is no signature or upstream recomputation check.
- **Bounded parsing.** Budgets cover decompression, node counts, regex compilation and cumulative
  memory charge. `RuleSetLimits` values above fixed caps raise instead of being clamped.

## Verification and current status

Run the dedicated test project:

```bash
dotnet test tests/TsubasaSharp.RuleSets.Tests/TsubasaSharp.RuleSets.Tests.csproj --nologo
```

The suite contains independently assembled byte vectors for every accepted field family, nested
AND/OR and inversion, empty identities, matcher corruption, truncation, varints, UTF-8 and regex
rejection, zlib damage, trailing data and decompression bombs, resource boundaries, repeated and
concurrent matching, pathological regex timing and allocation ceilings. Canonical release data and
the compiled form of all 16 sets are exercised through `SrsV5.Load`, and black-box checks against
the official sing-box implementation cover the exercised canonical fields and data only.

Current boundaries to keep in mind when integrating:

1. The numeric tags, logical and default layout, empty encodings, keyword lowercasing, suffix
   terminal markers and wire canonicality tolerance are defined by this project's tested profile.
   They are not backed by a complete public v5 binary specification.
2. AdGuard tag 16 is unverified and off by default. Its opt-in path is provisional and excluded
   from any compatibility guarantee.
3. Domain IDNA, case, underscore and literal-star handling, and IPv4-mapped address normalization,
   are engineering choices where public documentation is silent.
4. `network` accepts only `tcp` and `udp`. ICMP is not selectable and is not mapped to a guessed
   value. Unknown enums always reject.
5. Compatibility claims should describe the exercised fields and data. The 16-set canonical data
   and the cross-check are scoped evidence, not certification of the full format.

## Related documentation

- [TsubasaSharp.RuleSets.Builtin](../TsubasaSharp.RuleSets.Builtin/README.md) — embedded canonical
  v5 release and integrity checks.
- [TsubasaSharp.RuleSets.Update](../TsubasaSharp.RuleSets.Update/README.md) — verified data updates,
  atomic activation and rollback.
- [TsubasaSharp.RuleSets.Feed](../TsubasaSharp.RuleSets.Feed/README.md) — host-driven sync from the
  public release feed.
- [TsubasaSharp.RuleSets.Tool](../TsubasaSharp.RuleSets.Tool/README.md) — deterministic build and
  conversion utility for canonical data.
- [TsubasaSharp.Policy.RuleSets](../TsubasaSharp.Policy.RuleSets/README.md) — policy-facing catalog
  adapter.
- [Documentation index](../../docs/en/index.md) and [architecture](../../docs/en/architecture.md).
