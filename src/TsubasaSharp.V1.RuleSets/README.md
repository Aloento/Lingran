# TsubasaSharp.V1.RuleSets

Independent, deterministic, in-process SRS version 5 rule compiler and matcher. The project
targets `net11.0`, has no third-party runtime dependency, performs no network/DNS/file I/O,
and does not invoke a compiler CLI. It is independent of the legacy DNS project; the root
solution is intentionally unchanged. Callers reference
`src/TsubasaSharp.V1.RuleSets/TsubasaSharp.V1.RuleSets.csproj` directly.

## Evidence status: read this before integration

There is **no public official binary specification or public v5 sample** that establishes the
complete v5 wire layout. The public format documentation describes textual rule fields,
grouping, rule-set source JSON and high-level versions. It does not establish the numeric v5
tags, all logical/empty-set encodings, domain case/IDNA details, or stored AdGuard markers.
The implemented byte profile is therefore a **project-provisional profile**, frozen by tests
and consistently shared with the independent generator. Do not describe it as proven upstream
binary interoperability. The matcher encoding and canonical IP-set merging were additionally
checked by independent re-encoding of public v1/v2 samples; those are older format versions and
are never accepted as runtime input here.

Public sources consulted:

- [Route rule fields and default grouping](https://sing-box.sagernet.org/en/docs/configuration/route/rule/)
- [Headless rule](https://sing-box.sagernet.org/en/docs/configuration/rule-set/headless-rule/)
- [Rule-set source format](https://sing-box.sagernet.org/en/docs/configuration/rule-set/source-format/)
- [.NET RegexOptions](https://learn.microsoft.com/en-us/dotnet/api/system.text.regularexpressions.regexoptions)
- [.NET IdnMapping.GetAscii](https://learn.microsoft.com/en-us/dotnet/api/system.globalization.idnmapping.getascii)
- [.NET ZLibStream](https://learn.microsoft.com/en-us/dotnet/api/system.io.compression.zlibstream)

No source code, binary, library, CLI, SDK, source fragment or submodule from the format origin
is included or used. The test encoder is an independent small fixture writer.

## API

```csharp
using System.Net;
using TsubasaSharp.V1.RuleSets;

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
    // Remaining properties stay null when the caller does not know the fact.
};
RuleSetMatchResult result = set.Match(facts);
if (result.Outcome == MatchOutcome.Matched)
{
    int matchedTopLevelRule = result.RuleIndex!.Value; // first-match-wins
}
```

`SrsV5.Load` throws `RuleSetFormatException` on any invalid/over-budget set and never returns a
partial object. `Code` is a stable `RuleSetErrorCode`; `RuleIndex` is zero-based among
top-level rules; `Field` names the rule item (for example `domain`, `port_range`,
`adguard`, `package_name_regex`); `ByteOffset` is the byte offset in decompressed data where
the failure was detected (null when the failure is before parsing). Error messages contain
diagnostic text, not whole attacker-controlled strings. Invalid `RuleSetLimits` raises
`ArgumentOutOfRangeException` rather than clamping.

`CompiledRuleSet` is immutable after construction. `Rules` lists only top-level compiled rules;
each `CompiledRule.Match(in MatchFacts)` returns `Matched`, `NotMatched` or `Skipped` and
exposes kind, inversion, child count and the number of compiled default condition groups.
`CompiledRuleSet.Match` evaluates top-level rules in order. If none matches and at least one
was skipped it returns `Skipped`; it never turns missing information into a negative policy
decision. `SkippedRules` counts skipped rules strictly before the matched rule (or all skipped
rules if none matched). All matching is synchronous and side-effect free; it is safe to share
one compiled set across threads. Callers must not mutate collections passed as facts during a
call.

`RuleSetStatistics.RuleCount` counts **all AST nodes**, including default rules nested inside
logical nodes. `DefaultRuleCount + LogicalRuleCount == RuleCount`. `Rules.Count` is the number
of top-level nodes. `MaxObservedDepth` starts at zero for a flat set and increments for each
logical node (a default inside one logical node has depth 1). SetEntries counts validated
wire entries as read, before deterministic IP/port range merging; MatcherKeys counts validated
wire leaves; Strings counts decoded list slots (including repeated values); Regexes counts
compiled regex objects. These statistics are not a measure of source JSON condition count.

## Three-valued matching

- Each optional fact is `null` when unknown. A condition that needs an unknown fact is
  `Skipped`; a known mismatch is `NotMatched`; a known match is `Matched`.
- A default rule groups its fields with AND between groups. Inversion swaps Matched and
  NotMatched but leaves Skipped unchanged.
- False dominates AND and true dominates OR. Empty AND is true, empty OR is false. Inverting
  an empty group swaps that identity. Thus unknown AND false is false, unknown OR true is
  true, and unknown without a decisive sibling remains unknown.
- Within a default rule these fields form one OR group: standard `domain` exact + suffix
  matcher keys, `domain_keyword`, `domain_regex`, `ip_cidr` (destination), and the provisional
  AdGuard field when explicitly enabled. Destination ports/ranges are one AND group; source
  IP CIDRs, source ports/ranges, query types, network names, process fields, package fields,
  SSID/BSSID, path/package regex, network type, expensive, constrained, interface-address map,
  and default-interface prefixes are separate AND groups. A condition field whose list is empty
  is neutral (behaves as if absent); an empty matcher is an empty domain constraint, also
  neutral.
- Duplicate field tags are rejected. A repeated value inside a field list is harmless and is
  retained. Fields may appear in non-sorted unique order on wire; canonical encoders should
  sort by tag. Unknown tags/enums/flags and trailing bytes always reject the entire set.
- A predicate time-out from a regex is unknown (`Skipped`), never a silent false. A different
  known-false AND group can still make the result NotMatched; inversion preserves Skipped.

## Fact normalization and condition semantics

These choices make otherwise undocumented textual semantics explicit. They are project
semantics, not a claim that every client or upstream runtime agrees.

### Domains, matcher keys, keywords and regex

- `MatchFacts.Domain` is normalized on every match. Null, empty, longer than 1024 UTF-16 code
  units, or syntactically unusable input makes a domain predicate unknown. Exactly one final
  ASCII `.` is removed; two dots or empty labels are invalid. A non-ASCII input is converted
  with `IdnMapping.GetAscii` (BCL IDNA processing, unaffected by mutable process culture),
  then ASCII-lowercased with invariant casing. The result must be at most 253 chars; each
  dot-separated label must be 1..63 chars and contain only `a-z`, `0-9`, `-`, `_`, or `*`.
  Punycode (`xn--...`) is already normalized as lowercase. This intentionally does not enforce
  LDH hyphen-position rules; underscores and a literal `*` label byte are accepted. IDNA
  behavior is the .NET implementation (for example mapping of Unicode dot separators), not a
  separately bundled Unicode table. Matching is case-insensitive by this canonicalization.
- Standard matcher stored keys are ASCII bytes in reverse label order. A bare reversed key is
  exact; a final `0x0A` (LF) is a suffix matching the apex and any label-boundary subdomain;
  a final `0x0D` (CR) after a leading dot in forward form is strict dotted suffix, matching only
  subdomains. Checked examples: exact `example.com` does not match `sub.example.com`; LF suffix
  `example.com` matches both `example.com` and `sub.example.com`; strict `.example.com` matches
  `sub.example.com` but not `example.com`; none matches `badexample.test` or `example.test.invalid`.
  Only label boundaries are consulted, never an arbitrary substring for suffix keys.
- `*` (0x2A) in standard domain/matcher data is a literal character, never a glob or wildcard.
  A real DNS fact normally cannot contain `*`, so such a key is deliberately not expanded.
- Keywords are UTF-8 decoded then invariant-lowercased during compilation; matching is an
  ordinal substring test against the normalized domain. Regex patterns are used exactly as
  stored (no implicit case folding or lowercasing); matching targets the normalized ASCII
  lowercase domain without a root dot. Use inline regex options such as `(?i)` if desired.
  Keyword and regex matching never substitutes for destination-IP matching.

### IP addresses

- IPv4 and IPv6 addresses are compared as unsigned network values. A fully IPv4-mapped IPv6
  address (`::ffff:a.b.c.d`) in a fact is normalized to IPv4. A fully mapped IPv6 wire range
  or prefix (/96..128 inside `::ffff:0:0/96`) also becomes the corresponding IPv4 range.
  Ordinary IPv6 addresses that merely end in a similar bit pattern are not unmapped; ranges
  crossing the mapped boundary stay IPv6. This mapped rule is project-provisional behavior.
- Prefix lists mask host bits and cover the inclusive prefix interval. IP-set wire ranges have
  explicit big-endian endpoints; length must be 4 or 16, both endpoints must use the same
  family, start must not exceed end. Host bits in endpoints are meaningful for a range.
- After validation the decoder sorts and merges overlapping/adjacent ranges deterministically,
  IPv4 separately from IPv6 (wire order and overlap are therefore accepted as equivalent input,
  and never influence match order). Binary search is used for containment. An absent/null
  address fact is unknown; a known address not contained is false.
- `InterfaceAddresses` is a map keyed by `NetworkType`. The condition holds if any address for
  any included known type matches; a missing map or missing requested type is unknown while
  another requested type may still match. An empty known list for a requested type is false.
  `DefaultInterfaceAddresses` is a list of caller-provided addresses checked against the
  default-interface prefix condition; absent list is unknown, empty list is false.

### Other fields

- Ports are inclusive 0..65535. Port lists and port ranges are merged. Range text is
  `start:end` with ASCII decimal bounds, no whitespace or sign, at most one colon; an omitted
  left bound means 0, an omitted right bound means 65535, and `:` alone is invalid. Start must
  not exceed end. A null or out-of-range port fact makes that port predicate unknown.
- `query_type` values are unsigned 16-bit integers compared to `MatchFacts.QueryType`.
- `network` accepts only the exact lowercase wire strings `tcp` and `udp` (poses only; this
  matcher never performs transport). The fact is invariant-lowercased before comparison. Other
  strings, including `icmp`, are rejected at decode; public textual docs conflict on ICMP, so
  this engine does not guess a wire/enum extension for it.
- `process_name`, `process_path`, `package_name`, `wifi_ssid` are ordinal, case-sensitive exact
  comparisons with the caller string. `package_name_regex` and `process_path_regex` are
  case-sensitive matches unless the pattern opts into inline flags; they do not normalize
  separators or case. `wifi_bssid` patterns and facts are invariant-lowercased for comparison,
  but separators/format are not rewritten. A null string fact is unknown; an empty known fact
  string is an ordinary value and normally fails nonempty patterns.
- `network_type` is the numeric enum Wifi=0, Cellular=1, Ethernet=2, Other=3. Flags
  `network_is_expensive` and `network_is_constrained` require the corresponding known `true`;
  known `false` is false and null is unknown. They occupy no payload on wire.

### AdGuard field: fail-closed by default

Tag 16 has no public verified stored-key or runtime semantics. `SrsV5.Load` therefore rejects
any tag 16 rule with `UnsupportedFeature` **before reading its payload** unless the caller
explicitly sets `RuleSetLimits.AllowProvisionalAdGuard = true`. That property defaults to
false. Even when enabled, the implementation is clearly **PROVISIONAL, not format-compatible
or correct upstream behavior**: reversed ASCII host/glob keys, optional leading `0x08` means
floating start, optional final `0x0A` means right label boundary, optional final `0x0D` means
no right boundary, no marker means exact reverse host, interior `*` is an ASCII glob with
consecutive stars collapsed. Floating means match may start inside the reversed host; `0x0D`
without `0x08` is approximated as a suffix of the reversed host (original prefix). The matcher
is bounded and has no mutable per-call state. Do not build policy on this mode without new
public evidence; policy-core should leave it disabled and treat such a set as unsupported.

## Wire profile (project-provisional; evidence levels differ)

Only header bytes `53 52 53 05` (ASCII `SRS`, version 5) followed by exactly one RFC1950 zlib
stream are accepted. A valid zlib stream with any legal level/header is accepted; re-encoding
compression bytes are not part of matching semantics and this library does not expose an
encoder. Truncated streams, bad DEFLATE/checksums, unconsumed trailing compressed bytes,
zlib payloads expanding beyond the budget, and trailing decompressed bytes are rejected.
Zlib's Adler-32 trailer and exact compressed consumption are checked independently because
`ZLibStream` alone can report EOF for a stream truncated at the underlying source boundary.
A 5 header cannot prove compiler provenance because the raw body carries no compiler/version
signature; this library only gates and validates the bytes, it cannot prove who produced them.

All multi-byte integers below are big-endian unless called uvarint. An unsigned 64-bit
uvarint is canonical unsigned LEB128: seven data bits per byte low group first, no overlong
encoding, at most ten bytes, tenth byte at most 1. Strings are uvarint byte-length plus strict
UTF-8 (no overlong/surrogate/invalid sequences). Lists are uvarint element count. The root is
uvarint rule count followed by that many rules and no remaining raw bytes. A zero rule count
is accepted as an empty set by this project (public binary evidence is insufficient to call
that official behavior).

```text
rule       := 00 defaultItems ff invertByte
            | 01 modeByte uvarint(childCount) rule{childCount} invertByte
modeByte   := 00 AND | 01 OR
invertByte := 00 | 01                 # any other byte rejects
defaultItems := unique item(tag byte + payload)*
```

Zero and one are the only booleans. Default items may be unique/unsorted on input; an encoder
should sort ascending. Rule type and item tag are distinct namespaces. No unknown item is
ignored.

| tag | field | payload |
|---:|---|---|
| 0 | query_type | uvarint count, uint16 values |
| 1 | network | string list, only `tcp`/`udp` |
| 2 | domain matcher | canonical succinct trie below |
| 3 | domain_keyword | string list |
| 4 | domain_regex | string list compiled to linear regexes |
| 5 | source_ip_cidr | IP-set below |
| 6 | ip_cidr | IP-set below (destination) |
| 7 | source_port | uvarint count, uint16 values |
| 8 | source_port_range | string list of ranges |
| 9 | port | uvarint count, uint16 values |
| 10 | port_range | string list of ranges |
| 11 | process_name | string list |
| 12 | process_path | string list |
| 13 | package_name | string list |
| 14 | wifi_ssid | string list |
| 15 | wifi_bssid | string list |
| 16 | adguard | same matcher bytes; rejected unless explicit provisional opt-in |
| 17 | process_path_regex | string list compiled to linear regexes |
| 18 | network_type | uvarint count, byte 0..3 values |
| 19 | network_is_expensive | no payload |
| 20 | network_is_constrained | no payload |
| 21 | network_interface_address | interface map below |
| 22 | default_interface_address | prefix list below |
| 23 | package_name_regex | string list compiled to linear regexes |

An empty string/number/byte/prefix list normalizes to the absent neutral condition. Empty
matcher and empty interface map are likewise neutral. An interface map entry with zero
prefixes is rejected as a malformed present condition. Duplicate map keys reject.

### Standard matcher encoding

`00` kind, then uvarint leaf-word count and uint64 words, uvarint label-word count and uint64
words, uvarint labels length and label bytes. Words are packed LSB-first within each uint64;
the unary degree stream uses 0 for each child then 1 per node in breadth-first node order.
Labels appear in the same BFS child order. A nonempty trie has N = labels length + 1 nodes;
leaf words must be exactly `ceil(N/64)`, label words exactly `ceil((2N-1)/64)`. All bits after
the used bits in both bitmaps are zero. Sibling edge labels are strictly increasing unsigned
bytes (no duplicate/descending sibling). Degree stream, label consumption and node count must
agree. There is at least one leaf; every key is 1..4096 decoded bytes. The only empty matcher
is `00 0000` (kind then all three counts zero); other zero-node forms reject. The trie is
compiled to immutable exact/suffix sets; no re-encoding is needed at match time.

### IP sets and prefixes

IP-set payload: byte version=1, uint64 range count, then that many ranges. Each range: uvarint
fromLength (4 or 16), from bytes, uvarint toLength (4 or 16, equal to fromLength), to bytes.
Prefix list: uvarint prefix count, each uvarint addrLength (4 or 16), addr bytes, byte prefix
bits (0..32 for IPv4 or 0..128 for IPv6). Interface map: uvarint entry count, each byte
NetworkType (0..3) followed by a prefix list. Range counts are checked against budgets before
allocation; host bits in prefixes are masked.

### Logical depth and empty sets

Logical nodes nest recursively; hard depth ceiling is 100 and each logical node adds one.
A rule's invert byte follows its items/children; a rule is counted as soon as its type is
accepted, including nodes in a subtree. Unknown inversion is preserved. The depth bound also
bounds recursion depth; deeper input rejects rather than overflowing the stack.

## Regex policy

Compilation always uses `RegexOptions.NonBacktracking | RegexOptions.CultureInvariant` plus
a per-match timeout (`RuleSetLimits.RegexMatchTimeout`, default 2 s, hard maximum 30 s).
NonBacktracking gives .NET's linear-time regular-language engine and rejects constructs it
cannot evaluate without backtracking (lookahead/lookbehind, backreferences and other
unsupported constructs raise `UnsupportedRegex`). Syntax errors raise `InvalidRegex`. Nested
quantifiers like `(a+)+$` and simple named captures are regular and accepted. The engine is
.NET's; this library does not implement or bundle another regex engine. Timeout means unknown
as described above and is catch-converted inside all regex predicates. Regex count, pattern
length and deterministic memory estimate are decode limits. There is no `RegexOptions.Compiled`
or per-call dynamic regex creation.

## Resource budgets

All limits are positive `init` properties on `RuleSetLimits`. Defaults and fixed hard caps are:

| property | default | hard cap |
|---|---:|---:|
| MaxCompressedBytes | 32 MiB | 256 MiB |
| MaxDecompressedBytes | 64 MiB | 512 MiB |
| MaxRules (all AST nodes) | 1,000,000 | 4,000,000 |
| MaxLogicalDepth | 100 | 100 |
| MaxStringLength (UTF-8 bytes) | 64 KiB | 1 MiB |
| MaxStrings | 4,000,000 | 16,000,000 |
| MaxSetEntries | 4,000,000 | 16,000,000 |
| MaxMatcherKeys | 1,500,000 | 4,000,000 |
| MaxMatcherNodes | 4,000,000 | 16,000,000 |
| MaxRegexes | 100,000 | 500,000 |
| MaxRegexLength (UTF-16 chars) | 16 KiB | 64 KiB |
| MaxDecompressionRatio | 256 | 10,000 |
| MaxAccountedMemoryBytes | 128 MiB | 1 GiB |
| MaxAdGuardWildcardPatterns (opt-in only) | 1,024 | 65,536 |
| MaxAdGuardWildcardCharacters (opt-in only) | 64 KiB | 1,000,000 |
| MaxElapsed (decode/compile) | 10 s | 120 s |
| RegexMatchTimeout (per regex evaluation) | 2 s | 30 s |

Ratio is checked only after output exceeds 64 KiB against decompressed bytes divided by
compressed payload bytes (excluding the four-byte header), preventing ordinary small inputs
from tripping a ratio. Output is streamed into a bounded buffer and checked before growth.
`MaxAccountedMemoryBytes` is a deterministic cumulative charge for actual major decode
allocations: decompression buffer capacities (initial + every growth/rounding), rule nodes and
child reference arrays, string/list/set entries, matcher nodes, bitmap words, leaf key bytes,
and a conservative regex estimate (512 + 32 bytes per pattern char). It is **not** a CLR heap
limit: runtime object headers, JIT/stack, temporary GC copies and internal regex state are
implementation-dependent. Charges are released with the decode attempt and only its compiled
immutable objects survive. Rejection before a charged allocation happens where the decoder
can predict it; a capacity round-up is reconciled immediately after the runtime call. Memory
budgets do not apply to regex evaluation on caller-provided giant fact strings; the
configurable per-regex timeout bounds that case.

Elapsed decoding time is checked on input processing, decompression chunks, rules, sets,
matcher nodes and compilation; the stopwatch is per-load. It is cooperative wall-clock policy,
not a hard preemption guarantee for a single large regex compilation or OS scheduling pause.
An expired budget fails with `LimitExceeded`; raising a limit above its fixed hard cap is an
argument error. Limits are never silently clamped. A failure discards the whole decode; this
project performs no network/update IO and never swaps an active set in place, so a caller can
publish a returned `CompiledRuleSet` atomically.

## Verification and known gaps

Run the dedicated test project only (the root solution is intentionally untouched):

```bash
export DOTNET_ROOT=/c/Users/Aloento/.dotnet
export PATH=$DOTNET_ROOT:$PATH
dotnet test tests/TsubasaSharp.V1.RuleSets.Tests/TsubasaSharp.V1.RuleSets.Tests.csproj --nologo
```

The suite contains independently assembled byte vectors (not encoder calls into the engine)
for every accepted v5 field family, nested AND/OR/inversion, empty identities, canonical
matcher corruption, truncation/varints/UTF-8/regex rejection, zlib damage/trailing/bombs,
resource boundaries, deterministic repeated/concurrent matching, pathological regex timing and
managed-allocation ceilings. Separate ad-hoc validation loaded independently generated v5
project vectors and built canonical rule sets; that is cross-project evidence for agreeing
with the project-provisional profile, not proof of official wire interoperability.

Unresolved/public-evidence gaps:

1. Numeric tags, full logical/default layout, empty encodings, keyword lowercasing, LF/CR
   runtime details and suffix-dot encoding lack a public v5 binary spec/sample; they follow
   the project's independently checked provisional profile.
2. AdGuard tag 16 semantics are unverified and rejected by default. Opt-in is experimental
   approximation only and is excluded from any compatibility guarantee.
3. Domain IDNA/case/underscore/star-literal handling, mapped-address normalization and wire
   canonicality tolerance are engineering choices where textual docs are insufficient.
4. Network matching deliberately accepts only `tcp`/`udp`; ICMP cannot be selected and does
   not degrade to a guessed value. Unknown enum/tag always rejects.
5. Public docs cannot establish compiler provenance of a header-5 payload. Validation is
   structural/semantic, not a signature or upstream recomputation.
6. This is a decoder/compiler/matcher library, not a route policy, DNS resolver, rule updater,
   sink or encoder. Policy-core must classify outcomes and supply facts; no default action is
   invented here.
