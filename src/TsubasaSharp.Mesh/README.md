# TsubasaSharp.Mesh

Clean-room C# implementation of the v313.05 mesh **core**: mesh identity, signed membership
certificates and node records, the deterministic membership reducer, held-list/digest and map
sync primitives, port/exit share grants, and an owner-only file store.

The implementation was derived only from the public protocol documentation in the upstream
reference checkout at tag `v313.05` (commit `14fe23b6c97e052e3ea99b532b4bebc17daf7b01`):
`PROTOCOL.md` section 10 and `docs/how-it-works.md`. No upstream Go source was read or copied.

This pass includes the protocol-defined and deployment wire codecs, a transport-free exchange
helper, an owner-only file store and an offline `tsubasa-sharp mesh` CLI. Hole punching, DHT, the
full node dataplane, live map exchange and control API/UI are deliberately out of scope.

## Projects

| Path | Contents |
| --- | --- |
| `src/TsubasaSharp.Mesh` | net11.0 library (`IsAotCompatible`, trim/AOT analyzers). References `TsubasaSharp.Crypto` and BouncyCastle for Ed25519. |
| `tests/TsubasaSharp.Mesh.Tests` | xunit tests: known-answer byte layouts, round-trips, reducer semantics, shares, file store, fuzz. |
| `src/TsubasaSharp.Cli` | Offline `mesh` commands (identity, invitations, records, maps, shares) backed by the library. No network or dataplane is opened. |

Both projects are listed in `TsubasaSharp.Core.slnf` and `TsubasaSharp.slnx`.

## Public API

| Area | Main types | What they do |
| --- | --- | --- |
| Keys and identity | `MeshOwnerKeyPair`, `MeshNodeIdentity`, `MeshNodePairKeys`, `NodeId`, `MeshOwnerToken` | Owner and node Ed25519 keys; node X25519 key derived from the same 32-byte seed; node ID = first 8 bytes of SHA-256(Ed25519 public key); node-pair PSK; owner-key text token; `Dispose()` zeroes private seed buffers. |
| Signing | `MeshSigning` | Domain labels `tsubasa node certificate 1|`, `tsubasa node record 1|`, `tsubasa node share 1|`, `tsubasa node share revoke 1|`; signed input is `label || owner public key || body`; `Check` = first 4 bytes of SHA-256 of the whole message (big-endian u32). |
| Certificates | `MeshCertificate`, `MeshCertificateCodec` | Certificate model (rank, serial, rights, Ed25519/X25519 keys, signer `By`, name, behind/reached/allow lists, extensions, signature). Owner and node signing helpers, verification, encode/decode with trailing extension preservation. |
| Records | `MeshRecord`, `MeshRecordCodec`, `MeshRecordVersion` | Node endpoints/neighbors/wanted, opaque `Runs` bytes, extensions, signature. `NextIfStale`/`NextAfter` implement the restarted-without-memory version bump. |
| Lists and digest | `MeshList`, `MeshListCodec`, `MeshListEntry`, `MeshListKey`, `MeshHeldDigest` | Kind-3 held list with strictly ascending 24-byte entries; 8-byte held digest. |
| Reducer | `MeshReducer`, `MeshReducerResult`, `MeshMember`, `MeshInvitationState` | `Reduce(ownerPublicKey, certificates, records, nowSeconds)` and `ReduceMessages(...)`: rank ladder, rights attenuation, self-certificates, removal cascade, records, invitations, name deduplication and deterministic held state. |
| Invitations | `MeshInvitation`, `MeshInvitationNode` | `tsubasa-join:` line, derived invitation identity (`SHA-256("tsubasa invitation 1|" || secret)`), bit-14 and join certificate creation helpers, parsing/redacted `ToString`. |
| Shares | `MeshShareTarget`, `MeshShareGrant`, `MeshShareGrantCodec`, `MeshShareLine`, `MeshShareKeys`, `MeshShareRevocation`, `MeshShareRevocationCodec`, `MeshShareLedger`, `MeshShareFile` | Signed port/address-port/exit grants with up to two relays and one-day lifetime; bearer share line; revocation; thread-safe ledger with one-use redemption, expiry, revocation, per-guest disclosure; owner-only `shares.bin` metadata persistence (no bearer secrets). |
| Map | `MeshMap`, `MeshListAnswer` | Holds one message per `(node,by)` key under the higher `(number,check)`; `CreateList`, `ComputeHeldDigest`, `AddMessage`, `Merge`, `Clone`, `FromReducerResult`, `AnswerList`, `OrderSignerFirst`. |
| File store | `MeshFileStore` | Owner-only state directory: `owner.token`, `owner.pub`, `node.seed`, `map.bin`, `shares.bin`; atomic owner-only replacement; strict bounded readers and strict map container parser. |
| Logging | `MeshLogRedaction` | Token redaction and metadata-only `Describe(...)` overloads that never contain secrets or signatures. |

## Wire coverage

### Byte-for-byte layouts from PROTOCOL.md section 10 (all integers big-endian)

* Certificate (kind `1`): `rank u32 | serial u32 | rights u16 | Ed25519 key[32] | X25519 key[32] | by[8] | n u8 | name[n] | n u8 | n*(address[4|16] | bits u8) | n u8 | n*(address[4|16] | port u16) | n u8 | n*(node[8] | n u8 | what[n]) | extensions | signature[64]`.
* Record (kind `2`): `node[8] | version u32 | n u8 | n*(address[4|16] | port u16 | seen u8) | n u8 | n*(node[8] | roundTrip u16 | loss u8 | rate u8 | via u8) | n u8 | n*node[8] | n u8 | runs[n] | extensions | signature[64]`.
* List (kind `3`): `first[16] | last[16] | n u8 | n*(node[8] | by[8] | number u32 | check u32)`, entries strictly ascending; for records `by = 8*0xFF`.
* Rights bits: `Relay=0x0001`, `Exit=0x0002`, `Open=0x0004`, `Leave=0x0008`, `Manage=0x0010`, `Admit=0x0020`, `Invitation=0x4000`, `Gone=0x8000`; `Own = Open|Leave|Manage|Admit`, `Server = Relay|Exit|Open`.
* Signed bytes include the label, the owner public key and every body byte before the trailing 64-byte signature. Any trailing bytes after the defined fields and before the signature are extension bytes: they are covered by the signature, rejected nowhere structurally, and re-emitted verbatim on decode/re-encode. `MeshSigning.Check` is the first 4 bytes of SHA-256 of the whole encoded message.
* The invitation's derived identity seed is `SHA-256("tsubasa invitation 1|" || secret[16])`; node-pair PSK = `HKDF-Expand(HKDF-Extract(salt=owner public key, ikm=X25519(priv, peerPub)), "tsubasa node pair 1|" || lowerNodeId[8] || higherNodeId[8])`.

### TsubasaSharp-defined v1 formats (public docs give no wire layout)

The upstream documents describe these features and their behaviour but not their bytes. The
layouts below are ours, carry a leading version byte `1`, and are isolated behind
`MeshFormat` constants so they can be replaced without touching the protocol-defined codecs.

* **Owner token**: `tsubasa-owner:` + unpadded base64url(`1 u8 | ownerPublicKey[32] | seed[32]`).
* **Owner public key file**: `owner.pub` is 64 lowercase hexadecimal characters (32 bytes) naming the network owner. It is not secret and also exists on joined nodes that do not hold `owner.token`.
* **Invitation line**: `tsubasa-join:` + unpadded base64url(`1 u8 | ownerPublicKey[32] | secret[16] | rank u32 | nodeCount u8 | nodeCount * (node[8] | X25519 key[32] | addressLength u8 + bytes (0, 4 or 16) | port u16)`). A node entry with empty address and port 0 means the signer (the inviter will call the invitee).
* **Share grant** (signed with `tsubasa node share 1|`): `1 u8 | ownerPublicKey[32] | grantorEd25519PublicKey[32] | guestNodeId[8] | serial u32 | expiresAt u32 | kind u8 (Port=1, AddressPort=2, Exit=3) | transport u8 (None=0, Tcp=1, Udp=2) | addressLength u8 + bytes | port u16 | relayCount u8 + relayCount*nodeId[8] | extensions | signature[64]`. Lifetime `expiresAt - serial` must be in `1..86400`; at most two distinct non-zero relays; guest ID from the secret below.
* **Share line**: `tsubasa-share:` + unpadded base64url(`1 u8 | secret[16] | shareGrant message`). Guest seed = `SHA-256("tsubasa share 1|" || secret[16])`.
* **Share revocation** (signed with `tsubasa node share revoke 1|`): `1 u8 | ownerPublicKey[32] | grantorEd25519PublicKey[32] | grantId[32] (SHA-256 of the signed grant) | serial u32 | signature[64]` (165 bytes).
* **Share metadata file** (`shares.bin`): ASCII `TSBSHR01` | `1 u8` | `grantCount u32` | `grantCount * (length u32 | signed grant bytes)` | `revocationCount u32` | `revocationCount * (length u32 | signed revocation bytes)`. Entries are sorted (grants by grant ID, revocations by grant ID and grantor node ID), an empty store is the 17-byte header, and every signature is verified on save and load. The file contains grant/revocation metadata but never the bearer share-line secret, so a share line cannot be reconstructed from it.
* **Held digest v1**: first 8 bytes of SHA-256 over the concatenation of the sorted 24-byte list entries (the same bytes a kind-3 list carries).
* **Map file container v1** (`map.bin`): ASCII `TSBMAP01` | `1 u8` | `certCount u32` | `certCount * (length u32 | certificate message)` | `recordCount u32` | `recordCount * (length u32 | record message)`.

## Behaviour implemented (from PROTOCOL.md section 10 and docs/how-it-works.md)

* Owner is rank 0 with all rights. Node rank is the lowest rank a counting certificate gives it. A counting certificate needs a signer that is the owner, or an active member with `Admit` and a lower rank than both the certificate's rank and the target's own rank; the signer must be settled before the signed node. Certificates are resolved by rank. The latest counting certificate by `(serial, check)` holds.
* Rights are attenuated through the signer: `Relay` and `Exit` are freely grantable, other bits need the signer to hold them; `Allow` entries are kept only when the signer holds `Open`. `Gone` makes an entity inactive; its certificates stop counting and certificates signed only by it vanish (removal cascade). Self-signed certificates can only speak the node's name and `Reached` addresses, and only when later than the holding certificate (the owner may self-certify name/reached too).
* Duplicate names are resolved by `(rank, nodeId)`: the first keeps the name, later ones get `-2`, `-3`, ... Records are kept only for active members; the highest `(version, check)` per node holds; records are verified against the member's Ed25519 key. `MeshRecordVersion.NextIfStale` handles a restarted node whose own record has a later version than it remembers.
* Invitations: a bit-14 certificate names the invitation-derived keys and carries what it gives. The invitee makes fresh node keys and signs its join certificate with the invitation-derived key at a rank above the invitation's; the join certificate's `By` is the invitation ID and its own rights field is ignored. The invitation counts for one machine only: of valid join certificates the lowest `(serial, check)` per invitation and then across invitations wins. It is inactive once revoked (`Invitation|Gone` later certificate), expired (from `serial + 86400`), or consumed (a valid record exists for its chosen joined node). Only nodes that belong by no other route are admitted through an invitation.
* List answers: if digests agree nothing is sent. `MeshMap.AnswerList` returns every held entry the remote list lacks or has an earlier one of; for a certificate whose `By` is an invitation identity known from a held bit-14 certificate, it also answers when the remote list has a later one (the public phrase '(of an invitation's, a later one)'). Certificates are ordered so a signer's certificate precedes certificates it signed (cycles are appended deterministically); records follow sorted by node ID. Lists carry at most 255 entries (8-bit count); `CreateList` throws above that because the public protocol defines no chunking.
* Shares: a signed grant gives exactly one target (a port on the grantor, an address behind it, or the grantor's internet exit), to one derived guest identity, for at most one day, with up to two relays and no disclosure of other machines or grants. The ledger verifies signature/owner, supports idempotent addition, one-use redemption, pending/active/expired states (valid from `serial` inclusive to `expiresAt` exclusive), revocations (including one arriving before its grant), and per-guest descriptions of only that guest's usable grants. Open data-plane connections must close when a grant is revoked; no dataplane exists in this pass.
* File store: directory 0700 and files 0600 on Unix; on Windows the directory gets a protected DACL for the current user only and files are created with a protected current-user-only DACL. If the filesystem refuses an explicit owner change on a redirected directory, the same protected current-user-only DACL is applied without changing the owner. Writes use a fresh owner-only temporary file in the same directory, `Flush(flushToDisk: true)`, then atomic `File.Move(overwrite: true)`; temporary files are removed on failure. Reads check regular-file status (not symlink/reparse point), size bounds and exact length, and zero the raw buffers afterwards. Saved nodes/owners are reloadable and byte-identical; the map container round-trips. `shares.bin` is written with the same owner-only atomic writer.

## v1 interpretations and explicit gaps

1. **Invitation/owner/share/share-file/holding-digest formats** are not specified by the public docs and are ours (see above), versioned by a leading version byte and documented so another implementation can interoperate or replace them.
2. **Regular membership first, invitation joins second.** The regular rank ladder is solved before invitation-joined members are added. Invite-joined members therefore do not retroactively authorize regular certificates. The public sentence about an owner-signed invitation's first admitted machine being 'in for good' is not implemented; an invite-joined node needs a regular certificate before it can sign regular certificates.
3. **Record `Runs`** bytes are treated as opaque program/version data; the public docs do not define their inner encoding.
4. **Equal `(number, check)` with different message bytes** is undefined upstream. v1 breaks the tie deterministically by SHA-256 of the whole message, then by message bytes, in both the reducer and the map.
5. **Map holds one message per key.** The invitation-special answer rule can send our earlier invitation-signed entry when a peer's list has a later one, but `MeshMap.AddCertificate` itself still keeps only the highest `(number, check)`; obtaining the lowest-serial join certificate for the reducer is only possible when the raw certificate set (not a collapsed map) is supplied. The reducer's invitation selection is implemented over the full certificate set.
6. **Kept certificates for inactive invitations.** The reducer keeps the holding (bit-14) certificate of expired, consumed and revoked invitations, and the holding certificate of a removed (Gone) member, so peers can observe the removal/expiry instead of resurrecting the old state; join certificates of inactive invitations are dropped. Only members and active invitations can produce new membership.
7. **Map answers do not verify signatures.** `MeshMap` is a storage/sync helper; signatures and membership are checked by the reducer. `MeshShareLine.ParseLine` does verify the grant signature and binds the secret to the guest ID. `MeshExchangeState` only decides what to send; the caller still validates every received message (signature and semantic rules) before adding it to the local map and feeding it to `MeshReducer`.
8. **Revocation scope for shares.** `ApplyRevocation` accepts a signature-valid revocation by any node for the ledger's owner, but entries are keyed by both grant ID and grantor node ID, so only the grant's own grantor can revoke that grant. A grant may name relays not verified by the ledger; establishing those relays is dataplane work.
9. **Shared secrets in managed memory.** `Dispose()` zeroes the seed buffers held by key objects and the file store zeroes raw `byte[]` buffers. Strings (base64url tokens, file paths, log messages) and GC copies cannot be zeroed in .NET; use `MeshOwnerToken`/`MeshInvitation`/`MeshShareLine` only where that is acceptable, and never log their raw values (use `MeshLogRedaction`).
10. **Unix permission paths are not exercised on a Windows test host.** This branch was built and tested on Windows (`net11.0`); the Unix 0700/0600 branches compile but should be run on Linux/macOS CI before relying on them there.
11. **Not implemented in this pass:** hole punching/NAT traversal, DHT, session transport and dataplane, live network wiring of the MAP/VIA frames and held/seen fields, control API/UI, automatic closure of open data-plane connections on revocation, chunking of held lists beyond 255 entries, invitation expiry timers/clock handling (callers pass `nowSeconds`).
12. **Offline CLI only.** `mesh init`, `identity`, `owner export`, `invite`, `join`, `status`/`show`, `members`, `record`, `map export|import|show`, and `share grant|list|revoke` read and write the local owner-only state directory; none opens a socket. Map sync is represented only by explicit `map export` / `map import` files. There is no `serve --mesh DIR` integration, no live invitation/map exchange, and no `mesh` dataplane. `--json` output and logs omit secrets, signatures and token lines; text mode can print a bearer `tsubasa-owner:`, `tsubasa-join:` or `tsubasa-share:` line unless an owner-only output file is requested. JSON errors use schema `tsubasa-sharp.mesh.error`; exit codes are 0 success, 1 operational/validation/format failure, 2 usage error.
13. **Invitation bootstrap is a manual two-file handoff.** `mesh invite` emits the bearer `tsubasa-join:` line and signs the bit-14 invitation certificate into the inviter's own map, not into the line. The inviter exports their map and passes it to `mesh join --map FILE`, or the invitee imports it later with `mesh map import`; without the bootstrap map the join is stored as pending. `mesh share grant` can only target the local node (its own port, an address behind it, or its exit); granting access to another member's port is not implemented.

## Offline CLI (`tsubasa-sharp mesh`)

`Program.cs` routes `mesh ...` to `MeshCommand.Run` before any client/server startup; `mesh --help` writes help and exits 0. All state is local. Commands and their main options:

| Command | Purpose |
| --- | --- |
| `mesh init DIR --name LABEL [--owner-token-out FILE] [--json]` (alias `new`) | Create private state (`owner.token`, `owner.pub`, `node.seed`, `map.bin`) with an owner-signed rank-1 membership and record 1. Owner token is printed only in text mode unless written to the owner-only file. |
| `mesh identity DIR [--json]` | Secret-free owner/node fingerprint, public keys and state-file presence/permission checks. |
| `mesh owner export DIR [--out FILE] [--json]` | Export the `tsubasa-owner:` token line (text to stdout, or owner-only file; `--json` requires `--out`). |
| `mesh invite DIR [--can RIGHTS] [--rank N] [--serial SEC] [--name LABEL] [--owner\|--owner-token T\|--owner-token-file FILE] [--line-out FILE] [--json] [--now SEC]` | Sign a bit-14 invitation certificate into the local map and emit a `tsubasa-join:` line. Rights: `own` (default), `server`, `all`, `none` or comma/plus-separated `relay,exit,open,leave,manage,admit`; default rank is signer rank + 1; expiry is serial + 86400. Owner signing uses `DIR/owner.token` with `--owner`; a local member signing needs `Admit`. |
| `mesh join DIR --name LABEL (--line TEXT\|--line-file FILE) [--map FILE] [--serial SEC] [--json] [--now SEC]` | Create fresh node keys and a join certificate signed by the invitation-derived key; join rank is invitation rank + 1 and rights come from the invitation. With `--map`, the inviter's exported map supplies the invitation certificate; without it the join is pending in `status`. |
| `mesh status DIR [--now SEC] [--json]` (alias `show`) | Reducer view: local membership, counts, local record version, held digest. |
| `mesh members DIR [--now SEC] [--json]` (alias `member list`) | Effective members sorted by rank then node ID with effective rights. |
| `mesh record set DIR [--version N] [--endpoint ADDR:PORT[/SEEN]]... [--neighbor NODE:RTT:LOSS:RATE:VIA]... [--wanted NODE]... [--runs HEX] [--clear-endpoints\|--clear-neighbors\|--clear-wanted] [--now SEC] [--json]` | Sign/store the local node record; omitted lists keep previous values, version must strictly increase (default old + 1). `record show DIR [--json]` verifies and prints it. Local node must be a regular non-invitation member. |
| `mesh map export DIR --out FILE [--json]`, `mesh map import DIR --file FILE [--json]`, `mesh map show DIR [--json]` | Write the version-1 map container atomically/owner-only, merge a bounded decoded container into the local map, or list entries. |
| `mesh share grant DIR TARGET [--relay NODE]... [--relays NODE,NODE] [--lifetime SEC] [--serial SEC] [--line-out FILE] [--now SEC] [--json]` | Grant one local target: `*`, `tcp:PORT`, `udp:PORT`, `ADDR:PORT`, `udp:ADDR:PORT` (ADDR is an IPv4/IPv6 literal), optionally prefixed by the local node name or ID (for example `nas:8096`, `nas:udp:53`, `nas:192.168.1.20:80`, `nas:*`). Lifetime 1..86400 seconds (default 86400); up to two relays; metadata in `shares.bin`. |
| `mesh share list DIR [--now SEC] [--active] [--json]` | Ledger states (`active`, `pending`, `expired`, `consumed`, `revoked`) without share lines or secrets. |
| `mesh share revoke DIR GRANT_ID [--serial SEC] [--json]` | Sign a revocation with the local node key; only the grant's grantor can revoke it in the ledger. |

State directory contents: `owner.token` (owner seed, secret), `owner.pub` (owner Ed25519 public key hex), `node.seed` (32-byte node seed, secret), `map.bin` (signed certificates/records, the TsubasaSharp `TSBMAP01` v1 container), and optional `shares.bin` (`TSBSHR01` v1 grant/revocation metadata). The owner-only key files are created with `MeshFileStore`; `owner.token` is absent on joined nodes, and only an owner directory can use `mesh invite --owner` or `mesh owner export`.

Typical offline flow: `mesh init root --name root --json`; `mesh invite root --can own --line-out invite.line`; `mesh map export root --out root-map.bin` (export after inviting so the map includes the invitation certificate); `mesh join laptop --name laptop --line-file invite.line --map root-map.bin`; `mesh members root`. The join defaults to pending if the bootstrap map is omitted; later `mesh map import laptop --file root-map.bin` activates it. `mesh share grant root root:443 --line-out port.line` and `mesh share list root` manage access grants on the granting node's state.

Errors: malformed usage exits 2 and writes to stderr; operational/validation errors exit 1; `--json` failures use schema `tsubasa-sharp.mesh.error`. Set `TSUBASA_MESH_DEBUG=1` to include exception details on stderr for I/O, argument and state errors. Secrets are omitted from JSON (including invitation IDs computed before zeroing the invitation secret) and from `MeshLogRedaction`-style diagnostics; text-mode token/invitation/share lines are bearer secrets.

## Deployment wire primitives and exchange state (PROTOCOL.md section 5 / 10)

These codecs live in `TsubasaSharp.Mesh` and are not yet wired into `TsubasaSharp.Protocol`'s
`TunnelFrameCodec`. The existing protocol frame parser has no typed MAP/VIA/held/seen fields;
integrating them into live tunnels remains transport work.

* **MAP (frame type `0x11`)** — `MeshMapFrameCodec`: frame bytes are `0x11` followed by zero or more `(length u16 | message[length])` items. `length == 0` terminates the message list; trailing bytes must be zero (the end of a frame may be zero padding). Messages are non-empty signed certificate/record bytes. Maximum frame is 65535 bytes, each message at most 65532 bytes, and an empty MAP frame (`11 00 00`) is valid.
* **VIA (frame type `0x12`)** — `MeshViaFrameCodec`: `0x12 | length u16 | node[8] | how u8 | datagram[length]`. `length` counts only the datagram bytes (1..65523). `how` bit 0 marks the datagram for the end that made the session; bit 1 marks it as forwarded (a forwarded datagram must not be forwarded again; `MeshViaFrame.ForwardedBy` sets bit 1 while keeping bit 0 and rejects a frame that is already forwarded). Bits above `0x03` are rejected. A non-zero node ID is required.
* **Field TLV** — `MeshFieldCodec`: `tag u8 | length u8 | value[length]`, max value 255 bytes; fields are encoded as a sequence, with the enclosing frame's field trailer (u16 total length after zero padding) applied by the existing §5 plaintext layer, not by this codec.
* **Field `0x02` seen** — `MeshSeenDeclaration`: value is `n * (tag u8 | version u16)`, with no count byte (PROTOCOL.md 5.2); tags are unique, at most 85 entries (3*85 = 255 bytes). The empty value is zero bytes, so the field TLV is `02 00`.
* **Field `0x18` held** — `MeshHeldDeclaration`: 14-byte value `version u16 | digest[8] | half u32` (the big-endian 32-bit value whose top 8 bytes are the digest).
* **Field `0x19` seen from** — `MeshSeenFromDeclaration`: `version u16 | addressLength u8 + 4-or-16-byte address | port u16` (9 or 21-byte value).
* **Declaration versions** — `MeshDeclarationVersions.IsNewer(candidate, known)` compares the signed 16-bit serial difference (`(short)(candidate - known) > 0`); `Next` wraps modulo 65536. Versions exactly half the space apart compare as not newer.
* **Exchange state** — `MeshExchangeState` implements the §10 digest-driven protocol as a transport-free helper. On a peer `held` declaration: equal digest records a baseline snapshot and returns `DigestsAgree`; without an earlier equal baseline it returns a kind-3 `MeshList` (`List`); with a baseline it returns only locally changed entries (`Changes`, certificates ordered by `OrderSignerFirst`, then records). On a peer list answer it asks `MeshMap.AnswerList` and returns missing/newer entries, or nothing. Applying received messages, validation and the retry loop stay with the caller (see `MeshExchangeTests` for the full list → answer → digest-agreement flow).

## Tests and build

```bash
dotnet build TsubasaSharp.Core.slnf -c Release
dotnet test tests/TsubasaSharp.Mesh.Tests/TsubasaSharp.Mesh.Tests.csproj -c Release
```

66 tests exist (all passing in Release on Windows, net11.0):

| File | Coverage |
| --- | --- |
| `KeyAndSigningTests.cs` | RFC 8032 Ed25519 seed/public-key/signature known answers; RFC 7748 X25519; node ID; node-pair PSK formula and symmetry; owner token; node seed sharing; certificate/record signature tamper checks. |
| `WireFormatTests.cs` | Hand-built known-answer byte layouts for certificate, record, list, invitation line, share grant and share line; digest; strict decode/truncation/tamper checks. |
| `ReducerTests.cs` | Owner-only state; attenuation and `Allow` bit; self-certificate rules; rank ladder/removal cascade; permutation/replay independence (120 permutations plus duplicates); records; stale-version bump; held list/digest. |
| `InvitationTests.cs` | Join rights/rank/expiry/revocation/consumption; lowest join selection and cross-invitation competition; forged/equal-rank/rights-ignored join certificates; helper API (`CreateInvitationCertificate`, `CreateOwnerInvitationCertificate`, `CreateJoinCertificate`). |
| `ShareLedgerTests.cs` | Share target validation and lifetimes; grant round-trips and tamper; add/describe isolation per guest; pending/active/expired/consumed states; one-use redemption and failure precedence; revocation before/after grant and after consumption; share line secret/guest binding, signature check and redaction. |
| `MapTests.cs` | Highest-version-per-key map; raw messages; merge/clone independence; 255-entry limit; reducer-result round-trip; `AnswerList` missing/higher/equal cases and the invitation-special later answer; `OrderSignerFirst` (chains, cycles, self-sign); version comparison. |
| `MeshWireTests.cs` | Hand-built known-answer bytes for MAP, VIA, held/seen/seen-from field TLVs, multi-field TLV ordering, limits (empty MAP, zero terminator/padding, max frame, max VIA datagram, max 85 seen acks, 255-byte TLV cap), forwarding rules, signed-16 version wrap comparator, and deterministic mutated-input rejection/round-trip fuzz. |
| `MeshExchangeTests.cs` | Digest agreement baseline, diverged list request/answer flow, post-agreement delta returning only changes with signer-before-signed order, no-op when nothing changed, baseline reset, unsorted/null list guards. |
| `FileStoreTests.cs` | Owner/node/map save-load round-trips; owner-only permissions (Unix mode or Windows protected DACL); atomic replacement with no temp files; bounded/malformed/trailing container rejection; duplicate-entry collapse. |
| `RedactionTests.cs` | Token redaction; `Describe` outputs never contain invitation secrets, signatures or full token payloads. |
| `FuzzTests.cs` | Deterministic random/mutated/truncated inputs for all wire decoders, map container and revocation; no unexpected exception types; decoded forms round-trip; random reducer inputs skipped/handled deterministically; mutated invitation/share lines only parse validly with signature checks. |
| `CliMeshTests.cs` | In-process `mesh` CLI end-to-end: help/usage codes and JSON errors; init/identity/members/status; record set/show/version/clear; owner and member invitations, bootstrap-map join, pending join then map import, wrong/expired invitations, rights/rank enforcement; map export/import/show; share grant/list/expired/active/revoke, secret-free JSON vs secret text lines, owner-only `--line-out`, and ownership enforcement. |
| `ShareFileTests.cs` | `shares.bin` container round-trip, deterministic ordering/deduplication, higher revocation serial wins, empty header, owner-only permissions, argument guards, truncation/trailing/bad magic/version/count rejection, forged or unsigned grants/revocations rejected on Serialize and Deserialize, and failed saves leaving no file. |

`Fixtures.cs` holds the fixed-seed test keys and builders; all tests are deterministic.
