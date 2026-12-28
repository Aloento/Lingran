# TsubasaSharp.Nodes

Independent TS1 v1 core for nodes, access credentials, manifests, local snapshots, native share URIs/QR payloads and read-only subscriptions. It references only `TsubasaSharp.Qr`; it does not use other proxy configuration formats and has no account, upload or cloud-sync surface.

The library is a data core. Scheduling, confirmation UI and changing the running policy belong to the host. Every import, read or decode returns new data and never applies it. The only files this library writes are local snapshot files when the caller explicitly calls `ConfirmAsync`.

## Schemas and codecs

All public types are in `TsubasaSharp.Nodes`.

| Document | Format tag | Codec |
|---|---|---|
| Node manifest | `ts1-manifest` | `Ts1ManifestCodec` |
| Credential document | `ts1-credentials` | `Ts1CredentialCodec` |
| Manifest plus optional credentials | `ts1-config` | `Ts1ConfigCodec` |
| Local snapshot | `ts1-snapshot` | `Ts1SnapshotCodec` |

Every document has `"format":"<tag>"` and `"version":1`. The canonical manifest shape is:

```json
{
  "format": "ts1-manifest",
  "version": 1,
  "nodes": [
    {
      "id": "node-a",
      "displayName": "Example node",
      "region": "eu-west",
      "credentialId": "cred-main",
      "endpoint": { "host": "node-a.example.test", "port": 443, "serverName": "node-a.example.test" },
      "carriers": ["quic", "t1"]
    }
  ]
}
```

`region`, `endpoint.serverName` and `carriers` are optional in JSON and omitted when absent. `Ts1NodeManifest.Create` removes exact duplicates by identifier (keeping manifest order) and rejects conflicting nodes with the same identifier. A manifest carries credential identifiers only, never tokens. `FindNode` performs an exact identifier lookup.

A credential document is `{ "format":"ts1-credentials", "version":1, "credentials":[ { "id", "label"?, "token", "expiresAt"? } ] }`. `Ts1Credential` owns a `Secret`; `Ts1Credential.FromToken` validates the opaque token first. `expiresAt` is an optional timestamp with an explicit offset, stored normalized to UTC; `IsExpired(at)` treats equality as expired. The credential `id` is a reference for nodes; a credential may be omitted when only a credential-free manifest is shared. A config document is `{ "format":"ts1-config", "version":1, "manifest": <manifest>, "credentials"?: [...] }`.

Parsing and construction are strict:

- unknown fields, duplicate JSON properties, missing required fields, values of the wrong JSON type, explicit `null` for optional fields, comments and trailing commas are rejected;
- only TS1 format tags and integer version `1` are accepted; any other version is `unsupported_version`, and other config shapes are never parsed;
- identifiers are 1-64 chars: lower-case ASCII letter/digit first, then letters, digits, `-`, `_`, `.`;
- display names are 1-80 chars, region labels up to 32, credential labels up to 80, policy revisions up to 128 and snapshot notes up to 160. These strings must already be trimmed, contain no control characters or U+2028/U+2029 and no unpaired surrogates;
- hosts are lower-case ASCII DNS names (labels 1-63, total at most 253, optional single trailing dot removed) or canonical IP literals; ports are 1-65535;
- `carriers` is ordered, at most 8 lower-case names of at most 24 chars each (`quic` and `t1` are examples, not a closed protocol set); duplicate names after case folding are rejected;
- a JSON document is at most 256 KiB before parsing, has at most 16 nesting levels, and contains at most 512 nodes or 512 credentials. Foreign-format input is rejected rather than converted.

Failures are `Ts1FormatException` with a stable `Code` and JSON `Path`. Messages are deliberately fixed: `TS1 input is invalid (<code>) at <path>.` Neither messages nor paths echo attacker-controlled field names or values, including tokens. Callers must still treat the original input and full source strings as secret when they hold credentials.

## Tokens, secrets and redaction

`Secret` is an owned UTF-8 byte buffer. Its `ToString()` is `[redacted]`, equality is constant-time and `Dispose()` zeroes the buffer; reveal operations after disposal throw. `Clone()` returns an independent owned secret. Strings produced by `RevealString`, `Ts1Credential.RevealToken`, `RevealUri` or JSON serialization cannot be zeroed by .NET: keep them only as long as needed and do not put them in logs, error messages, crash reports or diagnostics.

TS1 tokens are opaque canonical unpadded Base64url strings: at least 32 decoded bytes (43 chars) and at most 128 chars. `Ts1TokenFormat.IsValid` checks canonical form; `Encode` produces canonical text; `Decode` returns a `Secret` containing the decoded bytes. `Ts1Credential` stores the canonical text. `InMemoryCredentialStore.Set` takes ownership of a credential and zeroes/disposes the replaced credential of the same id; `TryResolveToken` returns an owned `Secret` clone. It is a process-local holder, not a persistence layer. Do not serialize credentials into snapshots, logs, crash reports or ordinary exports.

## Native share and QR

`Ts1ShareCodec.Encode(manifest, includeCredentials?)` produces `ts1://share/1/<canonical-base64url(ts1-config JSON)>`. With no second argument it is credential-free even though nodes still contain credential identifiers. Only credentials explicitly supplied in `includeCredentials` and referenced by at least one node are included; unreferenced entries are omitted and duplicate supplied ids are rejected. Supplying a credential is an explicit request to put its token in the share URI.

The returned `Ts1ShareUri` owns the full URI as a secret. `ToString()` is redacted; `RevealUri()` and `CloneUri()` are the only ways to get the payload; `Dispose()` zeroes the owned copy. `Ts1ShareCodec.Decode` accepts only this exact scheme/version, canonical Base64url and strict native TS1 config, and returns a caller-owned `Ts1ConfigDocument`. It never applies or imports anything into runtime state. Hosts must ask for explicit confirmation before using a decoded document, and must treat a credential-bearing share link or QR code as a secret.

`Ts1ShareQr` uses the retained `TsubasaSharp.Qr` encoder for terminal or PNG output (`RenderTerminal`, `RenderPng`, `SavePng`). The payload limit is 2,331 UTF-8 bytes in total. QR output and the PNG/terminal file are secret material when credentials are included; do not log or display them without the user's explicit share action.

## Read-only subscriptions

`SubscriptionReader.ReadAsync(subscriptionUri, validators?, cancellationToken?)` performs one bounded read attempt through an `ISubscriptionTransport`. `HttpSubscriptionTransport` is the default HTTPS transport: it uses GET with only `Accept: application/ts1-manifest+json`, optional `If-None-Match` and `If-Modified-Since`; it does not add `Authorization`, cookies, account state, a request body or configuration upload. It disables automatic redirects, cookies and automatic decompression by default. When supplying a custom `HttpMessageHandler`, disable automatic redirects there too so the reader can enforce its own limit.

Usage for a caller-owned last-good subscription:

```csharp
using var transport = new HttpSubscriptionTransport();
var reader = new SubscriptionReader(transport);
SubscriptionValidators validators = SubscriptionValidators.None;
SubscriptionReadResult result = await reader.ReadAsync(subscriptionUri, validators, cancellationToken);
if (result.Outcome == SubscriptionFetchOutcome.Fetched)
{
    // result.Manifest is fully validated; replace last-good only after confirmation.
    lastGoodManifest = result.Manifest;
}
// On NotModified, keep the existing manifest. In both cases retain result.Validators for the next read.
// On failure keep both the previous manifest and previous validators.
validators = result.Validators;
```

The reader is a single call, not a scheduler. The host owns a subscription list and scheduling. A fetched manifest returns a new immutable value; 304 returns `Outcome = NotModified` and `Manifest = null`, so the caller keeps its existing last-good manifest. Existing subscriptions can be revalidated without touching the running policy. On 200 the returned validators replace the old ones; on 304 a response ETag/Last-Modified overrides the carried value and missing values are retained from the previous validators. A validator is never forwarded across a redirect. A 304 without validators fails closed, as does a 200 without a body or with a disallowed content type.

Defaults and limits: per-exchange request timeout 15 s (must be >0 and at most 10 min), maximum body 256 KiB (1 to 256 KiB), at most 3 redirects (0-5), HTTPS only unless `AllowInsecureLoopbackHttp` explicitly allows plain HTTP for loopback hosts. Redirects accept only the reader's URI policy; userinfo and fragments are rejected; absolute and relative `Location` values are bounded by the same policy. Accepted response media type is exactly `application/ts1-manifest+json`, optionally with one `charset=utf-8` parameter. Read is incremental and stops at the byte budget. The URL is kept out of error text; `SubscriptionTransportRequest.ToString()` is redacted and `SubscriptionReadResult.ToString()` reports counts only.

Stable failure codes in `SubscriptionReadException.Code`: `invalid_subscription_uri`, `insecure_scheme`, `uri_too_long`, `transport_error`, `timeout`, `too_many_redirects`, `invalid_redirect`, `unexpected_status`, `unexpected_not_modified`, `missing_body`, `response_too_large`, `unsupported_content_type`, `body_read_error`. Malformed or unsupported manifest content surfaces as the corresponding `Ts1FormatException` `Code`/`Path`. Errors carry no URL, ETag or body content. Cancellation requested by the caller is rethrown rather than converted to `timeout`.

`Ts1NodeGrouper.Group(nodes)` returns immutable region groups: region matching is case-insensitive, groups sort ordinally and ungrouped nodes come last; members sort by display name (case-insensitive, then ordinal) and identifier. Duplicate nodes are retained, input is not mutated, and an equal region spelled with different casing uses the ordinal-smallest spelling as its group label so the result does not depend on input order.

## Local snapshots

`Ts1SnapshotStore` is an append-only directory of checksummed immutable snapshots. Each snapshot contains the full validated manifest and an optional opaque `Ts1PolicyBinding` (revision + lowercase SHA-256) as one unit; it never contains tokens, credential documents, subscription URLs, validators, share URIs, auth headers, policy bodies or runtime health. `Ts1PolicyBinding.FromPolicyBytes` computes the fingerprint; the policy core maps its compiled snapshot as `binding.Revision = snapshot.Revision`, `binding.Sha256 = snapshot.Fingerprint` (for that source both values are the same lowercase hash). This library does not reference `TsubasaSharp.Policy` and never interprets either value.

```csharp
var store = new Ts1SnapshotStore(snapshotDirectory);
Ts1SnapshotPreview preview = await store.ProposeAsync(manifest, policyBinding, note, ct);
// Show preview.Comparison / preview.Candidate and ask the user before confirming.
Ts1Snapshot committed = await store.ConfirmAsync(preview, ct);
```

- `ProposeAsync` builds a complete candidate and comparison without writing. `ConfirmAsync` is the explicit confirmation; it rechecks the base sequence and checksum after taking a process gate and an exclusive lock file. A changed base, reused preview or existing destination fails with `sequence_conflict`; a preview from another store instance fails with `preview_mismatch`.
- `ConfirmAsync` writes a same-directory temporary file with create-new, writes/flushed it to disk, then uses `File.Move(..., overwrite:false)` to publish `snapshot-00000001.json`-style names. A crash leaves either no snapshot or one complete file; stray temporary files are ignored by reads. Sequence gaps, truncated files, modified content and checksum mismatches fail closed as `corrupt`.
- `ListAsync`/`GetAsync`/`GetCurrentAsync` read snapshots; `CompareAsync(from, to)` and `CompareWithEmptyAsync(to)` report added/removed/changed nodes (displayName, region, credentialId, endpoint, carriers in fixed order), unchanged count and whether the policy binding changed. Sequence, time, note and rollback metadata are not content changes.
- `ProposeRollbackAsync(targetSequence, note?)` creates a new next-sequence candidate that copies the target's manifest and policy binding and records `RollbackTarget`. Confirm appends it; older files are never rewritten. Rolling back to the current version is rejected, as are missing or future targets.
- `Note` is optional persisted user text (already-trimmed printable, at most 160 chars). Do not put credentials or URLs in it. `RollbackTarget` is also persisted.
- To apply, the host must use the confirmed snapshot's manifest and policy binding together in its own atomic policy switch, and revert to last-good on failure. This library's atomicity ends at the published snapshot file; it does not change a running policy or provide half-applied switching.

The store is local-only and single-writer by construction (in-process gate plus cross-process `FileShare.None` lock wait up to 10 s). Optimistic conflicts are expected under concurrent writers. Snapshot serialization is canonical UTF-8 JSON with a lower-case SHA-256 `checksumSha256` over the body; parsing rejects unknown fields and any mutated field.

## Integration boundary

- `TsubasaSharp.Session` receives only node endpoint/carrier/credential data. Carrier names are opaque strings here and should be mapped by composition to the session runtime's carrier enum; the recommended contract is `quic` and `t1`.
- `TsubasaSharp.Policy` is not referenced. Persist only its opaque binding values if a snapshot should be tied to compiled policy; never persist an in-process generation or policy body in this schema.
- No code here schedules fetches, writes subscription registries, opens sockets in tests, registers accounts, performs uploads or changes runtime policy. Hosts own scheduling, user confirmation and the last-good runtime switch.
- This module accepts only TS1. It does not import Clash, multi-protocol or other proxy configuration.
