# TsubasaSharp.Nodes

**TS1 node data: manifests, credentials, shares, read-only subscriptions, and local snapshots.**

This is the data core for TS1 v1 node descriptions. It parses, validates, and compares node data, and can write an explicitly confirmed local snapshot. It does not run a proxy, change policy, schedule work, or persist credentials. Every import and decode returns new data; nothing is applied to a running host until the caller decides to do so.

## Overview

| | |
| --- | --- |
| **Document formats** | TS1 manifest, credentials, combined config, and local snapshot (`version: 1` each) |
| **Dependencies** | `TsubasaSharp.Qr` only; no other proxy configuration formats |
| **Persistence** | Caller-confirmed snapshot files via `Ts1SnapshotStore`; no credential persistence |
| **Network** | Optional one-shot subscription fetch through an injected transport; no account or cloud sync |
| **This library does not** | Schedule subscriptions, change runtime policy, hold accounts, upload data, or dial nodes |

## Capabilities

- **Strict TS1 codecs.** Four versioned document formats with canonical JSON, bounded input, precise diagnostics, and no foreign-format conversion.
- **Opaque credentials.** Owned `Secret` buffers, redacted display, constant-time comparison, and an in-memory store.
- **Native sharing.** Credential-free or explicitly credential-bearing `ts1://` URIs, with terminal and PNG QR output.
- **Read-only subscriptions.** One bounded conditional GET with ETag/Last-Modified handling and a caller-owned last-good manifest.
- **Local snapshots.** Checksummed, append-only manifest history with policy bindings, preview/confirm, comparison, and rollback proposals.
- **Grouping.** Immutable, deterministic region groups for display.

## Documents and codecs

| Document | Format tag | Codec |
| --- | --- | --- |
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
      "carriers": ["t1"]
    }
  ]
}
```

`region`, `endpoint.serverName`, and `carriers` are optional and omitted when absent. `Ts1NodeManifest.Create` removes exact duplicate identifiers (keeping manifest order), rejects conflicting nodes with the same identifier, and `FindNode` performs an exact lookup. A manifest stores credential identifiers only, never tokens. Carrier names are opaque labels to this library; the host maps them to the carriers its session runtime supports.

A credential document is `{ "format":"ts1-credentials", "version":1, "credentials":[ { "id", "label"?, "token", "expiresAt"? } ] }`. `Ts1Credential` owns a `Secret`; `Ts1Credential.FromToken` validates the opaque token first. `expiresAt` is an optional timestamp with an explicit offset, normalized to UTC; `IsExpired(at)` treats equality as expired. A credential `id` is a reference for nodes; credential-free manifests may be shared on their own. A config document is `{ "format":"ts1-config", "version":1, "manifest": <manifest>, "credentials"?: [...] }`.

Parsing and construction are strict:

- Unknown fields, duplicate JSON properties, missing required fields, wrong JSON types, explicit `null` for optional fields, comments, and trailing commas are rejected.
- Only TS1 tags with integer version `1` are accepted; `unsupported_version` is reported for other versions, and foreign configuration shapes are never parsed.
- Identifiers are 1–64 characters: a lowercase ASCII letter or digit, then letters, digits, `-`, `_`, `.`. Display names are 1–80 characters; region labels are up to 32, credential labels up to 80, policy revisions up to 128, and snapshot notes up to 160. Text must already be trimmed and contain no control characters, U+2028/U+2029, or unpaired surrogates.
- Hosts are lowercase ASCII DNS names or canonical IP literals; ports are 1–65535. `carriers` is an ordered list of at most 8 lowercase names of up to 24 characters; duplicates after case folding are rejected.
- A JSON document is at most 256 KiB before parsing, has at most 16 nesting levels, and contains at most 512 nodes or 512 credentials.

Failures are `Ts1FormatException` with a stable `Code` and JSON `Path`. Messages use a fixed form: `TS1 input is invalid (<code>) at <path>.` Neither messages nor paths echo attacker-controlled field names or values, including tokens. Callers must still treat the input and full source strings as secret when they hold credentials.

## Tokens, secrets, and redaction

`Secret` is an owned UTF-8 byte buffer. Its `ToString()` is `[redacted]`, equality is constant-time, and `Dispose()` zeroes the buffer; reveal operations after disposal throw. `Clone()` returns an independent owned secret. Strings from `RevealString`, `Ts1Credential.RevealToken`, `RevealUri`, or JSON serialization cannot be zeroed by .NET: keep them only as long as needed and never put them in logs, error messages, crash reports, or diagnostics.

TS1 tokens are canonical unpadded Base64url strings of at least 32 decoded bytes (43 characters) and at most 128 characters. `Ts1TokenFormat.IsValid`, `Encode`, and `Decode` check and convert the canonical form. `InMemoryCredentialStore.Set` takes ownership of a credential and disposes the replaced one for the same id; `TryResolveToken` returns an owned `Secret` clone. It is a process-local holder, not a persistence layer. Do not serialize credentials into snapshots, logs, crash reports, or ordinary exports.

## Native share and QR

`Ts1ShareCodec.Encode(manifest, includeCredentials?)` produces `ts1://share/1/<canonical-base64url(ts1-config JSON)>`. With no second argument it is credential-free even though nodes retain credential identifiers. Only credentials explicitly supplied in `includeCredentials` and referenced by at least one node are included; unreferenced entries are omitted, and duplicate supplied ids are rejected. Supplying a credential is an explicit request to put its token in the share URI.

The returned `Ts1ShareUri` owns the full URI as a secret. `ToString()` is redacted; `RevealUri()` and `CloneUri()` are the only ways to get the payload, and `Dispose()` zeroes the owned copy. `Ts1ShareCodec.Decode` accepts only this scheme/version, canonical Base64url, and strict TS1 config, and returns a caller-owned `Ts1ConfigDocument`. It never applies or imports into runtime state: the host must get explicit confirmation and treat a credential-bearing link or QR code as a secret. `Ts1ShareQr` renders terminal or PNG output (`RenderTerminal`, `RenderPng`, `SavePng`); payloads are limited to 2,331 UTF-8 bytes, and output is secret material when credentials are included.

## Read-only subscriptions

`SubscriptionReader.ReadAsync(subscriptionUri, validators?, cancellationToken?)` performs one bounded read through an `ISubscriptionTransport`. The default `HttpSubscriptionTransport` issues a GET with only `Accept: application/ts1-manifest+json`, optional `If-None-Match` and `If-Modified-Since`; it adds no `Authorization`, cookies, account state, body, or configuration upload. Automatic redirects, cookies, and decompression are disabled by default; a custom `HttpMessageHandler` must also disable automatic redirects so the reader can enforce its own limit.

```csharp
using var transport = new HttpSubscriptionTransport();
var reader = new SubscriptionReader(transport);
SubscriptionValidators validators = SubscriptionValidators.None;
SubscriptionReadResult result = await reader.ReadAsync(subscriptionUri, validators, cancellationToken);
if (result.Outcome == SubscriptionFetchOutcome.Fetched)
{
    // Fully validated and immutable. Replace last-good only after confirmation.
    lastGoodManifest = result.Manifest;
}
// NotModified returns Manifest = null; keep the existing manifest.
// On success or NotModified, keep result.Validators for the next read.
// On failure, keep both the previous manifest and the previous validators.
validators = result.Validators;
```

The reader is a single call, not a scheduler: the host owns subscription lists, scheduling, and confirmation. A fetched manifest is a new immutable value. On `304`, `Outcome` is `NotModified` and `Manifest` is `null`; on `200`, the returned validators replace the old ones. On `304` a response ETag or Last-Modified overrides the carried value, while missing values are retained. Validators are never forwarded across a redirect. A `304` without validators fails closed, as do a `200` without a body or with a disallowed content type.

Defaults and limits: 15 s per-exchange timeout (up to 10 min), 256 KiB maximum body (1–256 KiB), at most 3 redirects (0–5), and HTTPS only unless `AllowInsecureLoopbackHttp` explicitly permits plain HTTP for loopback hosts. Userinfo and fragments are rejected; redirects, absolute or relative, are bounded by the same URI policy. The accepted media type is exactly `application/ts1-manifest+json`, optionally with one `charset=utf-8` parameter. Reading is incremental and stops at the byte budget. URLs stay out of error text; `SubscriptionTransportRequest.ToString()` is redacted and `SubscriptionReadResult.ToString()` reports counts only.

Stable failure codes in `SubscriptionReadException.Code`: `invalid_subscription_uri`, `insecure_scheme`, `uri_too_long`, `transport_error`, `timeout`, `too_many_redirects`, `invalid_redirect`, `unexpected_status`, `unexpected_not_modified`, `missing_body`, `response_too_large`, `unsupported_content_type`, and `body_read_error`. Malformed or unsupported manifest content surfaces as the corresponding `Ts1FormatException` `Code` and `Path`. Errors carry no URL, ETag, or body content. Caller cancellation is rethrown rather than converted to `timeout`.

`Ts1NodeGrouper.Group(nodes)` returns immutable region groups: matching is case-insensitive, groups sort ordinally, and ungrouped nodes come last. Members sort by display name (case-insensitive, then ordinal) and identifier. Duplicate nodes are retained, input is not mutated, and a region spelled with different casing takes the ordinal-smallest spelling as its label, so the result does not depend on input order.

## Local snapshots

`Ts1SnapshotStore` is an append-only directory of checksummed, immutable snapshots. Each snapshot contains a full validated manifest and an optional opaque `Ts1PolicyBinding` (revision plus lowercase SHA-256) as one unit. It never contains tokens, credential documents, subscription URLs, validators, share URIs, authorization headers, policy bodies, or runtime health. `Ts1PolicyBinding.FromPolicyBytes` computes the fingerprint; the policy core maps its compiled snapshot as `binding.Revision = snapshot.Revision` and `binding.Sha256 = snapshot.Fingerprint` (both are the same lowercase hash). This library never references `TsubasaSharp.Policy` or interprets either value.

```csharp
var store = new Ts1SnapshotStore(snapshotDirectory);
Ts1SnapshotPreview preview = await store.ProposeAsync(manifest, policyBinding, note, ct);
// Show preview.Comparison and preview.Candidate; ask the user before confirming.
Ts1Snapshot committed = await store.ConfirmAsync(preview, ct);
```

- `ProposeAsync` builds a complete candidate and comparison without writing. `ConfirmAsync` is the explicit confirmation: it rechecks the base sequence and checksum under a process gate and exclusive lock file. A changed base, reused preview, or existing destination fails with `sequence_conflict`; a preview from another store instance fails with `preview_mismatch`.
- `ConfirmAsync` writes a same-directory temporary file with create-new, flushes it to disk, then publishes `snapshot-00000001.json`-style names with `File.Move(..., overwrite: false)`. A crash leaves either no snapshot or one complete file; stray temporary files are ignored by reads. Sequence gaps, truncated files, modified content, and checksum mismatches fail closed as `corrupt`.
- `ListAsync`, `GetAsync`, and `GetCurrentAsync` read snapshots. `CompareAsync(from, to)` and `CompareWithEmptyAsync(to)` report added, removed, and changed nodes (display name, region, credential id, endpoint, carriers in fixed order), unchanged count, and whether the policy binding changed. Sequence, time, note, and rollback metadata are not content changes.
- `ProposeRollbackAsync(targetSequence, note?)` creates a new next-sequence candidate that copies the target's manifest and policy binding and records `RollbackTarget`. Confirming appends it; older files are never rewritten. Rolling back to the current version is rejected, as are missing or future targets.
- `Note` is optional persisted user text: already-trimmed printable text of at most 160 characters. Do not put credentials or URLs in it. `RollbackTarget` is persisted too.
- To apply, the host must use the confirmed snapshot's manifest and policy binding together in its own atomic policy switch, reverting to last-good on failure. This library's atomicity ends at the published file; it does not change a running policy or provide half-applied switching.

The store is local-only and single-writer by construction: an in-process gate plus a cross-process `FileShare.None` lock wait of up to 10 s. Optimistic conflicts are expected with concurrent writers. Snapshots are canonical UTF-8 JSON with a lowercase SHA-256 `checksumSha256` over the body; parsing rejects unknown fields and any mutated field.

## Security and boundaries

- **No runtime authority.** Imports, reads, and decodes are values only. No code here schedules fetches, writes subscription registries, opens sockets, registers accounts, uploads data, or changes runtime policy.
- **No credential persistence.** Snapshots contain manifests and bindings only. Credential documents and tokens stay in memory or in explicit share material chosen by the user.
- **TS1 only.** Clash, multi-protocol, and other proxy configuration formats are rejected rather than converted. Carrier labels are opaque; this library does not decide whether the runtime supports one.
- **Host-owned confirmation.** Share import, subscription updates, snapshot confirm, and policy activation each require a host-level user decision and a last-good rollback path. This library supplies previews and immutable candidates, not approval UI.
- **Privacy by construction.** Diagnostics do not echo input. `Secret`, `Ts1ShareUri`, and transport request display forms are redacted by default; any call to `Reveal…` returns ordinary .NET strings that stay sensitive.

## Verification and current status

```bash
dotnet build src/TsubasaSharp.Nodes/TsubasaSharp.Nodes.csproj --nologo
dotnet test tests/TsubasaSharp.Nodes.Tests/TsubasaSharp.Nodes.Tests.csproj -c Release --nologo
```

Tests cover format and codec boundaries, token and credential redaction, share URI and QR payload limits, subscription transport conditions and failures, snapshot sequencing, conflicts, checksums, rollback proposals, and deterministic grouping. No external service, account, or credential is used.

## Related documentation

- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — the broader typed client schema that hosts may compile from validated node data.
- [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) — the runtime composition that consumes node endpoints and credentials.
- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — policy compilation and the binding semantics referenced by snapshots.
- [TsubasaSharp.Cli](../TsubasaSharp.Cli/README.md) — explicit host import and confirmation flows.
