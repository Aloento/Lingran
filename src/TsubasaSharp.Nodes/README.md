# TsubasaSharp.Nodes

**TS1 node data: manifests, credentials, and local snapshots.**

This is the data core for TS1 v1 node descriptions. It parses, validates, and compares node data, and can write an explicitly confirmed local snapshot. It does not run a proxy, change policy, schedule work, or persist credentials. Every import and decode returns new data; nothing is applied to a running host until the caller decides to do so.

## Overview

| | |
| --- | --- |
| **Document formats** | TS1 manifest, credentials, combined config, and local snapshot (`version: 1` each) |
| **Dependencies** | None outside the .NET base class library; no other proxy configuration formats |
| **Persistence** | Caller-confirmed snapshot files via `Ts1SnapshotStore`; no credential persistence |
| **Network** | None: no sockets, fetches, or account or cloud sync |
| **This library does not** | Schedule work, change runtime policy, hold accounts, upload data, or dial nodes |

## Capabilities

- **Strict TS1 codecs.** Four versioned document formats with canonical JSON, bounded input, precise diagnostics, and no foreign-format conversion.
- **Opaque credentials.** Owned `Secret` buffers, redacted display, constant-time comparison, and an in-memory store.
- **Local snapshots.** Checksummed, append-only manifest history with policy bindings, preview/confirm, comparison, and rollback proposals.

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

A credential document is `{ "format":"ts1-credentials", "version":1, "credentials":[ { "id", "label"?, "token", "expiresAt"? } ] }`. `Ts1Credential` owns a `Secret`; `Ts1Credential.FromToken` validates the opaque token first. `expiresAt` is an optional timestamp with an explicit offset, normalized to UTC; `IsExpired(at)` treats equality as expired. A credential `id` is a reference for nodes. A config document is `{ "format":"ts1-config", "version":1, "manifest": <manifest>, "credentials"?: [...] }`.

Parsing and construction are strict:

- Unknown fields, duplicate JSON properties, missing required fields, wrong JSON types, explicit `null` for optional fields, comments, and trailing commas are rejected.
- Only TS1 tags with integer version `1` are accepted; `unsupported_version` is reported for other versions, and foreign configuration shapes are never parsed.
- Identifiers are 1–64 characters: a lowercase ASCII letter or digit, then letters, digits, `-`, `_`, `.`. Display names are 1–80 characters; region labels are up to 32, credential labels up to 80, policy revisions up to 128, and snapshot notes up to 160. Text must already be trimmed and contain no control characters, U+2028/U+2029, or unpaired surrogates.
- Hosts are lowercase ASCII DNS names or canonical IP literals; ports are 1–65535. `carriers` is an ordered list of at most 8 lowercase names of up to 24 characters; duplicates after case folding are rejected.
- A JSON document is at most 256 KiB before parsing, has at most 16 nesting levels, and contains at most 512 nodes or 512 credentials.

Failures are `Ts1FormatException` with a stable `Code` and JSON `Path`. Messages use a fixed form: `TS1 input is invalid (<code>) at <path>.` Neither messages nor paths echo attacker-controlled field names or values, including tokens. Callers must still treat the input and full source strings as secret when they hold credentials.

## Tokens, secrets, and redaction

`Secret` is an owned UTF-8 byte buffer. Its `ToString()` is `[redacted]`, equality is constant-time, and `Dispose()` zeroes the buffer; reveal operations after disposal throw. `Clone()` returns an independent owned secret. Strings from `RevealString`, `Ts1Credential.RevealToken`, or JSON serialization cannot be zeroed by .NET: keep them only as long as needed and never put them in logs, error messages, crash reports, or diagnostics.

TS1 tokens are canonical unpadded Base64url strings of at least 32 decoded bytes (43 characters) and at most 128 characters. `Ts1TokenFormat.IsValid`, `Encode`, and `Decode` check and convert the canonical form. `InMemoryCredentialStore.Set` takes ownership of a credential and disposes the replaced one for the same id; `TryResolveToken` returns an owned `Secret` clone. It is a process-local holder, not a persistence layer. Do not serialize credentials into snapshots, logs, crash reports, or ordinary exports.

## Local snapshots

`Ts1SnapshotStore` is an append-only directory of checksummed, immutable snapshots. Each snapshot contains a full validated manifest and an optional opaque `Ts1PolicyBinding` (revision plus lowercase SHA-256) as one unit. It never contains tokens, credential documents, authorization headers, policy bodies, or runtime health. `Ts1PolicyBinding.FromPolicyBytes` computes the fingerprint; the policy core maps its compiled snapshot as `binding.Revision = snapshot.Revision` and `binding.Sha256 = snapshot.Fingerprint` (both are the same lowercase hash). This library never references `TsubasaSharp.Policy` or interprets either value.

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

- **No runtime authority.** Imports, reads, and decodes are values only. No code here schedules work, opens sockets, registers accounts, uploads data, or changes runtime policy.
- **No credential persistence.** Snapshots contain manifests and bindings only. Credential documents and tokens stay in memory.
- **TS1 only.** Clash, multi-protocol, and other proxy configuration formats are rejected rather than converted. Carrier labels are opaque; this library does not decide whether the runtime supports one.
- **Host-owned confirmation.** Node import, snapshot confirm, and policy activation each require a host-level user decision and a last-good rollback path. This library supplies previews and immutable candidates, not approval UI.
- **Privacy by construction.** Diagnostics do not echo input. `Secret` display forms are redacted by default; any call to `RevealString` or `RevealToken` returns ordinary .NET strings that stay sensitive.

## Verification and current status

```bash
dotnet build src/TsubasaSharp.Nodes/TsubasaSharp.Nodes.csproj --nologo
dotnet test tests/TsubasaSharp.Nodes.Tests/TsubasaSharp.Nodes.Tests.csproj -c Release --nologo
```

Tests cover format and codec boundaries, token and credential redaction, snapshot sequencing, conflicts, checksums, rollback proposals, and Desktop import/snapshot round-trips. No external service, account, or credential is used.

## Related documentation

- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — the broader typed client schema that hosts may compile from validated node data.
- [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) — the runtime composition that consumes node endpoints and credentials.
- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — policy compilation and the binding semantics referenced by snapshots.
- [TsubasaSharp.Cli](../TsubasaSharp.Cli/README.md) — explicit host import and confirmation flows.
