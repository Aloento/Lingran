# TsubasaSharp.Mesh — migration status

The Mesh library is preserved for the v1.0.0 migration because identity, keys, membership, invitations, sharing grants, deterministic reduction and ledgers are required product capabilities. It is an in-progress module and is **outside the current solution**; it does not compile until the v1 Mesh wire and state specifications are designed and wired in.

## Phase 0 removals

The former v313.05 section 10 wire implementation was removed as part of the v1.0.0 initial cleanup. This includes certificate, record, list, map, share, exchange and raw-message codecs, wire-format constants and framing helpers, and their tests, fixtures and vectors. The Mesh test project was deleted with them. No legacy wire path, compatibility mode or fallback remains.

## What remains in source

- Mesh identity, key derivation and signing primitives.
- Membership and invitation domain records (including invitation creation paths that still need migration to new certificate formatting).
- Sharing domain records, key derivation and ledger types (their verification and id helpers still call removed codecs).
- Owner/node key-file storage and log-redaction types, partially migrated.
- Format/exception helpers that still need edits to remove stale specification references.

Several files therefore reference removed codec types and intentionally fail to build. They are preserved as the starting point for the new TS1-based design, not as a usable library. The CLI Mesh commands and live runtime also remain outside the current build and require migration.

The design must not restore the removed v313.05 wire codecs. New specifications, provenance review and functional comparison tests are prerequisites for bringing Mesh back into `TsubasaSharp.slnx` and `TsubasaSharp.Core.slnf`.
