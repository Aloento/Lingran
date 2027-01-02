# Lingran Anti-Detection Probe Harness

Offline, repeatable C# probe/evidence harness for the anti-detection matrix. It is a loopback/static baseline, **not** a public-network red-team measurement, long-duration passive capture, or C1 result.

## Run

```powershell
C:/Users/Aloento/.dotnet/dotnet.exe run --project tests/Lingran.AntiDetection.Harness -- --out docs/evidence/anti-detection-baseline.json --timeout-seconds 120
```

Exit codes: `0` manifest written with all security gates pass (parity gaps do not fail the run); `2` security gate fail or unknown; `1` fatal/CLI error. The manifest contains generated UTC time, git branch/commit/dirty-tracked flag, OS/runtime/TLS backend, every probe with expected/observed/details/evidence refs, and a summary.

## What it exercises

- Real loopback ASP.NET Core/Kestrel `CoverServer` with a generated test PKI, TLS, HTTP/1.1 and HTTP/2.
- Real `TlsTcpServer` listener (loopback) with the same test leaf certificate and in-memory bearer token store.
- Real `StreamCoreUdpServer` loopback listener with the built-in cookie handshake server and session callback.
- In-memory `FastTcpAppearanceServer` pseudo-TCP shim (no raw packet device); unauthenticated TLS/HTTP2 flow is relayed to the real Kestrel cover endpoint.
- Static constant/byte checks against current source and source-audit observations.

No public-network sockets are opened, no raw packet capture device or external binary is used, no real certificates/keys or IPs are committed. The only loopback addresses are `127.0.0.1`/RFC 5737 `10.77.0.1–2` test literals.

## Probe groups

- `STAT-*`: static wire/configuration observations of the current implementation baseline.
- `INFRA-COVER-01`: real Kestrel cover TLS+HTTP/2 `/` baseline.
- `PAR-*`: cover parity gates (expected gap = fail). These drive the anti-detection backlog; failures are not security bypasses.
- `SEC-*`: negative controls (plain HTTP, TLS1.2, bad ALPN, wrong token, malformed/unknown paths, replay, forged cookies, wrong record-look key, native LRUD matcher, concurrent probes). These must pass.
- `OBS-*`: measured shape observations (plaintext UDP Retry/Accept, TLS ClientHello to UDP, FastTCP SYN-ACK fields, record-look shape).

## Windows 10 caveat

The baseline host is Windows 10 (build 19045); Schannel has no native TLS 1.3 client. The harness enables TLS 1.2+1.3 on the real Kestrel test listener and uses the platform client for the cover baseline (TLS 1.2). The tunnel listener uses the portable TLS 1.3 stack. `PAR-TLS-01` is therefore `unknown` on this host because the portable client verifies trust but does not expose the peer leaf and platform TLS 1.3 client handshake fails. This is explicitly recorded in the manifest, not converted into a pass.

## Target contract (current design only)

Per lead: Lingran v1 has no historical-version compatibility. The harness must only verify the current design, with no legacy compatibility branches or old-version comparisons:

- **StreamCore**: v3 datagram kind `0x27`, same socket/5-tuple, control plane v2; no LRUD, no v1 compatibility, old requests rejected.
- **TLS-TCP**: unauthenticated and plain-HTTP probes transparently fall back to the real Kestrel cover; ALPN aligned to `[h2, http/1.1]` and no-ALPN behavior aligned.
- **FastTCP**: appearance/cover parity.

The committed baseline was measured on `origin/main` `e6f613a6` before the anti-streamcore/anti-front implementations landed. Once those branches push, this harness is rebased and its old-contract probes are replaced by checks for the contract above.
