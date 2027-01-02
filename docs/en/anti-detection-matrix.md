# Anti-Detection Matrix and Alignment Gap Report — Baseline 0

Status: **offline baseline only** on `e6f613a6` (pre anti-streamcore/anti-front implementation). This is not public-network red-team evidence, not long-duration passive capture, not a 3×3 frozen-sample package, and does not claim C1.

- Measurement: `2027-01-02T20:18:15Z` (UTC), harness `Lingran.AntiDetection.Harness` 1.0.0.0.
- Environment: Microsoft Windows 10.0.19045 x64, .NET 11.0.1; public network not used; raw packet device not used.
- Manifest: [docs/evidence/anti-detection-baseline.json](../evidence/anti-detection-baseline.json) (39 checks: **31 pass / 7 fail / 1 unknown**; security gates 17, failures 0; parity 10, matches 2, gaps 7, unknown 1; observations 12).
- Harness: [tests/Lingran.AntiDetection.Harness/README.md](../../tests/Lingran.AntiDetection.Harness/README.md). Run: `C:/Users/Aloento/.dotnet/dotnet.exe run --project tests/Lingran.AntiDetection.Harness -- --out docs/evidence/anti-detection-baseline.json`.
- Win10 caveat: Schannel has no native TLS 1.3 client, so `PAR-TLS-01` (peer certificate SHA parity) is **unknown**, not pass. The test-only Kestrel fixture enables TLS 1.2+1.3 with `AntiDetectionEligible=false` so the real cover can be reached on this host; this is a host limitation, not Lingran compatibility policy. Product target is TLS 1.3 only.

## Current design contract to verify (lead decision)

The new design has no historical-version compatibility: no legacy/LRAQ/LRUD/v1/old-handshake branches, no old config migration or aliases.

- **StreamCore**: v3 datagram kind `0x27`, same socket/5-tuple, control plane v2; no LRUD, no v1 compatibility, old requests rejected.
- **TLS-TCP**: unauthenticated and plain-HTTP probes transparently fall back to the real Kestrel cover; ALPN aligned to `[h2, http/1.1]` and no-ALPN behavior aligned; TLS 1.3 only.
- **FastTCP**: appearance/cover parity, current design only (legacy SYN-token/kind-253 and blind raw profile removed).

Peers had not pushed those implementations when this baseline was produced; this report is the honest "before" state and will be regenerated after rebasing.

## Passive DPI and active probe matrix

### Carrier transport surfaces

| Surface / probe | StreamCore | TLS-TCP | FastTCP | Baseline evidence |
| --- | --- | --- | --- | --- |
| Native transport | UDP (and native raw datagrams on shared socket) | TCP | TCP-like pseudo packets (user-space) | STAT-01/03/05/07 |
| Real TLS 1.3 / certificate / SNI / ALPN | Plaintext admission happens **before** TLS; target v3 must align | TLS 1.3, ALPN `h2` only today; same test cert configured; peer leaf not observable on Win10 | No native TLS handshake for tunnel; unauth flow is relayed to real Kestrel cover | INFRA-COVER-01, PAR-TLS-01 unknown, PAR-ALPN-01 fail, OBS-TLS-01 |
| Unauthenticated HTTP/2 GET `/` | Not served (not QUIC/HTTP3; no HTTP behavior) | **Closes without cover response** (cover: HTTP/2 200, 4931 B, marker true) | **Pass**: TLS1.3/HTTP2 through appearance engine returns cover 200 with same body hash; 0 tunnel sessions | PAR-H2-01 fail, PAR-FTCP-01 pass |
| Unknown path / plaintext / malformed probes | UDP drops bad magic/version/kind/cookie/HTTP; no response | Unknown path: cover 404 vs tunnel EOF; plaintext HTTP: both silent; arbitrary post-TLS bytes: cover 17-byte GOAWAY vs tunnel 0 bytes | Wrong-key TLS-record-shaped payload goes to cover backend, 0 accepted sessions | PAR-H2-02, PAR-PLAIN-01, PAR-H1-01, PAR-POST-TLS-01 fail; SEC-COVER-01 pass; SEC-FTCP-02 pass |
| Auth after TLS? | No: 56-byte Retry and 88-byte Accept are plaintext UDP control frames before TLS | Today tunnel reads a post-TLS LRAQ frame/rejects with one byte `0x01` (legacy path; being removed); target must not expose a protocol oracle | No admission in public profile for unauth; wrong key routed to cover | OBS-UDP-01/02; SEC-TCP-01..08; STAT-06 |
| Replay / wrong token / concurrency | Forged cookie silently dropped; valid cookie creates one session; native LRUD unknown association no reply | Wrong token one reject byte; malformed no reply; valid token accepted; replay inside mux protocol violation; 8 concurrent wrong-token attempts all rejected 8/8, errors 0 | Unknown flow ACK+payload gets RST; no session | SEC-TCP-04..08, SEC-UDP-03/04, SEC-FTCP-01 |
| Shared vs dedicated port distinguishability | UDP listener is a separate port; native raw datagram fallback requires distinct port; TLS-TCP fallback shares numeric port with StreamCore UDP | Dedicated TCP port; cover port is independent | Raw FastTCP requires distinct TCP port (default `port+1`) and its own TUN/WinDivert device | STAT-07, STAT-08 (source audit + existing docs) |
| FastTCP TCP appearance fields/timing | n/a | n/a | SYN-ACK templates: Linux/Windows, TTL 64, IPv4 ID 0, DF set, standard options (MSS/WS/SACK/TS), ack=ISN+1; synthetic user-space code, not measured timing | OBS-FTCP-01 pass, SEC-FTCP-01 pass, STAT-05 |

### 3×3 tunneled-payload coverage (carrier × TCP/UDP/PING)

This baseline does **not** yet exercise or freeze an authenticated flow for each carrier × tunneled payload type. Those cells are explicitly unmeasured, not implied pass.

| Carrier | Tunneled TCP | Tunneled UDP | Tunneled PING/ICMP |
| --- | --- | --- | --- |
| StreamCore | Not measured in baseline | Not measured; native UDP datagrams carry plaintext `LRUD` outside TLS (STAT-03, SEC-UDP-04) and handshake is pre-TLS plaintext `TS` | Not measured as tunneled flow; shared UDP native ICMP path exists in source but no ICMP sample was captured |
| TLS-TCP | Not measured as authenticated flow; unauthenticated cover parity is failing | Not measured (UDP association code exists; no probe) | Not measured |
| FastTCP | Not measured as authenticated flow; unauthenticated cover parity passes | Not measured | Not measured |

Next step: after anti-streamcore/anti-front land, extend this harness to drive authenticated flows for all 9 cells (where a carrier supports them) and record only deterministic offline bytes/hashes; public red-team and long capture remain explicitly out of scope.

## Gap register (current baseline → target)

| Priority | Gap | Evidence | Target / owner |
| --- | --- | --- | --- |
| P0 | TLS-TCP dedicated port does not transparently serve the real cover to unauthenticated HTTP/2 or unknown paths; TLS handshake succeeds then connection closes | PAR-H2-01, PAR-H2-02 fail (cover 200/404 vs tunnel EOF); code `src/Lingran.TlsTcp/TlsTcpServer.cs:249-273`; `docs/en/protocols.md:62-64` | anti-front: forward unauth/plain HTTP probes to real Kestrel cover with identical response |
| P0 | ALPN mismatch: cover accepts `http/1.1`, tunnel rejects it; target must align `[h2,http/1.1]` and no-ALPN behavior | PAR-ALPN-01 fail; STAT-04 observation; `src/Lingran.TlsTcp/TlsTcpProtocol.cs:22-28` | anti-front |
| P0 | Post-TLS/HTTP/1.1-after-h2/preface probes distinguish tunnel from cover by response bytes | PAR-H1-01 (17 vs 0 bytes), PAR-POST-TLS-01 (17 vs 0 bytes), PAR-H2-01 fail | anti-front |
| P0 | StreamCore UDP plaintext `TS` magic + 56-byte Retry + 88-byte Accept before TLS; not QUIC/HTTP3-shaped; TLS ClientHello UDP gets no response | OBS-UDP-01/02/03, PAR-UDP-01/02 fail; `src/Lingran.StreamCore/HandshakePublicTypes.cs:118-157`; `docs/en/protocols.md:26,52,62-64` | anti-streamcore: v3 datagram kind `0x27`, same socket/5-tuple, control v2, no legacy |
| P0 | Native StreamCore UDP datagram exposes plaintext `LRUD` magic + header outside TLS (AEAD only authenticates header as AAD) | STAT-03 observation, SEC-UDP-04 (real matcher recognizes LRUD; no reply for unknown association); `src/Lingran.Exit/UdpAssociationProtocol.cs:100-110,379` | anti-streamcore: remove LRUD/legacy; align with HY2/VLESS encrypted transport shape |
| P1 | FastTCP TCP appearance is user-space synthetic: TTL64, IPv4 ID0, fixed OS templates, no kernel timing/congestion; record-look only prefixes `17 03 03` and masks first 27 bytes, no extra AEAD | OBS-FTCP-01 pass, SEC-FTCP-01 pass, STAT-05 observation; `src/Lingran.FastTcp/FastTcpPacketCodec.cs:620-647`; `src/Lingran.FastTcp/Appearance/FastTcpTlsRecordLook.cs:20-43` | anti-front: strengthen appearance/cover parity; do not claim kernel TCP equivalence |
| P1 | Peer-certificate parity unobservable on Win10 (portable client exposes negotiated version/ALPN but not leaf; Schannel lacks TLS1.3 client) | PAR-TLS-01 unknown; OBS-TLS-01 pass | evidence: rerun on TLS1.3-capable host; never convert unknown to pass |
| P1 | No independent observation that FastTCP public profile closed legacy SYN-token/kind-253 path after cleanup | STAT-06 currently checks profile flags; baseline profile has `RequireAdmission=false`, real cover backend and keyed record-look | anti-front + re-run harness after rebase |
| P2 | No public red-team, no long-duration capture, no authenticated 3×3 frozen sample, no Hysteria2 / Xray VLESS+REALITY / Tsubasa comparison binaries fetched (by design in baseline) | Scope field in manifest; no external binary committed | future authorized test; offline results must not be presented as C1 |
| P2 | TLS-TCP tunneled UDP/ICMP associations are not exercised by probes | source only (`TlsTcpServerOptions` UDP/ICMP authorizers); no manifest check | extend harness after new design lands |

## Distance to Hysteria2 / VLESS+REALITY (honest baseline conclusion)

The baseline does not support a claim of parity with Hysteria2 or VLESS/REALITY. Current code still has: a dedicated tunnel TCP port that is distinguishable from the cover port on HTTP/2/ALPN/post-TLS probes; pre-TLS plaintext UDP magic/handshake for StreamCore; plaintext `LRUD` native datagrams; and a user-space synthetic FastTCP appearance. Security negative controls passed in this offline harness (17/17), but those are regression/security floor checks, not an anti-censorship statistical advantage. C1 is not claimed.

After anti-streamcore and anti-front push their new implementations, rebase this branch, replace baseline-only probes with contract probes (v3 kind `0x27`/control v2; TLS-TCP cover fallback + aligned ALPN; FastTCP appearance), regenerate the manifest, and update this matrix. Any remaining gap stays explicit.
