<!-- privacy-scan: allow-file ip.public reason="Synthetic Windows L3 NAT/PMTU documentation IP literals; not deployed hosts" -->
# Windows L3 gateway: NAT66 and stateful allowlist feasibility memo

Date: 2026-12-30. Branch: `v1/agent/l3-win-gateway-spike` (based on phase-1 tip `91a106b8`).
Status: design comparison plus a minimal real elevated-Windows proof; NOT a production NAT and NOT merged.

## 1. Problem and constraints

Phase 1 (`v1/agent/l3-win-gateway`) proved a fail-closed Windows IPv4-only backend with Wintun + Windows forwarding +
static WFP deny filters + WinNAT, and recorded two hard limits of that stack:

1. WinNAT rejects IPv6: `New-NetNat : IPV6 is not supported.` (exit 1, observed twice on windows-latest, Windows 10.0.26100).
2. Static user-mode WFP filters at `FWPM_LAYER_IPFORWARD_V4/V6` expose only address/interface conditions. They cannot match
   L4 protocol/port or keep flow state, so allowlist and stateful return fail closed (non-empty `L3PolicyTable` rejected).

Root's updated direction: a real Windows solution including IPv6/ICMP is required; C# with P/Invoke to existing signed
native components is allowed; no other-language implementation and no upstream source copy; user-space NAT components
are acceptable if they achieve equivalent correctness; no custom kernel driver.

## 2. Candidates compared

| Candidate | Mechanism | IPv6 NAT66 + allowlist | Per-lease cleanup | Loop/ops | Trust/licensing | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| (a) WinNAT / RRAS / other Windows built-ins | `New-NetNat` WinNAT v2; RRAS routing | WinNAT rejects IPv6 (exact error above). On windows-latest: `RemoteAccess` service Stopped/Disabled; `Routing` and `RemoteAccess` Windows features Available (not installed); `netsh routing ipv6 nat show config` and `netsh routing ip nat show config` both exit 1 (`The following command was not found`). RRAS NAT is IPv4-only; NAT64 is not NAT66. | WinNAT has no per-session delete API (phase-1 finding). | Kernel path, fast, but cannot satisfy IPv6. | In-box, no extra license. | Insufficient for the IPv6 requirement; keep only as legacy IPv4 path or retire. |
| (b) Static user-mode WFP filters | `FwpmFilterAdd0` at IPFORWARD / ALE layers | Only address/interface at IPFORWARD; ALE has ports/arrival interface but only local receive and no stateful forward return. No user-mode packet redirect/inject API. | No flow state. | Kernel fast. | In-box. | Keep as kernel mandatory-deny defense in depth; cannot enforce allowlist/state. |
| (c) Custom kernel WFP callout driver | `FwpmCalloutAdd` + `classifyFn` at IPFORWARD, `FwpsInjectForwardAsync` | Full capability: 5-tuple, state, redirect, ICMP error translation in kernel. | Could be per-lease. | Best performance; needs WDK build, EV/attestation signing, HLK/WHCP, crash risk. | Our own driver; large effort/schedule and explicitly outside the current no-custom-driver constraint. | Only fallback if third-party signed driver is unacceptable. |
| (d) WinDivert 2.2.2 user-mode packet redirector | P/Invoke `WinDivert.dll`; signed generic WFP callout driver `WinDivert64.sys` redirects packets to user mode; `WinDivertSend` injects | Full IPv6 support, L4 headers visible in user mode, arbitrary stateful policy/NAT/ICMP error rewriting. PROVEN for ICMPv6 echo at `NETWORK_FORWARD`. | User-mode table: synchronous `ClearLease` removes mappings and is verified (1 removed, 0 remaining). | One extra user/kernel crossing per packet; must prevent recapture loops (see section 3). | Official release v2.2.2 (2022-09-21) from github.com/basil00/WinDivert, LGPLv3/GPLv2 dual license; driver Authenticode Valid (CN=成都密思听科技有限公司); DLL unsigned. Pinned hashes and not vendored. | Viable path to complete Windows IPv6/allowlist/NAT without writing a kernel driver; production gaps listed in section 4. |
| (e) WFP redirection without custom driver | WFP user-mode API | No packet redirection/callout injection from user mode; `WinDivert` is exactly a prebuilt signed WFP callout. | n/a | n/a | n/a | Collapses to (c) or (d). |

## 3. WinDivert forward-layer mechanics and measured proof

Official distribution and trust data (verified locally and again in the elevated CI job):

- Zip: https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
  SHA-256 `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`.
- `x64/WinDivert.dll` SHA-256 `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2` (Get-AuthenticodeSignature: NotSigned).
- `x64/WinDivert64.sys` SHA-256 `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2`,
  Authenticode `Valid`, signer `CN=成都密思听科技有限公司, O=成都密思听科技有限公司, S=四川省, C=CN, SERIALNUMBER=91510107MA7E8Y2876`.
- License: dual LGPLv3 / GPLv2 (repository LICENSE). Shipping would require LGPLv3 compliance (dynamic linking, license/notice, corresponding source offer) and an explicit product decision to trust a third-party kernel driver from 2022 that is not Microsoft-signed.
- The repository does NOT vendor WinDivert binaries. `.github/workflows/l3-win-windivert-spike.yml` downloads the official zip at run time, checks the three hashes above, requires a Valid driver signature, and runs with an elevated runner.

API surface used (x64 structs verified by unit test: `WINDIVERT_ADDRESS` = 80 bytes): `WinDivertOpen`, `WinDivertRecv`, `WinDivertSend`, `WinDivertShutdown`, `WinDivertClose`; loaded by full path with `NativeLibrary.Load`. The process must be elevated; `flags=0` lets the official DLL install/start the signed driver service.

Observed on windows-latest (Windows Server 2025 image, OS 10.0.26100, High Mandatory Level) on 2026-12-30:

- Handle filter: `ipv6 and icmpv6 and (icmpv6.Type == 128 or icmpv6.Type == 129)`, layer `WINDIVERT_LAYER_NETWORK_FORWARD` (1), priority 0, flags 0. `WinDivertOpen` succeeded.
- Captured `WINDIVERT_ADDRESS`: `outbound=True`, `impostor=False`, `loopback=False` for BOTH directions. `ifIdx` was the forwarding egress interface (client TUN index 19 to WAN index 20 request: `ifIdx=20`; WAN to client TUN reply: `ifIdx=19`), `subIfIdx=0`. Direction therefore must be classified from packet addresses/state, not from `outbound` or `ifIdx`.
- Request: test wrote a raw ICMPv6 echo request `fd00:10::2 -> 2606:4700:4700::2` (id 0x1234) into a Wintun client adapter, i.e. inbound to the Windows stack. Kernel forwarding moved it to a second Wintun adapter (WAN side; the hosted runner has no IPv6 internet egress). The engine captured it, checked source pool + `L3PolicyTable` (destination prefix and `Icmpv6` bit, special prefixes denied first), allocated state keyed by (lease, original id, destination), rewrote source to the routed NAT address `2606:4700:4700::1000` and identifier to 0x8000, recomputed the ICMPv6 pseudo-header checksum, and reinjected with `WinDivertSend` using the captured address.
- WAN peer read the translated request on its Wintun handle: source `2606:4700:4700::1000`, id 0x8000, valid checksum, 31 payload bytes identical.
- Reply: WAN peer wrote an echo reply `2606:4700:4700::2 -> 2606:4700:4700::1000` (id 0x8000) into the WAN Wintun adapter. A specific `/128` route for the routed NAT address points it through the client TUN, so the kernel forwards it and the forward-layer handle sees it. State lookup by external identifier rewrites destination to `fd00:10::2` and identifier to 0x1234, recomputes checksum, reinjects; client peer read the de-NATed reply with valid checksum and identical payload.
- Allowlist: an echo request to `2606:4700:4701::2` (outside the only policy rule, with a route through the WAN TUN so it reaches the forwarding path) was captured and dropped by the engine without reinjection; the WAN peer saw no echo request within 1.5 s. Counters: captured=3, sent=2, dropped=1, state=1.
- Per-lease cleanup: `ClearLease(fd00:10::2)` removed 1 mapping, active state became 0, a second call returned 0.
- Recapture/loops: events showed exactly the 3 captures above; reinjected packets were not recaptured by the same handle and no packet had `impostor=True`. The engine additionally drops every forwarded echo packet that matches neither an allowed pool-side request nor an established return state; a re-captured translated packet would hit a deny branch and stop.

Real run: https://github.com/Aloento/Tsubasa-Sharp/actions/runs/52703596424 (commit `87009ab1`) succeeded; gated test passed in 16 s. Artifact `l3-windivert-spike-logs` contains the evidence markers (`WINDIVERT_NAT66_ECHO_REQUEST_TRANSLATED`, `WINDIVERT_NAT66_ECHO_REPLY_DENATTED`, `WINDIVERT_ALLOWLIST_DENY_VERIFIED`, `WINDIVERT_LEASE_CLEANUP_VERIFIED`, `WINDIVERT_NAT66_ECHO_E2E_VERIFIED`). Object names were `tsl3spc*`/`tsl3spw*` Wintun adapters and the test only created local routes; no internet IPv6 egress is needed.

### Why this proof uses a routed NAT prefix, and what production egress-address NAT needs

The proof avoids a Windows stack behaviour that matters for deployment: if translated source = the server's own egress interface address, internet replies are addressed to a local address and Windows delivers them to the local stack (or WinNAT diverts them), so they are NOT visible at the forward layer. Phase-1's WinNAT works for IPv4 because it sits inside that path. A forward-layer-only WinDivert NAT therefore requires the external NAT prefix to be routed to the server from upstream and routed onward through an interface where the forward layer can rewrite it (model B above, what the spike proved locally).

For the usual deployment (NAT to the server's egress interface address), the production WinDivert design must additionally capture return packets at the `WINDIVERT_LAYER_NETWORK` inbound path before local delivery, or use a second signed callout. The inbound engine would: hold matching inbound packets (by destination = egress address + protocol/port/ICMP type), consult state, rewrite to lease addresses, and inject them at the forward layer toward the TUN; unmatched inbound traffic must be re-injected unchanged to the local stack so host services are unaffected. That path is not yet proven and has the main loop/duplication and host-service-preservation risks. WinDivert's own documentation warns that the forward layer does not interact well with Windows NAT (do not combine them) and that multiple WFP callout drivers injecting unmodified packets can loop until `WinDivertSend` fails with ERROR_HOST_UNREACHABLE.

## 4. What is proven vs what remains (spike scope)

Proven: official signed WinDivert driver loads and opens a NETWORK_FORWARD handle on an elevated Windows Server 2025 runner; real Wintun + kernel IPv6 forwarding path; forward-layer capture and reinjection in both directions with address/identifier NAT66 for ICMPv6 echo; ICMPv6 checksum recomputation; destination allowlist denial before forwarding; per-lease state removal; no self-recapture in the single-handle test. All local non-elevated tests pass (111 total; the spike test returns immediately without the gate).

Not implemented / not proven:
- TCP and UDP NAT44/NAT66 with port allocation, checksums, timeouts and quotas; ICMPv4; ICMPv6 error messages other than echo (Destination Unreachable, Packet Too Big, Time Exceeded) and their embedded original-packet rewriting; fragments and extension headers; MSS/PMTU.
- Return path for egress-address NAT (local-delivery problem above); coexistence with static WFP deny filters and ordering between WFP sublayers/callouts; preserving local host traffic when the NETWORK inbound layer is used.
- Production concurrency (engine is a single thread with an unbounded dictionary), backpressure, queue sizing, crash recovery (NAT state is ephemeral), driver uninstall/cleanup, metrics, performance measurement. WinDivert adds a user/kernel round trip per packet.
- Windows 10 19045 workstation (local host is non-admin, so the driver could not be loaded there); other supported OS builds; license/trust review for shipping a third-party LGPLv3 driver and unsigned user-mode DLL.

## 5. Recommendation and next steps

1. Accept WinDivert-class redirect (or a custom signed kernel callout if the third-party driver is rejected) as the only viable way to meet Windows IPv6/stateful-NAT/allowlist gates; WinNAT/RRAS cannot. Product/security must decide on the LGPLv3 third-party driver dependency before production work.
2. Phase 2 design should choose the return-path model: (A) NETWORK inbound + forward-layer injection for egress-address NAT44/NAT66 (general deployment), and/or (B) routed external NAT prefix (model proven here). Prototype (A) first on CI with: echo + UDP/TCP, egress-address translation, host service traffic to the same address/ports remaining functional, denied special/pool destinations, and no loops.
3. Build the real engine behind the existing `IL3GatewayBackend` seam: full `L3PolicyTable` matching (protocol/ports/ICMP types), connection table with timers, ICMP error/PTB rewriting, NAT44+NAT66, per-lease cleanup, journal integration, and static WFP deny filters retained for mandatory TUN isolation. Retire WinNAT from that mode.
4. Expand the elevated CI workflow to cover the new gates and keep downloads pinned + hash/signature-checked; do not vendor or copy upstream source.
