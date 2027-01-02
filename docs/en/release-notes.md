# Release notes: v1.0.0 candidate

**English** | [简体中文](../zh-CN/release-notes.md) · [Documentation index](index.md) · [Release checklist](release-checklist.md)

> [!IMPORTANT]
> These are candidate notes for main `e5dfbe80` (2027-01-02), not a published release. There is no `v1.0.0` tag or GitHub Release. See [Status and limits](status.md) for evidence boundaries and the [release checklist](release-checklist.md) for open gates.

## Candidate scope

- **Default two-tier data plane:** StreamCoreV1 over UDP with TLS 1.3, plus same-port T1/TLS-TCP fallback for new flows when UDP is unavailable or lost (`quicStream.tcpFallback` omitted or null means `true`). Existing flows never migrate or replay.
- **Direct and explicit modes:** `tlsTcpV1` selects T1 directly; `http3Exit` is explicit opt-in HTTP/3 cover; QUIC-L3/1, Windows foreground TUN and Linux GSO/GRO are separate opt-ins. None changes the default UDP/TCP path.
- **Explicit opt-in third tier:** the raw-packet FastTCP carrier is wired in ClientHost, CLI, Desktop and ServerHost. `fastTcpRaw` without `fastTcpFallback` is raw-only and requires `tcpFallback=false`; `fastTcpFallback=true` enables StreamCoreV1 → FastTCP → T1 with `tcpFallback` enabled and a dedicated raw port; `fastTcpFallback=false` is the kill switch. The default remains StreamCoreV1 → T1, and FastTCP is not a qualified default.
- **Opt-in tuning:** `protocolProfile: lossyWan` (server `--fasttcp-raw-protocol-profile lossy-wan`) requires both ends and routes those raw sessions through shared TunnelCore mux and `AdaptiveFlowWindow` (4 MiB receive window, 1 MiB minimum, 2× BDP, 35 Mbps upgrade); it is wire-incompatible with the older direct `lossyWan` peer and stays off by default. T1 high-bandwidth mode needs explicit `LINGRAN_T1_AUTO_HB=1` plus a valid probe (N=4, fixed 24 MiB window, 24 MiB receive window, at most 8 flows); T1 auto, striping and adaptive window remain off by default.
- **Artifacts:** the pipeline defines five unsigned portable desktop archives (win-x64, linux-x64, linux-arm64, osx-x64, osx-arm64) and separate Android debug-signed and unsigned iOS simulator previews. There are no signed installers, auto-update channels or store packages.

## Configuration and upgrade notes

- Default product behavior is unchanged: `quicStream.profile` defaults to `streamCoreV1`; omitted or null `tcpFallback` enables T1 fallback. The packaged server and client templates now state those two defaults explicitly and omit `fastTcpRaw`, so the third tier stays off. Existing default configurations need no migration.
- Three-tier composition requires `fastTcpRaw` with an explicit `serverPort` on the client and a distinct `--fasttcp-raw-port` (or `fastTcpRaw.Port`) on the server; the client also requires `fastTcpFallback: true` and an enabled `tcpFallback`. See [FastTCP bootstrap wiring](fasttcp-bootstrap-wiring.md).
- Removed profiles and fields (`LUC/1`, `QUIC-FEC/1`, `QUIC-UDP-FEC/1`, LegacyV0, thin-QUIC/`QUIC-STREAM/1` and old window/congestion fields) are rejected; there is no fallback to them. See [Protocols and modes](protocols.md).
- WinDivert 2.2.2 remains paused: it is not vendored, bundled, in a manifest or in an SBOM. The raw FastTCP Windows path requires operator-supplied WinDivert and elevated privileges.

## Verification recorded for the candidate

- A clean `e5dfbe80` local Windows x64 archive build and full archive smoke were recorded before this release-prep cleanup: manifest `source.commit=e5dfbe80...`, 1,256 files, 80 SBOM components, archive SHA-256 `ca1f2c9860c88e79e2ea191094ef7b48988cc66a479aa844839eafb5c8038a59`. That archive predates the current template and documentation edits and must be rebuilt from the final commit. See [packaging/release](../../packaging/release/README.md).
- Repository guards and packaging unit tests passed on the release-prep branch; exact commands and results are recorded in the [release checklist](release-checklist.md). These are repository checks, not product, network or hosted-CI qualification.
- No hosted `ci.yml` run exists for `e5dfbe80`; only CodeQL completed successfully. Earlier hosted runs are historical and cannot qualify this candidate.

## Known limitations

- Performance, fairness and anti-detection hard gates are not met. A low-spec C1 smoke is measurement-only and not a gate; there is no approved C1 capture, model, custodian, R1/R2 adjudication or superiority claim. Same-stack Tsubasa, Hysteria2 and VLESS/REALITY comparisons remain incomplete.
- Real Linux TUN `lossyWan`, elevated Windows WinDivert `lossyWan`, Windows/macOS privileged L3 revalidation and TCP/UDP-only nftables isolation remain open. There is no OS-wide kill switch, DNS listener/system DNS takeover or Fake-IP; SOCKS5 UDP exits fail closed.
- Desktop real-window/DPI/input/screen-reader acceptance and live GUI outbound verification remain open. Archive smoke does not launch the Desktop GUI and does not force UDP blocking to exercise the T1 fallback.
- Android and iOS remain preview-only: no device/emulator runtime, VPN consent, DNS proxy, Keystore, provisioning or store signing is verified. Desktop service manager installation, system proxy mutation and Linux network tuning are not runtime-qualified.
- Legal/compliance sign-off is incomplete, including LGPL-2.1-only obligations and the separate mobile preview license pass. Only win-x64 has a recorded local build; the other four desktop RIDs, seven-archive release index and mobile packaging remain unverified at this candidate.

---

**English** | [简体中文](../zh-CN/release-notes.md) · [Documentation index](index.md) · [Release checklist](release-checklist.md)
