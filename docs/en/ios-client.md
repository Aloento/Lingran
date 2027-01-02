# iOS client

**English** | [简体中文](../zh-CN/ios-client.md) · [Documentation index](index.md)

The iOS client is a **QUIC-L3** packet-tunnel client. The containing app validates a shared client configuration stored in an App Group container and starts a NetworkExtension packet-tunnel extension through `NETunnelProviderManager`. The extension loads the same configuration, runs the shared `L3QuicTunClient` (TLS 1.3, standard ALPN `h3`, StreamCore admission) and bridges `NEPacketTunnelFlow` to it. The app and extension link a statically built MsQuic 2.6.5 OpenSSL archive; the simulator artifact is unsigned and a device build requires your own Apple signing.

## Requirements and build

- A macOS build host with .NET SDK **11.0.101** and the iOS workload (Xcode 27.3). The shared iOS MsQuic archive is built by `scripts/ci/build-msquic-ios.sh` from pinned sources for `ios-arm64` and `iossimulator-arm64`; no native binary is committed. See [MsQuic provenance](../legal/msquic-PROVENANCE.md#ios-source-build-arm64-device-arm64-simulator).
- Pass the archive with `-p:MsQuicIosLibrary=<absolute-path>` or stage it at `tmp/native-staged/ios/<rid>/libmsquic.a`; a missing archive fails the build. Both the app and the tunnel extension link it statically because iOS cannot load a non-system dylib.
- The app bundle identifier is `to.aloen.lingran`; the extension is `to.aloen.lingran.tunnel` with extension point `com.apple.networkextension.packet-tunnel`. Both entitlements declare `packet-tunnel-provider` and App Group `group.to.aloen.lingran`.

```bash
dotnet test tests/Lingran.Mobile.iOS.Tests/Lingran.Mobile.iOS.Tests.csproj -c Release
dotnet build src/Lingran.Mobile.iOS/Lingran.Mobile.iOS.csproj -c Release -p:RuntimeIdentifier=iossimulator-arm64 -p:EnableCodeSigning=false -p:MsQuicIosLibrary=<absolute-libmsquic.a>
```

Simulator packages are built unsigned with `EnableCodeSigning=false`. For a device or archive build you must register matching App IDs with the Network Extensions and App Groups capabilities, create provisioning profiles for both bundles, and sign with your Apple Developer team. No Team ID, certificate, key or provisioning profile is committed.

## App Group configuration and credentials

The extension and app read the same strict client version-1 JSON consumed by the CLI, plus a trust-root PEM and a node credential. Paths relative to the App Group container:

| App Group relative path | Content |
| :--- | :--- |
| `l3-client.json` | Shared client JSON (`version`, `nodes`, `pools`, `policy`, `l3` with `nodeId`, `port`, `capture` and `requestedMtu`). `l3.nodeId` must reference a configured node. |
| `trust-roots.pem` | UTF-8 PEM containing 1–32 CA certificates (at most 1 MiB) used for strict TLS 1.3 server validation. |
| `secrets/<name>` | Owner-only regular file with the node bearer token: at most 4096 bytes, strict UTF-8, trailing CR/LF trimmed, canonical 43-character token. `environment` credential references are also accepted but the extension normally has no operator-set environment variables on device. |

- `IosSecretResolver` accepts only `environment` and `file` credential references. File names must be a single path segment under the configured secret root; symlinks or reparse points, group/other-accessible files on Unix, invalid UTF-8, oversized files and unsupported kinds fail closed. Diagnostics never contain the token value or secret-file name.
- The relay endpoint is resolved on device from the node endpoint host: an IP literal is validated directly; a hostname is resolved preferring IPv4, then IPv6, with IPv4-mapped IPv6 unwrapped. Any-address, IPv6 multicast and unsupported-family results are rejected. The UDP port is `l3.port` and the TLS name is the node `serverName` or endpoint host.
- Both app and extension load and validate these files independently. In the app, start validates configuration before touching NetworkExtension: a missing container, invalid config, missing secret or bad trust root becomes a sanitized `Faulted` status and no tunnel request. On success it finds or creates the `NETunnelProviderManager`, saves a `NETunnelProviderProtocol` whose provider configuration is only the marker `{"l3":"v1"}` (never the secret configuration), reloads preferences and starts or stops the tunnel session.
- The app's **Import configuration** section accepts an `l3-client.json` JSON file or pasted text, validates it with the shared client parser, and atomically writes the App Group `l3-client.json` only when valid; rejected input never overwrites the existing file. It can also import `trust-roots.pem` with the same validation and atomic write. Credentials and private keys are never imported; tokens must still be placed under `secrets/`. Importing does not start the tunnel; stop the VPN and restart the app to load new files, and install a provisioning profile with App Groups and Network Extensions capabilities. Without the App Group container, import is unavailable and both app and extension fail closed.

## Tunnel plan from the L3 OFFER

- The extension uses the shared `IL3TunClient`/`IL3TunDevice` contract; iOS exposes no raw TUN file descriptor. `L3QuicTunClient` calls the platform establish callback with the validated lease while it is still Reserved, before CONFIRM, and applies tunnel settings through `NEPacketTunnelProvider.SetTunnelNetworkSettings` before returning the flow device.
- IPv4 is required; an IPv6-only or invalid address-family offer is rejected before CONFIRM. The local IPv4 interface address uses prefix length `/32`; the negotiated MTU must be in 1280–1500 and is applied to both tunnel settings and the packet-flow device.
- **Full capture (default):** IPv6 is always captured. When the offer includes IPv6, its unicast address is installed as `/128`; otherwise a local-only blackhole ULA is assigned so IPv6 traffic cannot leak outside the tunnel. Routes are `0.0.0.0/0` and `::/0`; `Validate()` requires exactly those default routes and rejects narrow, additional, mismatched or non-zero-prefix routes. DNS uses the RFC 5737 placeholder `192.0.2.53` captured by the default route and dropped by L3 policy (fail-closed; no DNS proxy). `TunnelRemoteAddress` is an RFC 5737 virtual label required by the API.
- **Explicit split capture:** `l3.capture.mode = "split"` with canonical CIDR routes installs only those operator-configured IPv4/IPv6 routes, at most 512 per family, with no host bits, no duplicates and no empty capture. IPv6 split routes are rejected unless the negotiated offer includes IPv6. No custom DNS is installed in split mode, so system DNS remains in use.
- **Full-capture protection:** full capture sets `IncludeAllNetworks=true`, `ExcludeLocalNetworks=false` and `EnforceRoutes=true` (on iOS 16.4+); split capture sets `IncludeAllNetworks=false` and leaves the other two protocol defaults untouched.

## Packet flow and lifecycle

- `PacketTunnelFlowDevice.ReadPacketAsync` returns exactly one complete packet (or 0 when closed). A single outstanding `ReadPackets` callback feeds a bounded 64-packet channel; the pump awaits capacity for backpressure and rejects packets larger than the caller's buffer rather than truncating. Callback protocol numbers must match the IP header version; `WritePacketAsync` validates the version, serializes writes and calls `WritePackets`, turning a `false` return into an `IOException`. Disposal completes the queue, releases the pump and ignores late callbacks.
- Starting the tunnel creates a session with a plan factory bound to the loaded configuration. Any load or start failure completes with an `NSError`, clears and disposes the failed session and its configuration, and never reports success or leaves routes installed. After the client start returns, the session re-reads client status and publishes Running only for a running client; a client already Faulted is torn down.
- Stop clears the active session and configuration references synchronously, cancels an in-flight start, stops the shared client, clears tunnel settings with `SetTunnelNetworkSettings(nil)`, resets `Reasserting`, disposes the session and configuration, awaits retired-session disposal and then calls the completion handler. A late abandoned start cannot publish Running or clear a newer tunnel's settings.
- `ReassertAsync` is accepted only for a running session with an applied plan. It holds the stop gate across the ownership re-check, sets `Reasserting` true, re-applies the same plan and resets the flag. Stop serializes behind an in-flight apply and then clears settings; a reassert superseded before apply issues no apply.
- Runtime faults schedule tracked cleanup that checks generation and client ownership before any stop or clear side effect. Stop and Dispose await it so stale cleanup cannot clear a newer tunnel. After a successful start, a provider session fault releases the active reference, disposes the retired session/configuration and calls `CancelTunnel` so NetworkExtension stops the tunnel. `HandleAppMessage` accepts only `status` and `reassert`; it is not a configuration or secret channel.

## Three-carrier ClientHost TUN data-plane status

- `Lingran.Mobile.Core` now provides the platform-neutral `MobileGlobalTunPlan`, `IClientHostTunDispatcher`/`ClientHostTunDispatcher` and `ClientHostTunEngine`. The global plan fixes dual-stack capture, `0.0.0.0/0` and `::/0`, and the fail-closed DNS placeholder `192.0.2.53`; it has no DNS proxy (`DnsProxyImplemented=false`). iOS guard tests compare the `IosTunnelPlan` full routes, DNS placeholder and MTU with the global plan and verify `IosTunnelBypassGuard` `IncludeAllNetworks`/`ExcludeLocalNetworks`/`EnforceRoutes`; split plans keep system DNS and do not claim global capture.
- `ClientHostTunDispatcher` forwards TUN endpoints and the caller's cancellation token verbatim to the shared `ClientHost.DispatchTunTcpAsync`, `DispatchTunUdpAsync` and `DispatchTunIcmpAsync`; it adds no policy, DNS, socket, carrier or DIRECT fallback. `ClientHostTunEngine` parses IPv4/IPv6, checks IP headers, transport checksums, lengths, unicast, fragments and MTU, maps UDP five-tuples to bounded `IEntryUdpFlow` entries and writes complete IPv4/IPv6+UDP replies. For ICMPv4/ICMPv6 Echo (type 8/128, code 0) it removes the eight-byte Echo header before calling `IEntryIcmpFlow.EchoAsync` and builds an Echo Reply with the request's identifier/sequence and valid checksums. Malformed, oversized, fragmented, denied, unavailable, timed-out, oversized-reply and no-reply cases fail closed, are classified in observability counters, and never fall back to another exit.
- **The iOS packet-tunnel extension is not wired to this engine yet:** `PacketTunnelFlowDevice` still feeds only the single `L3QuicTunClient` (QUIC-L3 raw IP). TCP is always dropped as `TcpUnsupported` by the engine; it does not call `DispatchTunTcpAsync` because the shared TUN TCP dispatch is IPv4-only and no mobile three-carrier ClientHost composition/exit injection exists.
- Shared blockers that mobile does not fake or bypass: only StreamCore implements `IClientHostDirectUdpExit`; no production exit (including `ClientHostCompositeExit`) implements `IClientHostDirectIcmpExit`, so real-host ICMP dispatch fails closed as `Unavailable`; TLS-TCP and FastTCP raw expose no UDP/ICMP exit; and there is no shared mobile three-carrier host/policy/exit binding. Android/iOS therefore still cannot claim a three-carrier global TUN. Shared IPv6 TCP dispatch, production UDP+ICMP exits and a mobile host composition are required before wiring.
- Offline coverage uses fake dispatchers/TUN devices and real packet bytes for IPv4/IPv6 UDP round trips, ICMPv4/ICMPv6 Echo, checksums, MTU/fragments/malformed input, denial without fallback, bounded/idle-evicted flow tables, concurrent same-tuple packets, stop/dispose cleanup and fault status/events. This is managed-code evidence only; no device, emulator or three-carrier end-to-end connectivity claim is made.

## Limits

- Packaging limits: the simulator app is unsigned and no signed IPA, TestFlight build or App Store package is delivered. Real device use requires your Apple Developer team to register matching App IDs, App Groups and Network Extensions capabilities, create provisioning profiles and sign an archive.
- Configuration is delivered through the in-app import above or manually through the App Group container. There is no QR/config onboarding, no Keychain-backed secret store and no bundled credentials; restart the app after replacing files.
- Automatic path-change monitoring and automatic reassert triggers are not implemented; reassert is exposed only through `ReassertAsync` and the provider `reassert` message.
- No DNS proxy is provided. Full capture uses the fail-closed placeholder and split capture leaves system DNS in use. IPv6-only offers are rejected before CONFIRM, and split IPv6 routes require an IPv6 lease.
- The packet-tunnel extension is not wired to `ClientHostTunEngine` yet; the running client remains a single QUIC-L3 data plane, not a three-carrier global TUN client. TCP fails closed inside the engine, there is no DNS proxy, and shared IPv6 TCP dispatch, production UDP/ICMP exits and mobile host composition are still missing.
- Simulator builds are unsigned; device signing, provisioning and the App Group container are operator-supplied. See [Android client](android-client.md) for the parallel Android client.

## Related pages

- [Android client](android-client.md) for the parallel Android L3 client.
- [QUIC-L3 host](l3-host.md) for the shared L3 protocol and host requirements.
- [Install and runtime requirements](install.md) for mobile packaging.
- [Security and trust](security.md) for secrets and trust boundaries.

---

**English** | [简体中文](../zh-CN/ios-client.md)
