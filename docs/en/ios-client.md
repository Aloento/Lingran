# iOS client

**English** | [简体中文](../zh-CN/ios-client.md) · [Documentation index](index.md)

The iOS client is a full-tunnel VPN packet-tunnel client built on the shared proxy TUN stack. The containing app validates a standard client configuration stored in an App Group container and starts a NetworkExtension packet-tunnel extension through `NETunnelProviderManager`. The extension loads the same configuration, runs `ProxyTunClient` over the shared TUN pipeline, and bridges `NEPacketTunnelFlow` to it. TCP, UDP and ICMPv4/ICMPv6 echo are carried through the same `ClientHost` composition of StreamCore, FastTCP raw and TLS-TCP without direct fallback. The app and extension link a statically built MsQuic 2.6.5 OpenSSL archive; the simulator artifact is unsigned and a device build requires your own Apple signing.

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

The extension and app read the same strict client version-1 JSON consumed by the CLI, plus a trust-root PEM and a node credential. Paths relative to the App Group container `group.to.aloen.lingran`:

| App Group relative path | Content |
| :--- | :--- |
| `client.json` | Shared client JSON (`version`, `nodes`, `pools`, `policy`, `quicStream`, `tun` with `mode: "full"`). The VPN always uses a full tunnel. |
| `trust-roots.pem` | UTF-8 PEM containing 1–32 CA certificates (at most 1 MiB) used for strict TLS server validation. |
| `secrets/<name>` | Owner-only regular file with the node bearer token: at most 4096 bytes, strict UTF-8, trailing CR/LF trimmed, canonical 43-character token. `environment` credential references are also accepted but the extension normally has no operator-set environment variables on device. |

- `IosSecretResolver` accepts only `environment` and `file` credential references. File names must be a single path segment under the configured secret root; symlinks or reparse points, group/other-accessible files on Unix, invalid UTF-8, oversized files and unsupported kinds fail closed. Diagnostics never contain the token value or secret-file name.
- Both app and extension load and validate these files independently. In the app, start validates configuration before touching NetworkExtension: a missing container, invalid config, missing secret or bad trust root becomes a sanitized `Faulted` status and no tunnel request. On success it finds or creates the `NETunnelProviderManager`, saves a `NETunnelProviderProtocol` whose provider configuration is only a marker (never the secret configuration), reloads preferences and starts or stops the tunnel session.
- The app's **Import configuration** section accepts a `client.json` file or pasted text, validates it with the shared client parser, and atomically writes the App Group `client.json` only when valid; rejected input never overwrites the existing file. It can also import `trust-roots.pem` with the same validation and atomic write. Credentials and private keys are never imported; tokens must still be placed under `secrets/`. Importing does not start the tunnel; stop the VPN and restart the app to load new files, and install a provisioning profile with App Groups and Network Extensions capabilities. Without the App Group container, import is unavailable and both app and extension fail closed.
- `tun.mode: "split"` is rejected with `mobile.config.tun_split_unsupported` (`Split TUN capture is not supported on mobile; the VPN always captures all traffic. Set tun.mode to full or disabled.`). The shared carrier composition offers StreamCore, FastTCP raw and TLS-TCP; raw is skipped with a warning when its admission key or device is unavailable, and all enabled carriers carry TCP, UDP and ICMPv4/ICMPv6 echo.

## Tunnel plan

- The extension uses the shared TUN pipeline and a packet-flow platform backend; iOS exposes no raw TUN file descriptor and uses `NEPacketTunnelFlow` through NetworkExtension. Tunnel settings are applied through `NEPacketTunnelProvider.SetTunnelNetworkSettings` before the flow is returned.
- The tunnel plan is always full capture: IPv4 `/32` and IPv6 `/128` interface addresses, with default routes `0.0.0.0/0` and `::/0`. The MTU is applied to both tunnel settings and the packet-flow device and is bounded to the platform TUN range.
- DNS uses the RFC 5737 placeholder `192.0.2.53` as the tunnel DNS server. DNS packets to UDP/53 are captured by the default routes and carried as ordinary tunneled UDP payload through the selected carriers; there is no local DNS proxy and no fallback to an outside resolver. `TunnelRemoteAddress` is an RFC 5737 virtual label required by the API.
- Full capture sets `IncludeAllNetworks=true`, `ExcludeLocalNetworks=false` and `EnforceRoutes=true` (on iOS 16.4+) so traffic cannot escape the tunnel. TUN rejects custom DNS, `systemProxy.enabled`, `--rule-set-store` and `--system-dns`.

## Packet flow and lifecycle

- Starting the tunnel creates a session bound to the loaded configuration. Any load or start failure completes with an `NSError`, clears and disposes the failed session and its configuration, and never reports success or leaves routes installed. After the client start returns, the session re-reads client status and publishes Running only for a running client; a client already Faulted is torn down.
- Stop clears the active session and configuration references synchronously, cancels an in-flight start, stops the shared client, clears tunnel settings with `SetTunnelNetworkSettings(nil)`, resets `Reasserting`, disposes the session and configuration, awaits retired-session disposal and then calls the completion handler. A late abandoned start cannot publish Running or clear a newer tunnel's settings.
- `ReassertAsync` is accepted only for a running session with an applied plan. It holds the stop gate across the ownership re-check, sets `Reasserting` true, re-applies the same plan and resets the flag. Stop serializes behind an in-flight apply and then clears settings; a reassert superseded before apply issues no apply.
- Runtime faults schedule tracked cleanup that checks generation and client ownership before any stop or clear side effect. Stop and Dispose await it so stale cleanup cannot clear a newer tunnel. After a successful start, a provider session fault releases the active reference, disposes the retired session/configuration and calls `CancelTunnel` so NetworkExtension stops the tunnel. `HandleAppMessage` accepts only `status` and `reassert`; it is not a configuration or secret channel.

## Limits

- Packaging limits: the simulator app is unsigned and no signed IPA, TestFlight build or App Store package is delivered. Real device use requires your Apple Developer team to register matching App IDs, App Groups and Network Extensions capabilities, create provisioning profiles and sign an archive.
- Configuration is delivered through the in-app import above or manually through the App Group container. There is no QR/config onboarding, no Keychain-backed secret store and no bundled credentials; restart the app after replacing files.
- Automatic path-change monitoring and automatic reassert triggers are not implemented; reassert is exposed only through `ReassertAsync` and the provider `reassert` message.
- The mobile VPN is full-tunnel only. Split TUN capture is rejected with `mobile.config.tun_split_unsupported`; there is no local proxy listener, legacy raw-IP configuration, LAN sharing or system proxy integration. DNS is not proxied: UDP/53 is ordinary tunneled UDP payload with the fail-closed placeholder. See [TUN and VPN](tun.md).
- Simulator builds are unsigned; device signing, provisioning and the App Group container are operator-supplied. Real-device TUN/VPN paths and elevation are not verified end to end by managed unit tests or the simulator build; real-device validation remains pending. See [Android client](android-client.md) for the parallel Android client.

## Related pages

- [Android client](android-client.md) for the parallel Android full-tunnel client.
- [TUN and VPN](tun.md) for the shared TUN pipeline, carriers and platform requirements.
- [Install and runtime requirements](install.md) for mobile packaging.
- [Security and trust](security.md) for secrets and trust boundaries.

---

**English** | [简体中文](../zh-CN/ios-client.md)
