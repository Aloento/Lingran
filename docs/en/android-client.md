# Android client

**English** | [简体中文](../zh-CN/android-client.md) · [Documentation index](index.md)

The Android client is an L3 VPN client for **QUIC-L3**. It loads the shared client version-1 configuration from app-private storage, validates it with the same parser and policy engine as the CLI, and runs a real `L3QuicTunClient` (TLS 1.3, standard ALPN `h3`, StreamCore admission, strict certificate validation) inside an Android `VpnService`. The app is distributed as a debug-signed APK, not a store-signed release.

## Requirements and build

- Android 8.0 (API 26) or later, with `arm64-v8a` (android-arm64) and `x86_64` (android-x64) ABIs. Target and compile SDK is 37.
- .NET SDK **11.0.101** with the Android workload, JDK 21, Android NDK 27.2 and CMake 3.31.6 for native MsQuic builds. SDK and JDK are not committed.
- Pinned MsQuic **2.6.5** OpenSSL libraries for both Android ABIs. Build them with `scripts/ci/build-msquic-android.sh`; staged files go under `tmp/native-staged/android/<abi>/libmsquic.so` and are picked up automatically, or pass `-p:MsQuicAndroidNativeDir=<dir>`. Source and pin details are in [MsQuic provenance](../legal/msquic-PROVENANCE.md#android-source-build-arm64-v8a-x86_64).

```bash
export ANDROID_SDK_ROOT=<android-sdk>
export JAVA_HOME=<jdk>
bash scripts/ci/build-msquic-android.sh
dotnet build src/Lingran.Mobile.Android/Lingran.Mobile.Android.csproj -c Release -p:AndroidSdkDirectory=$ANDROID_SDK_ROOT -p:JavaSdkDirectory=$JAVA_HOME
```

To assemble the Android package, pass the built APK to `python packaging/release/package_mobile.py --kind android --apk <debug-signed-apk> --output-dir dist`. It validates ZIP integrity and the pinned Android `libmsquic.so` hashes and records the package's signing and verification state in the manifest.

## Configuration layout

The runtime reads app-private files under `files/l3/` at app start and lazily when Start is pressed without an installed client:

```text
files/l3/client.json          shared client v1 document; must contain an l3 section
files/l3/trust-roots.pem      1..32 public CERTIFICATE blocks used as L3 TLS anchors
files/l3/secrets/<name>       optional credential files for node.credential.kind = "file"
```

- **Shared schema only:** the loader uses the shared client parser and validator; there is no mobile-only JSON schema. `l3.nodeId` must reference a configured node with an absolute HTTPS endpoint. The relay address is the node endpoint host (or `serverName` for TLS/SNI); the UDP port is `l3.port`. Hostnames resolve to unicast addresses, IPv4 preferred then IPv6; IPv4-mapped results are unwrapped; any/unspecified, broadcast and multicast results fail closed with `mobile.l3.relay_invalid`.
- **Capture:** `l3.capture.mode: "full"` requires IPv4 and IPv6 leases and installs `0.0.0.0/0` and `::/0` with the fail-closed in-tunnel DNS placeholder `192.0.2.53`. `l3.capture.mode: "split"` accepts 1–128 canonical unique non-default CIDR routes, rejects `/0` and IPv6-only lists, requires at least one IPv4 route, installs only those routes, captures only the families present, and adds no VPN DNS server so system DNS remains untouched. The lease offered before CONFIRM must match the capture plan's required families exactly; otherwise the tunnel is never established.
- **Credentials:** `node.credential.kind: "environment"` reads the process environment; `"file"` reads a single file name under `files/l3/secrets/` with no separators, traversal or control characters. It must be a regular non-reparse file of at most 4096 bytes, strict UTF-8, with trailing CR/LF trimmed. `"store"` is rejected until a Keystore-backed credential store exists. The value must be a canonical 43-character bearer token. Diagnostics never include tokens or credential reference names.
- **Trust roots:** `trust-roots.pem` must be strict UTF-8 (optional BOM), at most 1 MiB, containing only 1–32 PEM `CERTIFICATE` blocks that import successfully. Private-key blocks, extra text, invalid data or excess blocks fail closed.
- **Native preflight:** the loaded runtime must report exactly MsQuic 2.6.5 OpenSSL before the L3 client is installed. Any failure leaves the VPN host fail-closed: no consent is requested, no service starts and no TUN is created.
- **Provisioning and reload:** the app's **Import configuration** section accepts a `client.json` file or pasted configuration text, validates it with the shared parser before writing, and atomically replaces `files/l3/client.json` only when the document is valid; a rejected document leaves the existing file untouched. The same section imports `trust-roots.pem` (1–32 public `CERTIFICATE` blocks, at most 1 MiB) with the same all-or-nothing write. Importing writes only `client.json` and `trust-roots.pem`; credentials are never imported and must stay in environment variables or `files/l3/secrets/`, and there is no Keystore store reference. After a successful import the app requests a configuration reload, but an installed client is never replaced under a running service: stop the VPN and restart the app process to load new files. Configuration is otherwise loaded at app start; you can still place files with device tooling.

## VPN service and capture

- Pressing Start in the app asks for Android VPN consent through `VpnService.prepare`. The foreground service (`specialUse`) establishes the TUN inside the session's `beforeConfirm` hook, after the OFFER is validated, using the accepted MTU, lease addresses, capture routes and DNS plan.
- Full capture requires a dual-stack lease and installs `/32` IPv4 and `/128` IPv6 interface addresses plus the default routes. The DNS placeholder `192.0.2.53` (RFC 5737) is routed into the tunnel where L3 server policy drops special destinations, so DNS fails closed instead of falling back. Split capture installs the configured non-default routes and matching lease families only, with no DNS server.
- The app excludes itself from the VPN (`AddDisallowedApplication`) so its in-process MsQuic UDP relay socket bypasses the TUN and cannot loop back into a default route. The service owns the session and TUN and cleans up on Stop, VPN revocation and service destruction.
- A bad configuration, handshake/authentication failure or TUN establishment failure stops the service immediately with an error and no reconnect. An unexpected session fault while running uses a bounded reconnect policy: at most 3 attempts with exponential backoff of 1 s, 2 s and 4 s, capped at 15 s. Stop, revocation and destruction cancel an in-flight handshake or reconnect promptly, and a late success cannot publish a running tunnel.

## Three-carrier ClientHost TUN data-plane status

- `Lingran.Mobile.Core` now provides the platform-neutral `MobileGlobalTunPlan`, `IClientHostTunDispatcher`/`ClientHostTunDispatcher` and `ClientHostTunEngine`. The global plan fixes dual-stack capture, `0.0.0.0/0` and `::/0`, and the fail-closed DNS placeholder `192.0.2.53`; it has no DNS proxy (`DnsProxyImplemented=false`). Guard tests compare its routes, DNS placeholder and MTU with the Android full-capture plan.
- `ClientHostTunDispatcher` forwards TUN endpoints and the caller's cancellation token verbatim to the shared `ClientHost.DispatchTunTcpAsync`, `DispatchTunUdpAsync` and `DispatchTunIcmpAsync`; it adds no policy, DNS, socket, carrier or DIRECT fallback. `ClientHostTunEngine` parses IPv4/IPv6, checks IP headers, transport checksums, lengths, unicast, fragments and MTU, maps UDP five-tuples to bounded `IEntryUdpFlow` entries and writes complete IPv4/IPv6+UDP replies. For ICMPv4/ICMPv6 Echo (type 8/128, code 0) it removes the eight-byte Echo header before calling `IEntryIcmpFlow.EchoAsync` and builds an Echo Reply with the request's identifier/sequence and valid checksums. Malformed, oversized, fragmented, denied, unavailable, timed-out, oversized-reply and no-reply cases fail closed, are classified in observability counters, and never fall back to another exit.
- **The Android `VpnService` is not wired to this engine yet:** the running client still uses the single `L3QuicTunClient` (QUIC-L3 raw IP). TCP is always dropped as `TcpUnsupported` by the engine; it does not call `DispatchTunTcpAsync` because the shared TUN TCP dispatch is IPv4-only and no mobile three-carrier ClientHost composition/exit injection exists.
- Shared blockers that mobile does not fake or bypass: only StreamCore implements `IClientHostDirectUdpExit`; no production exit (including `ClientHostCompositeExit`) implements `IClientHostDirectIcmpExit`, so real-host ICMP dispatch fails closed as `Unavailable`; TLS-TCP and FastTCP raw expose no UDP/ICMP exit; and there is no shared mobile three-carrier host/policy/exit binding. Android/iOS therefore still cannot claim a three-carrier global TUN. Shared IPv6 TCP dispatch, production UDP+ICMP exits and a mobile host composition are required before wiring.
- Offline coverage uses fake dispatchers/TUN devices and real packet bytes for IPv4/IPv6 UDP round trips, ICMPv4/ICMPv6 Echo, checksums, MTU/fragments/malformed input, denial without fallback, bounded/idle-evicted flow tables, concurrent same-tuple packets, stop/dispose cleanup and fault status/events. This is managed-code evidence only; no device, emulator or three-carrier end-to-end connectivity claim is made.

## Limits

- This is an L3 client only: it does not expose a local proxy listener or desktop-style proxy configuration; it requires `l3` configuration and the shared L3 server.
- `ClientHostTunEngine` is not wired into `VpnService` yet; the running client remains a single QUIC-L3 data plane, not a three-carrier global TUN client. TCP fails closed inside the engine, there is no DNS proxy, and shared IPv6 TCP dispatch, production UDP/ICMP exits and mobile host composition are still missing.
- There is no general configuration editor, QR onboarding, Android Keystore-backed secret store or bundled credentials; configuration and trust roots can be imported from a file or clipboard as described above. `POST_NOTIFICATIONS` is declared, but the Android 13+ runtime notification permission request is not implemented.
- No DNS proxy is provided: full capture uses the fail-closed placeholder and split capture leaves system DNS in use. There is no LAN sharing, IPv6-only offer support or system proxy integration.
- APKs are debug-signed and have no Play Store release signing, Play upload preparation or in-app updater.
- Windows, Linux and macOS desktop L3 configuration and gateway details are in the [QUIC-L3 host](l3-host.md) guide.

## Related pages

- [iOS client](ios-client.md) for the parallel iOS packet-tunnel client.
- [QUIC-L3 host](l3-host.md) for shared L3 protocol and host requirements.
- [Install and runtime requirements](install.md) for portable archives and mobile packaging.
- [Security and trust](security.md) for secrets and trust boundaries.

---

**English** | [简体中文](../zh-CN/android-client.md)
