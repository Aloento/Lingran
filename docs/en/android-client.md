# Android client

**English** | [简体中文](../zh-CN/android-client.md) · [Documentation index](index.md)

The Android client is a full-tunnel VPN client built on the shared proxy TUN stack. It loads the standard client version-1 `client.json` from app-private storage, validates it with the same parser and policy engine as the CLI, and runs `ProxyTunClient` inside an Android `VpnService`. TCP, UDP and ICMPv4/ICMPv6 echo are carried through the same `ClientHost` composition of StreamCore, FastTCP raw and TLS-TCP with strict certificate validation and no direct fallback. The app is distributed as a debug-signed APK, not a store-signed release.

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

The runtime reads standard client files from the app-private files directory (Android `FilesDir`) at app start and again when Start is pressed without an installed client:

```text
client.json          shared client v1 document with tun.mode full
trust-roots.pem      1..32 public CERTIFICATE blocks used as TLS anchors
secrets/<name>       optional credential files for node.credential.kind = "file"
```

- **Shared schema only:** the loader uses the shared client parser and validator; there is no mobile-only JSON schema. Configure `nodes`, credentials, trust and `tun.mode: "full"`. Split capture is not supported on mobile: a `tun` section with `mode: "split"` fails with `mobile.config.tun_split_unsupported` (`Split TUN capture is not supported on mobile; the VPN always captures all traffic. Set tun.mode to full or disabled.`).
- **Carriers:** the shared ClientHost offers StreamCore, FastTCP raw and TLS-TCP in default order; FastTCP raw needs the same admission key and raw device availability as desktop and is skipped with a warning when unavailable. All enabled carriers carry TCP, UDP and ICMPv4/ICMPv6 echo. Removing all usable carriers fails closed; there is no direct fallback.
- **Credentials:** `node.credential.kind: "environment"` reads the process environment; `"file"` reads a single file name under `secrets/` with no separators, traversal or control characters. It must be a regular non-reparse file of at most 4096 bytes, strict UTF-8, with trailing CR/LF trimmed. `"store"` is rejected until a Keystore-backed credential store exists. The value must be a canonical 43-character bearer token. Diagnostics never include tokens or credential reference names.
- **Trust roots:** `trust-roots.pem` must be strict UTF-8 (optional BOM), at most 1 MiB, containing only 1–32 PEM `CERTIFICATE` blocks that import successfully. Private-key blocks, extra text, invalid data or excess blocks fail closed.
- **Provisioning and reload:** the app's **Import configuration** section accepts a `client.json` file or pasted configuration text, validates it with the shared parser before writing, and atomically replaces `client.json` only when the document is valid; a rejected document leaves the existing file untouched. The same section imports `trust-roots.pem` (1–32 public `CERTIFICATE` blocks, at most 1 MiB) with the same all-or-nothing write. Importing writes only `client.json` and `trust-roots.pem`; credentials are never imported and must stay in environment variables or `secrets/`, and there is no Keystore store reference. After a successful import the app requests a configuration reload, but an installed client is never replaced under a running service: stop the VPN and restart the app process to load new files. Configuration is otherwise loaded at app start; you can also place files with device tooling.

## VPN service and capture

- Pressing Start in the app asks for Android VPN consent through `VpnService.prepare`. The foreground service (`specialUse`) creates the TUN through the shared proxy TUN stack and runs the tunnel only after consent is granted.
- The VPN always captures all traffic. Full capture installs `/32` IPv4 and `/128` IPv6 interface addresses plus the default routes. The fail-closed DNS placeholder `192.0.2.53` (RFC 5737) is used as the VPN DNS server; DNS packets to UDP/53 captured inside the tunnel are ordinary tunneled UDP payload and are carried only through the selected carriers. There is no VPN split-capture mode and no local DNS proxy.
- The app excludes itself from the VPN (`AddDisallowedApplication`) so its own carrier sockets bypass the TUN and cannot loop back into a default route. The service owns the session and TUN and cleans up on Stop, VPN revocation and service destruction.
- A bad configuration, authentication failure or TUN establishment failure stops the service immediately with an error. A session fault closes or fails affected flows; the host never falls back to a direct connection. Stop, revocation and destruction cancel in-flight work, and a late success cannot publish a running tunnel.

## Limits

- The Android client is a full-tunnel VPN only. It does not offer split TUN capture, legacy raw-IP configuration, a local proxy listener or a desktop-style proxy-only mode; `tun.mode: split` is rejected with `mobile.config.tun_split_unsupported`. See [TUN and VPN](tun.md) for the shared TUN pipeline and platform permissions.
- There is no general configuration editor, QR onboarding, Android Keystore-backed secret store or bundled credentials; configuration and trust roots can be imported from a file or clipboard as described above. `POST_NOTIFICATIONS` is declared, but the Android 13+ runtime notification permission request is not implemented.
- No DNS proxy is provided: the VPN uses the fail-closed placeholder instead of system DNS. There is no LAN sharing or system proxy integration, and TUN rejects custom DNS and `systemProxy.enabled`.
- APKs are debug-signed and have no Play Store release signing, Play upload preparation or in-app updater.
- The Android VPN uses the shared MsQuic-backed carrier stack and proxy TUN pipeline; true device TUN/VPN paths and elevation are not verified end to end by managed unit tests. Real-device validation remains pending.

## Related pages

- [iOS client](ios-client.md) for the parallel iOS full-tunnel VPN client.
- [TUN and VPN](tun.md) for shared TUN pipeline, carriers and platform requirements.
- [Install and runtime requirements](install.md) for portable archives and mobile packaging.
- [Security and trust](security.md) for secrets and trust boundaries.

---

**English** | [简体中文](../zh-CN/android-client.md)
