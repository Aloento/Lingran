# TsubasaSharp.Desktop

A local-first desktop console for validating TS1 client configuration, inspecting node snapshots and controlling one TsubasaSharp desktop runtime session. The interface follows the Visual language of Microsoft Fluent 2: a neutral light or dark canvas, a calm blue accent, clear type hierarchy, rounded surfaces and deliberate focus and state feedback.

## What you can do

| Area | Capability |
| --- | --- |
| Dashboard | See the shared runtime state and connection, listener, health, configuration and scope summaries in one place. |
| Network | Review the configured listeners, exit pools and unsupported features. When connected, inspect the live loopback proxy endpoint and health reported by the runtime. |
| Nodes & snapshots | Inspect the configured TS1 exits and real runtime health for the shared session (Unknown until a verified connection), then browse the read-only TS1 node snapshots saved in the workspace and preview a manifest or configuration import without saving tokens. |
| Policy | Review the declared policy inputs and the compiled rules, exit pools, fingerprint and diagnostics from the configuration currently loaded in the shared runtime. |
| Insights | An explicit measurement surface. Latency, throughput and traffic totals are not measured by this version; no values are estimated. |
| Tools | Browse the diagnostic catalog and explicitly run the config-derived probes for the loaded configuration. Results show measured, unavailable and indeterminate states with rationale; no network probe or OS inspection/enforcement is performed. |
| Settings | Paste or open a JSON configuration, validate its local schema with diagnostics and redacted output, then load it into the shared runtime, which applies the remaining runtime gates. |

## Runtime scope

The desktop host wires the UI to a real in-process desktop runtime. After a valid configuration is loaded, **Connect** starts the TS1 carrier over TLS 1.3 with HTTP/2 and a single loopback SOCKS5/HTTP proxy entry. The app can cancel, disconnect, retry and refresh this lifecycle. Network, Dashboard and the top bar all show the same session state.

This is deliberately a local proxy runtime only:

- It does **not** change the operating-system proxy settings, create a TUN device, implement Fake-IP, enable LAN sharing or use HTTP/3.
- It does **not** measure traffic, throughput, latency or exit availability. Values in those slots visibly read "Awaiting data", "Awaiting connection" or "Not measured" rather than showing invented numbers.
- It does **not** collect telemetry or require an account, cloud service or remote control plane.
- Validation and configuration loading are real local operations. Starting a connection depends on valid credentials, trust roots, DNS and rule-set inputs; failures are shown in plain language with a safe next step.
- The Nodes, Policy and Tools cards query the same runtime session as Connect. Before a configuration is loaded they report unavailable/not loaded; before a verified connection, runtime exit state and health remain Unknown. Tools runs only config-derived checks and the rule-set snapshot probe when you press Run config checks.
- Settings validation is schema validation. It does not claim runtime compatibility: system proxy, TUN, LAN, credential, DNS and trust-root gates are evaluated when the document is loaded into the runtime, and a runtime rejection clears the Valid claim.

Credentials remain in the local inputs referenced by the configuration. The UI and validation summary do not print their secret values. See the [desktop runtime README](../TsubasaSharp.Desktop.Runtime/README.md) for the precise host contract and current limitations. A successful live outbound connection has not been verified on the local Windows 10 host, because Schannel does not negotiate TLS 1.3.

## Appearance and accessibility

- **Light, Dark and Follow system** are available in the title bar. Theme resources update without restarting the app.
- The left navigation has labels and vector icons, and can be collapsed with its own button. On a narrow window it switches to a compact icon rail automatically; below 1120 px the content stays in a single-column layout.
- Buttons use Primary, Secondary, Subtle and Danger roles. Hover, pressed, disabled and keyboard-focus states are defined; icons are inline vector geometry, not emoji or external images.
- Each page has a title, description and accessible heading order. Inputs are associated with labels, live notices announce status changes, and automation names are present on navigation, inputs and actions.
- Automated tests cover palette and contrast in both themes, resource keys, automation labels, view-model behaviour and runtime lifecycle states. These checks are not a substitute for a full screen-reader or native keyboard audit.

## Run and verify

Requires the .NET 11 SDK.

```sh
dotnet run --project src/TsubasaSharp.Desktop -c Release
dotnet test tests/TsubasaSharp.Desktop.Tests -c Release
```

The tested revision has 84 passing Desktop.Tests in Release (0 failed, 0 skipped), including real-runtime integration tests for the inspection cards and the two-way accessibility theme-binding checks. Earlier headless Skia rendering covered all seven pages in Chinese and English, light and dark, at 1360×880, plus narrow 980×700 renders, a real loaded runtime state, and an invalid configuration state (46 PNG inspections, 0 reported overflow failures); it predates these inspection cards.

A recorded native Windows 10 walkthrough on the default-size window (1376×919 outer, 1362×912 client) exposed the seven navigation entries, Light/Dark/System theme radios and the language control through the real accessibility tree. Real pointer and Invoke actions changed the light/dark visuals and switched the Dashboard to English. Only the default-size window was exercised; this is not a full keyboard, screen-reader or DPI audit.

The app is a desktop development build; no installer, service or auto-update channel is included. Platform packaging and mobile surfaces are outside this revision.

The UI does not yet expose trust-root or rule-set-store file selection. Window-exit cleanup is started without being awaited by the app lifecycle; use explicit awaited disposal where orderly cleanup matters. The earlier headless renders and recorded native walkthrough predate the new inspection cards, and no native screenshot of those cards has been recorded.
