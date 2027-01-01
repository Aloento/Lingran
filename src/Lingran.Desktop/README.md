# Lingran.Desktop

A local-first desktop console for validating thin client configuration, inspecting node snapshots and controlling one Lingran desktop runtime session. The interface follows the visual language of Microsoft Fluent 2: a neutral light or dark canvas, a calm blue accent, clear type hierarchy, rounded surfaces and deliberate focus and state feedback.

## What you can do

| Area | Capability |
| --- | --- |
| Dashboard | See the shared runtime state and connection, listener, health, configuration and scope summaries in one place, with an indeterminate progress indicator while loading, connecting or disconnecting. |
| Network | Review configured listeners, exit pools and unsupported features. When connected, inspect the live loopback proxy endpoint and health reported by the runtime. |
| Nodes & snapshots | Inspect the configured exits and real runtime health for the shared session (Unknown until a verified connection), then browse the read-only node snapshots saved in the workspace and preview a manifest or configuration import without saving tokens. |
| Policy | Review the declared policy inputs and the compiled rules, exit pools, fingerprint and diagnostics from the configuration currently loaded in the shared runtime. |
| Insights | An explicit measurement surface. Latency, throughput and traffic totals are not measured by this version; no values are estimated. |
| Tools | Inspect the live runtime snapshot (state, revision, configuration source and timestamps), the bounded runtime activity log, diagnostics attached to the snapshot and the full capability boundary. Browse the diagnostic catalog and explicitly run the config-derived probes for the loaded configuration. |
| Settings | Paste or open a JSON configuration, validate its local schema with diagnostics and redacted output, set optional runtime loading paths, then load it into the shared runtime, which applies the remaining runtime gates. |

## Runtime scope

The desktop host wires the UI to a real in-process desktop runtime. After a valid configuration is loaded, **Connect** starts the thin carrier through the desktop runtime and a single loopback SOCKS5/HTTP proxy entry. The default carrier is QUIC-STREAM/1 over TLS 1.3 (`ts1-quic-stream/1`); `quicStream.profile: http3Exit` (optionally with `lookProfile: u2Look`) is an explicit opt-in, matching the runtime capability list and the CLI. The app can cancel, disconnect, retry and refresh this lifecycle. Network, Dashboard, the command bar and the top bar all show the same session state.

This is deliberately a local proxy runtime only:

- It does **not** change the operating-system proxy settings, create a TUN device, implement Fake-IP, enable LAN sharing or enable UDP DATAGRAM.
- It does **not** measure traffic, throughput, latency or exit availability. Values in those slots visibly read "Awaiting data", "Awaiting connection" or "Not measured" rather than showing invented numbers.
- It does **not** collect telemetry or require an account, cloud service or remote control plane.
- Validation and configuration loading are real local operations. Starting a connection depends on valid credentials, trust roots, DNS and rule-set inputs; failures are shown in plain language with a safe next step.
- The Nodes, Policy and Tools cards query the same runtime session as Connect. Before a configuration is loaded they report unavailable/not loaded; before a verified connection, runtime exit state and health remain Unknown. Tools runs only config-derived checks and the rule-set snapshot probe when you press Run config checks.
- Settings validation is schema validation. It does not claim runtime compatibility: system proxy, TUN, LAN, credential, DNS and trust-root gates are evaluated when the document is loaded into the runtime, and a runtime rejection clears the Valid claim.

Credentials remain in the local inputs referenced by the configuration. The UI and validation summary do not print their secret values. See the [desktop runtime README](../Lingran.Desktop.Runtime/README.md) for the precise host contract and current limitations. A successful live outbound connection has not been verified on the local Windows 10 host.

## Runtime loading options and configuration visibility

The Settings page exposes the optional desktop runtime loading paths that correspond to client CLI options:

| UI field | CLI counterpart | Purpose |
| --- | --- | --- |
| QUIC trust root (PEM file) | `--trust-root` | PEM bundle of 1–64 public trust anchors for strict TLS 1.3 verification. |
| DNS trust root (PEM file) | `--dns-trust-root` | Separate PEM bundle for encrypted DoH/DoT upstreams. |
| Secret file root (folder) | `--secret-file-root` | Bounding folder for credential references whose kind is `file`. |
| Rule-set store (folder) | `--rule-set-store` | Initialized local rule-set store containing `state.json`; blank uses the built-in catalog. |

- Blank fields pass no option. Non-blank values must be absolute paths; relative paths are rejected inline before loading and disable **Load into runtime**. Existence, format and content are validated by the runtime with typed, sanitized errors (for example a missing rule-set store surfaces `desktop_runtime.policy_rule_set_store_invalid` at `$.ruleSetStore`).
- Options are not rewritten into the JSON document and are not persisted by the UI. Changing any option after a successful load makes the same document eligible for **Load into runtime** again so the new options can be applied.
- Environment credential references are resolved from this process's environment, matching the CLI default. The UI does not expose a custom secret-environment dictionary or print secret values; file credentials are read under the secret file root.
- The editor opens a configuration file through the local file source, then loads the editor text as an in-memory document. Tools reports the runtime's reported configuration source (`memory` for this path); it does not claim the document came from a file path.
- Tools shows the runtime's bounded activity log (last 200 sanitized lifecycle entries, newest first), diagnostics attached to the snapshot (known codes localized, otherwise the fixed sanitized runtime message), the configuration source, revision and UTC timestamps, and every compile-time capability with Available/Unavailable labels. "Available" is a compile-time boundary, not a connection result.

## Appearance, keyboard and accessibility

- **Light, Dark and Follow system** are available in the title bar. Theme resources update without restarting the app.
- The left navigation has labels and vector icons, and can be collapsed with its own button. On a narrow window it switches to a compact icon rail automatically; below 1120 px the content stays in a single-column layout.
- Buttons use Primary, Secondary, Subtle and Danger roles. Hover, pressed, disabled and keyboard-focus states are defined; icons are inline vector geometry, not emoji or external images.
- A command bar below the title bar exposes the shared runtime actions (Connect/Retry, Disconnect, Cancel) with the same visibility rules as the pages, plus an indeterminate progress indicator and state detail while the runtime is busy.
- The top-bar status indicator reflects the shared runtime state: neutral when idle, amber while loading/connecting/disconnecting, green when connected and red when an error is reported.
- Keyboard shortcuts: **Ctrl+1–7** switch modules, **Ctrl+B** toggles the navigation pane, **F5** refreshes the runtime snapshot/uptime and **Ctrl+Enter** invokes Connect when it is allowed. Gestures use Avalonia's `Ctrl+D1`–`Ctrl+D7` key names.
- Each page has a title, description and accessible heading order. Inputs are associated with labels, live notices announce status changes, and automation names are present on navigation, inputs, runtime log/diagnostic/capability lists and actions.
- Automated tests cover palette and contrast in both themes, resource keys, automation labels, runtime option validation/forwarding, preference-safe defaults, view-model behaviour and runtime lifecycle states. These checks are not a substitute for a full screen-reader or native keyboard audit.

## Run and verify

Requires the .NET 11 SDK.

```sh
dotnet build src/Lingran.Desktop/Lingran.Desktop.csproj -c Release
dotnet test tests/Lingran.Desktop.Tests/Lingran.Desktop.Tests.csproj -c Release
dotnet run --project src/Lingran.Desktop -c Release
```

The tested revision has **95 passing Desktop.Tests** in Release (0 failed, 0 skipped) and a Release Desktop build with 0 warnings and 0 errors. This includes real-runtime integration coverage for runtime options forwarding (a missing rule-set store is rejected with `desktop_runtime.policy_rule_set_store_invalid`, then clearing the option and revalidating loads successfully), snapshot-driven Tools presentation (activity log, diagnostics, capability boundary, newest-first ordering, language switching and empty states), shell keyboard/navigation/status behaviour and static XAML binding/accessibility checks.

### Native window acceptance checklist

The native window walkthrough for the surfaces added in this revision has **not** been run in the delegated build environment (CUA application approval is unavailable there). Earlier recorded headless renders and native walkthroughs predate the command bar, runtime options, activity log, snapshot diagnostics and capability list and are not evidence for them. To accept the native UI on a desktop session:

1. Launch the app and confirm the title bar shows the sidebar toggle, an **L** logo mark, the state-coloured connection pill, language toggle and Light/Dark/System selector. Switch Light → Dark → System and confirm the shell and all seven pages restyle without a restart.
2. Confirm the command bar appears under the title bar. With no configuration it shows no Connect action; after loading a valid document it shows **Connect**; during load/connect/disconnect it shows the cancel/disconnect actions plus an indeterminate progress bar and state detail; the shortcut hint hides while busy. Trigger a connect attempt (with missing synthetic trust roots) and confirm the status pill turns red and Dashboard/Network/Settings show the sanitized error and reference.
3. Open **Tools** before loading a configuration: confirm the runtime snapshot card, activity-log empty state, snapshot-diagnostics empty state and capability boundary (14 features with Available/Unavailable badges) render. After loading a valid document in Settings, confirm the snapshot revision/timestamps/source update, the activity log gains newest-first entries such as loading and configuration loaded, and **Run config checks** still shows only config-derived results. Toggle language and confirm the new labels and level/severity badges switch between English and Chinese.
4. In **Settings → Runtime loading options**, type a relative path into any field: confirm the inline error names that field and **Load into runtime** is disabled. Replace with absolute paths under a temporary folder: confirm the fields are accepted. Load a schema-valid document with a non-existent rule-set store folder: confirm the runtime rejection title and `desktop_runtime.policy_rule_set_store_invalid` reference appear. Clear the rule-set store path, revalidate and load: confirm the configuration is reported ready and the source reads `memory`.
5. Exercise keyboard navigation: **Ctrl+1–7** changes the selected module, **Ctrl+B** toggles the sidebar, **F5** refreshes runtime status and **Ctrl+Enter** connects only when available. Tab through the sidebar, command bar, theme selector, editor and the four runtime option fields and confirm focus rings and the localized accessible names.
6. Run the two verification commands above and confirm 95 passed tests and 0 warnings/0 errors in Release.

The app is a desktop development build; no installer, service or auto-update channel is included. Platform packaging and mobile surfaces are outside this revision.

Limitations: the UI does not expose a custom secret-environment dictionary (process environment only) or persist runtime options between launches; opening a file loads its text into the editor rather than keeping a file path as the runtime source. Window-exit cleanup is started without being awaited by the app lifecycle; use explicit awaited disposal where orderly cleanup matters. A successful live outbound QUIC-STREAM/1 connection has not been verified on this host, and the native acceptance checklist above is pending a human or root-agent desktop session.
