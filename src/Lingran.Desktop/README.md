# Lingran.Desktop

A local-first desktop console for validating thin client configuration, inspecting node snapshots and controlling one Lingran desktop runtime session. The interface follows the visual language of Microsoft Fluent 2: a neutral light, dark or high-contrast canvas, a calm blue accent, clear type hierarchy, rounded surfaces and deliberate focus and state feedback.

## What you can do

| Area | Capability |
| --- | --- |
| Dashboard | See the shared runtime state and connection, listener, health, configuration and scope summaries in one place, with an indeterminate progress indicator while loading, connecting or disconnecting. |
| Network | Review configured listeners, exit pools and unsupported features. When connected, inspect the live loopback proxy endpoint and health reported by the runtime. |
| Nodes & snapshots | Inspect the configured exits and real runtime health for the shared session (Unknown until a verified connection), then browse the read-only node snapshots saved in the workspace and preview a manifest or configuration import without saving tokens. |
| Policy | Review the declared policy inputs and the compiled rules, exit pools, fingerprint and diagnostics from the configuration currently loaded in the shared runtime. |
| Insights | An explicit measurement surface. Latency, throughput and traffic totals are not measured by this version; no values are estimated. |
| Tools | Inspect the live runtime snapshot (state, revision, configuration source and timestamps), the bounded runtime activity log, diagnostics attached to the snapshot and the full capability boundary. Browse the diagnostic catalog and explicitly run the config-derived probes for the loaded configuration. |
| Settings | Paste or open a JSON configuration, validate its local schema with diagnostics and redacted output, set optional runtime loading paths, toggle session-scoped reduced motion, then load it into the shared runtime, which applies the remaining runtime gates. |

## Runtime scope

The desktop host wires the UI to a real in-process desktop runtime. After a valid configuration is loaded, **Connect** starts the configured carrier through the desktop runtime and a single loopback SOCKS5/HTTP proxy entry. The default carrier is StreamCoreV1 over TLS 1.3 with T1/TLS-TCP fallback (or direct `tlsTcpV1`); `quicStream.profile: http3Exit` (optionally with `lookProfile: u2Look`) is an explicit opt-in, matching the runtime capability list and the CLI. Raw FastTCP is an explicit opt-in through `fastTcpRaw` (raw-only or three-tier with `fastTcpFallback=true`), off by default and unqualified. The app can cancel, disconnect, retry and refresh this lifecycle. Network, Dashboard, the command bar and the top bar all show the same session state.

This is deliberately a local proxy runtime only:

- It does **not** change the operating-system proxy settings, create a TUN device, implement Fake-IP, enable LAN sharing or carry UDP exits.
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

- **Light, Dark, Follow system and High contrast** are available in the title bar. Theme resources update without restarting the app. High contrast is an explicit in-app choice, not automatic detection of the Windows contrast theme: it uses black surfaces, white text and strokes, yellow brand/selection/primary-action fills with black labels, and a cyan focus ring, with palette checks at 7:1 for text, role pairs and focus indicators on every declared surface. The FluentTheme itself remains Light/Dark and the custom HighContrast theme variant follows the Dark base.
- The left navigation has labels and vector icons, and can be collapsed with its own button. On a narrow window it switches to a compact icon rail automatically; below 1120 px the content stays in a single-column layout.
- Buttons use Primary, Secondary, Subtle and Danger roles. Hover, pressed, disabled and keyboard-focus states are defined; icons are inline vector geometry, not emoji or external images.
- A command bar below the title bar exposes the shared runtime actions (Connect/Retry, Disconnect, Cancel) with the same visibility rules as the pages, a Refresh action (F5) that is always available, and an indeterminate progress indicator and state detail while the runtime is busy. The shortcut hint hides while busy or when the window is compact. Page headers use a single title/description pair without a duplicate workspace eyebrow, and the seven pages share the same card, notice, table and form hierarchy.
- The top-bar status indicator reflects the shared runtime state: neutral when idle, amber while loading/connecting/disconnecting, green when connected and red when an error is reported.
- **Settings → Motion and accessibility** exposes a session-scoped **Reduce motion** switch, off by default. When enabled while the runtime is busy, the shell, Dashboard, Network and Settings progress bars are replaced by static polite status text; the underlying validation, logging and runtime operations are unchanged. The switch is not persisted, does not change the operating-system animation setting, and does not disable Avalonia FluentTheme flavour animations such as hover transitions.
- Keyboard shortcuts: **Ctrl+1–7** switch modules, **Ctrl+B** toggles the navigation pane, **F5** refreshes the runtime snapshot/uptime and **Ctrl+Enter** invokes Connect when it is allowed. Gestures use Avalonia's `Ctrl+D1`–`Ctrl+D7` key names.
- Each page has a title, description and accessible heading order. Inputs are associated with labels, live notices announce status changes, and automation names are present on navigation, inputs, runtime log/diagnostic/capability lists and actions.
- Automated tests cover palette and contrast in all three themes (including 7:1 high-contrast text, role pairs and focus), resource keys, selected-row template styles, automation labels, runtime option validation/forwarding, preference-safe defaults, reduced-motion state propagation, view-model behaviour and runtime lifecycle states. The headless rendering test uses Avalonia.Headless with the real Skia renderer at 1360×880 to capture the light, dark and high-contrast dashboard plus light Settings/Network/Tools/Nodes/Policy/Insights and high-contrast Settings frames, asserting that the themes render distinct output. Set `LINGRAN_UI_RENDER_OUTPUT` to a directory to inspect those PNGs locally; they are verification artifacts and are not committed. These checks are not a substitute for a full screen-reader, DPI/font-scaling or native keyboard/window audit.

## Run and verify

Requires the .NET 11 SDK.

```sh
dotnet build src/Lingran.Desktop/Lingran.Desktop.csproj -c Release
dotnet test tests/Lingran.Desktop.Tests/Lingran.Desktop.Tests.csproj -c Release
dotnet run --project src/Lingran.Desktop -c Release
```

The tested revision has **98 passing Desktop.Tests** in Release (0 failed, 0 skipped) and a Release Desktop build with 0 warnings and 0 errors. This includes real-runtime integration coverage for runtime options forwarding (a missing rule-set store is rejected with `desktop_runtime.policy_rule_set_store_invalid`, then clearing the option and revalidating loads successfully), snapshot-driven Tools presentation (activity log, diagnostics, capability boundary, newest-first ordering, language switching and empty states), shell keyboard/navigation/status behaviour, reduced-motion and high-contrast state propagation, static XAML binding/accessibility checks and the offscreen Skia rendering test described above.

### Native window acceptance checklist

The native window walkthrough for the surfaces added or refined in this revision has **not** been run in the delegated build environment (CUA application approval is unavailable there). Headless Skia frames at 1360×880 verify layout, palette application and state wiring in an offscreen renderer; they do not verify a real window, DPI/font scaling, multi-monitor placement, IME or screen-reader behaviour. To accept the native UI on a desktop session:

1. Launch the app and confirm the title bar shows the sidebar toggle, an **L** logo mark, the state-coloured connection pill, language toggle and Light/Dark/System/High contrast selector. Switch Light → Dark → System → High contrast and confirm the shell and all seven pages restyle without a restart; in High contrast confirm black surfaces, white text/strokes, yellow brand fills and selection indicator, and visible yellow/cyan focus rings.
2. Confirm the command bar appears under the title bar with the Refresh action and its hint. With no configuration it shows no Connect action; after loading a valid document it shows **Connect**; during load/connect/disconnect it shows the cancel/disconnect actions plus an indeterminate progress bar and state detail; the shortcut hint hides while busy and at compact width. Toggle **Settings → Motion and accessibility → Reduce motion** while busy and confirm the bars become static polite status text, then turn it off and confirm the bars return. Trigger a connect attempt (with missing synthetic trust roots) and confirm the status pill turns red and Dashboard/Network/Settings show the sanitized error and reference.
3. Open **Tools** before loading a configuration: confirm the runtime snapshot card, activity-log empty state, snapshot-diagnostics empty state and capability boundary (14 features with Available/Unavailable badges) render. After loading a valid document in Settings, confirm the snapshot revision/timestamps/source update, the activity log gains newest-first entries such as loading and configuration loaded, and **Run config checks** still shows only config-derived results. Toggle language and confirm the new labels and level/severity badges switch between English and Chinese.
4. In **Settings → Runtime loading options**, type a relative path into any field: confirm the inline error names that field and **Load into runtime** is disabled. Replace with absolute paths under a temporary folder: confirm the fields are accepted. Load a schema-valid document with a non-existent rule-set store folder: confirm the runtime rejection title and `desktop_runtime.policy_rule_set_store_invalid` reference appear. Clear the rule-set store path, revalidate and load: confirm the configuration is reported ready and the source reads `memory`.
5. Exercise keyboard navigation: **Ctrl+1–7** changes the selected module, **Ctrl+B** toggles the sidebar, **F5** refreshes runtime status and **Ctrl+Enter** connects only when available. Tab through the sidebar, command bar, theme selector, editor and the four runtime option fields and confirm focus rings and the localized accessible names.
6. Run the two verification commands above and confirm 98 passed tests and 0 warnings/0 errors in Release. Optionally run the headless render test with `LINGRAN_UI_RENDER_OUTPUT` and inspect the saved frames, remembering that an offscreen frame is not a substitute for this native checklist.

The app is a desktop development build; no installer, service or auto-update channel is included. Platform packaging and mobile surfaces are outside this revision.

Limitations: the UI does not expose a custom secret-environment dictionary (process environment only) or persist runtime options or reduced motion between launches; opening a file loads its text into the editor rather than keeping a file path as the runtime source. High contrast is a manual in-app preference and is not synchronized with Windows contrast settings; reduced motion is app-scoped and does not disable operating-system animations or FluentTheme hover transitions. Window-exit cleanup is started without being awaited by the app lifecycle; use explicit awaited disposal where orderly cleanup matters. A successful live outbound carrier connection and the native desktop checklist (real-window rendering, DPI, fonts, input automation) have not been verified on this host; desktop evidence recorded so far is automated/headless only.
