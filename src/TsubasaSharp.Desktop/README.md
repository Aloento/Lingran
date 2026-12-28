# TsubasaSharp.Desktop

**A light Fluent development shell for inspecting local TsubasaSharp configuration and TS1 node snapshots.**

TsubasaSharp.Desktop is an early Avalonia desktop application. It is an early development application, not a released or installable product, and it is not connected to a runtime, TUN device, tunnel, proxy, or system proxy. Its companion `TsubasaSharp.Desktop.Core` project supplies local view models and read-only services.

## Overview

At a glance:

| Area | Current state |
| --- | --- |
| Shell | Avalonia desktop application with a light-only Microsoft Fluent-style palette |
| Navigation | Seven sections: Dashboard, Network, Nodes, Policy, Insights, Tools, and Settings |
| Backed views | Four local, read-only workflows over workspace files and diagnostics |
| Runtime integration | None; no listener, tunnel, policy execution, or OS proxy mutation |
| Packaging | Development build only; `IsPackable` is false |

## Capabilities

Four local features are backed by working code:

- **Workspace configuration validation.** A selected configuration is checked strictly and diagnostics are shown with redacted JSON.
- **TS1 node snapshots.** A read-only list and detail view over local snapshot data.
- **Import preview.** A preview of a manifest or configuration import that does not persist tokens.
- **Diagnostics catalog.** A catalog of diagnostic information without performing probes.

The remaining views present honest empty or unavailable states. Where data is unmeasured or a runtime is unattached, the interface says so rather than fabricating values.

## How it works

The Avalonia shell owns presentation and navigation. `TsubasaSharp.Desktop.Core` contains the view models and local services that read workspace configuration, local node snapshots, and diagnostic metadata. These services are real but intentionally narrow: the application opens no runtime connection and performs no TUN, tunnel, proxy, system-proxy, telemetry, or network-control work.

The desktop shell is not a complete host or client. In particular, it does not start `ClientHost`, evaluate policy against live traffic, or apply system-proxy settings. Use [TsubasaSharp.Cli](../TsubasaSharp.Cli/README.md) for the bounded foreground host described in this repository.

## Appearance and accessibility

The interface uses a light neutral canvas and sidebar, white cards, a blue brand accent, clear selected and focus states, and pale semantic notices. The palette is light-only.

Automated palette, luminance, and contrast checks cover text, navigation, hover, selected, focus, warning, success, and error states. Accessibility-oriented tests also check XAML resources such as focus style selectors, automation names and labels, live regions, label associations, and localized diagnostics.

Verification consists of static and component-level checks plus a manual native default-window walkthrough on Windows 10. The walkthrough opened the real Avalonia window at its default size, visited all seven Chinese pages through native accessibility actions, switched the language from Chinese to English and back, and inspected the resulting screens. These checks do not constitute full accessibility certification or prove production usability. A complete keyboard-navigation and screen-reader audit remains out of scope, and no native screenshot is included in this documentation.

## Verification and current status

The Desktop test project exists at `tests/TsubasaSharp.Desktop.Tests` and covers the palette, contrast, view-model, configuration, snapshot, import-preview, and diagnostic-catalog behaviour that is present. The source builds as a development project only; it produces no supported installer, service, or release artifact.

Current scope is intentionally partial. Any future runtime connection or proxy integration requires separate implementation and verification. Until then, the desktop shell should be understood as a local inspection surface, not a tunnel client.

## Related documentation

- [Project status](../../docs/en/status.md)
- [Module map](../../docs/en/modules.md)
- [Security and trust boundaries](../../docs/en/security.md)
- [Development and testing](../../docs/en/development.md)
