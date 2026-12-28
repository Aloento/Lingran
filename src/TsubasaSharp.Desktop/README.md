# TsubasaSharp.Desktop

TsubasaSharp.Desktop is a partial Avalonia desktop shell for the in-progress v1 independence work. It is a development slice, not a released or installable product. The companion TsubasaSharp.Desktop.Core project supplies its local view models and services.

## Present scope

The shell has seven navigation views: Dashboard, Network, Nodes, Policy, Insights, Tools and Settings. Only four local slices are backed by working code:

- strict workspace configuration validation and diagnostics with redacted JSON;
- a read-only list and detail view of local TS1 node snapshots;
- a manifest/configuration import preview that does not persist tokens; and
- a diagnostics catalog without probes.

Other views are honest empty states. The shell opens no runtime connection and performs no TUN, tunnel, proxy, system-proxy, telemetry or network-control work. It is not a complete host, client or packaged product.

## Appearance and accessibility

The interface uses a light Microsoft Fluent-style palette: a light neutral canvas and sidebar, white cards, a blue brand accent, clear selected and focus states, and pale semantic notices. The palette is light-only.

Automated palette, luminance and contrast checks cover text, navigation, hover, selected, focus, warning, success and error states. Accessibility tests also check XAML resources such as focus style selectors, automation names and labels, live regions, label associations and localized diagnostics.

## Verification and limits

The recorded local Windows Release Desktop.Tests run at 26262250 passed all 63 tests with none skipped. Headless Skia offscreen renders of the real Avalonia application and main window at the declared default 1360×880 client area were inspected for all seven Chinese pages and the English dashboard. These are headless renders, not native desktop screenshots.

A later native app-access attempt succeeded on the recorded Windows 10 host: the real Avalonia window was launched at its default size, all seven Chinese pages were opened through native accessibility actions, the language was switched to English and back, and the resulting screens were inspected. The CUA screenshot call still failed with a window-size-changed error, so native window-bounded Windows PrintWindow captures were used instead of the headless renderer. This is bounded native layout and action verification, not full keyboard-navigation or screen-reader validation. The native desktop walkthrough remains incomplete, and no live native screenshot, keyboard-navigation or screen-reader validation is claimed. Automated checks and headless renders are not a production usability or accessibility qualification.

## Related documentation

- [Project status](../../docs/en/status.md)
- [Module map](../../docs/en/modules.md)
- [Security and trust boundaries](../../docs/en/security.md)
- [Development and testing](../../docs/en/development.md)

This project sets IsPackable to false. Building the source does not produce a supported installer, service or release artifact.
