using TsubasaSharp.V1.Desktop.Core.Localization;
using TsubasaSharp.V1.Desktop.Core.Services;
using TsubasaSharp.V1.Desktop.Core.State;
using TsubasaSharp.V1.Diagnostics;

namespace TsubasaSharp.V1.Desktop.Core.Composition;

/// <summary>Explicit ports and local-only implementations composed for the shell window.</summary>
public sealed record DesktopShellServices(
    AppLocalizer Text,
    WorkspaceState Workspace,
    NavigationService Navigation,
    IClientConfigValidationService ConfigValidation,
    IConfigFileSource ConfigFiles,
    IClientSnapshotSource Snapshots,
    ITs1ImportPreviewService ImportPreview,
    IDiagnosticStatusService DiagnosticStatus,
    DiagnosticMessageCatalog DiagnosticMessages)
{
    /// <summary>Creates the production local wiring for the shell. Construction performs no file or network I/O.</summary>
    public static DesktopShellServices CreateLocal(
        AppLocalizer text,
        string snapshotDirectory,
        WorkspaceState? workspace = null,
        NavigationService? navigation = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new DesktopShellServices(
            Text: text,
            Workspace: workspace ?? new WorkspaceState(),
            Navigation: navigation ?? new NavigationService(),
            ConfigValidation: new ClientConfigValidationService(),
            ConfigFiles: new LocalConfigFileSource(),
            Snapshots: new LocalSnapshotDirectorySource(snapshotDirectory),
            ImportPreview: new Ts1ImportPreviewService(),
            DiagnosticStatus: new DiagnosticStatusService(DiagnosticRegistry.CreateDefault()),
            DiagnosticMessages: DiagnosticMessageCatalog.CreateDefault());
    }
}
