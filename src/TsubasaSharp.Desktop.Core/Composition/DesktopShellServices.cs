using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Services;
using TsubasaSharp.Desktop.Core.State;
using TsubasaSharp.Desktop.Core.ViewModels;
using TsubasaSharp.Diagnostics;

namespace TsubasaSharp.Desktop.Core.Composition;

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
    DiagnosticMessageCatalog DiagnosticMessages,
    RuntimeSessionViewModel Runtime,
    IUiDispatcher Dispatcher)
{
    /// <summary>Creates the production local wiring for the shell. Construction performs no file or network I/O.</summary>
    public static DesktopShellServices CreateLocal(
        AppLocalizer text,
        string snapshotDirectory,
        WorkspaceState? workspace = null,
        NavigationService? navigation = null,
        IUiDispatcher? dispatcher = null,
        IClientRuntimeService? runtime = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        runtime ??= new DesktopClientRuntimeService();
        IUiDispatcher uiDispatcher = dispatcher ?? new ImmediateUiDispatcher();
        return new DesktopShellServices(
            Text: text,
            Workspace: workspace ?? new WorkspaceState(),
            Navigation: navigation ?? new NavigationService(),
            ConfigValidation: new ClientConfigValidationService(),
            ConfigFiles: new LocalConfigFileSource(),
            Snapshots: new LocalSnapshotDirectorySource(snapshotDirectory),
            ImportPreview: new Ts1ImportPreviewService(),
            DiagnosticStatus: new DiagnosticStatusService(DiagnosticRegistry.CreateDefault()),
            DiagnosticMessages: DiagnosticMessageCatalog.CreateDefault(),
            Runtime: new RuntimeSessionViewModel(runtime, text, uiDispatcher),
            Dispatcher: uiDispatcher);
    }
}
