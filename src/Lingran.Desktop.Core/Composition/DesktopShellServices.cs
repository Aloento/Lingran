using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Diagnostics;

namespace Lingran.Desktop.Core.Composition;

/// <summary>Explicit ports and local-only implementations composed for the shell window.</summary>
public sealed record DesktopShellServices(
    AppLocalizer Text,
    WorkspaceState Workspace,
    NavigationService Navigation,
    IClientConfigValidationService ConfigValidation,
    IConfigFileSource ConfigFiles,
    IClientSnapshotSource Snapshots,
    ILingranImportPreviewService ImportPreview,
    IDiagnosticStatusService DiagnosticStatus,
    DiagnosticMessageCatalog DiagnosticMessages,
    RuntimeSessionViewModel Runtime,
    IUiDispatcher Dispatcher)
{
    /// <summary>Platform file picker and clipboard port used by the settings import card.</summary>
    public IConfigImportPlatform ImportPlatform { get; init; } = UnavailableConfigImportPlatform.Instance;

    /// <summary>Creates the production local wiring for the shell. Construction performs no file or network I/O.</summary>
    public static DesktopShellServices CreateLocal(
        AppLocalizer text,
        string snapshotDirectory,
        WorkspaceState? workspace = null,
        NavigationService? navigation = null,
        IUiDispatcher? dispatcher = null,
        IClientRuntimeService? runtime = null,
        IConfigImportPlatform? importPlatform = null,
        IDesktopPrivilegeService? privilege = null)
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
            ImportPreview: new LingranImportPreviewService(),
            DiagnosticStatus: new DiagnosticStatusService(DiagnosticRegistry.CreateDefault()),
            DiagnosticMessages: DiagnosticMessageCatalog.CreateDefault(),
            Runtime: new RuntimeSessionViewModel(runtime, text, uiDispatcher, privilege),
            Dispatcher: uiDispatcher)
        {
            ImportPlatform = importPlatform ?? UnavailableConfigImportPlatform.Instance,
        };
    }
}
