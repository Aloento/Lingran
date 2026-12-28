using TsubasaSharp.Desktop.Runtime;

namespace TsubasaSharp.Desktop.Core.Services;

/// <summary>The narrow command boundary between the interface and the real desktop runtime.</summary>
public interface IClientRuntimeService : IAsyncDisposable
{
    /// <summary>Raised on a runtime thread after a meaningful state, configuration, error or health change.</summary>
    event Action<DesktopRuntimeSnapshot>? Changed;

    /// <summary>Current immutable projection; while connected its uptime is refreshed on read.</summary>
    DesktopRuntimeSnapshot Snapshot { get; }

    /// <summary>Validates and loads a configuration document into the runtime.</summary>
    Task<DesktopRuntimeOperationResult> LoadAsync(
        string configurationJson,
        DesktopRuntimeLoadOptions? options = null,
        CancellationToken cancellationToken = default);

    /// <summary>Starts the real carrier and loopback entry for the loaded configuration.</summary>
    Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default);

    /// <summary>Stops the loopback entry and releases the connection resources.</summary>
    Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default);

    /// <summary>Reads the current host status once; no background polling is created.</summary>
    void Refresh();

    /// <summary>Requests cancellation of the operation currently in progress.</summary>
    void RequestCancel();
}

/// <summary>Owns the production runtime controller and forwards its snapshots without altering them.</summary>
public sealed class DesktopClientRuntimeService : IClientRuntimeService
{
    private readonly DesktopClientRuntime _runtime;

    /// <summary>Creates the real runtime; construction does not open a socket or start a listener.</summary>
    public DesktopClientRuntimeService(TimeProvider? timeProvider = null)
    {
        _runtime = new DesktopClientRuntime(timeProvider);
        _runtime.Changed += OnRuntimeChanged;
    }

    /// <inheritdoc />
    public event Action<DesktopRuntimeSnapshot>? Changed;

    /// <inheritdoc />
    public DesktopRuntimeSnapshot Snapshot => _runtime.Snapshot;

    /// <inheritdoc />
    public Task<DesktopRuntimeOperationResult> LoadAsync(
        string configurationJson,
        DesktopRuntimeLoadOptions? options = null,
        CancellationToken cancellationToken = default) =>
        _runtime.LoadAsync(configurationJson, options, cancellationToken);

    /// <inheritdoc />
    public Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default) =>
        _runtime.ConnectAsync(cancellationToken);

    /// <inheritdoc />
    public Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default) =>
        _runtime.DisconnectAsync(cancellationToken);

    /// <inheritdoc />
    public void Refresh() => _runtime.Refresh();

    /// <inheritdoc />
    public void RequestCancel() => _runtime.RequestCancel();

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        _runtime.Changed -= OnRuntimeChanged;
        await _runtime.DisposeAsync().ConfigureAwait(false);
    }

    private void OnRuntimeChanged(DesktopRuntimeSnapshot snapshot) => Changed?.Invoke(snapshot);
}
