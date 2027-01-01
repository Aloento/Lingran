using Lingran.StreamCore.Security;

namespace Lingran.TunnelCore;

/// <summary>Owns idempotent asynchronous disposal of an already-admitted StreamCore TLS session.</summary>
internal sealed class AdmittedSessionLifetime
{
    private readonly StreamCoreTlsSession _session;
    private readonly object _gate = new();
    private Task? _disposeTask;

    internal AdmittedSessionLifetime(StreamCoreTlsSession session) => _session = session;

    /// <summary>Starts disposal once and returns the same task to every waiter; disposal failures are swallowed on cleanup.</summary>
    internal Task DisposeQuietlyAsync()
    {
        lock (_gate)
        {
            return _disposeTask ??= DisposeCoreAsync();
        }
    }

    private async Task DisposeCoreAsync()
    {
        try { await _session.DisposeAsync().ConfigureAwait(false); }
        catch (Exception) { }
    }
}
