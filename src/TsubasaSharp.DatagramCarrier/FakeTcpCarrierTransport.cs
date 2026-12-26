using TsubasaSharp.Transport;

namespace TsubasaSharp.DatagramCarrier;

/// <summary>Adapters that attach fake-TCP flows directly to a latest-only Transport server.</summary>
public static class FakeTcpCarrierTransportExtensions
{
    /// <summary>
    /// Accepts fake-TCP flows until cancelled and hands each accepted carrier to <paramref name="server"/>
    /// with FakeTcp kind metadata. The server owns every carrier it accepts. A cancelled pump leaves the
    /// listener and already accepted carriers for the caller to dispose; a server failure faults this task.
    /// </summary>
    public static async Task AcceptIntoAsync(this FakeTcpDatagramCarrierListener listener, UdpTransportServer server,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        ArgumentNullException.ThrowIfNull(server);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            FakeTcpDatagramCarrier carrier;
            try { carrier = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return; }
            try
            {
                await server.AcceptCarrierAsync(carrier, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                try { await carrier.DisposeAsync().ConfigureAwait(false); } catch { }
                throw;
            }
        }
    }
}
