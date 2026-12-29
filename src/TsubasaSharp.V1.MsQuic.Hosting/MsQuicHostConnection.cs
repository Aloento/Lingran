using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>
/// Small host-side adapter around the committed direct MsQuic carrier. The underlying carrier
/// requires an explicit StartReceiving call after Attach; this wrapper starts its single receive
/// loop exactly once on session attach and forwards the carrier contract without changing semantics.
/// </summary>
internal sealed class MsQuicHostConnection : ITs1CarrierConnection
{
    private readonly MsQuicTs1Carrier _carrier;
    private int _receiveStarted;

    internal MsQuicHostConnection(MsQuicTs1Carrier carrier)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        _carrier = carrier;
    }

    internal MsQuicTs1Carrier Carrier => _carrier;

    /// <inheritdoc />
    public Ts1CarrierKind Kind => _carrier.Kind;
    /// <inheritdoc />
    public Ts1CarrierSecurityEvidence Security => _carrier.Security;
    /// <inheritdoc />
    public int Mps => _carrier.Mps;

    /// <inheritdoc />
    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        _carrier.Attach(observer);
        if (Interlocked.Exchange(ref _receiveStarted, 1) == 0)
        {
            _carrier.StartReceiving();
        }
    }

    /// <inheritdoc />
    public int GetTxAllowanceBytes() => _carrier.GetTxAllowanceBytes();
    /// <inheritdoc />
    public ValueTask<Ts1CarrierSendResult> SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) =>
        _carrier.SendPacketAsync(packet, cancellationToken);
    /// <inheritdoc />
    public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default) =>
        _carrier.WaitForTxAllowanceAsync(cancellationToken);
    /// <inheritdoc />
    public void Abort() => _carrier.Abort();
    /// <inheritdoc />
    public ValueTask DisposeAsync() => _carrier.DisposeAsync();
}