using Org.BouncyCastle.Tls;

namespace Lingran.TlsPortable;

/// <summary>Output half-close capability for the portable TLS 1.3 record layer.</summary>
internal interface IPortableTlsProtocolHalfClose
{
    bool PeerClosedWrite { get; }
    bool LocalClosedWrite { get; }
    void ShutdownOutput();
}

/// <summary>
/// TLS 1.3 client protocol with independent read/write close_notify handling. BouncyCastle's stock
/// TlsProtocol treats a received close_notify as closing both directions; StreamCoreV1 needs a genuine
/// half-close (EOF on read while writes continue) before completing the lower transport's write side.
/// </summary>
internal sealed class PortableTlsClientProtocol : TlsClientProtocol, IPortableTlsProtocolHalfClose
{
    private int _peerClosedWrite;
    private int _localClosedWrite;

    public PortableTlsClientProtocol(Stream stream) : base(stream) { }

    public bool PeerClosedWrite => Volatile.Read(ref _peerClosedWrite) != 0;
    public bool LocalClosedWrite => Volatile.Read(ref _localClosedWrite) != 0;

    protected override void HandleAlertWarningMessage(short alertDescription)
    {
        if (alertDescription == AlertDescription.close_notify)
        {
            Volatile.Write(ref _peerClosedWrite, 1);
            return;
        }
        base.HandleAlertWarningMessage(alertDescription);
    }

    public override int ReadApplicationData(Span<byte> buffer)
    {
        if (ApplicationDataAvailable == 0)
        {
            while (ApplicationDataAvailable == 0 && !PeerClosedWrite)
                SafeReadRecord();
            if (ApplicationDataAvailable == 0)
                return 0;
        }
        return base.ReadApplicationData(buffer);
    }

    public void ShutdownOutput()
    {
        if (Interlocked.Exchange(ref _localClosedWrite, 1) != 0)
            return;
        RaiseAlertWarning(AlertDescription.close_notify, "Connection closed");
    }
}

/// <summary>TLS 1.3 server counterpart of <see cref="PortableTlsClientProtocol"/>.</summary>
internal sealed class PortableTlsServerProtocol : TlsServerProtocol, IPortableTlsProtocolHalfClose
{
    private int _peerClosedWrite;
    private int _localClosedWrite;

    public PortableTlsServerProtocol(Stream stream) : base(stream) { }

    public bool PeerClosedWrite => Volatile.Read(ref _peerClosedWrite) != 0;
    public bool LocalClosedWrite => Volatile.Read(ref _localClosedWrite) != 0;

    protected override void HandleAlertWarningMessage(short alertDescription)
    {
        if (alertDescription == AlertDescription.close_notify)
        {
            Volatile.Write(ref _peerClosedWrite, 1);
            return;
        }
        base.HandleAlertWarningMessage(alertDescription);
    }

    public override int ReadApplicationData(Span<byte> buffer)
    {
        if (ApplicationDataAvailable == 0)
        {
            while (ApplicationDataAvailable == 0 && !PeerClosedWrite)
                SafeReadRecord();
            if (ApplicationDataAvailable == 0)
                return 0;
        }
        return base.ReadApplicationData(buffer);
    }

    public void ShutdownOutput()
    {
        if (Interlocked.Exchange(ref _localClosedWrite, 1) != 0)
            return;
        RaiseAlertWarning(AlertDescription.close_notify, "Connection closed");
    }
}
