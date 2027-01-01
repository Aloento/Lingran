using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using Meziantou.Framework.MsQuic;
using Lingran.MsQuic.Hosting;

namespace Lingran.L3.Quic.Tests;

/// <summary>Minimal raw MsQuic peer used to exercise client-side negative and timing cases that a correct server never produces.</summary>
internal sealed class RawL3Peer : IAsyncDisposable
{
    private readonly MsQuicListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private readonly TaskCompletionSource<MsQuicException> _clientClosed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _handlerCompleted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private MsQuicConnection? _connection;
    private int _acceptedConnections;
    private int _admissionRequests;
    private int _renewalsReceived;

    private RawL3Peer(MsQuicListener listener, bool completeHandshake, ushort ttlSeconds, bool withholdRenewed, ushort? sendErrorAfterConfirmed, ushort offerMtu)
    {
        _listener = listener;
        CompleteHandshake = completeHandshake;
        TtlSeconds = ttlSeconds;
        WithholdRenewed = withholdRenewed;
        SendErrorAfterConfirmed = sendErrorAfterConfirmed;
        OfferMtu = offerMtu;
        _loop = Task.Run(RunAsync);
    }

    public bool CompleteHandshake { get; }
    public ushort TtlSeconds { get; }
    public bool WithholdRenewed { get; }
    public ushort? SendErrorAfterConfirmed { get; }
    public ushort OfferMtu { get; }
    public IPEndPoint EndPoint => _listener.LocalEndPoint;
    public int AcceptedConnections => Volatile.Read(ref _acceptedConnections);
    public int AdmissionRequests => Volatile.Read(ref _admissionRequests);
    public int RenewalsReceived => Volatile.Read(ref _renewalsReceived);
    public Task<MsQuicException> ClientClosed => _clientClosed.Task;
    public Task HandlerCompleted => _handlerCompleted.Task;

    public static async Task<RawL3Peer> StartAsync(
        SyntheticCertificate certificates,
        bool enableDatagrams,
        bool completeHandshake,
        ushort ttlSeconds = 60,
        bool withholdRenewed = false,
        ushort? sendErrorAfterConfirmed = null,
        ushort offerMtu = L3Protocol.DefaultMtu,
        CancellationToken cancellationToken = default)
    {
        var connectionOptions = new MsQuicServerConnectionOptions
        {
            MaxInboundBidirectionalStreams = 2,
            MaxInboundUnidirectionalStreams = 0,
            EnableDatagrams = enableDatagrams,
            ReceivedDatagramQueueCapacity = 32,
            IdleTimeout = TimeSpan.FromSeconds(30),
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
            DefaultStreamErrorCode = L3CloseCodes.ProtocolViolation,
            DefaultCloseErrorCode = L3CloseCodes.HandlerFailure,
            StreamDisposeTimeout = TimeSpan.FromSeconds(1),
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = certificates.Leaf,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(L3Protocol.Alpn)],
            },
        };
        var listenerOptions = new MsQuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ListenBacklog = 8,
            ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(connectionOptions),
        };
        listenerOptions.ApplicationProtocols.Add(new SslApplicationProtocol(L3Protocol.Alpn));
        MsQuicListener listener = await MsQuicListener.ListenAsync(listenerOptions, cancellationToken).ConfigureAwait(false);
        return new RawL3Peer(listener, completeHandshake, ttlSeconds, withholdRenewed, sendErrorAfterConfirmed, offerMtu);
    }

    private async Task RunAsync()
    {
        MsQuicConnection? connection = null;
        MsQuicStream? admission = null;
        MsQuicStream? control = null;
        try
        {
            connection = await _listener.AcceptConnectionAsync(_cts.Token).ConfigureAwait(false);
            _connection = connection;
            Interlocked.Increment(ref _acceptedConnections);
            if (!CompleteHandshake)
            {
                try
                {
                    MsQuicException closed = await connection.Closed.WaitAsync(_cts.Token).ConfigureAwait(false);
                    _clientClosed.TrySetResult(closed);
                }
                catch (Exception) { }
                return;
            }
            admission = await connection.AcceptInboundStreamAsync(_cts.Token).ConfigureAwait(false);
            Interlocked.Increment(ref _admissionRequests);
            string token = await MsQuicHostProtocol.ReadAdmissionRequestAsync(admission, _cts.Token).ConfigureAwait(false);
            Assert.False(string.IsNullOrEmpty(token));
            await MsQuicHostProtocol.WriteAdmissionResponseAsync(admission, MsQuicHostProtocol.Accepted, _cts.Token).ConfigureAwait(false);
            admission.CompleteWrites();
            control = await connection.AcceptInboundStreamAsync(_cts.Token).ConfigureAwait(false);
            L3Hello hello = Assert.IsType<L3Hello>(await RawL3Client.ReadControlAsync(control, _cts.Token).ConfigureAwait(false));
            var offer = new L3Offer(1, TtlSeconds, hello.OfferedFamilies, OfferMtu, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("fd00:10::2"));
            await RawL3Client.WriteControlAsync(control, offer, _cts.Token).ConfigureAwait(false);
            L3Confirm confirm = Assert.IsType<L3Confirm>(await RawL3Client.ReadControlAsync(control, _cts.Token).ConfigureAwait(false));
            Assert.Equal(1UL, confirm.LeaseId);
            await RawL3Client.WriteControlAsync(control, new L3Confirmed(1), _cts.Token).ConfigureAwait(false);
            if (SendErrorAfterConfirmed is { } errorCode)
                await RawL3Client.WriteControlAsync(control, new L3Error(errorCode), _cts.Token).ConfigureAwait(false);
            while (!_cts.IsCancellationRequested)
            {
                L3ControlMessage message;
                try { message = await RawL3Client.ReadControlAsync(control, _cts.Token).ConfigureAwait(false); }
                catch (Exception) { break; }
                if (message is L3Renew)
                {
                    Interlocked.Increment(ref _renewalsReceived);
                    if (!WithholdRenewed)
                    {
                        try { await RawL3Client.WriteControlAsync(control, new L3Renewed(1, TtlSeconds), _cts.Token).ConfigureAwait(false); }
                        catch (Exception) { break; }
                    }
                }
                else if (message is L3Bye)
                {
                    break;
                }
            }
            try
            {
                MsQuicException closed = await connection.Closed.WaitAsync(_cts.Token).ConfigureAwait(false);
                _clientClosed.TrySetResult(closed);
            }
            catch (Exception) { }
        }
        catch (Exception exception)
        {
            _clientClosed.TrySetException(exception);
        }
        finally
        {
            try { if (admission is not null) await admission.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (control is not null) await control.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (connection is not null) await connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
            _handlerCompleted.TrySetResult();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        try { await _listener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _loop.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch (Exception) { }
        try { if (_connection is not null) await _connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}
