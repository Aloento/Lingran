using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.QuicLook;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Client adapter for the managed u2Look HTTP/3 exit path. It establishes the H3 connection with the
/// managed QuicLook TLS 1.3 handshake, performs an unauthenticated cover GET before any bearer is
/// revealed, and maps each authenticated POST to an existing TcpExitProtocol flow. There is no
/// fallback to MsQuic, TCP, or another ALPN: a failed managed handshake leaves the node unavailable
/// or faulted.
/// </summary>
internal sealed class LookHttp3ExitClient : IAsyncDisposable
{
    private readonly Uri _endpoint;
    private readonly string _serverName;
    private readonly Ts1Credential _credential;
    private readonly QuicStreamClientOptions _options;
    private readonly X509Certificate2[] _trustRoots;
    private readonly Action<ClientRuntimeState> _setState;
    private readonly object _gate = new();
    private readonly HashSet<LookHttp3ExitTcpFlow> _flows = new();
    private LookHttp3Client? _client;
    private IPAddress? _connectAddress;
    private IPEndPoint? _connectedRemoteEndPoint;
    private int _closed;

    internal LookHttp3ExitClient(
        Uri endpoint,
        string serverName,
        Ts1Credential credential,
        QuicStreamClientOptions options,
        X509Certificate2[] trustRoots,
        Action<ClientRuntimeState> setState)
    {
        _endpoint = endpoint;
        _serverName = serverName;
        _credential = credential;
        _options = options;
        _trustRoots = trustRoots;
        _setState = setState;
    }

    internal IPEndPoint? ConnectedRemoteEndPoint => Volatile.Read(ref _connectedRemoteEndPoint);

    internal async ValueTask StartAsync(CancellationToken cancellationToken)
    {
        if (_trustRoots.Length == 0 || _trustRoots.Any(static root => root is null))
        {
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.TrustRootsInvalid,
                "At least one caller-supplied trust root certificate is required for the HTTP/3 exit client.");
        }
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            _setState(ClientRuntimeState.Faulted);
            return;
        }

        IPAddress[] addresses;
        using var resolveCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        resolveCts.CancelAfter(_options.HandshakeTimeout);
        try
        {
            addresses = await ResolveAddressesAsync(resolveCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _setState(ClientRuntimeState.Closed);
            throw;
        }
        catch (Exception)
        {
            _setState(ClientRuntimeState.Unavailable);
            return;
        }
        if (addresses.Length == 0)
        {
            _setState(ClientRuntimeState.Unavailable);
            return;
        }

        foreach (IPAddress address in addresses)
        {
            var validation = new LookCertificateValidationOptions
            {
                TrustRoots = new X509Certificate2Collection(_trustRoots),
                ExpectedServerName = _serverName,
                TimeProvider = _options.TimeProvider,
            };
            var quicOptions = new LookQuicConnectionOptions
            {
                HandshakeTimeout = _options.HandshakeTimeout,
                IdleTimeout = _options.IdleTimeout,
                RecordTrace = false,
            };
            using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            probeCts.CancelAfter(_options.HandshakeTimeout);
            LookHttp3Client? client = null;
            try
            {
                client = await LookHttp3Client.ConnectAsync(address, _endpoint.Port, validation, quicOptions, probeCts.Token).ConfigureAwait(false);
                LookHttp3Request? cover = null;
                try
                {
                    cover = await client.OpenRequestAsync("GET", _serverName, Http3ExitTunnelHandler.TunnelPath, cancellationToken: probeCts.Token).ConfigureAwait(false);
                    LookHttp3ResponseHeaders headers = await cover.ResponseHeaders.WaitAsync(probeCts.Token).ConfigureAwait(false);
                    if (headers.StatusCode != 200) throw new IOException("The unauthenticated HTTP/3 cover GET did not return status 200.");
                    await DrainCoverAsync(cover, probeCts.Token).ConfigureAwait(false);
                }
                finally
                {
                    if (cover is not null) { try { await cover.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
                }
                if (Volatile.Read(ref _closed) != 0)
                {
                    await client.DisposeAsync().ConfigureAwait(false);
                    return;
                }
                lock (_gate)
                {
                    _client = client;
                    Volatile.Write(ref _connectAddress, address);
                    Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(address, _endpoint.Port));
                }
                client = null;
                _setState(ClientRuntimeState.Connected);
                return;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                if (client is not null) await client.DisposeAsync().ConfigureAwait(false);
                _setState(ClientRuntimeState.Closed);
                throw;
            }
            catch (Exception exception) when (ContainsCertificateFailure(exception))
            {
                if (client is not null) await client.DisposeAsync().ConfigureAwait(false);
                _setState(ClientRuntimeState.Faulted);
                return;
            }
            catch (Exception)
            {
                if (client is not null) await client.DisposeAsync().ConfigureAwait(false);
            }
        }
        _setState(ClientRuntimeState.Unavailable);
    }

    private static async Task DrainCoverAsync(LookHttp3Request cover, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[8192];
        long total = 0;
        while (true)
        {
            int read = await cover.ReadDataAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0) return;
            total += read;
            if (total > 1024 * 1024) throw new IOException("The unauthenticated HTTP/3 cover GET body exceeded the 1 MiB probe limit.");
        }
    }

    internal async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
        LookHttp3Client? client;
        lock (_gate) client = _client;
        if (client is null)
        {
            _setState(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit session is not connected.");
        }
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            _setState(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit session credential is no longer valid.");
        }

        byte[] open;
        try
        {
            open = TcpExitProtocol.EncodeRequest(request);
        }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.", exception);
        }

        string token;
        try
        {
            token = _credential.RevealToken();
        }
        catch (ObjectDisposedException exception)
        {
            _setState(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit session credential is no longer valid.", exception);
        }

        var flowCts = new CancellationTokenSource();
        var flow = new LookHttp3ExitTcpFlow(this, flowCts);
        bool keepFlow = false;
        bool headersReceived = false;
        using CancellationTokenRegistration cancellationRegistration = cancellationToken.Register(
            static state => { try { ((CancellationTokenSource)state!).Cancel(); } catch (Exception) { } }, flowCts);
        try
        {
            var headers = new KeyValuePair<string, string>[]
            {
                new(Http3ExitTunnelHandler.ExitHeaderName, Http3ExitTunnelHandler.ExitHeaderValue),
                new("authorization", "Bearer " + token),
                new("content-type", Http3ExitTunnelHandler.TunnelContentType),
            };
            LookHttp3Request lookRequest = await client.OpenRequestAsync(
                "POST", _serverName, Http3ExitTunnelHandler.TunnelPath, headers, flowCts.Token).ConfigureAwait(false);
            flow.AttachRequest(lookRequest);
            await lookRequest.WriteDataAsync(open, flowCts.Token).ConfigureAwait(false);
            LookHttp3ResponseHeaders responseHeaders = await lookRequest.ResponseHeaders.WaitAsync(flowCts.Token).ConfigureAwait(false);
            headersReceived = true;
            string? responseContentType = responseHeaders.GetFirst("content-type");
            if (responseHeaders.StatusCode != 200
                || responseContentType is null
                || !responseContentType.Split(';', 2)[0].Trim().Equals("application/octet-stream", StringComparison.OrdinalIgnoreCase))
            {
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable,
                    "The HTTP/3 exit request did not receive an authenticated tunnel response.");
            }
            byte[] prefix = new byte[TcpExitProtocol.ResponseLength];
            int got = 0;
            while (got < prefix.Length)
            {
                int read = await lookRequest.ReadDataAsync(prefix.AsMemory(got), flowCts.Token).ConfigureAwait(false);
                if (read == 0) throw new IOException("The HTTP/3 exit ended the flow before confirming the TCP destination.");
                got += read;
            }
            if (!TcpExitProtocol.TryDecodeResponse(prefix, out TcpExitStatus status, out _))
                throw new IOException("The HTTP/3 exit returned a malformed TCP exit status header.");
            if (status != TcpExitStatus.Success)
                throw QuicStreamExitErrors.Map(status);
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);
            if (!RegisterFlow(flow))
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit session is closing.");
            keepFlow = true;
            return flow;
        }
        catch (EntryFlowDispatchException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException or QuicStreamException or LookQuicConnectionException or SocketException)
        {
            if (!headersReceived)
            {
                if (!_isClosing()) _setState(ClientRuntimeState.Unavailable);
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable,
                    "The HTTP/3 exit session closed before the TCP flow was established.", exception);
            }
            throw new IOException("The HTTP/3 exit flow failed before the TCP destination confirmed the connection: " + exception.Message, exception);
        }
        finally
        {
            if (!keepFlow)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }

    internal bool UnregisterFlow(LookHttp3ExitTcpFlow flow)
    {
        lock (_gate) return _flows.Remove(flow);
    }

    private bool RegisterFlow(LookHttp3ExitTcpFlow flow)
    {
        lock (_gate)
        {
            if (Volatile.Read(ref _closed) != 0 || _client is null) return false;
            _flows.Add(flow);
            return true;
        }
    }

    internal async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        LookHttp3ExitTcpFlow[] flows;
        LookHttp3Client? client;
        lock (_gate)
        {
            flows = [.. _flows];
            _flows.Clear();
            client = _client;
            _client = null;
            Volatile.Write(ref _connectAddress, null);
            Volatile.Write(ref _connectedRemoteEndPoint, null);
        }
        foreach (LookHttp3ExitTcpFlow flow in flows)
        {
            try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (client is not null)
        {
            try { await client.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    public ValueTask DisposeAsync() => CloseAsync();

    private bool _isClosing() => Volatile.Read(ref _closed) != 0;

    private static bool ContainsCertificateFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is LookCertificateValidationException) return true;
        }
        return false;
    }

    private async ValueTask<IPAddress[]> ResolveAddressesAsync(CancellationToken cancellationToken)
    {
        string host = _endpoint.DnsSafeHost;
        if (IPAddress.TryParse(host, out IPAddress? literal)) return [literal];
        return await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class LookHttp3ExitTcpFlow : IEntryTcpFlow
{
    private readonly LookHttp3ExitClient _owner;
    private readonly CancellationTokenSource _cts;
    private LookHttp3Request? _request;
    private int _writesCompleted;
    private int _disposed;

    internal LookHttp3ExitTcpFlow(LookHttp3ExitClient owner, CancellationTokenSource cts)
    {
        _owner = owner;
        _cts = cts;
    }

    internal void AttachRequest(LookHttp3Request request) => _request = request;

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (destination.Length == 0) return 0;
        LookHttp3Request request = _request ?? throw new IOException("The HTTP/3 response stream is not available.");
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
            return await request.ReadDataAsync(destination, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is not ObjectDisposedException)
        {
            throw new IOException("The HTTP/3 exit stream was reset or failed while reading: " + exception.Message, exception);
        }
        catch (ObjectDisposedException exception)
        {
            throw new IOException("The HTTP/3 exit stream was disposed or reset while reading.", exception);
        }
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _writesCompleted) != 0)
            throw new IOException("The HTTP/3 request body has already completed.");
        LookHttp3Request request = _request ?? throw new IOException("The HTTP/3 request stream is not available.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
        try
        {
            await request.WriteDataAsync(source, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new IOException("The HTTP/3 request stream was aborted while writing.", exception);
        }
        catch (IOException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new IOException("The HTTP/3 request stream failed while writing: " + exception.Message, exception);
        }
    }

    public async ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.Exchange(ref _writesCompleted, 1) != 0) return;
        LookHttp3Request? request = _request;
        if (request is not null)
        {
            try { await request.CompleteWritesAsync(cancellationToken).ConfigureAwait(false); }
            catch (Exception) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _owner.UnregisterFlow(this);
        try { await _cts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        LookHttp3Request? request = _request;
        _request = null;
        if (request is not null)
        {
            if (Volatile.Read(ref _writesCompleted) == 0) { try { request.Abort(0x010c); } catch (Exception) { } }
            try { await request.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        try { _cts.Dispose(); } catch (Exception) { }
    }
}
