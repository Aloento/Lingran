using System.Buffers;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Nodes;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// HTTP/3 exit-profile client. It owns one pooled HTTP/3 connection to the public cover endpoint,
/// performs an unauthenticated cover GET to establish and verify TLS/HTTP/3 (no bearer is sent
/// before the server proves possession of a trusted certificate and negotiates h3), and opens one
/// authenticated HTTP/3 POST per TCP exit flow. Request body writes and response body reads are
/// duplex streams; status bytes and half-close semantics match the frozen LegacyV0 profile.
/// </summary>
internal sealed class Http3ExitClient : IAsyncDisposable
{
    private readonly Uri _endpoint;
    private readonly string _serverName;
    private readonly Ts1Credential _credential;
    private readonly QuicStreamClientOptions _options;
    private readonly X509Certificate2[] _trustRoots;
    private readonly Action<ClientRuntimeState> _setState;
    private readonly object _gate = new();
    private readonly HashSet<Http3ExitTcpFlow> _flows = new();
    private HttpClient? _client;
    private IPAddress? _connectAddress;
    private IPEndPoint? _connectedRemoteEndPoint;
    private int _closed;

    internal Http3ExitClient(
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

    private Uri AuthorityUri() => BuildAuthorityUri(_endpoint, Volatile.Read(ref _connectAddress));

    private Uri BuildAuthorityUri(Uri endpoint, IPAddress? address)
    {
        string authority = endpoint.GetLeftPart(UriPartial.Authority);
        if (address is not null)
        {
            string host = address.AddressFamily == AddressFamily.InterNetworkV6
                ? "[" + address + "]"
                : address.ToString();
            authority = "https://" + host + ":" + endpoint.Port.ToString(CultureInfo.InvariantCulture);
        }
        return new Uri(authority + Http3ExitTunnelHandler.TunnelPath, UriKind.Absolute);
    }

    private async ValueTask<IPAddress[]> ResolveAddressesAsync(CancellationToken cancellationToken)
    {
        string host = _endpoint.DnsSafeHost;
        if (IPAddress.TryParse(host, out IPAddress? literal)) return [literal];
        return await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }

    private HttpClient CreateClient(MsQuicStrictCertificateValidator validator)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = _options.HandshakeTimeout,
            PooledConnectionIdleTimeout = _options.IdleTimeout,
            UseProxy = false,
            ConnectCallback = static (_, _) => throw new IOException("The HTTP/3 exit profile never falls back to TCP or HTTP/1.1/HTTP/2."),
            SslOptions = new SslClientAuthenticationOptions
            {
                TargetHost = _serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = [SslApplicationProtocol.Http3],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };
        return new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    internal async ValueTask StartAsync(CancellationToken cancellationToken)
    {
        Http3NativeRuntime.EnsureSupported();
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
        try
        {
            addresses = await ResolveAddressesAsync(cancellationToken).ConfigureAwait(false);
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
            var validator = new MsQuicStrictCertificateValidator(_trustRoots, _serverName, _options.TimeProvider);
            HttpClient client = CreateClient(validator);
            using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            probeCts.CancelAfter(_options.HandshakeTimeout);
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, BuildAuthorityUri(_endpoint, address))
                {
                    Version = HttpVersion.Version30,
                    VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                };
                request.Headers.Host = _serverName;
                using HttpResponseMessage response = await client
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, probeCts.Token).ConfigureAwait(false);
                if (response.Version.Major != 3)
                {
                    client.Dispose();
                    _setState(ClientRuntimeState.Unavailable);
                    return;
                }
                if (Volatile.Read(ref _closed) != 0)
                {
                    client.Dispose();
                    return;
                }
                lock (_gate)
                {
                    _client = client;
                    Volatile.Write(ref _connectAddress, address);
                    Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(address, _endpoint.Port));
                }
                _setState(ClientRuntimeState.Connected);
                return;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                client.Dispose();
                _setState(ClientRuntimeState.Closed);
                throw;
            }
            catch (Exception exception)
            {
                client.Dispose();
                bool securityFailure = validator.Calls > 0 && validator.Accepted == 0 || ContainsAuthenticationFailure(exception);
                if (securityFailure)
                {
                    _setState(ClientRuntimeState.Faulted);
                    return;
                }
            }
        }
        _setState(ClientRuntimeState.Unavailable);
    }

    internal async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
        HttpClient? client;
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

        var content = new Http3TunnelContent(open);
        var flowCts = new CancellationTokenSource();
        var flow = new Http3ExitTcpFlow(this, content, flowCts);
        bool keepFlow = false;
        using CancellationTokenRegistration cancellationRegistration = cancellationToken.Register(
            static state => { try { ((CancellationTokenSource)state!).Cancel(); } catch (Exception) { } }, flowCts);
        bool headersReceived = false;
        try
        {
            var requestMessage = new HttpRequestMessage(HttpMethod.Post, AuthorityUri())
            {
                Version = HttpVersion.Version30,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = content,
            };
            requestMessage.Headers.Host = _serverName;
            requestMessage.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            requestMessage.Headers.TryAddWithoutValidation(Http3ExitTunnelHandler.ExitHeaderName, Http3ExitTunnelHandler.ExitHeaderValue);

            HttpResponseMessage response;
            try
            {
                response = await client.SendAsync(requestMessage, HttpCompletionOption.ResponseHeadersRead, flowCts.Token).ConfigureAwait(false);
                headersReceived = true;
            }
            catch (HttpRequestException exception)
            {
                if (!_isClosing()) _setState(ClientRuntimeState.Unavailable);
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable,
                    "The HTTP/3 exit session closed before the TCP flow was established.", exception);
            }
            flow.AttachResponse(response);

            if (response.Version.Major != 3
                || response.StatusCode != HttpStatusCode.OK
                || !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
            {
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable,
                    "The HTTP/3 exit request did not receive an authenticated tunnel response.");
            }

            Stream responseStream = await response.Content.ReadAsStreamAsync(flowCts.Token).ConfigureAwait(false);
            flow.AttachResponseStream(responseStream);
            byte[] prefix = new byte[TcpExitProtocol.ResponseLength];
            int got = 0;
            while (got < prefix.Length)
            {
                int read = await responseStream.ReadAsync(prefix.AsMemory(got), flowCts.Token).ConfigureAwait(false);
                if (read == 0)
                    throw new IOException("The HTTP/3 exit ended the flow before confirming the TCP destination.");
                got += read;
            }
            if (!TcpExitProtocol.TryDecodeResponse(prefix, out TcpExitStatus status, out _))
                throw new IOException("The HTTP/3 exit returned a malformed TCP exit status header.");
            if (status != TcpExitStatus.Success)
                throw QuicStreamExitErrors.Map(status);
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);

            if (!RegisterFlow(flow))
            {
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit session is closing.");
            }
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
        catch (Exception exception) when (exception is IOException or HttpRequestException or OperationCanceledException or System.Net.Quic.QuicException)
        {
            if (!headersReceived)
            {
                if (!_isClosing()) _setState(ClientRuntimeState.Unavailable);
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable,
                    "The HTTP/3 exit session closed before the TCP flow was established.", exception);
            }
            throw new IOException("The HTTP/3 exit flow failed before the TCP destination confirmed the connection: " + exception.Message, exception);
        }
        catch (Exception)
        {
            throw;
        }
        finally
        {
            if (!keepFlow)
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }

    internal bool UnregisterFlow(Http3ExitTcpFlow flow)
    {
        lock (_gate) return _flows.Remove(flow);
    }

    private bool RegisterFlow(Http3ExitTcpFlow flow)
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
        Http3ExitTcpFlow[] flows;
        HttpClient? client;
        lock (_gate)
        {
            flows = [.. _flows];
            _flows.Clear();
            client = _client;
            _client = null;
            Volatile.Write(ref _connectAddress, null);
            Volatile.Write(ref _connectedRemoteEndPoint, null);
        }
        foreach (Http3ExitTcpFlow flow in flows)
        {
            try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (client is not null)
        {
            try { client.CancelPendingRequests(); } catch (Exception) { }
            try { client.Dispose(); } catch (Exception) { }
        }
    }

    public ValueTask DisposeAsync() => CloseAsync();

    private bool _isClosing() => Volatile.Read(ref _closed) != 0;

    private static bool ContainsAuthenticationFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is AuthenticationException) return true;
        }
        return false;
    }
}

internal sealed class Http3TunnelContent : HttpContent
{
    private const int PauseWriterThresholdBytes = 64 * 1024;
    private const int ResumeWriterThresholdBytes = 32 * 1024;
    private readonly byte[] _openHeader;
    private readonly Pipe _pipe = new(new PipeOptions(
        pauseWriterThreshold: PauseWriterThresholdBytes,
        resumeWriterThreshold: ResumeWriterThresholdBytes,
        minimumSegmentSize: 4096,
        useSynchronizationContext: false));
    private int _completed;
    private int _aborted;

    internal Http3TunnelContent(byte[] openHeader)
    {
        _openHeader = openHeader;
        Headers.ContentType = new MediaTypeHeaderValue(Http3ExitTunnelHandler.TunnelContentType);
    }

    internal async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _aborted) != 0) throw new IOException("The HTTP/3 request body has been aborted.");
        if (Volatile.Read(ref _completed) != 0) throw new IOException("The HTTP/3 request body has already completed.");
        if (source.Length == 0) return;
        try
        {
            FlushResult result = await _pipe.Writer.WriteAsync(source, cancellationToken).ConfigureAwait(false);
            if (result.IsCompleted) throw new IOException("The HTTP/3 request stream was closed by the peer.");
            await _pipe.Writer.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidOperationException exception)
        {
            throw new IOException("The HTTP/3 request stream is closed.", exception);
        }
    }

    internal void CompleteWrites()
    {
        if (Interlocked.Exchange(ref _completed, 1) != 0) return;
        try { _pipe.Writer.Complete(); } catch (Exception) { }
    }

    internal void Abort()
    {
        if (Interlocked.Exchange(ref _aborted, 1) != 0) return;
        Interlocked.Exchange(ref _completed, 1);
        try { _pipe.Writer.Complete(new IOException("The HTTP/3 flow was aborted.")); } catch (Exception) { }
        try { _pipe.Reader.CancelPendingRead(); } catch (Exception) { }
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => SerializeCoreAsync(stream, CancellationToken.None);

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        => SerializeCoreAsync(stream, cancellationToken);

    private async Task SerializeCoreAsync(Stream stream, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(_openHeader, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (true)
            {
                ReadResult result = await _pipe.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                ReadOnlySequence<byte> buffer = result.Buffer;
                if (buffer.Length > 0)
                {
                    foreach (ReadOnlyMemory<byte> segment in buffer)
                    {
                        await stream.WriteAsync(segment, cancellationToken).ConfigureAwait(false);
                    }
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
                _pipe.Reader.AdvanceTo(buffer.End);
                if (result.IsCompleted) break;
                if (result.IsCanceled) throw new IOException("The HTTP/3 request body was aborted.");
            }
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            try { _pipe.Reader.Complete(); } catch (Exception) { }
        }
    }

    protected override bool TryComputeLength(out long length)
    {
        length = -1;
        return false;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            if (Volatile.Read(ref _aborted) == 0 && Volatile.Read(ref _completed) == 0) Abort();
            try { _pipe.Reader.Complete(); } catch (Exception) { }
            try { _pipe.Writer.Complete(); } catch (Exception) { }
        }
        base.Dispose(disposing);
    }
}

internal sealed class Http3ExitTcpFlow : IEntryTcpFlow
{
    private readonly Http3ExitClient _owner;
    private readonly Http3TunnelContent _content;
    private readonly CancellationTokenSource _cts;
    private HttpResponseMessage? _response;
    private Stream? _stream;
    private int _writesCompleted;
    private int _disposed;

    internal Http3ExitTcpFlow(Http3ExitClient owner, Http3TunnelContent content, CancellationTokenSource cts)
    {
        _owner = owner;
        _content = content;
        _cts = cts;
    }

    internal void AttachResponse(HttpResponseMessage response) => _response = response;

    internal void AttachResponseStream(Stream stream) => _stream = stream;

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (destination.Length == 0) return 0;
        Stream stream = _stream ?? throw new IOException("The HTTP/3 response stream is not available.");
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
            int read = await stream.ReadAsync(destination, linked.Token).ConfigureAwait(false);
            return read < 0 ? 0 : read;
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
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
        try
        {
            await _content.WriteAsync(source, linked.Token).ConfigureAwait(false);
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

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0) return ValueTask.CompletedTask;
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.Exchange(ref _writesCompleted, 1) == 0)
        {
            _content.CompleteWrites();
        }
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _owner.UnregisterFlow(this);
        try { await _cts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        if (Volatile.Read(ref _writesCompleted) == 0) _content.Abort();
        try { _stream?.Dispose(); } catch (Exception) { }
        try { _response?.Dispose(); } catch (Exception) { }
        _stream = null;
        _response = null;
        try { _content.Dispose(); } catch (Exception) { }
        try { _cts.Dispose(); } catch (Exception) { }
    }
}
