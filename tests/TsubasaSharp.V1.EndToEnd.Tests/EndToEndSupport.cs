using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Nodes;
using TsubasaSharp.V1.ServerHost;

namespace TsubasaSharp.V1.EndToEnd.Tests;

/// <summary>Polling helpers used only by these synthetic loopback tests.</summary>
internal static class TestWait
{
    public static async Task<bool> UntilAsync(
        Func<bool> condition, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(condition);
        DateTime deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(10));
        while (true)
        {
            if (condition()) return true;
            cancellationToken.ThrowIfCancellationRequested();
            if (DateTime.UtcNow >= deadline) return false;
            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }
    }

    public static async Task AssertEventuallyAsync(
        Func<bool> condition, string because, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        Assert.True(await UntilAsync(condition, timeout, cancellationToken).ConfigureAwait(false), because);
    }
}

/// <summary>A real loopback TCP echo upstream with deterministic banner and FIN-time tail.</summary>
internal sealed class LoopbackEchoServer : IAsyncDisposable
{
    public const string Banner = "SYNTHETIC-UPSTREAM-READY|";
    public const string Tail = "|SYNTHETIC-UPSTREAM-TAIL";

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _lifetime = new();
    private readonly List<Task> _handlers = [];
    private readonly object _handlersGate = new();
    private Task? _acceptLoop;
    private long _receivedBytes;
    private int _acceptedConnections;
    private int _disposed;

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
    public int AcceptedConnections => Volatile.Read(ref _acceptedConnections);
    public long ReceivedBytes => Interlocked.Read(ref _receivedBytes);
    public Exception? UnexpectedError { get; private set; }

    public void Start()
    {
        if (_acceptLoop is not null) throw new InvalidOperationException("The echo server is already started.");
        _listener.Start();
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_lifetime.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_lifetime.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _acceptedConnections);
                Task handler = HandleAsync(client);
                lock (_handlersGate) _handlers.Add(handler);
            }
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException) when (_lifetime.IsCancellationRequested)
        {
        }
        catch (SocketException) when (_lifetime.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            UnexpectedError = exception;
        }
    }

    private async Task HandleAsync(TcpClient client)
    {
        using (client)
        {
            Socket socket = client.Client;
            socket.NoDelay = true;
            try
            {
                NetworkStream stream = client.GetStream();
                await stream.WriteAsync(Encoding.ASCII.GetBytes(Banner), _lifetime.Token).ConfigureAwait(false);
                byte[] buffer = new byte[4096];
                while (true)
                {
                    int read = await stream.ReadAsync(buffer, _lifetime.Token).ConfigureAwait(false);
                    if (read == 0) break;
                    Interlocked.Add(ref _receivedBytes, read);
                    await stream.WriteAsync(buffer.AsMemory(0, read), _lifetime.Token).ConfigureAwait(false);
                }

                await stream.WriteAsync(Encoding.ASCII.GetBytes(Tail), _lifetime.Token).ConfigureAwait(false);
                socket.Shutdown(SocketShutdown.Send);
                byte[] drain = new byte[1];
                while (await stream.ReadAsync(drain, _lifetime.Token).ConfigureAwait(false) != 0)
                {
                }
            }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
            {
            }
            catch (ObjectDisposedException) when (_lifetime.IsCancellationRequested)
            {
            }
            catch (IOException)
            {
                // Abrupt client resets are expected in cleanup tests.
            }
            catch (SocketException)
            {
                // Abrupt client resets are expected in cleanup tests.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _lifetime.Cancel();
        _listener.Stop();

        if (_acceptLoop is not null)
        {
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
            catch (TimeoutException) { }
        }

        Task[] handlers;
        lock (_handlersGate) handlers = [.. _handlers];
        foreach (Task handler in handlers)
        {
            try { await handler.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
            catch (TimeoutException) { }
        }

        _lifetime.Dispose();
    }
}

/// <summary>Mutable allow/deny policy used by the test host. The default is deny.</summary>
internal sealed class MutableTcpExitAuthorizer : ITcpExitAuthorizer
{
    private readonly ConcurrentQueue<TcpExitAuthorizationContext> _calls = new();
    private Func<TcpExitAuthorizationContext, bool> _policy = static _ => false;

    public int Calls => _calls.Count;
    public IReadOnlyList<TcpExitAuthorizationContext> CallLog => _calls.ToArray();

    public void SetPolicy(Func<TcpExitAuthorizationContext, bool> policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        Volatile.Write(ref _policy, policy);
    }

    public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _calls.Enqueue(context);
        return ValueTask.FromResult(Volatile.Read(ref _policy)(context));
    }
}

/// <summary>Wraps a connector and records request and lifetime evidence.</summary>
internal sealed class ObservingTcpExitConnector : ITcpExitConnector
{
    private readonly ITcpExitConnector _inner;
    private readonly object _gate = new();
    private readonly List<TcpExitRequest> _requests = [];
    private readonly List<ObservedTcpExitConnection> _connections = [];
    private int _calls;

    public ObservingTcpExitConnector(ITcpExitConnector inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
    }

    public int Calls => Volatile.Read(ref _calls);

    public IReadOnlyList<TcpExitRequest> Requests
    {
        get { lock (_gate) return _requests.ToArray(); }
    }

    public IReadOnlyList<ObservedTcpExitConnection> Connections
    {
        get { lock (_gate) return _connections.ToArray(); }
    }

    public async ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        lock (_gate) _requests.Add(request);
        ITcpExitConnection inner = await _inner.ConnectAsync(request, cancellationToken).ConfigureAwait(false);
        var observed = new ObservedTcpExitConnection(inner);
        lock (_gate) _connections.Add(observed);
        return observed;
    }
}

/// <summary>Observes; it never changes byte flow or ownership.</summary>
internal sealed class ObservedTcpExitConnection : ITcpExitConnection
{
    private readonly ITcpExitConnection _inner;
    private long _bytesRead;
    private long _bytesWritten;
    private int _completeWrites;
    private int _disposed;

    public ObservedTcpExitConnection(ITcpExitConnection inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
    }

    public long BytesRead => Interlocked.Read(ref _bytesRead);
    public long BytesWritten => Interlocked.Read(ref _bytesWritten);
    public int CompleteWritesCount => Volatile.Read(ref _completeWrites);
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read > 0) Interlocked.Add(ref _bytesRead, read);
        return read;
    }

    public async ValueTask<int> WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int written = await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (written > 0) Interlocked.Add(ref _bytesWritten, written);
        return written;
    }

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _completeWrites);
        return _inner.CompleteWritesAsync(cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            await _inner.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>Fixed certificate material for the loopback host; the host takes ownership.</summary>
internal sealed class FixedCertificateMaterialProvider : ICertificateMaterialProvider
{
    private readonly ICertificateSource _source;

    public FixedCertificateMaterialProvider(CertificateLoadResult result)
    {
        _source = new FixedCertificateSource(result);
    }

    public ValueTask<CertificateMaterialResult> CreateAsync(
        CertificateMaterialRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(CertificateMaterialResult.Success(_source));
    }
}

internal sealed class FixedCertificateSource : ICertificateSource
{
    private readonly CertificateLoadResult _result;
    private int _disposed;

    public FixedCertificateSource(CertificateLoadResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        _result = result;
    }

    public string Name => "synthetic-exit-e2e-fixed";
    public CertificateSourceKind Kind => CertificateSourceKind.SelfSigned;

    public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(FixedCertificateSource));
        return ValueTask.FromResult(_result);
    }

    public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await Task.CompletedTask.ConfigureAwait(false);
        yield break;
    }

    public ValueTask DisposeAsync()
    {
        Volatile.Write(ref _disposed, 1);
        return ValueTask.CompletedTask;
    }
}

internal sealed class SingleTokenSecretResolver(string token) : IClientSecretResolver
{
    public int Calls { get; private set; }

    public ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Calls++;
        return ValueTask.FromResult<Secret?>(Secret.FromString(token));
    }
}

/// <summary>Test-only SOCKS5/HTTP CONNECT wire client for the loopback EntryServer.</summary>
internal static class EndToEndWireClient
{
    public static async Task<(TcpClient Client, byte Reply)> Socks5Async(
        int proxyPort, IPAddress address, int destinationPort, CancellationToken cancellationToken = default)
    {
        TcpClient? client = null;
        try
        {
            client = await ConnectSocks5Async(proxyPort, cancellationToken).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(BuildSocks5Request(address, destinationPort), cancellationToken).ConfigureAwait(false);
            byte reply = await ReadSocks5ReplyAsync(stream, cancellationToken).ConfigureAwait(false);
            return (client, reply);
        }
        catch
        {
            client?.Dispose();
            throw;
        }
    }

    public static async Task<(TcpClient Client, byte Reply)> Socks5Async(
        int proxyPort, string domain, int destinationPort, CancellationToken cancellationToken = default)
    {
        TcpClient? client = null;
        try
        {
            client = await ConnectSocks5Async(proxyPort, cancellationToken).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(BuildSocks5DomainRequest(domain, destinationPort), cancellationToken).ConfigureAwait(false);
            byte reply = await ReadSocks5ReplyAsync(stream, cancellationToken).ConfigureAwait(false);
            return (client, reply);
        }
        catch
        {
            client?.Dispose();
            throw;
        }
    }

    public static byte[] BuildSocks5DomainRequest(string domain, int destinationPort)
    {
        if (destinationPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(destinationPort));
        byte[] name = Encoding.ASCII.GetBytes(domain ?? throw new ArgumentNullException(nameof(domain)));
        if (name.Length is 0 or > 255) throw new ArgumentException("The SOCKS5 domain name must be 1-255 ASCII bytes.", nameof(domain));
        byte[] request = new byte[4 + 1 + name.Length + 2];
        request[0] = 5;
        request[1] = 1;
        request[2] = 0;
        request[3] = 3;
        request[4] = (byte)name.Length;
        name.CopyTo(request, 5);
        request[^2] = (byte)(destinationPort >> 8);
        request[^1] = (byte)destinationPort;
        return request;
    }

    public static async Task<TcpClient> ConnectSocks5Async(int proxyPort, CancellationToken cancellationToken)
    {
        TcpClient? client = null;
        try
        {
            client = await ConnectAsync(proxyPort, cancellationToken).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, cancellationToken).ConfigureAwait(false);
            byte[] selected = new byte[2];
            await ReadExactlyAsync(stream, selected, cancellationToken).ConfigureAwait(false);
            if (selected[0] != 5 || selected[1] != 0)
                throw new InvalidDataException($"Unexpected SOCKS5 greeting: {selected[0]}, {selected[1]}.");
            return client;
        }
        catch
        {
            client?.Dispose();
            throw;
        }
    }

    public static async Task<byte> ReadSocks5ReplyAsync(NetworkStream stream, CancellationToken cancellationToken = default)
    {
        byte[] head = new byte[4];
        await ReadExactlyAsync(stream, head, cancellationToken).ConfigureAwait(false);
        if (head[0] != 5) throw new InvalidDataException($"Unexpected SOCKS5 reply version: {head[0]}.");
        int trailerLength = head[3] switch
        {
            1 => 6,
            4 => 18,
            3 => await ReadDomainTrailerLengthAsync(stream, cancellationToken).ConfigureAwait(false),
            _ => throw new InvalidDataException($"Unexpected SOCKS5 address type: {head[3]}."),
        };
        await ReadExactlyAsync(stream, new byte[trailerLength], cancellationToken).ConfigureAwait(false);
        return head[1];
    }

    public static async Task<(TcpClient Client, string Header)> HttpConnectAsync(
        int proxyPort, string authority, CancellationToken cancellationToken = default)
    {
        TcpClient? client = null;
        try
        {
            client = await ConnectAsync(proxyPort, cancellationToken).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            byte[] request = Encoding.ASCII.GetBytes("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
            await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
            string header = await ReadHttpHeaderAsync(stream, cancellationToken).ConfigureAwait(false);
            return (client, header);
        }
        catch
        {
            client?.Dispose();
            throw;
        }
    }

    public static byte[] BuildSocks5Request(IPAddress address, int destinationPort)
    {
        if (destinationPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(destinationPort));
        byte[] name = address.GetAddressBytes();
        byte[] request = new byte[4 + name.Length + 2];
        request[0] = 5;
        request[1] = 1;
        request[2] = 0;
        request[3] = address.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
        name.CopyTo(request, 4);
        request[^2] = (byte)(destinationPort >> 8);
        request[^1] = (byte)destinationPort;
        return request;
    }

    public static async Task ReadExactlyAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException("The loopback connection closed before the expected bytes arrived.");
            offset += read;
        }
    }

    public static async Task<byte[]> ReadToEndAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    public static byte[] CreatePayload(int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 31 + 7) % 251);
        return payload;
    }

    public static void ShutdownSend(TcpClient client) => client.Client.Shutdown(SocketShutdown.Send);

    private static async Task<TcpClient> ConnectAsync(int proxyPort, CancellationToken cancellationToken)
    {
        var client = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, proxyPort, cancellationToken).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task<int> ReadDomainTrailerLengthAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        byte[] length = new byte[1];
        await ReadExactlyAsync(stream, length, cancellationToken).ConfigureAwait(false);
        return length[0] + 2;
    }

    private static async Task<string> ReadHttpHeaderAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var header = new StringBuilder();
        byte[] one = new byte[1];
        while (true)
        {
            await ReadExactlyAsync(stream, one, cancellationToken).ConfigureAwait(false);
            header.Append((char)one[0]);
            if (header.Length >= 4 && header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                return header.ToString();
            if (header.Length > 16 * 1024) throw new InvalidDataException("The HTTP CONNECT response header exceeded the test bound.");
        }
    }
}

/// <summary>Test-only mapping that preserves the validated documentation destination until the socket dial.</summary>
internal sealed class LoopbackMappedTcpExitConnector : ITcpExitConnector
{
    private readonly IPAddress _advertisedAddress;
    private readonly ITcpExitConnector _inner;

    public LoopbackMappedTcpExitConnector(IPAddress advertisedAddress, ITcpExitConnector inner)
    {
        _advertisedAddress = advertisedAddress ?? throw new ArgumentNullException(nameof(advertisedAddress));
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.DestinationAddress.Equals(_advertisedAddress))
            throw new InvalidOperationException("The test connector only redirects its documented synthetic address.");
        return _inner.ConnectAsync(new TcpExitRequest(IPAddress.Loopback, request.DestinationPort), cancellationToken);
    }
}
