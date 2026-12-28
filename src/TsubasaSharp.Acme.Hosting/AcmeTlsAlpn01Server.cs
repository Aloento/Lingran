using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme.Hosting;

/// <summary>
/// Limits and timeouts for <see cref="AcmeTlsAlpn01Server"/>. The global handshake limit is the hard
/// resource bound; the per-source limit is only a fairness guard and never an authentication boundary.
/// </summary>
public sealed class AcmeTlsAlpn01ServerOptions
{
    /// <summary>Maximum handshakes in progress at once. New connections over the limit are closed immediately.</summary>
    public int MaxConcurrentHandshakes { get; init; } = 32;

    /// <summary>Maximum in-progress handshakes from one remote IP address.</summary>
    public int MaxConnectionsPerSource { get; init; } = 4;

    /// <summary>Maximum time from accept to a completed TLS-ALPN-01 handshake (default 10 seconds).</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Initial delay after a transient accept error (default 50 ms). Doubles up to the maximum.</summary>
    public TimeSpan InitialAcceptErrorBackoff { get; init; } = TimeSpan.FromMilliseconds(50);

    /// <summary>Upper bound for transient accept-error backoff (default 2 seconds).</summary>
    public TimeSpan MaxAcceptErrorBackoff { get; init; } = TimeSpan.FromSeconds(2);

    internal void Validate()
    {
        if (MaxConcurrentHandshakes is <= 0 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentHandshakes), MaxConcurrentHandshakes, "MaxConcurrentHandshakes must be between 1 and 1024.");
        }

        if (MaxConnectionsPerSource is <= 0 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConnectionsPerSource), MaxConnectionsPerSource, "MaxConnectionsPerSource must be between 1 and 1024.");
        }

        if (HandshakeTimeout <= TimeSpan.Zero || HandshakeTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout), HandshakeTimeout, "HandshakeTimeout must be greater than zero and at most one minute.");
        }

        if (MaxAcceptErrorBackoff <= TimeSpan.Zero || MaxAcceptErrorBackoff > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(MaxAcceptErrorBackoff), MaxAcceptErrorBackoff, "MaxAcceptErrorBackoff must be greater than zero and at most one minute.");
        }

        if (InitialAcceptErrorBackoff <= TimeSpan.Zero || InitialAcceptErrorBackoff > MaxAcceptErrorBackoff)
        {
            throw new ArgumentOutOfRangeException(nameof(InitialAcceptErrorBackoff), InitialAcceptErrorBackoff, "InitialAcceptErrorBackoff must be greater than zero and no greater than MaxAcceptErrorBackoff.");
        }
    }
}

/// <summary>Coarse, connection-level counters. They never contain SNI names, certificates or peer identities.</summary>
public readonly record struct AcmeTlsAlpn01ServerMetrics(
    long AcceptedConnections,
    int ActiveHandshakes,
    long CompletedHandshakes,
    long FailedHandshakes,
    long RejectedAtConcurrencyLimit,
    long RejectedAtPerSourceLimit,
    long AcceptTransientErrors,
    long FatalAcceptErrors);

/// <summary>
/// Minimal TLS-ALPN-01 responder (RFC 8737). It accepts TCP on a loopback address and the supplied port
/// (default 0 = ephemeral),
/// negotiates only ALPN 'acme-tls/1', and selects the short-lived validation certificate for the SNI
/// name from <see cref="AcmeChallengeRegistry"/>. It does not serve application data and does not
/// log. Kestrel cannot negotiate this ALPN protocol, so this server wraps TcpListener + SslStream.
/// Accepted handshakes are bounded globally and per source address; over-limit connections are closed
/// immediately without starting a task. Transient accept errors back off and continue. If accepting
/// fails fatally, the listener stops and <see cref="IsRunning"/> becomes false.
/// For real validation the host must expose the bound port at 443 for the requested identifiers
/// (the ACME server uses port 443), which is a deployment decision outside this class.
/// </summary>
public sealed class AcmeTlsAlpn01Server : IAsyncDisposable
{
    private static readonly SslApplicationProtocol s_acmeTls = new(AcmeTlsAlpn01.AlpnProtocol);
    private readonly AcmeChallengeRegistry _challenges;
    private readonly IPAddress _listenAddress;
    private readonly int _port;
    private readonly AcmeTlsAlpn01ServerOptions _options;
    private readonly Func<TcpListener, CancellationToken, ValueTask<TcpClient>> _acceptClient;
    private readonly Func<TimeSpan, CancellationToken, Task> _acceptErrorDelay;
    private readonly object _lifecycleGate = new();
    private ServerRun? _run;
    private Task? _lastCleanup;
    private long _acceptedConnections;
    private long _activeHandshakes;
    private long _completedHandshakes;
    private long _failedHandshakes;
    private long _rejectedAtConcurrencyLimit;
    private long _rejectedAtPerSourceLimit;
    private long _acceptTransientErrors;
    private long _fatalAcceptErrors;

    public AcmeTlsAlpn01Server(AcmeChallengeRegistry challenges, IPAddress? listenAddress = null, AcmeTlsAlpn01ServerOptions? options = null, int port = 0)
        : this(
            challenges,
            listenAddress,
            options ?? new AcmeTlsAlpn01ServerOptions(),
            static (listener, token) => listener.AcceptTcpClientAsync(token),
            static (delay, token) => Task.Delay(delay, token),
            port)
    {
    }

    // Fault-injection seam used only by the test assembly through InternalsVisibleTo.
    internal AcmeTlsAlpn01Server(
        AcmeChallengeRegistry challenges,
        IPAddress? listenAddress,
        AcmeTlsAlpn01ServerOptions options,
        Func<TcpListener, CancellationToken, ValueTask<TcpClient>> acceptClient,
        Func<TimeSpan, CancellationToken, Task> acceptErrorDelay,
        int port = 0)
    {
        ArgumentNullException.ThrowIfNull(challenges);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(acceptClient);
        ArgumentNullException.ThrowIfNull(acceptErrorDelay);
        ArgumentOutOfRangeException.ThrowIfNegative(port);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        options.Validate();
        _challenges = challenges;
        _listenAddress = listenAddress ?? IPAddress.Loopback;
        _port = port;
        _options = options;
        _acceptClient = acceptClient;
        _acceptErrorDelay = acceptErrorDelay;
    }

    public bool IsRunning
    {
        get
        {
            lock (_lifecycleGate)
            {
                return _run is not null;
            }
        }
    }

    /// <summary>The bound endpoint after start, or null when stopped or faulted.</summary>
    public IPEndPoint? Endpoint
    {
        get
        {
            lock (_lifecycleGate)
            {
                return _run?.Endpoint;
            }
        }
    }

    /// <summary>
    /// A thread-safe snapshot of coarse connection counters; it contains no SNI or key material. The counters
    /// are updated by server-side handshake continuations: a peer can observe a completed handshake before
    /// <see cref="AcmeTlsAlpn01ServerMetrics.CompletedHandshakes"/> is incremented and its active slot released.
    /// </summary>
    public AcmeTlsAlpn01ServerMetrics Metrics => new(
        Interlocked.Read(ref _acceptedConnections),
        (int)Interlocked.Read(ref _activeHandshakes),
        Interlocked.Read(ref _completedHandshakes),
        Interlocked.Read(ref _failedHandshakes),
        Interlocked.Read(ref _rejectedAtConcurrencyLimit),
        Interlocked.Read(ref _rejectedAtPerSourceLimit),
        Interlocked.Read(ref _acceptTransientErrors),
        Interlocked.Read(ref _fatalAcceptErrors));

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Task? previous;
        lock (_lifecycleGate)
        {
            if (_run is not null)
            {
                throw new InvalidOperationException("The TLS-ALPN-01 server is already running.");
            }

            previous = _lastCleanup;
        }

        if (previous is not null)
        {
            await previous.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        TcpListener listener = new(_listenAddress, _port);
        ServerRun run;
        try
        {
            listener.Start();
            run = new ServerRun(listener);
            lock (_lifecycleGate)
            {
                if (_run is not null)
                {
                    throw new InvalidOperationException("The TLS-ALPN-01 server is already running.");
                }

                _run = run;
                _lastCleanup = null;
            }
        }
        catch
        {
            TryStopListener(listener);
            listener.Dispose();
            throw;
        }

        _ = AcceptLoopAsync(run);
    }

    private async Task AcceptLoopAsync(ServerRun run)
    {
        TimeSpan backoff = _options.InitialAcceptErrorBackoff;
        try
        {
            while (!run.Token.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _acceptClient(run.Listener, run.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (run.Token.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (run.Token.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException) when (run.Token.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException)
                {
                    Interlocked.Increment(ref _acceptTransientErrors);
                    try
                    {
                        await _acceptErrorDelay(backoff, run.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (run.Token.IsCancellationRequested)
                    {
                        break;
                    }

                    long doubledTicks = Math.Min(backoff.Ticks * 2, _options.MaxAcceptErrorBackoff.Ticks);
                    backoff = TimeSpan.FromTicks(doubledTicks);
                    continue;
                }

                backoff = _options.InitialAcceptErrorBackoff;
                DispatchAcceptedClient(run, client);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // A non-transient accept/dispatch failure is fatal for this listen run. The run is detached
            // and its accepted connections are cancelled and drained in FinishRunAsync.
            Interlocked.Increment(ref _fatalAcceptErrors);
        }
        finally
        {
            await FinishRunAsync(run).ConfigureAwait(false);
        }
    }

    private void DispatchAcceptedClient(ServerRun run, TcpClient client)
    {
        IPAddress source;
        try
        {
            source = NormalizeSource(client.Client.RemoteEndPoint);
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            source = IPAddress.None;
        }

        bool admitted = false;
        lock (run.ConnectionGate)
        {
            Interlocked.Increment(ref _acceptedConnections);
            if (!run.Token.IsCancellationRequested)
            {
                run.Handlers.RemoveWhere(static task => task.IsCompleted);
                if (run.ActiveHandshakes >= _options.MaxConcurrentHandshakes)
                {
                    Interlocked.Increment(ref _rejectedAtConcurrencyLimit);
                }
                else if (run.ActiveBySource.TryGetValue(source, out int perSource) && perSource >= _options.MaxConnectionsPerSource)
                {
                    Interlocked.Increment(ref _rejectedAtPerSourceLimit);
                }
                else
                {
                    run.ActiveBySource[source] = perSource + 1;
                    run.ActiveHandshakes++;
                    Interlocked.Increment(ref _activeHandshakes);
                    admitted = true;
                }
            }
        }

        if (!admitted)
        {
            DisposeClient(client);
            return;
        }

        Task handler;
        try
        {
            handler = HandleClientAsync(run, client, source);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Interlocked.Increment(ref _failedHandshakes);
            FinishConnection(run, source);
            DisposeClient(client);
            return;
        }

        lock (run.ConnectionGate)
        {
            if (!handler.IsCompleted)
            {
                run.Handlers.Add(handler);
            }
        }
    }

    private async Task HandleClientAsync(ServerRun run, TcpClient client, IPAddress source)
    {
        try
        {
            using (client)
            {
                try
                {
                    client.NoDelay = true;
                    using NetworkStream transport = client.GetStream();
                    using SslStream tls = new(transport, leaveInnerStreamOpen: false);
                    using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(run.Token);
                    timeout.CancelAfter(_options.HandshakeTimeout);
                    SslServerAuthenticationOptions options = new()
                    {
                        ServerCertificateSelectionCallback = (_, hostName) =>
                        {
                            if (!string.IsNullOrWhiteSpace(hostName) && _challenges.TryGetValidationCertificate(hostName, out X509Certificate2? certificate))
                            {
                                return certificate;
                            }

                            throw new AuthenticationException("No active TLS-ALPN-01 validation certificate for the requested SNI name.");
                        },
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        ApplicationProtocols = [s_acmeTls],
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                        ClientCertificateRequired = false,
                        AllowRenegotiation = false,
                    };
                    await tls.AuthenticateAsServerAsync(options, timeout.Token).ConfigureAwait(false);
                    if (!string.Equals(tls.NegotiatedApplicationProtocol.ToString(), AcmeTlsAlpn01.AlpnProtocol, StringComparison.Ordinal))
                    {
                        Interlocked.Increment(ref _failedHandshakes);
                        return;
                    }

                    Interlocked.Increment(ref _completedHandshakes);
                    // The validation client has received the certificate. No application protocol data is
                    // defined for acme-tls/1, so the connection is closed by leaving this scope.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Handshake failures, missing SNI entries, wrong ALPN, client disconnects and timeouts
                    // are all expected on a public listener. Intentionally no logging of connection data.
                    Interlocked.Increment(ref _failedHandshakes);
                }
            }
        }
        finally
        {
            FinishConnection(run, source);
        }
    }

    private void FinishConnection(ServerRun run, IPAddress source)
    {
        lock (run.ConnectionGate)
        {
            run.ActiveHandshakes--;
            if (run.ActiveBySource.TryGetValue(source, out int count))
            {
                if (count <= 1)
                {
                    run.ActiveBySource.Remove(source);
                }
                else
                {
                    run.ActiveBySource[source] = count - 1;
                }
            }

            Interlocked.Decrement(ref _activeHandshakes);
        }
    }

    private async Task FinishRunAsync(ServerRun run)
    {
        Task[] handlers;
        lock (_lifecycleGate)
        {
            if (ReferenceEquals(_run, run))
            {
                _run = null;
                _lastCleanup = run.Completion.Task;
            }
        }

        run.Cancel();
        TryStopListener(run.Listener);
        lock (run.ConnectionGate)
        {
            handlers = [.. run.Handlers];
        }

        try
        {
            if (handlers.Length > 0)
            {
                await Task.WhenAll(handlers).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // A failed handshake is already counted; draining still has to finish.
        }
        finally
        {
            run.Cts.Dispose();
            run.Listener.Dispose();
            run.Completion.TrySetResult();
        }
    }

    private static IPAddress NormalizeSource(EndPoint? remoteEndPoint)
    {
        if (remoteEndPoint is IPEndPoint ip)
        {
            IPAddress address = ip.Address;
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        return IPAddress.None;
    }

    private static void DisposeClient(TcpClient client)
    {
        try
        {
            client.Dispose();
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
        }
    }

    private static void TryStopListener(TcpListener listener)
    {
        try
        {
            listener.Stop();
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
        }
    }

    public async Task StopAsync()
    {
        ServerRun? runToStop;
        Task? cleanup;
        lock (_lifecycleGate)
        {
            runToStop = _run;
            if (runToStop is not null)
            {
                _run = null;
                _lastCleanup = runToStop.Completion.Task;
            }

            cleanup = _lastCleanup;
        }

        if (runToStop is not null)
        {
            runToStop.Cancel();
            TryStopListener(runToStop.Listener);
        }

        if (cleanup is not null)
        {
            await cleanup.ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    private sealed class ServerRun
    {
        public ServerRun(TcpListener listener)
        {
            Listener = listener;
            Endpoint = (IPEndPoint)listener.LocalEndpoint;
        }

        public TcpListener Listener { get; }

        public IPEndPoint Endpoint { get; }

        public CancellationTokenSource Cts { get; } = new();

        public CancellationToken Token => Cts.Token;

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public object ConnectionGate { get; } = new();

        public Dictionary<IPAddress, int> ActiveBySource { get; } = [];

        public HashSet<Task> Handlers { get; } = [];

        public int ActiveHandshakes { get; set; }

        public void Cancel()
        {
            try
            {
                Cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }
}