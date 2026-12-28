using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.H3Bridge;
using TsubasaSharp.V1.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>Owns the private h2c/tcp fabric, private HTTP origin and one Go HTTP/3 child process.</summary>
internal sealed class H3SidecarHost : IAsyncDisposable
{
    private static readonly Regex ListenLine = new(@"\blisten=(\S+)", RegexOptions.CultureInvariant);
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(15);
    private readonly CoverServer _coverServer;
    private readonly CoverServerOptions _cover;
    private readonly ServerConfig _configuration;
    private readonly ServerHostOptions _hostOptions;
    private readonly ServerHostH3Options _options;
    private H3OriginServer? _origin;
    private H3LocalTrust? _trust;
    private FabricListener? _fabric;
    private BearerIntrospectionServer? _introspection;
    private Process? _process;
    private Task? _stderrDrain;
    private Task? _stdoutDrain;
    private string? _tempDirectory;
    private int _disposed;

    public H3SidecarHost(CoverServer coverServer, ServerConfig configuration, ServerHostOptions hostOptions, ServerHostH3Options options)
    {
        _coverServer = coverServer;
        _cover = coverServer.Options;
        _configuration = configuration;
        _hostOptions = hostOptions;
        _options = options;
    }

    public int BoundPort { get; private set; }

    public async Task StartAsync(int coverListenerPort, CancellationToken cancellationToken)
    {
        if (_disposed != 0) throw new ObjectDisposedException(nameof(H3SidecarHost));
        // Reuse the already accepted cover certificate snapshot. Loading the source
        // again would generate a different self-signed certificate, and a later
        // reload would leave this H3 sidecar on the snapshot that was registered.
        CertificateSnapshot snapshot = _coverServer.CurrentCertificateSnapshot ?? throw new InvalidOperationException("The accepted HTTP/3 certificate snapshot is unavailable.");
        int port = _options.Port != 0 ? _options.Port : coverListenerPort;
        if (port is <= 0 or > 65535) throw new InvalidOperationException("The HTTP/3 UDP port is unavailable.");
        try
        {
            await WriteCertificateAsync(snapshot, cancellationToken).ConfigureAwait(false);
            _origin = new H3OriginServer(_cover);
            await _origin.StartAsync(cancellationToken).ConfigureAwait(false);
            byte[] key = H3LocalTrust.GenerateKey();
            try
            {
                _trust = new H3LocalTrust(key);
                _fabric = new FabricListener(new H3LaneSessionRunner(_options), _trust, new FabricListenerOptions { MaxConcurrentLanes = _options.MaxConcurrentLanes });
                await _fabric.StartAsync(cancellationToken).ConfigureAwait(false);
                var tokenService = new BearerTokenService(_options.BearerTokenStore!);
                _introspection = new BearerIntrospectionServer(tokenService, _trust);
                await _introspection.StartAsync(cancellationToken).ConfigureAwait(false);
                _process = StartProcess(key, port);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
            BoundPort = await WaitForReadyAsync(_process!, port, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task WriteCertificateAsync(CertificateSnapshot snapshot, CancellationToken cancellationToken)
    {
        X509Certificate2 certificate = snapshot.Certificate;
        if (!certificate.HasPrivateKey)
            throw new InvalidOperationException("The HTTP/3 certificate is unavailable.");
        AsymmetricAlgorithm? privateKey = certificate.GetRSAPrivateKey();
        if (privateKey is null) privateKey = certificate.GetECDsaPrivateKey();
        if (privateKey is null) throw new InvalidOperationException("The HTTP/3 certificate key type is unsupported.");
        string keyPem;
        using (privateKey) { keyPem = privateKey.ExportPkcs8PrivateKeyPem(); }
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-h3-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        _tempDirectory = directory;
        string certificatePath = Path.Combine(directory, "cert.pem");
        string keyPath = Path.Combine(directory, "key.pem");
        var pem = new StringBuilder(certificate.ExportCertificatePem()).Append('\n');
        foreach (var issuer in snapshot.Chain) pem.Append(issuer.ExportCertificatePem()).Append('\n');
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        await File.WriteAllTextAsync(certificatePath, pem.ToString(), utf8, cancellationToken).ConfigureAwait(false);
        await File.WriteAllTextAsync(keyPath, keyPem, utf8, cancellationToken).ConfigureAwait(false);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(certificatePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.SetUnixFileMode(keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private Process StartProcess(byte[] key, int port)
    {
        ListenerConfig listener = _configuration.Listeners.Single(item => item.Id == _options.ListenerId);
        string listen = (listener.Bind.Contains(':', StringComparison.Ordinal) ? "[" + listener.Bind + "]" : listener.Bind) + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var start = new ProcessStartInfo(_options.EdgeExecutablePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        string[] args =
        [
            "-listen", listen,
            "-cert", Path.Combine(_tempDirectory!, "cert.pem"),
            "-key", Path.Combine(_tempDirectory!, "key.pem"),
            "-origin", _origin!.Endpoint!.AbsoluteUri,
            "-introspect", _introspection!.Endpoint!.AbsoluteUri,
            "-fabric", FormattableString.Invariant($"127.0.0.1:{_fabric!.BoundPort}"),
            "-max-connections", _options.MaxConnections.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-max-lanes", _options.MaxConcurrentLanes.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-max-incoming-streams", Math.Min(512, Math.Max(64, _options.MaxConcurrentLanes + 64)).ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-max-datagram-payload", _options.MaxDatagramPayload.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-max-request-body", (64 * 1024).ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-revalidate-interval", ((long)_options.RevalidateInterval.TotalMilliseconds).ToString(System.Globalization.CultureInfo.InvariantCulture) + "ms",
            "-shutdown-on-eof",
        ];
        foreach (string arg in args) start.ArgumentList.Add(arg);
        start.Environment[H3LocalTrust.EnvKey] = H3LocalTrust.EncodeBase64Url(key);
        var process = new Process { StartInfo = start, EnableRaisingEvents = true };
        if (!process.Start()) throw new InvalidOperationException("The HTTP/3 sidecar could not be started.");
        _stdoutDrain = process.StandardOutput.ReadToEndAsync();
        return process;
    }

    private async Task<int> WaitForReadyAsync(Process process, int requestedPort, CancellationToken cancellationToken)
    {
        var ready = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        _stderrDrain = Task.Run(async () =>
        {
            try
            {
                while (await process.StandardError.ReadLineAsync().ConfigureAwait(false) is { } line)
                {
                    Match match = ListenLine.Match(line);
                    if (match.Success && IPEndPoint.TryParse(match.Groups[1].Value, out IPEndPoint? endpoint))
                        ready.TrySetResult(endpoint.Port);
                }
                ready.TrySetException(new IOException("The HTTP/3 sidecar ended before it was ready."));
            }
            catch (Exception exception)
            {
                ready.TrySetException(exception);
            }
        });
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(StartupTimeout);
        try
        {
            int bound = await ready.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            if (bound != requestedPort) throw new InvalidOperationException("The HTTP/3 sidecar reported an unexpected UDP port.");
            return bound;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("The HTTP/3 sidecar did not become ready.");
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Process? process = Interlocked.Exchange(ref _process, null);
        if (process is not null)
        {
            try
            {
                process.StandardInput.Close();
                using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                try { await process.WaitForExitAsync(wait.Token).ConfigureAwait(false); }
                catch (OperationCanceledException)
                {
                    try { process.Kill(entireProcessTree: true); } catch { }
                    try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch { }
                }
            }
            catch { try { process.Kill(entireProcessTree: true); } catch { } }
        }
        // Observe the pipe readers after the child exits; never let diagnostics
        // or a broken pipe fault the host teardown path.
        foreach (Task? drain in new[] { _stdoutDrain, _stderrDrain })
        {
            if (drain is null) continue;
            try { await drain.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
        }
        if (_introspection is not null) { try { await _introspection.DisposeAsync().ConfigureAwait(false); } catch { } }
        if (_fabric is not null) { try { await _fabric.DisposeAsync().ConfigureAwait(false); } catch { } }
        if (_origin is not null) { try { await _origin.DisposeAsync().ConfigureAwait(false); } catch { } }
        process?.Dispose();
        string? directory = Interlocked.Exchange(ref _tempDirectory, null);
        if (directory is not null)
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try { Directory.Delete(directory, recursive: true); break; } catch (IOException) { await Task.Delay(25).ConfigureAwait(false); } catch (UnauthorizedAccessException) { await Task.Delay(25).ConfigureAwait(false); }
            }
        }
    }
}

internal sealed class H3LaneSessionRunner : IFabricLaneHandler
{
    private readonly ServerHostH3Options _options;
    public H3LaneSessionRunner(ServerHostH3Options options) => _options = options;

    public async ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken)
    {
        await using var carrier = new H3LaneCarrierConnection(lane);
        await using Ts1Session session = Ts1ServerSession.Create(carrier);
        using var handlerCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, carrier.ClosedToken);
        carrier.Start();
        try
        {
            await _options.Handler!(session, new ServerHostH3LaneContext(lane.LaneId, lane.Subject, lane.TokenId, lane.MaxDatagramPayload), handlerCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (handlerCts.IsCancellationRequested) { }
        catch { carrier.Abort(); }
        finally { handlerCts.Cancel(); }
    }
}

internal sealed class H3LaneCarrierConnection : ITs1CarrierConnection
{
    private readonly OpenedLane _lane;
    private readonly object _gate = new();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private ITs1CarrierObserver? _observer;
    private TaskCompletionSource<bool>? _allowanceWaiter;
    private Task _pump = Task.CompletedTask;
    private Ts1CarrierClosure? _closure;
    private bool _terminal;
    private int _allowance;

    public H3LaneCarrierConnection(OpenedLane lane) { _lane = lane; _allowance = lane.MaxDatagramPayload; }
    public Ts1CarrierKind Kind => Ts1CarrierKind.QuicHttp3;
    public Ts1CarrierSecurityEvidence Security => Ts1CarrierSecurityEvidence.Tls13Authenticated;
    public int Mps => _lane.MaxDatagramPayload;
    public Task Closed => _closed.Task;
    public CancellationToken ClosedToken => _lifetime.Token;

    public void Attach(ITs1CarrierObserver observer)
    {
        Ts1CarrierClosure? terminal = null;
        lock (_gate)
        {
            if (_observer is not null) throw new InvalidOperationException("The carrier already has an observer.");
            _observer = observer;
            terminal = _closure;
        }
        if (terminal is { } closure) observer.OnClosed(closure);
    }

    public void Start() { _pump = Task.Run(PumpAsync); }

    private async Task PumpAsync()
    {
        try
        {
            while (!_lifetime.IsCancellationRequested)
            {
                ReadOnlyMemory<byte>? packet = await _lane.ReceiveAsync(_lifetime.Token).ConfigureAwait(false);
                if (packet is null) { Complete(new Ts1CarrierClosure(Ts1CarrierCloseReason.PeerClose)); return; }
                ITs1CarrierObserver? observer;
                lock (_gate) { if (_terminal) return; observer = _observer; }
                observer?.OnPacket(packet.Value);
            }
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
        catch { Complete(new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure)); }
    }

    public int GetTxAllowanceBytes()
    {
        lock (_gate) return _terminal ? 0 : _allowance;
    }

    public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (_terminal) return Ts1CarrierSendResult.Closed;
            if (packet.Length > Mps || packet.Length > _allowance) throw new InvalidOperationException("The TS1 packet exceeds the advertised HTTP/3 carrier allowance.");
            _allowance -= packet.Length;
        }
        try
        {
            await _lane.SendAsync(packet, cancellationToken).ConfigureAwait(false);
            return Ts1CarrierSendResult.Accepted;
        }
        catch
        {
            Complete(new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure));
            return Ts1CarrierSendResult.Closed;
        }
        finally
        {
            TaskCompletionSource<bool>? waiter = null;
            lock (_gate)
            {
                if (!_terminal)
                {
                    _allowance = Mps;
                    waiter = _allowanceWaiter;
                    _allowanceWaiter = null;
                }
            }
            waiter?.TrySetResult(true);
        }
    }

    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        Task waitTask;
        lock (_gate)
        {
            if (_terminal || _allowance > 0) return;
            _allowanceWaiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            waitTask = _allowanceWaiter.Task;
        }
        await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    public void Abort() => Complete(new Ts1CarrierClosure(Ts1CarrierCloseReason.LocalClose));

    private void Complete(Ts1CarrierClosure closure)
    {
        ITs1CarrierObserver? observer;
        TaskCompletionSource<bool>? waiter;
        lock (_gate)
        {
            if (_terminal) return;
            _terminal = true;
            _closure = closure;
            _allowance = 0;
            observer = _observer;
            waiter = _allowanceWaiter;
            _allowanceWaiter = null;
        }
        try { _lifetime.Cancel(); } catch { }
        _closed.TrySetResult();
        waiter?.TrySetResult(true);
        observer?.OnClosed(closure);
    }

    public async ValueTask DisposeAsync()
    {
        Complete(new Ts1CarrierClosure(Ts1CarrierCloseReason.LocalClose));
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await _lane.CloseAsync(timeout.Token).ConfigureAwait(false);
        }
        catch { }
        try { await _pump.ConfigureAwait(false); } catch { }
        _lifetime.Dispose();
    }
}