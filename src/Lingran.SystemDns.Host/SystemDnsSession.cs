using System.Net;
using System.Security.Cryptography.X509Certificates;
using Lingran.Config;
using Lingran.Dns.Host;

namespace Lingran.SystemDns.Host;

/// <summary>
/// Owns one system DNS takeover lifecycle: it binds explicit custom-DNS listeners on 127.0.0.1 and ::1
/// (UDP and TCP, port 53 by default), then applies the loopback system DNS settings through a
/// transaction manager. Listener startup is complete before the operating system is changed, and the
/// operating system settings are restored before listeners are stopped. Any listener or apply failure
/// stops the listeners that were started; no fallback resolver or partial takeover is left behind.
/// The upstreams are the explicitly configured custom DNS upstreams and are contacted directly by the
/// DNS host; this class does not route them through a proxy or tunnel.
/// </summary>
public sealed class SystemDnsSession : IAsyncDisposable
{
    private readonly DnsConfig _config;
    private readonly SystemDnsTransactionManager _manager;
    private readonly IReadOnlyList<X509Certificate2>? _trustRoots;
    private readonly TimeProvider _timeProvider;
    private readonly int _port;
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private DnsHost? _ipv4Host;
    private DnsHost? _ipv6Host;
    private bool _started;
    private bool _stopped;
    private SystemDnsOperationResult? _applyResult;

    /// <summary>Creates a session over a validated custom DNS configuration and a transaction manager; construction performs no I/O.</summary>
    public SystemDnsSession(
        DnsConfig config,
        SystemDnsTransactionManager manager,
        IReadOnlyList<X509Certificate2>? trustRoots = null,
        TimeProvider? timeProvider = null,
        int port = 53)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(manager);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        _config = config;
        _manager = manager;
        _trustRoots = trustRoots;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _port = port;
    }

    /// <summary>Gets whether the listeners are running and the OS DNS takeover is active.</summary>
    public bool IsRunning { get; private set; }

    /// <summary>Gets the description of the edited network target; never contains captured DNS server values.</summary>
    public string TargetDescription => _manager.TargetDescription;

    /// <summary>Gets the state directory holding the recovery journal and single-writer lock.</summary>
    public string StateDirectory => _manager.StateDirectory;

    /// <summary>Gets the path of the checksummed recovery journal.</summary>
    public string JournalFilePath => _manager.JournalFilePath;

    /// <summary>Gets the actual IPv4 UDP listener endpoint while running; otherwise null.</summary>
    public IPEndPoint? Ipv4UdpEndPoint { get; private set; }

    /// <summary>Gets the actual IPv4 TCP listener endpoint while running; otherwise null.</summary>
    public IPEndPoint? Ipv4TcpEndPoint { get; private set; }

    /// <summary>Gets the actual IPv6 UDP listener endpoint while running; otherwise null.</summary>
    public IPEndPoint? Ipv6UdpEndPoint { get; private set; }

    /// <summary>Gets the actual IPv6 TCP listener endpoint while running; otherwise null.</summary>
    public IPEndPoint? Ipv6TcpEndPoint { get; private set; }

    /// <summary>Gets the result of the apply step once <see cref="StartAsync"/> has reached it; otherwise null.</summary>
    public SystemDnsOperationResult? ApplyResult => _applyResult;

    /// <summary>
    /// Validates the system DNS policy, starts both loopback listeners over UDP and TCP, and only then
    /// applies the OS DNS change. On any failure or cancellation the OS change is rolled back by the
    /// transaction manager (with the journal retained if verification is impossible) and the listeners
    /// are stopped. A session can be started at most once.
    /// </summary>
    public async Task<SystemDnsStartResult> StartAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_started)
                return new SystemDnsStartResult(null, _applyResult, "The system DNS session has already been started; create a new session to apply again.");
            _started = true;

            IReadOnlyList<SystemDnsPolicyIssue> issues = SystemDnsPolicy.Validate(_config, _trustRoots is { Count: > 0 });
            if (issues.Count != 0)
            {
                SystemDnsPolicyIssue first = issues[0];
                return new SystemDnsStartResult(null, null, "System DNS takeover policy rejected the configuration (" + first.Code + "): " + first.Message);
            }

            X509Certificate2Collection? roots = null;
            if (_trustRoots is { Count: > 0 })
            {
                roots = new X509Certificate2Collection();
                foreach (X509Certificate2 certificate in _trustRoots)
                    roots.Add(certificate);
            }

            DnsHostCreateResult createV4 = DnsHost.Create(_config, BuildOptions(IPAddress.Loopback, roots));
            if (!createV4.Succeeded || createV4.Host is null)
                return new SystemDnsStartResult(null, null, "The local IPv4 DNS listener configuration was rejected (" + (createV4.Error?.Code ?? DnsHostErrorCodes.InvalidDnsConfig) + "); system DNS was not changed.");
            DnsHostCreateResult createV6 = DnsHost.Create(_config, BuildOptions(IPAddress.IPv6Loopback, roots));
            if (!createV6.Succeeded || createV6.Host is null)
            {
                await createV4.Host.DisposeAsync().ConfigureAwait(false);
                return new SystemDnsStartResult(null, null, "The local IPv6 DNS listener configuration was rejected (" + (createV6.Error?.Code ?? DnsHostErrorCodes.InvalidDnsConfig) + "); system DNS was not changed.");
            }
            _ipv4Host = createV4.Host;
            _ipv6Host = createV6.Host;

            DnsHostStartResult startV4;
            try
            {
                startV4 = await _ipv4Host.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await DisposeHostsAsync().ConfigureAwait(false);
                throw;
            }
            if (!startV4.Succeeded)
            {
                string code = startV4.Error?.Code ?? DnsHostErrorCodes.BindFailed;
                await DisposeHostsAsync().ConfigureAwait(false);
                return new SystemDnsStartResult(null, null, "The local DNS listener could not bind 127.0.0.1 port " + _port + " over UDP and TCP (" + code + "); system DNS was not changed. Port 53 requires permission to bind a privileged port on some systems, and another DNS listener may already be using it.");
            }
            DnsHostStartResult startV6;
            try
            {
                startV6 = await _ipv6Host.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await DisposeHostsAsync().ConfigureAwait(false);
                throw;
            }
            if (!startV6.Succeeded)
            {
                string code = startV6.Error?.Code ?? DnsHostErrorCodes.BindFailed;
                await DisposeHostsAsync().ConfigureAwait(false);
                return new SystemDnsStartResult(null, null, "The local DNS listener could not bind [::1] port " + _port + " over UDP and TCP (" + code + "); system DNS was not changed. IPv6 loopback must be available.");
            }

            Ipv4UdpEndPoint = startV4.UdpEndPoint;
            Ipv4TcpEndPoint = startV4.TcpEndPoint;
            Ipv6UdpEndPoint = startV6.UdpEndPoint;
            Ipv6TcpEndPoint = startV6.TcpEndPoint;

            SystemDnsOperationResult apply;
            try
            {
                apply = await _manager.ApplyAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await DisposeHostsAsync().ConfigureAwait(false);
                throw;
            }
            catch (Exception)
            {
                apply = new SystemDnsOperationResult(false, SystemDnsOutcome.Failed, "System DNS takeover failed unexpectedly.");
            }
            _applyResult = apply;
            if (!apply.Succeeded || apply.Outcome is not (SystemDnsOutcome.Applied or SystemDnsOutcome.AlreadyApplied))
            {
                await DisposeHostsAsync().ConfigureAwait(false);
                return new SystemDnsStartResult(null, apply,
                    "System DNS takeover was not applied: " + apply.Message + " The local DNS listeners were stopped.");
            }

            IsRunning = true;
            return new SystemDnsStartResult(this, apply, null);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>
    /// Restores the system DNS settings through the transaction manager and then stops both listeners.
    /// The restore runs to completion without caller cancellation once started. If the restore cannot
    /// verify the captured originals, the journal is retained and the failed result is returned so the
    /// caller can report the recovery command; listeners are still stopped because this object is ending.
    /// This method is idempotent and returns AlreadyRestored when called again.
    /// </summary>
    public async ValueTask<SystemDnsOperationResult> StopAsync()
    {
        await _lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_stopped)
                return new SystemDnsOperationResult(true, SystemDnsOutcome.AlreadyRestored, "The system DNS session has already been stopped; nothing was changed.");
            if (!_started)
            {
                _stopped = true;
                return new SystemDnsOperationResult(true, SystemDnsOutcome.AlreadyRestored, "The system DNS session was never started; nothing was changed.");
            }
            _stopped = true;
            SystemDnsOperationResult restore;
            try
            {
                restore = await _manager.RestoreAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                restore = new SystemDnsOperationResult(false, SystemDnsOutcome.Failed,
                    "Restoring the system DNS settings failed unexpectedly; the journal was retained. Run the system DNS restore or recover command with administrator privileges.");
            }
            await DisposeHostsAsync().ConfigureAwait(false);
            return restore;
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    /// <summary>Best-effort stop used by disposal; call <see cref="StopAsync"/> explicitly to observe the restore result.</summary>
    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
    }

    private DnsHostOptions BuildOptions(IPAddress listenAddress, X509Certificate2Collection? roots) => new()
    {
        ListenAddress = listenAddress,
        Port = _port,
        EnableUdp = true,
        EnableTcp = true,
        TrustRoots = roots,
        TimeProvider = _timeProvider,
    };

    private async ValueTask DisposeHostsAsync()
    {
        IsRunning = false;
        Ipv4UdpEndPoint = null;
        Ipv4TcpEndPoint = null;
        Ipv6UdpEndPoint = null;
        Ipv6TcpEndPoint = null;
        DnsHost? ipv6 = Interlocked.Exchange(ref _ipv6Host, null);
        DnsHost? ipv4 = Interlocked.Exchange(ref _ipv4Host, null);
        if (ipv6 is not null)
        {
            try { await ipv6.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (ipv4 is not null)
        {
            try { await ipv4.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }
}
