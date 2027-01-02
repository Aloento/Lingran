using System.Net;
using Lingran.Config;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Routing;
using Lingran.Tun.Host;
using Lingran.Tun.Windows;

namespace Lingran.Desktop.Runtime;

/// <summary>The narrow TUN host surface used by the desktop runtime; production wraps ProxyTunHost.</summary>
internal interface IDesktopTunHost : IAsyncDisposable
{
    ProxyTunHostStatus Status { get; }
    Task StartAsync(CancellationToken cancellationToken);
    Task StopAsync();
}

/// <summary>Adapts ProxyTunHost to the desktop lifecycle: StartAsync is followed by an observed RunAsync so pipeline faults roll routes back.</summary>
internal sealed class DesktopTunHost : IDesktopTunHost
{
    private readonly ProxyTunHost _host;
    private readonly object _sync = new();
    private CancellationTokenSource? _runCts;
    private Task? _runTask;

    private DesktopTunHost(Lingran.ClientHost.ClientHost clientHost, ProxyTunHostOptions options)
    {
        _host = new ProxyTunHost(clientHost, options);
    }

    internal static IDesktopTunHost Create(Lingran.ClientHost.ClientHost clientHost, ProxyTunHostOptions options) =>
        new DesktopTunHost(clientHost, options);

    public ProxyTunHostStatus Status => _host.Status;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await _host.StartAsync(cancellationToken).ConfigureAwait(false);
        lock (_sync)
        {
            _runCts = new CancellationTokenSource();
            _runTask = RunCoreAsync(_runCts.Token);
        }
    }

    private async Task RunCoreAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _host.RunAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (Exception)
        {
            // ProxyTunHost preserves the sanitized terminal code and state in Status for Refresh to project.
        }
    }

    public async Task StopAsync()
    {
        CancellationTokenSource? cts;
        Task? run;
        lock (_sync)
        {
            cts = _runCts;
            run = _runTask;
        }
        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        try
        {
            await _host.StopAsync().ConfigureAwait(false);
        }
        finally
        {
            if (run is not null)
            {
                try
                {
                    await run.ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await StopAsync().ConfigureAwait(false);
        }
        finally
        {
            await _host.DisposeAsync().ConfigureAwait(false);
        }
    }
}

internal sealed record DesktopTunStart(bool Active, DesktopRuntimeTun Status, DesktopRuntimeDiagnostic? Error);

/// <summary>Maps desktop TUN configuration onto ProxyTunHost and keeps the user-facing status and error text in one place.</summary>
internal static class DesktopTunRuntime
{
    internal const string SystemDnsConflictCode = "desktop_runtime.tun_system_dns_conflict";
    internal const string InvalidStateDirectoryCode = "desktop_runtime.tun_invalid_state_directory";
    internal const string InvalidInterfaceCode = "desktop_runtime.tun_invalid_interface";
    internal const string RelayUnavailableCode = "desktop_runtime.tun_relay_unavailable";
    internal const string InvalidConfigurationCode = "desktop_runtime.tun_invalid_configuration";

    internal const string RelayUnavailableMessage =
        "No connected direct exit reported its actual remote endpoint; TUN was not started and no route was changed.";
    internal const string SystemDnsConflictMessage =
        "TUN capture and system DNS takeover cannot be enabled together: system DNS queries bypass the proxy tunnel. Disable system DNS takeover or disable TUN.";

    internal static string ResolveStateDirectory(DesktopRuntimeLoadOptions options)
    {
        if (options.TunStateDirectory is not null)
            return options.TunStateDirectory;
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(local, "Lingran", "tun");
    }

    internal static bool IsValidStateDirectory(string? directory)
    {
        if (string.IsNullOrWhiteSpace(directory) || directory.Length > 1024 || directory.Any(char.IsControl)
            || !Path.IsPathFullyQualified(directory))
            return false;
        try
        {
            string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
            string? root = Path.GetPathRoot(full) is { } value ? Path.TrimEndingDirectorySeparator(value) : null;
            return !string.IsNullOrEmpty(full) && !string.Equals(full, root, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    internal static bool IsValidInterfaceName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 127 || name != name.Trim())
            return false;
        foreach (char value in name)
        {
            if (char.IsWhiteSpace(value) || char.IsControl(value) || value is '|' or '/')
                return false;
        }
        return true;
    }

    /// <summary>Validates the TUN options that accompany an enabled tun section; null when valid.</summary>
    internal static DesktopRuntimeDiagnostic? ValidateOptions(DesktopRuntimeLoadOptions options)
    {
        if (options.TunInterface is not null && !IsValidInterfaceName(options.TunInterface))
        {
            return new DesktopRuntimeDiagnostic(InvalidInterfaceCode, "$.tun.interface",
                "The TUN interface name must be non-empty, trimmed, at most 127 characters, and contain no whitespace, control characters, '|' or '/'.");
        }
        if (!IsValidStateDirectory(ResolveStateDirectory(options)))
        {
            return new DesktopRuntimeDiagnostic(InvalidStateDirectoryCode, "$.tun.stateDirectory",
                "The TUN state directory must be an absolute directory path of at most 1024 characters, not a filesystem root, without control characters.");
        }
        return null;
    }

    /// <summary>Builds the ProxyTunHost options for a full or split TUN configuration without opening any device.</summary>
    internal static ProxyTunHostOptions BuildOptions(TunConfig tun, DesktopRuntimeLoadOptions options, IReadOnlyList<IPEndPoint> relayEndpoints)
    {
        ArgumentNullException.ThrowIfNull(tun);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(relayEndpoints);
        CaptureConfiguration capture = tun.Mode switch
        {
            TunMode.Full => CaptureConfiguration.FullTunnel,
            TunMode.Split => CaptureConfiguration.Split(tun.Routes.Select(static route => IpPrefix.Parse(route)).ToArray()),
            _ => throw new InvalidOperationException("TUN capture is disabled."),
        };
        IPAddress[] relays = relayEndpoints
            .Where(static endpoint => endpoint is not null)
            .Select(static endpoint => endpoint.Address)
            .Distinct()
            .ToArray();
        return new ProxyTunHostOptions
        {
            InterfaceName = options.TunInterface,
            Mtu = tun.Mtu,
            EnableIpv6 = tun.IncludeIpv6,
            Capture = capture,
            RelayEndpoints = relays,
            BypassLan = tun.BypassLan,
            StateDirectory = ResolveStateDirectory(options),
            AdapterMode = OperatingSystem.IsWindows() ? WindowsTunAdapterMode.Create : WindowsTunAdapterMode.OpenExisting,
        };
    }

    internal static string ModeName(TunMode mode) => mode switch
    {
        TunMode.Full => "full",
        TunMode.Split => "split",
        _ => "disabled",
    };

    internal static string DescribeError(string code) => code switch
    {
        "tun.ipv6_unsupported" => "The configured TUN backend does not support IPv6. Disable IPv6 capture or use a dual-stack backend.",
        "tun.device_open_failed" => "The TUN device could not be opened. Administrator/root privileges and the Wintun adapter/driver (wintun.dll next to the application on Windows) are required.",
        "tun.route_apply_failed" => "The TUN interface routes could not be applied. Administrator/root privileges are required and no route was left changed.",
        "tun.pipeline_failed" => "The TUN packet pipeline faulted; the host was stopped.",
        "tun.pipeline_ended" => "The TUN packet pipeline ended unexpectedly; the host was stopped.",
        "tun.rollback_failed" => "TUN route rollback failed; the recovery journal was retained. Run with administrator/root privileges and recover the TUN transaction before reconnecting.",
        "tun.cleanup_failed" => "The TUN host could not be cleaned up completely.",
        "tun.relay_required" => "At least one actual connected relay endpoint is required before TUN capture can start.",
        _ => "The TUN host stopped unexpectedly (" + code + ").",
    };
}

/// <summary>
/// One TUN host attached to one connection. Tests inject the relay endpoint provider and host factory;
/// production uses the connected ClientHost's direct exit endpoints and ProxyTunHost.
/// </summary>
internal sealed class DesktopTunSession
{
    private readonly Func<IReadOnlyList<IPEndPoint>> _relayEndPoints;
    private readonly Func<ProxyTunHostOptions, IDesktopTunHost> _createHost;
    private IDesktopTunHost? _host;
    private IPAddress[] _relays = [];
    private DesktopRuntimeTun? _status;

    internal DesktopTunSession(
        Func<IReadOnlyList<IPEndPoint>> relayEndPoints,
        Func<ProxyTunHostOptions, IDesktopTunHost> createHost)
    {
        ArgumentNullException.ThrowIfNull(relayEndPoints);
        ArgumentNullException.ThrowIfNull(createHost);
        _relayEndPoints = relayEndPoints;
        _createHost = createHost;
    }

    internal DesktopRuntimeTun? Status => _status;
    internal bool IsActive => _host is not null;
    internal ProxyTunHostStatus? HostStatus => _host?.Status;

    /// <summary>True when the connected relay endpoints no longer match the endpoints the running TUN host protects.</summary>
    internal bool RelaysChanged()
    {
        if (_host is null)
            return false;
        IPAddress[] current = CurrentRelays();
        return current.Length != _relays.Length || current.Any(address => !_relays.Contains(address));
    }

    private IPAddress[] CurrentRelays()
    {
        try
        {
            return _relayEndPoints()
                .Where(static endpoint => endpoint is not null)
                .Select(static endpoint => endpoint.Address)
                .Distinct()
                .ToArray();
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return [];
        }
    }

    internal async ValueTask<DesktopTunStart> StartAsync(
        TunConfig tun, DesktopRuntimeLoadOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(tun);
        ArgumentNullException.ThrowIfNull(options);
        if (tun.Mode == TunMode.Disabled)
        {
            _status = new DesktopRuntimeTun { Enabled = false, Active = false, Mode = "disabled" };
            return new DesktopTunStart(false, _status, null);
        }
        if (_host is not null)
            throw new InvalidOperationException("A TUN host is already running for this connection.");

        string mode = DesktopTunRuntime.ModeName(tun.Mode);
        IReadOnlyList<IPEndPoint> endpoints = _relayEndPoints();
        if (endpoints.Count == 0 || endpoints.All(static endpoint => endpoint is null))
        {
            return Fail(tun, mode, "blocked", DesktopTunRuntime.RelayUnavailableCode,
                DesktopTunRuntime.RelayUnavailableMessage, "$");
        }

        ProxyTunHostOptions hostOptions;
        try
        {
            hostOptions = DesktopTunRuntime.BuildOptions(tun, options, endpoints);
        }
        catch (Exception exception) when (exception is FormatException or ArgumentException or InvalidOperationException)
        {
            return Fail(tun, mode, "faulted", DesktopTunRuntime.InvalidConfigurationCode,
                "The TUN configuration could not be converted into a capture plan; no TUN device was opened.", "$.tun");
        }

        IDesktopTunHost? host = null;
        try
        {
            host = _createHost(hostOptions);
            try
            {
                await host.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ProxyTunHostException exception) when (hostOptions.AdapterMode == WindowsTunAdapterMode.Create
                && exception.Code == "tun.device_open_failed")
            {
                // A previous run may have left the named Wintun adapter behind; reuse it instead of failing Create.
                await DisposeQuietlyAsync(host).ConfigureAwait(false);
                host = null;
                hostOptions = hostOptions with { AdapterMode = WindowsTunAdapterMode.OpenExisting };
                host = _createHost(hostOptions);
                await host.StartAsync(cancellationToken).ConfigureAwait(false);
            }

            ProxyTunHostStatus status = host.Status;
            if (status.State != ProxyTunHostState.Running)
            {
                string code = status.LastErrorCode ?? "tun.start_failed";
                await DisposeQuietlyAsync(host).ConfigureAwait(false);
                host = null;
                return Fail(tun, mode, "faulted", code, DesktopTunRuntime.DescribeError(code), "$.tun");
            }

            _host = host;
            _relays = hostOptions.RelayEndpoints.Distinct().ToArray();
            _status = new DesktopRuntimeTun
            {
                Enabled = true,
                Active = true,
                Mode = mode,
                IncludeIpv6 = tun.IncludeIpv6,
                Mtu = tun.Mtu,
                BypassLan = tun.BypassLan,
                Tcp = true,
                Udp = true,
                Icmp = true,
                InterfaceName = status.InterfaceName,
                CaptureRoutes = status.CaptureRoutes.Select(static route => route.ToString()).ToArray(),
                BypassRoutes = status.BypassRoutes.Select(static route => route.ToString()).ToArray(),
                State = "running",
                ErrorCode = status.LastErrorCode,
            };
            return new DesktopTunStart(true, _status, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (host is not null)
                await DisposeQuietlyAsync(host).ConfigureAwait(false);
            throw;
        }
        catch (ProxyTunHostException exception)
        {
            if (host is not null)
                await DisposeQuietlyAsync(host).ConfigureAwait(false);
            return Fail(tun, mode, "faulted", exception.Code, exception.Message, "$.tun");
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            if (host is not null)
                await DisposeQuietlyAsync(host).ConfigureAwait(false);
            return Fail(tun, mode, "faulted", "tun.start_failed",
                "The TUN host could not be started. Administrator/root privileges and a working TUN device are required.", "$.tun");
        }
    }

    private DesktopTunStart Fail(TunConfig tun, string mode, string state, string code, string message, string path)
    {
        _status = new DesktopRuntimeTun
        {
            Enabled = true,
            Active = false,
            Mode = mode,
            IncludeIpv6 = tun.IncludeIpv6,
            Mtu = tun.Mtu,
            BypassLan = tun.BypassLan,
            Tcp = true,
            Udp = true,
            Icmp = true,
            State = state,
            Message = message,
            ErrorCode = code,
        };
        return new DesktopTunStart(false, _status, new DesktopRuntimeDiagnostic(code, path, message));
    }

    internal async ValueTask<DesktopTunStart> StopAsync()
    {
        IDesktopTunHost? host = _host;
        _host = null;
        _relays = [];
        if (host is null)
        {
            DesktopRuntimeTun status = _status ?? new DesktopRuntimeTun { Enabled = false, Active = false, Mode = "disabled" };
            return new DesktopTunStart(false, status, null);
        }

        string mode = _status?.Mode ?? "split";
        bool includeIpv6 = _status?.IncludeIpv6 ?? false;
        int mtu = _status?.Mtu ?? ConfigDefaults.TunMtu;
        bool bypassLan = _status?.BypassLan ?? true;
        IReadOnlyList<string> captureRoutes = _status?.CaptureRoutes ?? [];
        IReadOnlyList<string> bypassRoutes = _status?.BypassRoutes ?? [];
        string? interfaceName = _status?.InterfaceName;
        string? code = null;
        string? message = null;
        ProxyTunHostStatus? finalStatus = null;
        try
        {
            await host.StopAsync().ConfigureAwait(false);
            try { finalStatus = host.Status; }
            catch (Exception exception) when (exception is not OutOfMemoryException) { }
        }
        catch (ProxyTunHostException exception)
        {
            code = exception.Code;
            message = exception.Message;
        }
        catch (OperationCanceledException)
        {
            code = "tun.cleanup_failed";
            message = "The TUN host did not stop cleanly.";
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            code = "tun.cleanup_failed";
            message = "The TUN host did not stop cleanly.";
        }
        if (code is null && finalStatus is { LastErrorCode: { Length: > 0 } terminalCode })
        {
            code = terminalCode;
            message = DesktopTunRuntime.DescribeError(terminalCode);
        }
        try
        {
            await host.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            if (code is null)
            {
                code = "tun.cleanup_failed";
                message = "The TUN host could not be released.";
            }
        }

        _status = new DesktopRuntimeTun
        {
            Enabled = true,
            Active = false,
            Mode = mode,
            IncludeIpv6 = includeIpv6,
            Mtu = mtu,
            BypassLan = bypassLan,
            Tcp = true,
            Udp = true,
            Icmp = true,
            InterfaceName = interfaceName,
            CaptureRoutes = captureRoutes,
            BypassRoutes = bypassRoutes,
            State = code is null ? "stopped" : "faulted",
            Message = message,
            ErrorCode = code,
        };
        return new DesktopTunStart(false, _status,
            code is null ? null : new DesktopRuntimeDiagnostic(code, "$.tun", message ?? "The TUN host stopped with an error."));
    }

    private static async Task DisposeQuietlyAsync(IDesktopTunHost host)
    {
        try
        {
            await host.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
        }
    }
}
