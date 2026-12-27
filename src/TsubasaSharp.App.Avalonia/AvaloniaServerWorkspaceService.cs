using System.Globalization;
using System.Net;
using System.Text.Json;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.KernelGateway;
using TsubasaSharp.Presentation;
using TsubasaSharp.Share;

namespace TsubasaSharp.App.Avalonia;

/// <summary>
/// Desktop adapter for the server workspace. Configuration operations delegate to the CLI's strict
/// v5 parser, validator and atomic secure writer. The process lifecycle launches the real CLI
/// <c>serve</c> command, captures both output streams, and only reports Running after the CLI state
/// file confirms the gateway is live.
/// </summary>
public sealed class AvaloniaServerWorkspaceService : IServerWorkspaceService
{
    private const int MaxLogEntries = 1000;
    private const int MaxLogLineLength = 4096;
    private static readonly TimeSpan ReadyTimeout = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan StopGracePeriod = TimeSpan.FromSeconds(5);

    private readonly object _gate = new();
    private readonly Action<Action> _dispatch;
    private readonly string? _cliOverride;
    private readonly IClientEngineHost _host;
    private readonly string _stateFilePath;
    private readonly List<ServerLogEntry> _logs = new(MaxLogEntries);
    private ServerProcessState _state = ServerProcessState.Stopped;
    private string? _configPath;
    private string? _message;
    private int? _exitCode;
    private long _sequence;
    private int _runId;
    private bool _stopRequested;
    private bool _disposed;
    private IClientEngineProcess? _process;
    private CancellationTokenSource? _runCts;
    private Task? _monitorTask;

    public AvaloniaServerWorkspaceService(string? cliOverride = null, Action<Action>? dispatch = null, IClientEngineHost? host = null, string? stateFilePath = null)
    {
        _cliOverride = cliOverride;
        _dispatch = dispatch ?? (action => action());
        _host = host ?? ProcessClientEngineHost.Instance;
        _stateFilePath = stateFilePath ?? Path.Combine(AppPaths.DataDirectory, "server-workspace-state.json");
    }

    public event EventHandler? Changed;

    public ServerWorkspaceSnapshot Snapshot
    {
        get
        {
            lock (_gate)
            {
                return new ServerWorkspaceSnapshot
                {
                    State = _state,
                    ConfigPath = _configPath,
                    Message = _message,
                    ExitCode = _exitCode,
                    Logs = _logs.ToArray(),
                };
            }
        }
    }

    public ServerConfigDraft CreateDefault()
    {
        const int port = 15300;
        ServerConfigFile config = ServerConfigFile.Create(
            "local-server",
            SharePassword.Generate(),
            "127.0.0.1",
            port,
            new IPEndPoint(IPAddress.Loopback, port));
        return ToDraft(config);
    }

    public ServerConfigDraft Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return ToDraft(ServerConfigFile.Load(path));
    }

    public void Validate(ServerConfigDraft draft)
    {
        ServerConfigFile config = FromDraft(draft);
        config.Validate();
    }

    public void Save(string path, ServerConfigDraft draft, bool overwrite)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        FromDraft(draft).Save(path, overwrite);
    }

    public Task StartAsync(string configPath, CancellationToken cancellationToken = default) =>
        StartAsync(configPath, ServerRunOverrides.Default, cancellationToken);

    public async Task StartAsync(string configPath, ServerRunOverrides overrides, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configPath);
        ArgumentNullException.ThrowIfNull(overrides);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_state is ServerProcessState.Starting or ServerProcessState.Running)
                return;
        }

        int runId;
        CancellationTokenSource cts = new();
        lock (_gate)
        {
            runId = ++_runId;
            _state = ServerProcessState.Starting;
            _configPath = Path.GetFullPath(configPath);
            _message = null;
            _exitCode = null;
            _stopRequested = false;
            _logs.Clear();
            _process = null;
            _runCts?.Dispose();
            _runCts = cts;
        }
        Notify();

        IClientEngineProcess process;
        try
        {
            ClientCliExecutable cli = ClientCliLocator.Locate(new ClientCliSearchContext
            {
                ExplicitCliPath = _cliOverride,
                EnvironmentCliPath = Environment.GetEnvironmentVariable(ClientCliLocator.EnvironmentVariable),
                BaseDirectory = AppContext.BaseDirectory,
            });
            string? stateDirectory = Path.GetDirectoryName(_stateFilePath);
            if (!string.IsNullOrEmpty(stateDirectory))
                Directory.CreateDirectory(stateDirectory);
            if (File.Exists(_stateFilePath))
                File.Delete(_stateFilePath);
            var arguments = new List<string>(cli.LeadingArguments.Count + 6);
            arguments.AddRange(cli.LeadingArguments);
            arguments.Add("serve");
            arguments.Add("--config");
            arguments.Add(Path.GetFullPath(configPath));
            arguments.Add("--state-file");
            arguments.Add(_stateFilePath);
            AppendRunOverrides(arguments, overrides);
            process = await _host.StartAsync(new ClientEngineStartInfo(
                cli.FileName,
                arguments,
                Path.GetFullPath(configPath),
                "TSUBASA_SERVER_WORKSPACE_UNUSED"), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            bool stoppedDuringStart;
            lock (_gate)
            {
                stoppedDuringStart = _runId == runId && _stopRequested;
                if (_runId == runId && !_stopRequested)
                {
                    _state = ServerProcessState.Failed;
                    _message = ex.Message;
                }
            }
            cts.Dispose();
            Notify();
            if (!stoppedDuringStart)
                throw new InvalidOperationException(ex.Message, ex);
            return;
        }

        lock (_gate)
        {
            if (_runId != runId)
            {
                process.DisposeAsync();
                return;
            }
            _process = process;
        }

        var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task monitor = MonitorAsync(runId, process, cts, ready);
        lock (_gate)
        {
            if (_runId == runId)
                _monitorTask = monitor;
        }
        await ready.Task.ConfigureAwait(false);
    }

    /// <summary>Runs the non-mutating serve --check preflight with the same runtime flags as Start.</summary>
    public async Task<ServerReadinessResult> CheckReadinessAsync(string configPath, ServerRunOverrides overrides, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configPath);
        ArgumentNullException.ThrowIfNull(overrides);
        lock (_gate)
            ObjectDisposedException.ThrowIf(_disposed, this);

        ClientCliExecutable cli = ClientCliLocator.Locate(new ClientCliSearchContext
        {
            ExplicitCliPath = _cliOverride,
            EnvironmentCliPath = Environment.GetEnvironmentVariable(ClientCliLocator.EnvironmentVariable),
            BaseDirectory = AppContext.BaseDirectory,
        });
        string fullPath = Path.GetFullPath(configPath);
        var arguments = new List<string>(cli.LeadingArguments.Count + 16);
        arguments.AddRange(cli.LeadingArguments);
        arguments.Add("serve");
        arguments.Add("--config");
        arguments.Add(fullPath);
        AppendRunOverrides(arguments, overrides);
        arguments.Add("--check");

        IClientEngineProcess process = await _host.StartAsync(new ClientEngineStartInfo(
            cli.FileName, arguments, fullPath, "TSUBASA_SERVER_WORKSPACE_UNUSED"), cancellationToken).ConfigureAwait(false);
        var lines = new List<string>();
        using var timeout = new CancellationTokenSource(ReadyTimeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        Task stdout = CollectOutputAsync(process.ReadStandardOutputLinesAsync(linked.Token), lines, linked.Token);
        Task stderr = CollectOutputAsync(process.ReadStandardErrorLinesAsync(linked.Token), lines, linked.Token);
        try
        {
            int exitCode = await process.WaitForExitAsync(linked.Token).ConfigureAwait(false);
            await Task.WhenAny(Task.WhenAll(stdout, stderr), Task.Delay(1000)).ConfigureAwait(false);
            string output;
            lock (lines)
                output = string.Join(Environment.NewLine, lines);
            return new ServerReadinessResult(exitCode == 0, exitCode, output);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("The readiness check did not finish before the timeout.");
        }
        finally
        {
            if (!process.HasExited)
            {
                try
                {
                    await process.StopAsync(TimeSpan.FromSeconds(1), CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }
            await process.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task CollectOutputAsync(IAsyncEnumerable<string> source, List<string> lines, CancellationToken token)
    {
        try
        {
            await foreach (string line in source.WithCancellation(token).ConfigureAwait(false))
            {
                string text = line.Length > MaxLogLineLength ? line[..MaxLogLineLength] : line;
                lock (lines)
                    if (lines.Count < 256)
                        lines.Add(text);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        IClientEngineProcess? process;
        Task? monitor;
        CancellationTokenSource? cts;
        int runId;
        lock (_gate)
        {
            if (_state is not (ServerProcessState.Starting or ServerProcessState.Running))
                return;
            _stopRequested = true;
            runId = _runId;
            process = _process;
            monitor = _monitorTask;
            cts = _runCts;
        }

        if (process is not null)
        {
            try
            {
                await process.StopAsync(StopGracePeriod, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lock (_gate)
                {
                    if (_runId == runId)
                    {
                        _state = ServerProcessState.Failed;
                        _message = ex.Message;
                    }
                }
                Notify();
                throw new InvalidOperationException(ex.Message, ex);
            }
        }

        if (monitor is not null)
        {
            try
            {
                await monitor.WaitAsync(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // The process is already stopped; the monitor observes EOF on its own.
            }
        }

        lock (_gate)
        {
            if (_runId == runId)
            {
                if (_state is ServerProcessState.Starting or ServerProcessState.Running)
                {
                    _state = ServerProcessState.Stopped;
                    _message = null;
                    _process = null;
                }
                // The CLI state file records process liveness. Remove our app-owned file once the
                // process is gone so a later status query cannot report a stale Running.
                TryDeleteStateFile();
            }
        }
        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        Notify();
    }

    private async Task MonitorAsync(int runId, IClientEngineProcess process, CancellationTokenSource cts, TaskCompletionSource<bool> ready)
    {
        CancellationToken token = cts.Token;
        Task stdout = PumpAsync(runId, process.ReadStandardOutputLinesAsync(token).GetAsyncEnumerator(token), "stdout", token);
        Task stderr = PumpAsync(runId, process.ReadStandardErrorLinesAsync(token).GetAsyncEnumerator(token), "stderr", token);
        try
        {
            DateTime deadline = DateTime.UtcNow + ReadyTimeout;
            bool running = false;
            while (!token.IsCancellationRequested)
            {
                if (IsStateFileRunning())
                {
                    lock (_gate)
                    {
                        if (_runId == runId && !_stopRequested)
                        {
                            _state = ServerProcessState.Running;
                            _message = null;
                        }
                    }
                    running = true;
                    ready.TrySetResult(true);
                    Notify();
                    break;
                }
                if (process.HasExited || DateTime.UtcNow >= deadline)
                    break;
                await Task.Delay(100, token).ConfigureAwait(false);
            }

            if (!running)
            {
                bool timedOut = !process.HasExited && DateTime.UtcNow >= deadline;
                if (!process.HasExited)
                {
                    try
                    {
                        await process.StopAsync(StopGracePeriod, CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                    }
                }
                int? exit = process.HasExited ? process.ExitCode : null;
                await WaitForPumpsAsync(stdout, stderr).ConfigureAwait(false);
                lock (_gate)
                {
                    if (_runId == runId)
                    {
                        _exitCode = exit;
                        _process = null;
                        TryDeleteStateFile();
                        if (_stopRequested)
                        {
                            _state = ServerProcessState.Stopped;
                            _message = null;
                        }
                        else
                        {
                            _state = ServerProcessState.Failed;
                            _message = BuildFailureMessage(exit, timedOut);
                        }
                    }
                }
                ready.TrySetResult(false);
                Notify();
                return;
            }

            int exitCode;
            try
            {
                exitCode = await process.WaitForExitAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await WaitForPumpsAsync(stdout, stderr).ConfigureAwait(false);
                return;
            }
            await WaitForPumpsAsync(stdout, stderr).ConfigureAwait(false);
            lock (_gate)
            {
                if (_runId != runId)
                    return;
                _exitCode = exitCode;
                _process = null;
                TryDeleteStateFile();
                _state = _stopRequested ? ServerProcessState.Stopped : ServerProcessState.Failed;
                _message = _stopRequested ? null : BuildFailureMessage(exitCode, timedOut: false);
            }
            Notify();
        }
        catch (OperationCanceledException)
        {
            await WaitForPumpsAsync(stdout, stderr).ConfigureAwait(false);
            ready.TrySetResult(false);
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                if (_runId == runId && !_stopRequested)
                {
                    _state = ServerProcessState.Failed;
                    _message = ex.Message;
                    _process = null;
                }
            }
            ready.TrySetResult(false);
            Notify();
        }
    }

    private async Task PumpAsync(int runId, IAsyncEnumerator<string> lines, string source, CancellationToken token)
    {
        try
        {
            while (await lines.MoveNextAsync().ConfigureAwait(false))
            {
                string text = lines.Current ?? string.Empty;
                if (text.Length > MaxLogLineLength)
                    text = text[..MaxLogLineLength];
                lock (_gate)
                {
                    if (_runId != runId)
                        return;
                    _logs.Add(new ServerLogEntry(++_sequence, source, text));
                    if (_logs.Count > MaxLogEntries)
                        _logs.RemoveAt(0);
                }
                Notify();
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            await lines.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task WaitForPumpsAsync(Task stdout, Task stderr)
    {
        await Task.WhenAny(Task.WhenAll(stdout, stderr), Task.Delay(500)).ConfigureAwait(false);
    }

    private string BuildFailureMessage(int? exitCode, bool timedOut)
    {
        string reason = timedOut
            ? "The server did not report Running before the startup timeout."
            : exitCode is int code
                ? $"The server exited before it became ready (exit code {code.ToString(CultureInfo.InvariantCulture)})."
                : "The server could not be started.";
        string? lastError;
        lock (_gate)
            lastError = _logs.LastOrDefault(entry => entry.Source == "stderr")?.Text;
        return string.IsNullOrWhiteSpace(lastError) ? reason : reason + " " + lastError;
    }

    private bool IsStateFileRunning()
    {
        try
        {
            if (!File.Exists(_stateFilePath))
                return false;
            using FileStream stream = new(_stateFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using JsonDocument document = JsonDocument.Parse(stream);
            return document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty("state", out JsonElement value) &&
                value.ValueKind == JsonValueKind.String &&
                string.Equals(value.GetString(), "running", StringComparison.Ordinal);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void Notify()
    {
        _dispatch(() => Changed?.Invoke(this, EventArgs.Empty));
    }

    private void TryDeleteStateFile()
    {
        try
        {
            if (File.Exists(_stateFilePath))
                File.Delete(_stateFilePath);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static ServerConfigDraft ToDraft(ServerConfigFile config) => new()
    {
        Name = config.Name,
        UseSharedPassword = config.Password is not null,
        Password = config.Password ?? string.Empty,
        AdvertiseHost = config.AdvertiseHost,
        AdvertisePort = config.AdvertisePort.ToString(CultureInfo.InvariantCulture),
        ListenHost = FormatListenHost(config.ListenAddress),
        ListenPort = config.ListenPort.ToString(CultureInfo.InvariantCulture),
        ListenPortEnd = config.ListenPortEnd.ToString(CultureInfo.InvariantCulture),
        Transport = config.TransportText,
        Streams = config.Streams,
        FecGeneration = config.FecGeneration.ToString(CultureInfo.InvariantCulture),
        FecRepairs = config.FecRepairs.ToString(CultureInfo.InvariantCulture),
        Harq = config.Harq,
        Reorder = config.Reorder,
        Firewall = config.Firewall,
        Tuning = config.Tuning,
        Peers = config.Peers.Select(peer => new ServerPeerDraft
        {
            Name = peer.Name,
            Password = peer.Password,
            AllowedClientPrefixes = peer.AllowedClientPrefixes.ToArray(),
        }).ToArray(),
        Gateway = new ServerGatewayDraft
        {
            AllowedNetworks = config.Gateway.AllowedNetworks.ToArray(),
            ClientNetworks = config.Gateway.ClientNetworks.ToArray(),
            LocalAddresses = config.Gateway.LocalAddresses.ToArray(),
            DnsUpstream = config.Gateway.DnsUpstream.ToArray(),
            MaxPacketBytes = config.Gateway.MaxPacketBytes.ToString(CultureInfo.InvariantCulture),
            MaxSessions = config.Gateway.MaxSessions.ToString(CultureInfo.InvariantCulture),
            MaxDeclaredPrefixesPerClient = config.Gateway.MaxDeclaredPrefixesPerClient.ToString(CultureInfo.InvariantCulture),
            EnableIpv6 = config.Gateway.EnableIpv6,
            ClientToClient = config.Gateway.ClientToClient,
            Mode = KernelGatewayModes.Format(config.Gateway.GatewayMode),
            Kernel = new ServerGatewayKernelDraft
            {
                InterfaceName = config.Gateway.Kernel.InterfaceName,
                RouteTable = config.Gateway.Kernel.RouteTable.ToString(CultureInfo.InvariantCulture),
                RulePriority = config.Gateway.Kernel.RulePriority.ToString(CultureInfo.InvariantCulture),
                JournalPath = config.Gateway.Kernel.JournalPath,
                UdpFullCone = config.Gateway.Kernel.UdpFullCone,
            },
        },
    };

    private static ServerConfigFile FromDraft(ServerConfigDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        ArgumentNullException.ThrowIfNull(draft.Gateway);
        if (draft.Peers is null)
            throw new ArgumentException("peers must be an array.", nameof(draft));
        string listenHost = draft.ListenHost?.Trim() ?? string.Empty;
        IPAddress listenAddress;
        if (string.Equals(listenHost, "localhost", StringComparison.OrdinalIgnoreCase))
            listenAddress = IPAddress.Loopback;
        else if (listenHost == "*")
            listenAddress = IPAddress.Any;
        else if (!IPAddress.TryParse(listenHost, out IPAddress? parsed) || listenHost.Contains('%', StringComparison.Ordinal))
            throw new ArgumentException("listen.host must be an IP literal, '*' or 'localhost'.", nameof(draft));
        else
            listenAddress = parsed;

        int listenPort = ParseInt(draft.ListenPort, "listen.port");
        int listenPortEnd = ParseInt(draft.ListenPortEnd, "listen.portEnd");
        if (!KernelGatewayModes.TryParse(draft.Gateway.Mode, out KernelGatewayMode gatewayMode))
            throw new ArgumentException("gateway.mode must be userspace, kernel or auto.", nameof(draft));
        ServerGatewayKernelDraft kernelDraft = draft.Gateway.Kernel ?? new ServerGatewayKernelDraft();
        var kernel = new KernelGatewaySettings
        {
            InterfaceName = kernelDraft.InterfaceName?.Trim() ?? string.Empty,
            RouteTable = ParseInt(kernelDraft.RouteTable, "gateway.kernel.routeTable"),
            RulePriority = ParseInt(kernelDraft.RulePriority, "gateway.kernel.rulePriority"),
            JournalPath = kernelDraft.JournalPath?.Trim() ?? string.Empty,
            UdpFullCone = kernelDraft.UdpFullCone,
        };
        kernel.Validate();
        var gateway = new ServerGatewayConfigFile
        {
            AllowedNetworks = draft.Gateway.AllowedNetworks?.ToArray() ?? [],
            ClientNetworks = draft.Gateway.ClientNetworks?.ToArray() ?? [],
            LocalAddresses = draft.Gateway.LocalAddresses?.ToArray() ?? [],
            DnsUpstream = draft.Gateway.DnsUpstream?.ToArray() ?? [],
            MaxPacketBytes = ParseInt(draft.Gateway.MaxPacketBytes, "gateway.maxPacketBytes"),
            MaxSessions = ParseInt(draft.Gateway.MaxSessions, "gateway.maxSessions"),
            MaxDeclaredPrefixesPerClient = ParseInt(draft.Gateway.MaxDeclaredPrefixesPerClient, "gateway.maxDeclaredPrefixesPerClient"),
            EnableIpv6 = draft.Gateway.EnableIpv6,
            ClientToClient = draft.Gateway.ClientToClient,
            GatewayMode = gatewayMode,
            Kernel = kernel,
        };
        ServerPeerConfigFile[] peers = draft.Peers.Select(peer =>
        {
            if (peer is null)
                throw new ArgumentException("peers entries must not be null.", nameof(draft));
            return new ServerPeerConfigFile
            {
                Name = peer.Name?.Trim() ?? string.Empty,
                Password = peer.Password ?? string.Empty,
                AllowedClientPrefixes = peer.AllowedClientPrefixes?.ToArray() ?? [],
            };
        }).ToArray();
        return ServerConfigFile.Create(
            draft.Name?.Trim() ?? string.Empty,
            draft.UseSharedPassword ? draft.Password ?? string.Empty : null,
            draft.AdvertiseHost?.Trim() ?? string.Empty,
            ParseInt(draft.AdvertisePort, "advertise.port"),
            new IPEndPoint(listenAddress, listenPort),
            gateway,
            ParseInt(draft.FecGeneration, "fecGeneration"),
            ParseInt(draft.FecRepairs, "fecRepairs"),
            draft.Harq,
            draft.Reorder,
            peers,
            draft.Transport?.Trim() ?? string.Empty,
            draft.Streams,
            listenPortEnd,
            draft.Firewall,
            draft.Tuning);
    }

    private static int ParseInt(string? value, string field)
    {
        if (int.TryParse(value?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int parsed))
            return parsed;
        throw new ArgumentException($"{field} must be an integer in the supported range.", nameof(value));
    }

    private static void AppendRunOverrides(List<string> arguments, ServerRunOverrides overrides)
    {
        if (overrides.CongestionControl is bool cc)
        {
            arguments.Add("--cc"); arguments.Add(cc ? "on" : "off");
        }
        if (overrides.Firewall is bool firewall)
        {
            arguments.Add("--firewall"); arguments.Add(firewall ? "on" : "off");
        }
        if (overrides.TailRepair is bool tailRepair)
        {
            arguments.Add("--tail-repair"); arguments.Add(tailRepair ? "on" : "off");
        }
        if (overrides.GatewayMode != ServerGatewayModeOverride.Inherit)
        {
            arguments.Add("--gateway");
            arguments.Add(overrides.GatewayMode switch
            {
                ServerGatewayModeOverride.Userspace => "userspace",
                ServerGatewayModeOverride.Kernel => "kernel",
                ServerGatewayModeOverride.Auto => "auto",
                _ => throw new ArgumentOutOfRangeException(nameof(overrides)),
            });
        }
        if (!string.IsNullOrWhiteSpace(overrides.MaxRate))
        {
            arguments.Add("--max-rate"); arguments.Add(overrides.MaxRate.Trim());
        }
        if (!string.IsNullOrWhiteSpace(overrides.ControlAddress))
        {
            arguments.Add("--control"); arguments.Add(overrides.ControlAddress.Trim());
        }
    }

    private static string FormatListenHost(IPAddress address) =>
        address.Equals(IPAddress.Any) ? "*" : address.ToString();

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            _stopRequested = true;
        }
        try
        {
            StopAsync().Wait(TimeSpan.FromSeconds(8));
        }
        catch (Exception)
        {
        }
        CancellationTokenSource? cts;
        lock (_gate)
        {
            cts = _runCts;
            _runCts = null;
        }
        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        cts?.Dispose();
    }
}
