using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Firewall;
using TsubasaSharp.KernelGateway;
using TsubasaSharp.SelfUpdate;
using TsubasaSharp.Telemetry;
using TsubasaSharp.Telemetry.Management;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

internal sealed record ServeOptions(
    string ConfigPath, string StateFile, bool WindowsService = false, string? ControlAddress = null,
    bool CongestionControl = false, bool? Firewall = null, bool Check = false, SelfUpdateCliInputs? SelfUpdate = null,
    bool? TailRepair = null, long? MaxRateBitsPerSecond = null, int Workers = 1, KernelGatewayMode? GatewayMode = null,
    string? MeshDirectory = null);

/// <summary>
/// Runs the latest unified server from a strict v6 config over UDP, unreliable fake-TCP, or both. One
/// authenticated transport serves the raw-IP gateway and, when configured, upstream streams and stream datagrams.
/// The running state file is written only after the configured listeners are bound, refreshed every
/// five seconds, and replaced by stopped on cancellation or fault. On Windows, --windows-service hands the same loop to the
/// Service Control Manager through <see cref="WindowsServiceHost"/>.
/// </summary>
internal static class ServeCommand
{
    public static async Task<int> RunAsync(string[] args, CancellationToken cancellationToken)
    {
        ServeOptions options = Parse(args);
        ValidateWorkers(options);
        if (options.Check)
        {
            try
            {
                ServePreflightReport report = await new ServePreflight().RunAsync(options, cancellationToken).ConfigureAwait(false);
                ServePreflight.WriteReport(Console.Out, report);
                return report.Passed ? 0 : 1;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ServePreflight.WriteReport(Console.Out, new ServePreflightReport(false,
                    [new ServePreflightCheck("cancelled", "fail", "preflight was cancelled")]));
                return 1;
            }
        }
        if (options.WindowsService)
        {
            if (!OperatingSystem.IsWindows())
                throw new CliOperationException("E_WINDOWS_SERVICE_UNSUPPORTED",
                    "serve --windows-service is supported only on Windows.");
            return await WindowsServiceHost.RunAsync(options, cancellationToken).ConfigureAwait(false);
        }
        return await RunRelayAsync(options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Runs the unified server until cancellation; the method name is retained for the Windows service host.</summary>
    internal static async Task<int> RunRelayAsync(ServeOptions options, CancellationToken cancellationToken, Action? onRunning = null)
    {
        ValidateWorkers(options);
        var logRing = new ManagementLogRing();
        using IDisposable logSink = CliLog.AddSink(logRing.Add);

        bool selfUpdateEnabled = options.SelfUpdate is not null || SelfUpdateOptionsBuilder.HasEnvironmentConfiguration();
        if (!selfUpdateEnabled)
            return await RunRelayCoreAsync(options, cancellationToken, onRunning, null, logRing).ConfigureAwait(false);

        // Opt-in self-update host: recover durable state before any listener binds, expose the explicit
        // control endpoints, and confirm a pending trial only after the server is actually listening.
        SelfUpdateHostConfig updateConfig = SelfUpdateOptionsBuilder.Resolve(options.SelfUpdate ?? new SelfUpdateCliInputs());
        using SelfUpdateServeHost updateHost = SelfUpdateServeHost.Create(updateConfig);
        bool prepared = false;
        try
        {
            await updateHost.PrepareAsync(cancellationToken).ConfigureAwait(false);
            prepared = true;
            int exitCode = await RunRelayCoreAsync(options, cancellationToken, onRunning, updateHost, logRing).ConfigureAwait(false);
            if (updateHost.HasUnresolvedStartupTrial)
                await updateHost.EvaluateStartFailureBestEffortAsync().ConfigureAwait(false);
            return exitCode;
        }
        catch when (prepared)
        {
            await updateHost.EvaluateStartFailureBestEffortAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<int> RunRelayCoreAsync(ServeOptions options, CancellationToken cancellationToken, Action? onRunning,
        SelfUpdateServeHost? updateHost, ManagementLogRing logRing)
    {
        ServerConfigFile config = ServerConfigFile.Load(options.ConfigPath);
        logRing.SetSecrets(config.SensitiveValues());
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        ServerCredentialSet? meshCredentials = null;
        LiveMeshRuntime? meshRuntime = null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        LatestLayer3Gateway? gateway = null;
        ManagementHost? controlHost = null;
        ServeObservability? observability = null;
        NftFloodProtection? firewall = null;
        Action<ServerSessionInfo>? firewallSessionChanged = null;
        Action<uint, ulong, ulong>? firewallSessionEnded = null;
        Exception? trialFailure = null;
        bool selfUpdateRestartRequested = false;
        void DetachFirewallHandlers()
        {
            if (gateway is null) return;
            if (firewallSessionChanged is not null) gateway.SessionChanged -= firewallSessionChanged;
            if (firewallSessionEnded is not null) gateway.SessionEnded -= firewallSessionEnded;
            firewallSessionChanged = null;
            firewallSessionEnded = null;
        }
        async Task StopFirewallAsync()
        {
            NftFloodProtection? active = firewall;
            firewall = null;
            if (active is null) return;
            try
            {
                await active.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                CliLog.Info("firewall", "cleanup failed: " + ex.GetType().Name);
            }
        }
        try
        {
            if (options.MeshDirectory is not null)
            {
                try
                {
                    meshRuntime = LiveMeshRuntime.Load(options.MeshDirectory);
                    IReadOnlyList<TransportPeer> meshPeers = meshRuntime.CreateTransportPeers(credentials.Keyring.Peers);
                    meshCredentials = credentials.WithAdditionalPeers(meshPeers);
                }
                catch (Exception ex)
                {
                    meshRuntime?.Dispose();
                    meshRuntime = null;
                    meshCredentials?.Dispose();
                    meshCredentials = null;
                    throw new CliOperationException("E_MESH_LIVE_LOAD_FAILED",
                        $"mesh state in {options.MeshDirectory} could not be loaded ({ex.GetType().Name}).");
                }
            }
            ServerCredentialSet effectiveCredentials = meshCredentials ?? credentials;
            try
            {
                // Constructing the gateway binds the UDP socket and prepares the forwarder.
                gateway = CreateGateway(options, config, effectiveCredentials, meshRuntime);
            }
            catch (Exception ex)
            {
                throw ListenFailure(config, ex);
            }
            if (meshRuntime is not null) meshRuntime.Attach(gateway, credentials);

            StreamWireShaperStatistics shaper = gateway.GetStatistics().StreamShaper ?? StreamWireShaperStatistics.Disabled;
            if (shaper.Enabled)
            {
                CliLog.Info("serve", $"stream wire cap {shaper.MaxBitsPerSecond} bits/s shared by all clients (IP and UDP headers counted; queue {shaper.MaxQueuedPackets} packets, {shaper.MaxQueuedPacketsPerSession} per session)");
            }
            bool tailRepair = options.TailRepair ?? config.Tuning.TailRepairEnabled ?? true;
            CliLog.Info("serve", $"stream tail-repair {(tailRepair ? "on" : "off")}");

            bool firewallEnabled = options.Firewall ?? config.Firewall;
            if (!firewallEnabled)
            {
                CliLog.Info("firewall", "disabled by configuration or --firewall off; no nftables table is managed");
            }
            else if (OperatingSystem.IsLinux())
            {
                try
                {
                    FloodProtectionResult firewallResult = NftFloodProtection.Start(config.ListenPort,
                        new FloodProtectionOptions { Log = message => CliLog.Info("firewall", message) });
                    firewall = firewallResult.Protection;
                    CliLog.Info("firewall", firewallResult.IsActive ? firewallResult.Detail : "not active: " + firewallResult.Detail);
                }
                catch (Exception ex)
                {
                    firewall = null;
                    CliLog.Info("firewall", "could not be started: " + ex.GetType().Name);
                }
            }
            if (firewall is not null)
            {
                firewallSessionChanged = info => firewall?.UpdateSession(info.SessionId,
                    info.IsEstablished ? info.RemoteEndPoint.Address : null);
                firewallSessionEnded = (sessionId, _, _) => firewall?.UpdateSession(sessionId, null);
                gateway.SessionChanged += firewallSessionChanged;
                gateway.SessionEnded += firewallSessionEnded;
            }

            try
            {
                await gateway.StartAsync(linked.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (!linked.IsCancellationRequested)
            {
                DetachFirewallHandlers();
                await DisposeGatewayBestEffortAsync(gateway).ConfigureAwait(false);
                gateway = null;
                throw ListenFailure(config, ex);
            }
            if (firewall is not null)
            {
                foreach (ServerSessionInfo session in gateway.Sessions)
                    if (session.IsEstablished) firewall.UpdateSession(session.SessionId, session.RemoteEndPoint.Address);
            }

            if (linked.IsCancellationRequested)
            {
                DetachFirewallHandlers();
                await DisposeGatewayBestEffortAsync(gateway).ConfigureAwait(false);
                gateway = null;
                await StopFirewallAsync().ConfigureAwait(false);
                ServiceStateFile.WriteStopped(options.StateFile, config.ListenText);
                return 0;
            }

            // Accounting and credential reload are useful with or without the HTTP control interface:
            // SIGHUP uses the same reload path (name, password and peers; every other setting stays
            // restart-bound until the server gains process handover).
            observability = new ServeObservability(gateway, config, options.ConfigPath,
                options.ControlAddress, options.CongestionControl, logRing);
            ServeObservability controlState = observability;
            Func<CancellationToken, Task<ClientReloadResult>> reload = controlState.ReloadAsync;
            if (updateHost is not null)
            {
                SelfUpdateServeHost activeUpdateHost = updateHost;
                reload = async reloadToken =>
                {
                    // A reload must not begin from a half-installed state; recover first and make
                    // restoration visible to the operator as a restart requirement.
                    SelfUpdateResult recovery = await activeUpdateHost.Service.RecoverAsync(reloadToken).ConfigureAwait(false);
                    if (!recovery.IsSuccess)
                        throw new ManagementHookException(500,
                            "self-update recovery failed before reload (" + SelfUpdateView.Camel(recovery.FailureCode) + ").");
                    if (recovery.Recovery?.Outcome is SelfUpdateRecoveryOutcome.RolledBack or SelfUpdateRecoveryOutcome.RollbackCompleted)
                        throw new ManagementHookException(409,
                            "self-update recovery restored the previous binary; restart the server before reloading.");
                    return await controlState.ReloadAsync(reloadToken).ConfigureAwait(false);
                };
            }
            if (options.ControlAddress is not null)
            {
                var state = new ManagementState
                {
                    Snapshot = controlState.Snapshot,
                    Hops = controlState.Hops,
                    Health = controlState.Health,
                    Users = controlState.Users,
                    Flows = controlState.Flows,
                    ReloadAsync = reload,
                    Status = controlState.Status,
                    About = controlState.About,
                    Logs = logRing,
                    Settings = controlState.Settings,
                    ApplySettingsAsync = controlState.ApplySettingsAsync,
                };
                var router = new ManagementRouter(state);
                router.MapGet("/v1/status", (_, _) => Task.FromResult(ManagementResponse.Json(200, controlState.StatusJson())));
                if (updateHost is not null)
                {
                    var updateControl = new SelfUpdateControlPlane(updateHost.Service, onRestartRequested: () =>
                    {
                        selfUpdateRestartRequested = true;
                        linked.Cancel();
                    });
                    updateControl.Map(router);
                }
                if (meshRuntime is not null)
                    router.MapGet("/v1/mesh", (_, _) => Task.FromResult(ManagementResponse.Json(200, meshRuntime.StatusJson())));
                try
                {
                    controlHost = ManagementHost.Start(router, new ManagementHostOptions { Address = options.ControlAddress });
                }
                catch (Exception ex)
                {
                    observability.Dispose();
                    observability = null;
                    throw new CliOperationException("E_SERVE_CONTROL_FAILED",
                        $"the control interface could not be bound ({ex.GetType().Name}): {ex.Message.ReplaceLineEndings(" ")}");
                }
                CliLog.Info("serve", $"control listening at {controlHost.Where}");
            }

            try
            {
                ServiceStateFile.WriteRunning(options.StateFile, config.ListenText);
            }
            catch (CliOperationException ex)
            {
                await DisposeGatewayBestEffortAsync(gateway).ConfigureAwait(false);
                gateway = null;
                throw new CliOperationException(ex.Code,
                    $"gateway listener was stopped because the service state could not be written: {ex.Message}");
            }

            CliLog.Info("serve", $"running protocol=latest-server transport={config.TransportText} streams={config.Streams} listen={config.ListenText} state={options.StateFile}");
            KernelGatewayActivation activation = gateway.GatewayActivation;
            CliLog.Info("serve", $"gateway backend={activation.Backend.ToString().ToLowerInvariant()} requested={KernelGatewayModes.Format(activation.RequestedMode)} kernelAvailable={activation.Capability.Available}" +
                (activation.FallbackReason is null ? string.Empty : $" fallback={activation.FallbackReason}"));
            onRunning?.Invoke();
            using PosixSignalRegistration? hangupReload = RegisterHangupReload(linked, reload);

            if (updateHost is not null && !linked.IsCancellationRequested)
            {
                // A pending trial started by an earlier process is confirmed only now that this process
                // has bound its listeners and is able to serve. Health monitoring itself is an operator
                // concern; explicit EvaluateTrialAsync covers start-failure/timeout conditions.
                SelfUpdateResult? confirmation = await updateHost.ConfirmServingAsync(linked.Token).ConfigureAwait(false);
                if (confirmation is not null && !SelfUpdateCommand.ResultSucceeded(confirmation))
                {
                    trialFailure = new CliOperationException("E_SELF_UPDATE_TRIAL_FAILED",
                        "the self-update trial could not be confirmed (" + SelfUpdateView.Camel(confirmation.FailureCode) + "); the server is stopping.");
                    linked.Cancel();
                }
            }

            Exception? heartbeatFailure = null;
            Task heartbeat = RunHeartbeatAsync(options.StateFile, config.ListenText, linked.Token,
                ex => { heartbeatFailure = ex; linked.Cancel(); });
            Exception? runtimeFailure = null;
            try
            {
                Task delay = Task.Delay(Timeout.InfiniteTimeSpan, linked.Token);
                Task finished = await Task.WhenAny(delay, gateway.RuntimeFailure).ConfigureAwait(false);
                if (finished == gateway.RuntimeFailure)
                {
                    runtimeFailure = await gateway.RuntimeFailure.ConfigureAwait(false);
                    linked.Cancel();
                    try { await delay.ConfigureAwait(false); }
                    catch (OperationCanceledException) when (linked.IsCancellationRequested) { }
                }
                else
                {
                    await finished.ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (linked.IsCancellationRequested)
            {
            }

            linked.Cancel();
            await heartbeat.ConfigureAwait(false);

            await DisposeControlBestEffortAsync(controlHost, observability).ConfigureAwait(false);
            controlHost = null;
            observability = null;

            try
            {
                DetachFirewallHandlers();
                await gateway.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                runtimeFailure ??= ex;
            }
            gateway = null;
            meshRuntime?.Dispose();
            meshRuntime = null;
            meshCredentials?.Dispose();
            meshCredentials = null;
            await StopFirewallAsync().ConfigureAwait(false);

            CliOperationException? stoppedWriteFailure = null;
            try
            {
                ServiceStateFile.WriteStopped(options.StateFile, config.ListenText);
            }
            catch (CliOperationException ex)
            {
                stoppedWriteFailure = ex;
            }

            if (trialFailure is not null)
            {
                string suffix = stoppedWriteFailure is null ? string.Empty : " The stopped state also could not be written.";
                throw new CliOperationException("E_SELF_UPDATE_TRIAL_FAILED", trialFailure.Message + suffix);
            }
            if (heartbeatFailure is not null)
            {
                string suffix = stoppedWriteFailure is null ? string.Empty : " The stopped state also could not be written.";
                throw new CliOperationException("E_STATE_WRITE_FAILED",
                    "gateway stopped because the service state heartbeat failed." + suffix);
            }
            if (runtimeFailure is not null)
            {
                string suffix = stoppedWriteFailure is null ? string.Empty : " The stopped state also could not be written.";
                throw new CliOperationException("E_SERVE_RUNTIME_FAILED",
                    $"gateway stopped with an error ({runtimeFailure.GetType().Name})." + suffix);
            }
            if (stoppedWriteFailure is not null) throw stoppedWriteFailure;
            if (selfUpdateRestartRequested)
            {
                throw new CliOperationException("E_SELF_UPDATE_RESTART_REQUIRED",
                    "self-update requested a restart: the activated binary must be started again by the service manager. The server has stopped.");
            }
            return 0;
        }
        finally
        {
            linked.Cancel();
            await DisposeControlBestEffortAsync(controlHost, observability).ConfigureAwait(false);
            if (gateway is not null)
            {
                DetachFirewallHandlers();
                await DisposeGatewayBestEffortAsync(gateway).ConfigureAwait(false);
            }
            meshRuntime?.Dispose();
            meshRuntime = null;
            meshCredentials?.Dispose();
            meshCredentials = null;
            await StopFirewallAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Builds the production gateway with the serve invocation's opt-in transport options.</summary>
    internal static LatestLayer3Gateway CreateGateway(ServeOptions options, ServerConfigFile config, ServerCredentialSet credentials,
        LiveMeshRuntime? meshRuntime = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(credentials);
        long? effectiveMaxRate = options.MaxRateBitsPerSecond switch
        {
            null => config.Tuning.MaxRateBitsPerSecond,
            0 => null,
            long specified => specified,
        };
        bool? effectiveTailRepair = options.TailRepair ?? config.Tuning.TailRepairEnabled;
        KernelGatewayMode requestedMode = options.GatewayMode ?? config.Gateway.GatewayMode;
        KernelGatewayActivation activation = KernelGatewayActivationSelector.Select(requestedMode, config.Gateway.Kernel,
            config.Gateway.ToKernelNetworks());
        return new LatestLayer3Gateway(config.ListenEndpoint, config, credentials, options.CongestionControl,
            effectiveMaxRate, effectiveTailRepair, activation, meshRuntime is not null);
    }

    private static PosixSignalRegistration? RegisterHangupReload(CancellationTokenSource lifetime,
        Func<CancellationToken, Task<ClientReloadResult>> reload)
    {
        if (OperatingSystem.IsWindows()) return null;
        try
        {
            return PosixSignalRegistration.Create(PosixSignal.SIGHUP, context =>
            {
                context.Cancel = true;
                if (lifetime.IsCancellationRequested) return;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        ClientReloadResult result = await reload(lifetime.Token).ConfigureAwait(false);
                        CliLog.Info("serve", $"SIGHUP reloaded name, password and peers; sessions closed={result.SessionsClosed}");
                    }
                    catch (ManagementHookException ex)
                    {
                        CliLog.Error("serve", $"SIGHUP reload rejected ({ex.StatusCode}): {ex.Message}");
                    }
                    catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
                    {
                    }
                    catch (Exception ex)
                    {
                        CliLog.Error("serve", "SIGHUP reload failed: " + ex.GetType().Name);
                    }
                });
            });
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or NotSupportedException or IOException)
        {
            CliLog.Error("serve", "SIGHUP reload is unavailable on this platform: " + ex.GetType().Name);
            return null;
        }
    }

    private static void ValidateWorkers(ServeOptions options)
    {
        if (options.Workers == 1) return;
        throw new CliOperationException("E_SERVE_WORKERS_UNSUPPORTED",
            $"--workers {options.Workers} is not supported: parallel SO_REUSEPORT receive workers cannot preserve this server's single UDP socket, shared session/handshake state and per-session replay/nonce ordering. Use --workers 1; the option is refused before any socket is bound.");
    }

    private static async Task DisposeControlBestEffortAsync(ManagementHost? host, ServeObservability? observability)
    {
        if (host is not null)
        {
            try
            {
                await host.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
        observability?.Dispose();
    }

    private static async Task DisposeGatewayBestEffortAsync(LatestLayer3Gateway gateway)
    {
        try
        {
            await gateway.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    public static ServeOptions Parse(string[] args)
    {
        string? configPath = null;
        string? stateFile = null;
        bool windowsService = false;
        string? controlAddress = null;
        bool? congestionControl = null;
        bool? firewall = null;
        bool check = false;
        SelfUpdateCliInputBuilder? selfUpdate = null;
        bool? tailRepair = null;
        long? maxRate = null;
        int workers = 1;
        bool workersSpecified = false;
        KernelGatewayMode? gatewayMode = null;
        string? meshDirectory = null;
        for (int i = 0; i < args.Length; i++)
        {
            string raw = args[i];
            int equals = raw.IndexOf('=');
            string option = equals >= 0 ? raw[..equals] : raw;
            string? inline = equals >= 0 ? raw[(equals + 1)..] : null;
            string TakeValue()
            {
                if (inline is not null) return inline;
                if (i + 1 >= args.Length) throw new CommandLineException($"option {option} requires a value");
                return args[++i];
            }

            switch (option)
            {
                case "--config":
                    if (configPath is not null) throw new CommandLineException("--config may be specified only once");
                    configPath = FullPath(TakeValue(), "--config");
                    break;
                case "--state-file":
                    if (stateFile is not null) throw new CommandLineException("--state-file may be specified only once");
                    stateFile = FullPath(TakeValue(), "--state-file");
                    break;
                case "--windows-service":
                    if (inline is not null) throw new CommandLineException("--windows-service takes no value");
                    if (windowsService) throw new CommandLineException("--windows-service may be specified only once");
                    windowsService = true;
                    break;
                case "--check":
                    if (inline is not null) throw new CommandLineException("--check takes no value");
                    if (check) throw new CommandLineException("--check may be specified only once");
                    check = true;
                    break;
                case "--control":
                    if (controlAddress is not null) throw new CommandLineException("--control may be specified only once");
                    controlAddress = TakeValue();
                    if (string.IsNullOrWhiteSpace(controlAddress)) throw new CommandLineException("--control requires a non-empty ADDRESS");
                    break;
                case "--cc":
                    if (congestionControl is not null) throw new CommandLineException("--cc may be specified only once");
                    string ccText = TakeValue().ToLowerInvariant();
                    congestionControl = ccText switch
                    {
                        "on" => true,
                        "off" => false,
                        _ => throw new CommandLineException($"--cc: expected on or off, got '{ccText}'"),
                    };
                    break;
                case "--firewall":
                    if (firewall is not null) throw new CommandLineException("--firewall may be specified only once");
                    string firewallText = TakeValue().ToLowerInvariant();
                    firewall = firewallText switch
                    {
                        "on" => true,
                        "off" => false,
                        _ => throw new CommandLineException($"--firewall: expected on or off, got '{firewallText}'"),
                    };
                    break;
                case "--tail-repair":
                    if (tailRepair is not null) throw new CommandLineException("--tail-repair may be specified only once");
                    string tailText = TakeValue().ToLowerInvariant();
                    tailRepair = tailText switch
                    {
                        "on" => true,
                        "off" => false,
                        _ => throw new CommandLineException($"--tail-repair: expected on or off, got '{tailText}'"),
                    };
                    break;
                case "--max-rate":
                    if (maxRate is not null) throw new CommandLineException("--max-rate may be specified only once");
                    maxRate = ParseMaxRate(TakeValue());
                    break;
                case "--workers":
                    if (workersSpecified) throw new CommandLineException("--workers may be specified only once");
                    string workerText = TakeValue();
                    if (!int.TryParse(workerText, NumberStyles.None, CultureInfo.InvariantCulture, out workers) || workers is < 1 or > 256)
                        throw new CommandLineException($"--workers: expected an integer in 1..256, got '{workerText}'");
                    workersSpecified = true;
                    break;
                case "--gateway":
                    if (gatewayMode is not null) throw new CommandLineException("--gateway may be specified only once");
                    string gatewayText = TakeValue();
                    if (!KernelGatewayModes.TryParse(gatewayText, out KernelGatewayMode parsedGateway))
                        throw new CommandLineException($"--gateway: expected userspace, kernel, or auto, got '{gatewayText}'");
                    gatewayMode = parsedGateway;
                    break;
                case "--mesh":
                    if (meshDirectory is not null) throw new CommandLineException("--mesh may be specified only once");
                    meshDirectory = FullPath(TakeValue(), "--mesh");
                    break;
                default:
                    if (option.StartsWith("--self-update-", StringComparison.Ordinal))
                    {
                        string suffix = option["--self-update-".Length..];
                        if (!SelfUpdateOptionsBuilder.IsKnownOption(suffix))
                            throw new CommandLineException("unknown option for serve");
                        selfUpdate ??= new SelfUpdateCliInputBuilder();
                        if (suffix == "allow-insecure-loopback")
                        {
                            if (inline is not null) throw new CommandLineException($"{option} takes no value");
                            selfUpdate.Set(suffix, null, option);
                        }
                        else
                        {
                            selfUpdate.Set(suffix, TakeValue(), option);
                        }
                        break;
                    }
                    throw new CommandLineException(option.StartsWith('-', StringComparison.Ordinal)
                        ? "unknown option for serve"
                        : "unexpected argument for serve");
            }
        }

        if (configPath is null) throw new CommandLineException("missing required option --config PATH");
        if (check && windowsService) throw new CommandLineException("--check cannot be combined with --windows-service");
        return new ServeOptions(configPath, stateFile ?? Path.GetFullPath(StatusCommand.DefaultStateFilePath()), windowsService, controlAddress,
            congestionControl == true, firewall, check, selfUpdate?.ToInputs(), tailRepair, maxRate, workers, gatewayMode, meshDirectory);
    }

    private static long ParseMaxRate(string text)
    {
        string value = text.Trim().ToLowerInvariant();
        if (value is "off" or "none" or "unlimited" or "0") return 0;
        long multiplier = 1;
        if (value.Length > 1 && value[^1] is 'k' or 'm' or 'g' or 't')
        {
            multiplier = value[^1] switch { 'k' => 1_000L, 'm' => 1_000_000L, 'g' => 1_000_000_000L, _ => 1_000_000_000_000L };
            value = value[..^1];
        }
        if (!decimal.TryParse(value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out decimal number) || number <= 0)
            throw new CommandLineException($"--max-rate: expected a positive rate in bits per second (for example 100M) or off, got '{text}'");
        decimal bits = number * multiplier;
        if (bits != decimal.Truncate(bits) || bits > TuningOptions.MaxRateLimitBitsPerSecond)
            throw new CommandLineException($"--max-rate: expected a whole number of bits per second in 1..{TuningOptions.MaxRateLimitBitsPerSecond}, got '{text}'");
        return (long)bits;
    }

    public static void WriteHelp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp serve --config PATH [--state-file PATH] [--windows-service] [--control ADDRESS] [--cc on|off] [--firewall on|off] [--tail-repair on|off] [--max-rate RATE] [--workers 1] [--check] [--gateway userspace|kernel|auto] [--mesh DIR]");
        writer.WriteLine("");
        writer.WriteLine("Serves the latest-only unified server: one authenticated transport runs the raw-IP Layer 3 gateway and,");
        writer.WriteLine("when streams=true, the upstream reliable stream relay (TCP targets and udp: stream datagrams) on the");
        writer.WriteLine("same listener, keyring and sessions. The shared transport exposes CapStream, CapDatagram and Cap310");
        writer.WriteLine("to a stream client; a raw-IP client uses the same session admission without opening streams.");
        writer.WriteLine("Its configured carrier is udp (default), faketcp (unreliable DatagramTcp raw-TCP-shaped), or auto");
        writer.WriteLine("(both on one numeric port with the same credential keyring).");
        writer.WriteLine("Every UDP listener auto-detects plain latest packets, PSK-obfuscated packets for each shared or named");
        writer.WriteLine("credential, and QUIC Look handshakes, including named-key selection inside one Look front.");
        writer.WriteLine("Every fake-TCP listener auto-detects plain signed Transport carriers and TLS-record Look handshakes for");
        writer.WriteLine("every shared or named key. Obfuscated and Look sessions reply with the authenticated wrapper they arrived in.");
        writer.WriteLine("By default the userspace gateway forwards allowed IPv4/IPv6 TCP and UDP packets, terminates TCP/UDP NAT and");
        writer.WriteLine("local DNS, answers gateway-local ICMP echo requests, and routes replies to the declared client source address.");
        writer.WriteLine("On Linux, --gateway kernel (or gateway.mode=kernel) instead opens a TUN device and uses kernel IPv4/IPv6");
        writer.WriteLine("forwarding, conntrack, routing and nftables NAT for arbitrary IPv4/IPv6 protocols. The kernel backend");
        writer.WriteLine("needs root or CAP_NET_ADMIN, /dev/net/tun, nft, ip, iptables and ip6tables. It journals sysctls, routes and rules before applying");
        writer.WriteLine("them and rolls back only its own artifacts on stop or after a crash. Auto selects the kernel backend when");
        writer.WriteLine("those capabilities are present. Non-Linux hosts fall back to userspace with an explicit capability report;");
        writer.WriteLine("an explicit Linux kernel request without those capabilities fails instead of degrading silently.");
        writer.WriteLine("");
        writer.WriteLine("The config is strict schema tsubasa-sharp.server.config version 6 and mode 'server'. Versions 4 and 5 are accepted for compatibility and upgraded in memory. Unrecognized,");
        writer.WriteLine("duplicate, missing, or out-of-range fields are rejected without echoing config contents. Fields:");
        writer.WriteLine("schema, version, mode, transport, streams, firewall (optional, default true), listen{host,port}, advertise{host,port}, name, password, peers,");
        writer.WriteLine("fecGeneration, fecRepairs, harq, reorder, optional tuning{...}, and gateway{allowedNetworks,clientNetworks,localAddresses,");
        writer.WriteLine("dnsUpstream,maxPacketBytes,maxSessions,maxDeclaredPrefixesPerClient,enableIpv6,clientToClient,");
        writer.WriteLine("optional mode=userspace|kernel|auto (default userspace), optional kernel{interfaceName,routeTable,");
        writer.WriteLine("rulePriority,journalPath,udpFullCone}}. kernel defaults: interfaceName=tsubasa0, routeTable=65000,");
        writer.WriteLine("rulePriority=100, journalPath=/var/lib/tsubasa-sharp/kernel-gateway.journal.json, udpFullCone=false.");
        writer.WriteLine("transport must be 'udp', 'faketcp', or 'auto'; streams is a required boolean. listen contains host, port and portEnd; portEnd is required in versions 5/6 (a single-port version 4 config defaults it to port). tuning is optional when reading older files and carries hidden FEC, PMTU/window, rest and stream receive-window settings. Generate a matching strict v6");
        writer.WriteLine("config with 'tsubasa-sharp setup server' (streams defaults to on; use --streams off for raw-IP only).");
        writer.WriteLine("Fake-TCP requires Linux raw sockets with RST suppression (CAP_NET_RAW/CAP_NET_ADMIN) or Windows x64");
        writer.WriteLine("WinDivert as Administrator; unsupported hosts fail at bind with E_SERVE_LISTEN_FAILED. Its SYNs are");
        writer.WriteLine("admitted under the configured shared and named peer passwords, and the same keyring authorizes each");
        writer.WriteLine("session. Auto serves UDP and fake-TCP on the same numeric port. IPv4/IPv6 wildcard listens bind both families.");
        writer.WriteLine("");
        writer.WriteLine("The profile password is derived into the transport PSK with Argon2id. Outer FEC (fecRepairs > 0 with");
        writer.WriteLine("fecGeneration in 1..256), HARQ and reorder are applied by the latest transport; harq requires positive");
        writer.WriteLine("fecRepairs and repairs are at most 64. enableIpv6=false refuses IPv6 declarations and packets on the server.");
        writer.WriteLine("clientNetworks are the allowed declared client subnet range; clients declare /32 and /128 host addresses");
        writer.WriteLine("inside them. maxSessions=0 is unbounded. maxDeclaredPrefixesPerClient is 1..8. clientToClient delivers");
        writer.WriteLine("datagrams addressed to another declared client directly through the transport in userspace mode;");
        writer.WriteLine("kernel mode sends them through TUN so kernel policy and NAT govern client-to-client traffic.");
        writer.WriteLine("allowedNetworks bounds forwarded destinations. localAddresses owns gateway ICMP echo; dnsUpstream");
        writer.WriteLine("specifies 1..8 unicast resolver addresses for the local DNS sink.");
        writer.WriteLine("--cc on enables the experimental upstream-style per-path congestion controller and pacer for each");
        writer.WriteLine("client session, using delivery-rate, RTT, queue-delay and loss reports with bounded queues.");
        writer.WriteLine("It is off by default and should be enabled on clients too. This invocation override updates the");
        writer.WriteLine("transport started by serve; it is not a field in the strict v6 config and requires a restart.");
        writer.WriteLine("--gateway overrides gateway.mode for this invocation and affects only the forwarding backend. In kernel");
        writer.WriteLine("mode, clientToClient permits client-to-client flows through kernel policy; allowedNetworks still bounds");
        writer.WriteLine("egress, and localAddresses remain userspace-handled gateway addresses. kernel.udpFullCone enables the");
        writer.WriteLine("nftables dynamic UDP endpoint map for full-cone and internal hairpin NAT (optional v313.05 backend).");
        writer.WriteLine("GET /v1/status reports gatewayRuntime{requestedMode,backend,fallbackReason,capability} and kernel TUN counters.");
        writer.WriteLine("--tail-repair on|off overrides the config's optional tuning.tailRepairEnabled (default on) for this run.");
        writer.WriteLine("--max-rate RATE caps aggregate outgoing STREAM traffic across shaped UDP carriers for all clients.");
        writer.WriteLine("RATE is bits per second, optionally with a decimal K/M/G/T suffix (for example 100M), or off/none/unlimited/0");
        writer.WriteLine("to clear a configured cap for this run. The emitted UDP datagram plus UDP and IP headers is charged against");
        writer.WriteLine("one shared budget; non-empty clients take turns one datagram at a time; queues are bounded and excess is dropped.");
        writer.WriteLine("Raw-IP datagrams, control/handshake packets and generic carriers such as fake-TCP are not shaped; UDP carriers such as the built-in gateways' front are charged by prepared wire size. When unset, nothing changes.");
        writer.WriteLine("GET /v1/status exposes streamShaper counters (sent/dropped packets, queued, full-wire bytes). RATE also accepts");
        writer.WriteLine("a config tuning.maxRateBitsPerSecond field; the CLI flag overrides that field for this invocation.");
        writer.WriteLine("--workers N accepts only 1 in this build. N>1 is refused before binding with E_SERVE_WORKERS_UNSUPPORTED:");
        writer.WriteLine("SO_REUSEPORT receive workers would split one UDP socket's shared session, handshake and nonce state.");
        writer.WriteLine("--firewall on|off overrides the config's optional firewall boolean (default true) for this invocation.");
        writer.WriteLine("On Linux, serve manages only its own nftables table 'inet tsubasa_<listenPort>' through nft and");
        writer.WriteLine("needs CAP_NET_ADMIN (root or the packaged service unit). New TCP/UDP traffic to the listen port is");
        writer.WriteLine("limited to 1000 packets/s with a 2000-packet burst per source address (IPv6 /64), and 10000 packets/s");
        writer.WriteLine("with a 10000-packet burst for all unauthenticated traffic together. Established conntrack flows and");
        writer.WriteLine("authenticated session remotes are exempt. The table is recreated about one second after a host firewall");
        writer.WriteLine("reload removes it and deleted on shutdown; other tables and host rules are never changed. A missing nft");
        writer.WriteLine("or CAP_NET_ADMIN, or an nft error or a foreign same-named table, is logged and skipped without stopping");
        writer.WriteLine("the server. Non-Linux hosts make no firewall changes. This listener firewall is separate from the");
        writer.WriteLine("per-interface FORWARD accepts and NAT table owned by --gateway kernel, which never rewrites host rules.");
        writer.WriteLine("");
        writer.WriteLine("The console command needs no administrator privileges. --windows-service runs the same gateway under");
        writer.WriteLine("the Windows Service Control Manager and must be launched by the SCM (installed by the server installer).");
        writer.WriteLine("On Linux, the packaged systemd unit invokes the same 'serve --config PATH' form.");
        writer.WriteLine("");
        writer.WriteLine("--control ADDRESS serves a local management interface on a loopback endpoint (127.0.0.1:PORT,");
        writer.WriteLine("[::1]:PORT or localhost:PORT) or unix:PATH. GET /v1/users reports each configured client's live");
        writer.WriteLine("sessions and raw-IP byte totals, GET /v1/flows lists the gateway flow book (the current gateway");
        writer.WriteLine("does not register per-stream flow records), GET /v1/status reports gateway counters and measured telemetry, and");
        writer.WriteLine("POST /v1/reload re-reads the config file to apply password and peer changes live. Unchanged");
        writer.WriteLine("clients keep sessions and counters; changed or removed clients lose sessions. Other config");
        writer.WriteLine("settings require a restart. Responses never include passwords or derived keys, and the");
        writer.WriteLine("interface accepts loopback hosts only. The bound address is logged to serve.log; bind failures");
        writer.WriteLine("report E_SERVE_CONTROL_FAILED and stop the gateway.");
        writer.WriteLine("GET /v1/about returns program, version, build, protocol, started_at (UTC) and uptime_ms.");
        writer.WriteLine("--mesh DIR opts in to the metadata-only v1 mesh control seam. DIR must be an existing mesh state");
        writer.WriteLine("directory (owner.pub, node.seed, map.bin); mesh features stay inactive until the local node is an");
        writer.WriteLine("active non-owner member in its reduced map. The");
        writer.WriteLine("gateway enables its private mesh capability only for this invocation; mesh peers authenticate with");
        writer.WriteLine("pairwise PSKs derived from the signed map. MAP certificates/records and held/seen-from declarations");
        writer.WriteLine("are verified and reduced, changed maps are saved atomically, and revoked mesh peers lose their key.");
        writer.WriteLine("GET /v1/mesh on --control reports authenticated mesh peers, digests, counters and share-ledger counts.");
        writer.WriteLine("This pass does not implement hole punching, discovery, exit/relay data forwarding, share consumption");
        writer.WriteLine("enforcement or a live-share control action; non-mesh sessions and all existing gateway paths are unchanged.");
        writer.WriteLine("GET /v1/settings lists name, value, default, meaning, source (config or command-line) and reload");
        writer.WriteLine("(live or restart). It omits passwords and peers; rotate credentials with POST /v1/reload.");
        writer.WriteLine("POST /v1/settings accepts a JSON object of name to JSON value. Values are type- and range-checked");
        writer.WriteLine("against the strict config; null restores a setting's published default when it has one. Only the");
        writer.WriteLine("server name is live in this release: it is saved and applied through the existing reload path.");
        writer.WriteLine("Any request touching another changed value fails with 409, code restart_required, the offending");
        writer.WriteLine("fields, and changes nothing (no partial apply). Other values are never falsely live-reloaded.");
        writer.WriteLine("GET /v1/logs?after=SEQ[&wait] tails a bounded in-memory ring of serve diagnostics with sequence");
        writer.WriteLine("numbers (oldest retained 1000 lines, at most 4096 chars each, line endings normalized, and passwords,");
        writer.WriteLine("configured secrets and common secret syntax redacted). after beyond the newest line restarts at the oldest retained line.");
        writer.WriteLine("wait long-polls for a newer line: bare/true waits 15s, a number is milliseconds, and an ms or s suffix is");
        writer.WriteLine("accepted; waits are capped at 30s and timeout with 200 and the current last/lines. A bare after waits not.");
        writer.WriteLine("Control responses keep the loopback-only guard and no-store/nosniff headers.");
        writer.WriteLine("");
        writer.WriteLine("--check runs a preflight instead of serving: it loads and validates the config, derives credentials,");
        writer.WriteLine("checks carrier platform prerequisites, then binds and immediately releases the configured gateway and");
        writer.WriteLine("control listeners. It prints 'preflight: PASS' or 'preflight: FAIL' and one [pass], [fail] or [skip]");
        writer.WriteLine("line for each of config, credentials, platform, bind and control. Exit codes: 0 if the server would");
        writer.WriteLine("start, 1 if a check failed, 2 for usage errors. --check writes no state or log file, leaves no listener,");
        writer.WriteLine("route or firewall change, and cannot be combined with --windows-service. A pass does not reserve the");
        writer.WriteLine("ports, so another process can occupy them before serve starts.");
        writer.WriteLine("");
        writer.WriteLine("State uses schema tsubasa-sharp.service-state v1 at --state-file (default: platform default for status).");
        writer.WriteLine("Self-update is opt-in: pass at least one --self-update-* option or set a TSUBASA_SELF_UPDATE_* environment variable");
        writer.WriteLine("(see 'tsubasa-sharp self-update --help' for the shared options: --self-update-feed URL, --self-update-trust FILE,");
        writer.WriteLine("--self-update-key-id ID, --self-update-channel NAME, --self-update-platform VALUE, --self-update-rid RID,");
        writer.WriteLine("--self-update-asset-kind KIND, --self-update-install-dir DIR, --self-update-binary FILE, --self-update-state-dir DIR,");
        writer.WriteLine("--self-update-payload-entry PATH, --self-update-trial-duration DURATION, --self-update-installed-version SEMVER,");
        writer.WriteLine("--self-update-allow-insecure-loopback; the loopback flag is for tests only). No built-in signing key or trust anchor");
        writer.WriteLine("exists; the trust file is required for check/trigger. The host recovery runs before any listener binds: a pending");
        writer.WriteLine("rollback restores the previous binary and stops with E_SELF_UPDATE_RESTART_REQUIRED so the service manager");
        writer.WriteLine("starts the restored binary (no zero-downtime switch). After the listener is up, a pending trial is evaluated as");
        writer.WriteLine("healthy and kept from the new process; a start failure rolls it back and exits E_SELF_UPDATE_TRIAL_FAILED.");
        writer.WriteLine("With --control, loopback-auth callers get GET /v1/update (state and trial deadline without the confirmation token)");
        writer.WriteLine("and POST /v1/update/trigger, /v1/update/keep {generation,confirmationToken} and /v1/update/rollback. Trigger and rollback");
        writer.WriteLine("stop the server after their response with E_SELF_UPDATE_RESTART_REQUIRED for an explicit restart handoff.");
        writer.WriteLine("POST /v1/reload recovers an interrupted self-update first and refuses reload when a restart is required.");
        writer.WriteLine("Running state is written only after all configured listeners are bound, includes pid, processStartTimeUtc and");
        writer.WriteLine("listen with health=unknown, is refreshed every 5 seconds, and is replaced by stopped on Ctrl+C,");
        writer.WriteLine("service stop or failure. A state write failure stops the gateway. Diagnostics go to serve.log beside");
        writer.WriteLine("the state file. No password or share URI is logged. Exit codes: 0 normal shutdown, 1 config/listen/");
        writer.WriteLine("state/runtime failure, 2 usage error.");
    }

    private static async Task RunHeartbeatAsync(string stateFile, string listen, CancellationToken cancellationToken, Action<Exception> onFailure)
    {
        try
        {
            using var timer = new PeriodicTimer(ServiceStateFile.HeartbeatInterval);
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
                ServiceStateFile.WriteRunning(stateFile, listen);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            onFailure(ex);
        }
    }

    private static CliOperationException ListenFailure(ServerConfigFile config, Exception exception) =>
        exception is CliOperationException operation ? operation :
        new("E_SERVE_LISTEN_FAILED", $"could not bind or start gateway listener {config.ListenText} ({config.TransportText}): {exception.GetType().Name}: {exception.Message}");

    private static string FullPath(string value, string option)
    {
        if (value.Length == 0) throw new CommandLineException($"{option} requires a non-empty path");
        try
        {
            return Path.GetFullPath(value);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CommandLineException($"{option}: path is not valid");
        }
    }
}
