using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.KernelGateway;
using TsubasaSharp.Telemetry;
using TsubasaSharp.Telemetry.Management;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// Product state behind the latest gateway's control plane: per-client accounting built from
/// live transport sessions and the raw-IP bytes this gateway moved for them, plus credential
/// reload from the same strict v6 unified server config file. Only names, counters and timestamps are exposed;
/// passwords, derived keys and config contents never leave the reload path.
/// </summary>
internal sealed class ServeObservability : IDisposable
{
    private readonly object _gate = new();
    private readonly LatestLayer3Gateway _gateway;
    private readonly TransportOptions _transportOptions;
    private readonly ClientAccountingRegistry _registry;
    private readonly string _configPath;
    private readonly string? _controlAddress;
    private readonly bool _congestionControl;
    private readonly ManagementLogRing? _logRing;
    private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow;
    private readonly Stopwatch _uptime = Stopwatch.StartNew();
    private readonly Dictionary<uint, SessionAccount> _accounts = new();
    private ServerConfigFile _config;
    private bool _disposed;

    public ServeObservability(
        LatestLayer3Gateway gateway,
        ServerConfigFile config,
        string configPath,
        string? controlAddress = null,
        bool congestionControl = false,
        ManagementLogRing? logRing = null)
    {
        ArgumentNullException.ThrowIfNull(gateway);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentException.ThrowIfNullOrEmpty(configPath);
        _gateway = gateway;
        _config = config;
        _configPath = configPath;
        _controlAddress = controlAddress;
        _congestionControl = congestionControl;
        _logRing = logRing;
        _transportOptions = config.ToTransportOptions();
        _registry = new ClientAccountingRegistry(Describe(config));
        _logRing?.SetSecrets(config.SensitiveValues());
        _gateway.SessionChanged += OnSessionChanged;
        _gateway.SessionEnded += OnSessionEnded;
        lock (_gate)
        {
            foreach (ServerSessionInfo session in gateway.Sessions)
                if (session.IsEstablished) OpenLeaseLocked(session.SessionId, session.PeerName);
        }
    }

    /// <summary>Server-side measured counters: FEC and frame totals and transport bytes, with no server RTT estimate.</summary>
    public TelemetrySnapshot Snapshot() => BuildSnapshot(_gateway.GetStatistics());

    /// <summary>This gateway has no per-hop chain and therefore no hop-labelled series.</summary>
    public IReadOnlyList<HopStatus>? Hops() => null;

    /// <summary>Liveness and readiness of the gateway process.</summary>
    public HealthReport Health()
    {
        return _disposed ? HealthReport.Down("the gateway is stopping") : HealthReport.Healthy;
    }

    /// <summary>Configured clients sorted by name with live session counts and bytes included.</summary>
    public IReadOnlyList<UserStat> Users()
    {
        lock (_gate)
        {
            SyncAllLocked();
            return _registry.Users();
        }
    }

    /// <summary>
    /// The gateway accounting does not register individual accepted relay streams in its flow book,
    /// so the endpoint is still present and serializes the currently tracked flow records.
    /// </summary>
    public IReadOnlyList<FlowStat> Flows()
    {
        lock (_gate)
        {
            SyncAllLocked();
            return _registry.Flows();
        }
    }

    /// <summary>Status document shared by the root and <c>/status</c> routes.</summary>
    public YamabikoStatus Status()
    {
        LatestLayer3GatewayStatistics stats = _gateway.GetStatistics();
        KernelGatewayActivation activation = _gateway.GatewayActivation;
        TelemetrySnapshot snapshot = BuildSnapshot(stats);
        string name;
        string listen;
        string transport;
        int clients;
        lock (_gate)
        {
            name = _config.Name;
            listen = _config.ListenText;
            transport = _config.TransportText;
            clients = _registry.Users().Count;
        }
        return new YamabikoStatus
        {
            Active = name,
            Version = CliProductInfo.Version,
            Exits = [],
            Stats = snapshot,
            Extensions = new JsonObject
            {
                ["listen"] = listen,
                ["transport"] = transport,
                ["sessions"] = stats.ActiveSessions,
                ["clients"] = clients,
                ["streamShaper"] = StreamShaperNode(stats.StreamShaper),
                ["gatewayBackend"] = activation.Backend == KernelGatewayBackend.Kernel ? "kernel" : "userspace",
                ["gatewayRequested"] = KernelGatewayModes.Format(activation.RequestedMode),
                ["kernelGatewayAvailable"] = activation.Capability.Available,
                ["gatewayFallbackReason"] = activation.FallbackReason,
            },
        };
    }

    /// <summary>Compact additive status for <c>GET /v1/status</c>: identity, gateway counters and measured snapshot.</summary>
    public string StatusJson()
    {
        LatestLayer3GatewayStatistics stats = _gateway.GetStatistics();
        TelemetrySnapshot snapshot = BuildSnapshot(stats);
        string name;
        string listen;
        string transport;
        int clients;
        lock (_gate)
        {
            name = _config.Name;
            listen = _config.ListenText;
            transport = _config.TransportText;
            clients = _registry.Users().Count;
        }
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("name", name);
            writer.WriteString("version", CliProductInfo.Version);
            writer.WriteString("listen", listen);
            writer.WriteString("transport", transport);
            writer.WriteNumber("sessions", stats.ActiveSessions);
            writer.WriteNumber("clients", clients);
            writer.WritePropertyName("stats");
            TelemetryExposition.WriteSnapshot(writer, snapshot, null);
            writer.WritePropertyName("gateway");
            writer.WriteStartObject();
            writer.WriteNumber("datagrams_received", stats.DatagramsReceived);
            writer.WriteNumber("forwarded", stats.Forwarded);
            writer.WriteNumber("echo_replies", stats.EchoReplies);
            writer.WriteNumber("icmp_errors", stats.IcmpErrors);
            writer.WriteNumber("dropped", stats.Dropped);
            writer.WriteNumber("malformed", stats.Malformed);
            writer.WriteNumber("queue_dropped", stats.QueueDropped);
            writer.WriteNumber("send_failures", stats.SendFailures);
            writer.WriteNumber("forwarder_errors", stats.ForwarderErrors);
            writer.WriteNumber("ownership_conflicts", stats.OwnershipConflicts);
            writer.WriteNumber("unauthorized_sources", stats.UnauthorizedSources);
            writer.WriteEndObject();
            writer.WritePropertyName("streamShaper");
            WriteStreamShaper(writer, stats.StreamShaper ?? StreamWireShaperStatistics.Disabled);
            writer.WritePropertyName("gatewayRuntime");
            WriteGatewayActivation(writer, _gateway.GatewayActivation);
            writer.WriteNumber("kernelPacketsWritten", _gateway.KernelPacketsWritten);
            writer.WriteNumber("kernelPacketsRead", _gateway.KernelPacketsRead);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray()) + "\n";
    }

    private static void WriteGatewayActivation(Utf8JsonWriter writer, KernelGatewayActivation activation)
    {
        KernelGatewayCapability capability = activation.Capability;
        writer.WriteStartObject();
        writer.WriteString("requestedMode", KernelGatewayModes.Format(activation.RequestedMode));
        writer.WriteString("backend", activation.Backend == KernelGatewayBackend.Kernel ? "kernel" : "userspace");
        writer.WriteString("fallbackReason", activation.FallbackReason);
        writer.WriteStartObject("capability");
        writer.WriteBoolean("available", capability.Available);
        writer.WriteBoolean("isLinux", capability.IsLinux);
        writer.WriteBoolean("tunDevicePresent", capability.TunDevicePresent);
        writer.WriteBoolean("nftPresent", capability.NftPresent);
        writer.WriteBoolean("ipPresent", capability.IpPresent);
        writer.WriteBoolean("hasNetAdmin", capability.HasNetAdmin);
        writer.WriteString("unavailableReason", capability.UnavailableReason);
        writer.WriteEndObject();
        writer.WriteEndObject();
    }

    /// <summary>Identity and process lifetime for <c>GET /v1/about</c>.</summary>
    public AboutInfo About() => new()
    {
        Program = "tsubasa-sharp",
        Version = CliProductInfo.Version,
        Build = CliProductInfo.BuildCommit,
        Protocol = "latest-server",
        StartedAt = _startedAt,
        UptimeMs = _uptime.ElapsedMilliseconds,
    };

    /// <summary>Current metadata catalog for <c>GET /v1/settings</c>, with no credential fields.</summary>
    public IReadOnlyList<SettingInfo> Settings()
    {
        lock (_gate) return ServeSettingsCatalog.Describe(_config, _controlAddress, _congestionControl);
    }

    private static JsonObject StreamShaperNode(StreamWireShaperStatistics? statistics)
    {
        StreamWireShaperStatistics shaper = statistics ?? StreamWireShaperStatistics.Disabled;
        return new JsonObject
        {
            ["enabled"] = shaper.Enabled,
            ["maxBitsPerSecond"] = shaper.MaxBitsPerSecond,
            ["maxQueuedPackets"] = shaper.MaxQueuedPackets,
            ["maxQueuedPacketsPerSession"] = shaper.MaxQueuedPacketsPerSession,
            ["queuedPackets"] = shaper.QueuedPackets,
            ["queuedSessions"] = shaper.QueuedSessions,
            ["enqueuedPackets"] = shaper.EnqueuedPackets,
            ["enqueuedWireBytes"] = shaper.EnqueuedWireBytes,
            ["sentPackets"] = shaper.SentPackets,
            ["sentWireBytes"] = shaper.SentWireBytes,
            ["droppedQueueFull"] = shaper.DroppedQueueFull,
            ["droppedSessionClosed"] = shaper.DroppedSessionClosed,
        };
    }

    private static void WriteStreamShaper(Utf8JsonWriter writer, StreamWireShaperStatistics shaper)
    {
        writer.WriteStartObject();
        writer.WriteBoolean("enabled", shaper.Enabled);
        writer.WriteNumber("maxBitsPerSecond", shaper.MaxBitsPerSecond);
        writer.WriteNumber("maxQueuedPackets", shaper.MaxQueuedPackets);
        writer.WriteNumber("maxQueuedPacketsPerSession", shaper.MaxQueuedPacketsPerSession);
        writer.WriteNumber("queuedPackets", shaper.QueuedPackets);
        writer.WriteNumber("queuedSessions", shaper.QueuedSessions);
        writer.WriteNumber("enqueuedPackets", shaper.EnqueuedPackets);
        writer.WriteNumber("enqueuedWireBytes", shaper.EnqueuedWireBytes);
        writer.WriteNumber("sentPackets", shaper.SentPackets);
        writer.WriteNumber("sentWireBytes", shaper.SentWireBytes);
        writer.WriteNumber("droppedQueueFull", shaper.DroppedQueueFull);
        writer.WriteNumber("droppedSessionClosed", shaper.DroppedSessionClosed);
        writer.WriteEndObject();
    }

    /// <summary>
    /// Re-reads the config file and applies password and peer changes live. Every other setting
    /// is bound at startup and rejected with a bounded message when it differs. Unchanged clients
    /// keep sessions and counters; changed and removed clients lose sessions through the keyring
    /// update and keep or report their counters with upstream reload semantics.
    /// </summary>
    public Task<ClientReloadResult> ReloadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ServerConfigFile next = LoadForReload();
        List<ClientDescriptor> descriptors = Describe(next);
        ServerCredentialSet nextCredentials;
        try
        {
            nextCredentials = ServerCredentialSet.Derive(next);
        }
        catch (CliOperationException ex)
        {
            throw new ManagementHookException(400, "invalid config: " + ex.Message);
        }
        catch (Exception)
        {
            throw new ManagementHookException(400, "invalid config: credentials could not be derived");
        }
        using (nextCredentials)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate)
            {
                if (_disposed) throw new ManagementHookException(503, "the server is stopping");
                if (!SameRuntimeSettings(_config, next))
                    throw new ManagementHookException(400, "config reload can only change name, password and peers; restart the server to apply other settings");
                SyncAllLocked();
                ClientReloadResult result = _registry.Reload(descriptors);
                int closed = _gateway.UpdatePeerKeyring(nextCredentials.Keyring);
                _config = next;
                _logRing?.SetSecrets(next.SensitiveValues());
                return Task.FromResult(result with { SessionsClosed = closed });
            }
        }
    }

    /// <summary>
    /// Validates a settings map and applies only catalog values marked <c>live</c> through the
    /// existing reload path. Non-reloadable changes are rejected before any file write.
    /// On a reload failure the previous config file is restored best-effort.
    /// </summary>
    public async Task<SettingsUpdateOutcome> ApplySettingsAsync(
        IReadOnlyDictionary<string, JsonNode?> values, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(values);
        cancellationToken.ThrowIfCancellationRequested();
        ServerConfigFile current;
        string? controlAddress;
        bool congestionControl;
        lock (_gate)
        {
            if (_disposed) throw new ManagementHookException(503, "the server is stopping");
            current = _config;
            controlAddress = _controlAddress;
            congestionControl = _congestionControl;
        }
        SettingsUpdateOutcome? rejected = ServeSettingsCatalog.ValidateUpdate(
            current, values, controlAddress, congestionControl,
            out ServerConfigFile candidate, out IReadOnlyList<string> liveChanged);
        if (rejected is not null) return rejected;
        if (liveChanged.Count == 0)
            return SettingsUpdateOutcome.Succeeded([], 0, ServeSettingsCatalog.Describe(current, controlAddress, congestionControl));
        string previous = current.Serialize() + "\n";
        try
        {
            candidate.Save(_configPath, overwrite: true);
        }
        catch (CliOperationException ex)
        {
            return SettingsFailure(500, "save_failed", "settings could not be saved: " + ex.Message);
        }
        catch (Exception)
        {
            return SettingsFailure(500, "save_failed", "settings could not be saved");
        }
        try
        {
            ClientReloadResult result = await ReloadAsync(cancellationToken).ConfigureAwait(false);
            return SettingsUpdateOutcome.Succeeded(liveChanged, result.SessionsClosed, Settings());
        }
        catch (Exception ex)
        {
            bool restored = true;
            try
            {
                CliSecureFile.WriteAtomic(_configPath, previous, overwrite: true, aclPolicy: CliFileAclPolicy.ServerConfig);
            }
            catch (Exception)
            {
                restored = false;
            }
            int status;
            string code;
            string message;
            if (ex is ManagementHookException hook)
            {
                status = hook.StatusCode is >= 400 and <= 599 ? hook.StatusCode : 500;
                code = "reload_failed";
                message = hook.Message;
            }
            else if (ex is OperationCanceledException)
            {
                status = 503;
                code = "cancelled";
                message = "settings reload was cancelled";
            }
            else
            {
                status = 500;
                code = "reload_failed";
                message = "settings were saved but the reload failed";
            }
            if (!restored) message += "; the previous config could not be restored";
            return SettingsUpdateOutcome.Failed(new SettingsFailure { StatusCode = status, Code = code, Message = message });
        }
    }

    private static SettingsUpdateOutcome SettingsFailure(int status, string code, string message) =>
        SettingsUpdateOutcome.Failed(new SettingsFailure { StatusCode = status, Code = code, Message = message });

    /// <summary>Stops tracking sessions and folds the last live bytes into client totals.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _gateway.SessionChanged -= OnSessionChanged;
            _gateway.SessionEnded -= OnSessionEnded;
            foreach (SessionAccount account in _accounts.Values)
            {
                if (_gateway.TryReadSessionBytes(account.SessionId, out ulong from, out ulong to))
                    ApplyLocked(account, from, to);
                account.Lease.Dispose();
            }
            _accounts.Clear();
        }
    }

    private void OnSessionChanged(ServerSessionInfo session)
    {
        if (!session.IsEstablished) return;
        lock (_gate)
        {
            if (_disposed || _accounts.ContainsKey(session.SessionId)) return;
            OpenLeaseLocked(session.SessionId, session.PeerName);
        }
    }

    private void OnSessionEnded(uint sessionId, ulong fromClient, ulong toClient)
    {
        lock (_gate)
        {
            if (_accounts.Remove(sessionId, out SessionAccount? account))
            {
                ApplyLocked(account, fromClient, toClient);
                account.Lease.Dispose();
            }
        }
    }

    private void OpenLeaseLocked(uint sessionId, string peerName)
    {
        try
        {
            _accounts.Add(sessionId, new SessionAccount(sessionId, _registry.OpenSession(peerName ?? "")));
        }
        catch (KeyNotFoundException)
        {
        }
    }

    private void SyncAllLocked()
    {
        foreach (SessionAccount account in _accounts.Values)
        {
            if (_gateway.TryReadSessionBytes(account.SessionId, out ulong from, out ulong to))
                ApplyLocked(account, from, to);
        }
    }

    private static void ApplyLocked(SessionAccount account, ulong fromClient, ulong toClient)
    {
        if (fromClient > account.FromClient)
        {
            account.Lease.AddFromClient(fromClient - account.FromClient);
            account.FromClient = fromClient;
        }
        if (toClient > account.ToClient)
        {
            account.Lease.AddToClient(toClient - account.ToClient);
            account.ToClient = toClient;
        }
    }

    private TelemetrySnapshot BuildSnapshot(LatestLayer3GatewayStatistics stats)
    {
        TransportCounters transport = stats.Transport;
        return new TelemetrySnapshot
        {
            MinRtt = default,
            LastRtt = default,
            BottleneckBytesPerSecond = 0,
            Loss = 0,
            Window = default,
            MaxWire = _transportOptions.MaxWireDatagram,
            Delivered = ToUnsigned(transport.DataFramesReceived) + ToUnsigned(transport.FragsReassembled),
            Recovered = ToUnsigned(transport.FecRecovered),
            BytesUp = ToUnsigned(transport.BytesReceived),
            BytesDown = ToUnsigned(transport.BytesSent),
            Secured = stats.ActiveSessions > 0,
        };
    }

    private ServerConfigFile LoadForReload()
    {
        try
        {
            return ServerConfigFile.Load(_configPath);
        }
        catch (CliOperationException ex)
        {
            throw new ManagementHookException(400, "invalid config: " + ex.Message);
        }
        catch (Exception)
        {
            throw new ManagementHookException(400, "invalid config: the file could not be read");
        }
    }

    private static bool SameRuntimeSettings(ServerConfigFile left, ServerConfigFile right)
    {
        return string.Equals(left.TransportText, right.TransportText, StringComparison.Ordinal) &&
            left.Streams == right.Streams &&
            string.Equals(left.AdvertiseHost, right.AdvertiseHost, StringComparison.Ordinal) &&
            left.AdvertisePort == right.AdvertisePort &&
            left.ListenAddress.Equals(right.ListenAddress) &&
            left.ListenPort == right.ListenPort &&
            left.FecGeneration == right.FecGeneration &&
            left.FecRepairs == right.FecRepairs &&
            left.Harq == right.Harq &&
            left.Reorder == right.Reorder &&
            SameOrdered(left.Gateway.AllowedNetworks, right.Gateway.AllowedNetworks) &&
            SameOrdered(left.Gateway.ClientNetworks, right.Gateway.ClientNetworks) &&
            SameOrdered(left.Gateway.LocalAddresses, right.Gateway.LocalAddresses) &&
            SameOrdered(left.Gateway.DnsUpstream, right.Gateway.DnsUpstream) &&
            left.Gateway.MaxPacketBytes == right.Gateway.MaxPacketBytes &&
            left.Gateway.MaxSessions == right.Gateway.MaxSessions &&
            left.Gateway.MaxDeclaredPrefixesPerClient == right.Gateway.MaxDeclaredPrefixesPerClient &&
            left.Gateway.EnableIpv6 == right.Gateway.EnableIpv6 &&
            left.Gateway.ClientToClient == right.Gateway.ClientToClient &&
            left.Gateway.GatewayMode == right.Gateway.GatewayMode &&
            left.Gateway.Kernel == right.Gateway.Kernel;
    }

    private static bool SameOrdered(IReadOnlyList<string> left, IReadOnlyList<string> right)
    {
        if (left.Count != right.Count) return false;
        for (int index = 0; index < left.Count; index++)
            if (!string.Equals(left[index], right[index], StringComparison.Ordinal)) return false;
        return true;
    }

    private static List<ClientDescriptor> Describe(ServerConfigFile config)
    {
        var clients = new List<ClientDescriptor>(config.Peers.Count + 1);
        if (config.Password is not null)
            clients.Add(new ClientDescriptor { Name = "", Revision = Revision(config.Password, []) });
        foreach (ServerPeerConfigFile peer in config.Peers)
            clients.Add(new ClientDescriptor { Name = peer.Name, Revision = Revision(peer.Password, peer.AllowedClientPrefixes) });
        return clients;
    }

    private static string Revision(string password, IReadOnlyList<string> prefixes)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Append(hash, "tsubasa-sharp client revision v1");
        Append(hash, password);
        Append(hash, prefixes.Count.ToString(CultureInfo.InvariantCulture));
        foreach (string prefix in prefixes) Append(hash, prefix);
        return Convert.ToHexString(hash.GetHashAndReset());

        static void Append(IncrementalHash hash, string value)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
    }

    private static ulong ToUnsigned(long value) => value > 0 ? (ulong)value : 0;

    private sealed class SessionAccount
    {
        public SessionAccount(uint sessionId, SessionLease lease)
        {
            SessionId = sessionId;
            Lease = lease;
        }

        public uint SessionId { get; }
        public SessionLease Lease { get; }
        public ulong FromClient { get; set; }
        public ulong ToClient { get; set; }
    }
}
