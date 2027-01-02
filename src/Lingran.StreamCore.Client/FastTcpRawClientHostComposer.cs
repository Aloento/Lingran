using System.Net;
using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.Nodes;
using Lingran.Policy;
using Lingran.StreamCore.Security;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.StreamCore.Client;

/// <summary>Stable error codes for raw FastTCP ClientHost composition.</summary>
public static class FastTcpRawClientHostErrorCodes
{
    /// <summary>The raw carrier currently binds exactly one configured node.</summary>
    public const string SingleNodeRequired = "fasttcp.raw.client.single_node_required";
    /// <summary>The decoded admission key is missing or shorter than 16 bytes.</summary>
    public const string AdmissionKeyInvalid = "fasttcp.raw.client.admission_key_invalid";
    /// <summary>The raw packet device configuration is invalid for this platform.</summary>
    public const string DeviceInvalid = "fasttcp.raw.client.device_invalid";
    /// <summary>The raw FastTCP bootstrap/cover options are invalid.</summary>
    public const string BootstrapInvalid = "fasttcp.raw.client.bootstrap_invalid";
}

/// <summary>A sanitized raw FastTCP client binding failure with a stable code.</summary>
public sealed class FastTcpRawClientHostBindingException : Exception
{
    /// <summary>Creates a binding failure.</summary>
    public FastTcpRawClientHostBindingException(string code, string message) : base(message) => Code = code;
    /// <summary>Stable machine-readable diagnostic code.</summary>
    public string Code { get; }
}

/// <summary>One raw FastTCP node binding; includes the session, ClientHost exit, and bootstrap options.</summary>
public sealed class FastTcpRawNodeBinding
{
    internal FastTcpRawNodeBinding(string nodeId, FastTcpRawExitSession session, ClientHostExit exit, ClientHostFastTcpBootstrapOptions bootstrap)
    {
        NodeId = nodeId; Session = session; Exit = exit; Bootstrap = bootstrap;
    }
    /// <summary>The client host node id.</summary>
    public string NodeId { get; }
    /// <summary>The raw FastTCP exit session for this node.</summary>
    public FastTcpRawExitSession Session { get; }
    /// <summary>The ClientHostExit wiring this node into the host.</summary>
    public ClientHostExit Exit { get; }
    /// <summary>The bootstrap front-door options retained for per-flow token acquisition.</summary>
    public ClientHostFastTcpBootstrapOptions Bootstrap { get; }
}

/// <summary>
/// Validated, immutable raw FastTCP carrier template for one node. The admission key and bootstrap bearer are
/// retained privately; every <see cref="CreateSession"/> call returns an unstarted raw exit session so a
/// composite failover supervisor can lazily retry this tier after a previous session was retired.
/// </summary>
public sealed class FastTcpRawClientCarrierTemplate
{
    private readonly FastTcpRawExitOptions _options;
    internal FastTcpRawClientCarrierTemplate(string nodeId, FastTcpRawExitOptions options, ClientHostFastTcpBootstrapOptions bootstrap)
    {
        NodeId = nodeId; _options = options; Bootstrap = bootstrap;
    }
    /// <summary>The client host node id.</summary>
    public string NodeId { get; }
    /// <summary>The bootstrap front-door options retained for per-flow token acquisition.</summary>
    public ClientHostFastTcpBootstrapOptions Bootstrap { get; }
    /// <summary>Creates a fresh, unstarted raw FastTCP exit session for this node.</summary>
    public FastTcpRawExitSession CreateSession()
    {
        try { return new FastTcpRawExitSession(NodeId, _options); }
        catch (ArgumentException)
        {
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                "The raw FastTCP bootstrap options are invalid.");
        }
    }
}

/// <summary>Explicit opt-in composition of the raw-packet FastTCP carrier into ClientHost.</summary>
public static class FastTcpRawClientHostComposer
{
    /// <summary>
    /// Validates one configured node, its credential and raw device options without opening any device or socket,
    /// and returns a reusable template that creates a fresh raw exit session for each carrier start/recovery.
    /// </summary>
    public static FastTcpRawClientCarrierTemplate CreateTemplate(ClientHostPlan plan, ClientHostSecrets secrets,
        IReadOnlyList<X509Certificate2> trustRoots, ClientFastTcpRawConfig raw, byte[] admissionKey,
        StreamCoreTlsBackend tlsBackend = StreamCoreTlsBackend.Auto)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(trustRoots);
        ArgumentNullException.ThrowIfNull(raw);
        ArgumentNullException.ThrowIfNull(admissionKey);
        if (plan.Nodes.Count != 1)
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.SingleNodeRequired,
                "The raw FastTCP client carrier binds exactly one configured node; add one raw carrier per process.");
        if (admissionKey.Length < 16)
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.AdmissionKeyInvalid,
                "The raw FastTCP admission key must be at least 16 bytes.");
        IReadOnlyList<StreamCoreNodeBinding> validated = StreamCoreClientHostComposer.Bind(plan, secrets,
            new StreamCoreClientOptions { TrustRoots = trustRoots });
        StreamCoreNodeBinding binding = validated[0];
        ClientHostNode node = plan.Nodes[0];
        if (!secrets.TryGetCredential(node.Id, out LingranCredential? credential) || credential is null)
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                "The raw FastTCP node credential is missing.");
        string bearer = credential.RevealToken();
        if (!IPAddress.TryParse(raw.LocalAddress, out IPAddress? localAddress) || localAddress is null)
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                "The raw FastTCP localAddress must be an IP literal.");
        if (!IPAddress.TryParse(raw.ServerAddress, out IPAddress? serverAddress) || serverAddress is null)
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                "The raw FastTCP serverAddress must be an IP literal.");
        if (localAddress.AddressFamily != serverAddress.AddressFamily)
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                "The raw FastTCP localAddress and serverAddress must use the same address family.");
        if (raw.ServerPort is int configuredPort and (< 1 or > 65535))
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                "The raw FastTCP serverPort must be in 1..65535 when specified.");
        // Legacy raw-only configurations omit serverPort and share the node endpoint port. Three-tier
        // configurations set an explicit port so raw FastTCP can coexist with the kernel TLS-TCP listener.
        int rawPort = raw.ServerPort ?? binding.Endpoint.Port;
        var serverEndPoint = new IPEndPoint(serverAddress, rawPort);
        string? winDivertFilter = raw.WinDivertFilter;
        if (string.IsNullOrWhiteSpace(winDivertFilter) && (OperatingSystem.IsWindows() || raw.WinDivertDllPath is not null))
        {
            try
            {
                winDivertFilter = FastTcpRawWinDivertFilter.BuildClient(localAddress, serverAddress, rawPort);
            }
            catch (ArgumentException)
            {
                throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.DeviceInvalid,
                    "The WinDivert filter could not be derived from localAddress, serverAddress and serverPort; set winDivertFilter explicitly.");
            }
        }
        var device = new FastTcpRawDeviceOptions
        {
            LinuxTunInterface = raw.LinuxTunInterface,
            WinDivertDllPath = raw.WinDivertDllPath,
            WinDivertFilter = winDivertFilter,
            ValidateOfficialWinDivertSupply = raw.ValidateOfficialWinDivertSupply,
            WinDivertQueueCapacity = raw.WinDivertQueueCapacity,
            ReceiveBatchSize = raw.ReceiveBatchSize,
            PollMilliseconds = raw.PollMilliseconds,
        };
        try { device.Validate(); }
        catch (FastTcpRawDeviceException exception)
        {
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.DeviceInvalid,
                $"The raw FastTCP device configuration is invalid for this platform: {exception.Code}.");
        }
        catch (ArgumentException)
        {
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.DeviceInvalid,
                "The raw FastTCP device configuration is invalid for this platform.");
        }
        if (raw.CoverBaseUri is null)
        {
            throw new FastTcpRawClientHostBindingException(FastTcpRawClientHostErrorCodes.BootstrapInvalid,
                "The raw FastTCP coverBaseUri is required; it is derived automatically for HTTPS node endpoints.");
        }
        var bootstrap = new ClientHostFastTcpBootstrapOptions
        {
            CoverBaseUri = raw.CoverBaseUri,
            BearerToken = bearer,
            TargetPort = rawPort,
            BootstrapPath = raw.BootstrapPath,
            LocalAddress = localAddress,
            ServerEndPoint = serverEndPoint,
            AdmissionKey = admissionKey.ToArray(),
            MtuBytes = raw.MtuBytes,
            EnableTcpTimestamps = raw.EnableTcpTimestamps,
            TrustRoots = trustRoots.ToArray(),
        };
        var rawOptions = new FastTcpRawExitOptions
        {
            NodeId = binding.NodeId,
            ServerName = binding.ServerName,
            TrustRoots = trustRoots.ToArray(),
            BearerToken = bearer,
            Device = device,
            TlsBackend = tlsBackend,
            ProtocolProfile = raw.ProtocolProfile,
        };
        return new FastTcpRawClientCarrierTemplate(binding.NodeId, rawOptions, bootstrap);
    }

    /// <summary>Validates and binds one raw node using a single fresh raw exit session (legacy raw-only composition).</summary>
    public static FastTcpRawNodeBinding Bind(ClientHostPlan plan, ClientHostSecrets secrets,
        IReadOnlyList<X509Certificate2> trustRoots, ClientFastTcpRawConfig raw, byte[] admissionKey,
        StreamCoreTlsBackend tlsBackend = StreamCoreTlsBackend.Auto, ClientHostOptions? hostOptions = null)
    {
        FastTcpRawClientCarrierTemplate template = CreateTemplate(plan, secrets, trustRoots, raw, admissionKey, tlsBackend);
        FastTcpRawExitSession session = template.CreateSession();
        return new FastTcpRawNodeBinding(template.NodeId, session, new ClientHostExit(template.NodeId, session), template.Bootstrap);
    }

    /// <summary>Creates the real ClientHost with the raw FastTCP carrier; no device or network I/O happens until StartAsync.</summary>
    public static ClientHostType CreateHost(ClientHostPlan plan, CompiledPolicySnapshot policySnapshot, ClientHostSecrets secrets,
        IReadOnlyList<X509Certificate2> trustRoots, ClientFastTcpRawConfig raw, byte[] admissionKey,
        out FastTcpRawNodeBinding binding, StreamCoreTlsBackend tlsBackend = StreamCoreTlsBackend.Auto,
        ClientHostOptions? hostOptions = null)
    {
        ArgumentNullException.ThrowIfNull(policySnapshot);
        binding = Bind(plan, secrets, trustRoots, raw, admissionKey, tlsBackend, hostOptions);
        ClientHostOptions options = CopyHostOptions(hostOptions, binding.Bootstrap);
        try
        {
            return ClientHostType.Create(plan, policySnapshot, [binding.Exit], secrets, options);
        }
        catch
        {
            _ = binding.Session.DisposeAsync();
            throw;
        }
    }

    /// <summary>Returns a copy of the host options with the raw FastTCP bootstrap source applied.</summary>
    public static ClientHostOptions ConfigureHostOptions(ClientHostOptions? source, ClientHostFastTcpBootstrapOptions bootstrap)
        => CopyHostOptions(source, bootstrap);

    private static ClientHostOptions CopyHostOptions(ClientHostOptions? source, ClientHostFastTcpBootstrapOptions bootstrap)
    {
        if (source is null) return new ClientHostOptions { FastTcpBootstrap = bootstrap };
        return new ClientHostOptions
        {
            PolicyContext = source.PolicyContext,
            DomainResolver = source.DomainResolver,
            FlowEstablishTimeout = source.FlowEstablishTimeout,
            RelayPollInterval = source.RelayPollInterval,
            RelayBufferSize = source.RelayBufferSize,
            RelaySocketBufferBytes = source.RelaySocketBufferBytes,
            RelayReceiveSocketBufferBytes = source.RelayReceiveSocketBufferBytes,
            MaxConnections = source.MaxConnections,
            MaxConnectionsPerSource = source.MaxConnectionsPerSource,
            HandshakeTimeout = source.HandshakeTimeout,
            FastTcpBootstrap = bootstrap,
        };
    }
}
