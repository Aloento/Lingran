using System.Net;
using System.Net.Sockets;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.FastTcp.Raw;

namespace Lingran.StreamCore.Client;

/// <summary>Resolved raw FastTCP client settings, or a clear reason the raw tier was skipped.</summary>
public sealed record FastTcpRawClientResolution(ClientFastTcpRawConfig? Config, byte[]? AdmissionKey, string? SkipReason, string? SkipCode = null)
{
    /// <summary>True when the raw FastTCP settings and admission key are ready for composition.</summary>
    public bool IsAvailable => Config is not null && AdmissionKey is not null && SkipReason is null;
}

/// <summary>Derives raw FastTCP client addresses, ports, device settings and admission key; unavailable prerequisites return a skip reason.</summary>
public static class FastTcpRawClientDefaults
{
    /// <summary>Resolves the effective raw settings without opening a packet device or changing TLS/identity checks.</summary>
    public static async ValueTask<FastTcpRawClientResolution> ResolveAsync(
        ClientHostPlan plan,
        ClientFastTcpRawConfig raw,
        bool rawOnlyMode = false,
        Func<string, string?>? environment = null,
        CancellationToken cancellationToken = default,
        FastTcpRawPlatform? platform = null,
        IEnumerable<string>? winDivertSearchRoots = null,
        string? sysClassNetRoot = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(raw);
        environment ??= Environment.GetEnvironmentVariable;
        cancellationToken.ThrowIfCancellationRequested();
        if (plan.Nodes.Count != 1)
            return Skip("fasttcp.raw.client.single_node_required", "Raw FastTCP requires exactly one node; continuing with StreamCore/TLS-TCP without the raw tier.");

        ClientHostNode node = plan.Nodes[0];
        Uri endpoint = node.Endpoint;
        if (!endpoint.IsAbsoluteUri || !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
            return Skip("fasttcp.raw.client.bootstrap_invalid", "Raw FastTCP needs an absolute HTTPS node endpoint; continuing with StreamCore/TLS-TCP without the raw tier.");

        int endpointPort = endpoint.Port;
        int rawPort;
        if (raw.ServerPort is int explicitPort)
        {
            rawPort = explicitPort;
            if (!rawOnlyMode && rawPort == endpointPort)
                return Skip("fasttcp.raw.client.bootstrap_invalid", "Raw FastTCP needs a dedicated server port different from the node/TLS-TCP port; continuing with StreamCore/TLS-TCP without the raw tier.");
        }
        else if (rawOnlyMode)
        {
            rawPort = endpointPort;
        }
        else if (FastTcpRawDefaults.TryGetPort(endpointPort, out int derivedPort))
        {
            rawPort = derivedPort;
        }
        else
        {
            return Skip("fasttcp.raw.client.bootstrap_invalid", "The node endpoint port has no room for the default raw FastTCP port (service port plus one); set fastTcpRaw.serverPort explicitly. Continuing with StreamCore/TLS-TCP.");
        }
        if (rawPort is < 1 or > 65535)
            return Skip("fasttcp.raw.client.bootstrap_invalid", "fastTcpRaw.serverPort is outside 1..65535; continuing with StreamCore/TLS-TCP without the raw tier.");

        Uri? coverBaseUri = raw.CoverBaseUri ?? FastTcpRawDefaults.TryCreateCoverBaseUri(endpoint);
        if (coverBaseUri is null || !coverBaseUri.IsAbsoluteUri || !string.Equals(coverBaseUri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
            return Skip("fasttcp.raw.client.bootstrap_invalid", "Raw FastTCP has no HTTPS cover base URI; set fastTcpRaw.coverBaseUri or use an HTTPS node endpoint. Continuing with StreamCore/TLS-TCP without the raw tier.");

        IPAddress? serverAddress;
        if (raw.ServerAddress.Length != 0)
        {
            if (!IPAddress.TryParse(raw.ServerAddress, out serverAddress))
                return Skip("fasttcp.raw.client.bootstrap_invalid", "fastTcpRaw.serverAddress is not an IP address; continuing with StreamCore/TLS-TCP without the raw tier.");
        }
        else if (IPAddress.TryParse(endpoint.DnsSafeHost, out serverAddress))
        {
        }
        else
        {
            IPAddress[] addresses;
            try { addresses = await System.Net.Dns.GetHostAddressesAsync(endpoint.DnsSafeHost, cancellationToken).ConfigureAwait(false); }
            catch (Exception exception) when (exception is SocketException or ArgumentException)
            {
                return Skip("fasttcp.raw.client.bootstrap_invalid", "The node host could not be resolved for raw FastTCP; set fastTcpRaw.serverAddress or use an IP-literal endpoint. Continuing with StreamCore/TLS-TCP without the raw tier.");
            }
            serverAddress = addresses.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetwork)
                ?? addresses.FirstOrDefault(static address => address.AddressFamily == AddressFamily.InterNetworkV6);
            if (serverAddress is null)
                return Skip("fasttcp.raw.client.bootstrap_invalid", "The node host has no IPv4 or IPv6 address for raw FastTCP; continuing with StreamCore/TLS-TCP without the raw tier.");
        }

        IPAddress? localAddress;
        if (raw.LocalAddress.Length != 0)
        {
            if (!IPAddress.TryParse(raw.LocalAddress, out localAddress))
                return Skip("fasttcp.raw.client.bootstrap_invalid", "fastTcpRaw.localAddress is not an IP address; continuing with StreamCore/TLS-TCP without the raw tier.");
        }
        else
        {
            try
            {
                using var socket = new Socket(serverAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                socket.Connect(new IPEndPoint(serverAddress, rawPort));
                localAddress = (socket.LocalEndPoint as IPEndPoint)?.Address;
            }
            catch (Exception exception) when (exception is SocketException or ArgumentException or NotSupportedException)
            {
                return Skip("fasttcp.raw.client.bootstrap_invalid", "The local source address for raw FastTCP could not be determined; set fastTcpRaw.localAddress. Continuing with StreamCore/TLS-TCP without the raw tier.");
            }
            if (localAddress is null || localAddress.Equals(IPAddress.Any) || localAddress.Equals(IPAddress.IPv6Any))
                return Skip("fasttcp.raw.client.bootstrap_invalid", "The local source address for raw FastTCP is unspecified; set fastTcpRaw.localAddress. Continuing with StreamCore/TLS-TCP without the raw tier.");
        }
        if (localAddress.AddressFamily != serverAddress.AddressFamily)
            return Skip("fasttcp.raw.client.bootstrap_invalid", "fastTcpRaw.localAddress and fastTcpRaw.serverAddress must use the same address family; continuing with StreamCore/TLS-TCP without the raw tier.");

        string admissionKeyEnv = raw.EffectiveAdmissionKeyEnv;
        if (!FastTcpRawAdmissionKey.TryDecode(environment(admissionKeyEnv), 16, out byte[] admissionKey))
            return Skip("fasttcp.raw.client.admission_key_invalid", "The FastTCP admission key environment variable " + admissionKeyEnv + " is missing or does not decode to at least 16 bytes; continuing with StreamCore/TLS-TCP without the raw tier.");

        FastTcpRawPlatform effectivePlatform = platform ?? FastTcpRawDeviceOptions.CurrentPlatform;
        string? linuxTun = raw.LinuxTunInterface;
        string? winDir = raw.WinDivertDllPath;
        string? winFilter = raw.WinDivertFilter;
        switch (effectivePlatform)
        {
            case FastTcpRawPlatform.Linux:
                if (string.IsNullOrWhiteSpace(linuxTun))
                    linuxTun = FastTcpRawPlatformDefaults.TryDetectLinuxTunInterface(sysClassNetRoot);
                if (string.IsNullOrWhiteSpace(linuxTun))
                    return Skip("fasttcp.raw.client.device_invalid", "No Linux TUN interface was detected; create a TUN device or set fastTcpRaw.linuxTunInterface. Continuing with StreamCore/TLS-TCP without the raw tier.");
                break;
            case FastTcpRawPlatform.Windows:
                // Legacy raw-only mode composes without opening or locating the device; the runtime fails closed if it is unavailable.
                // Default three-tier mode detects the bundled supply up front so a missing device is reported by CLI/Desktop before binding.
                if (!rawOnlyMode)
                {
                    winDir = FastTcpRawPlatformDefaults.TryFindWinDivertSupply(winDir, winDivertSearchRoots);
                    if (string.IsNullOrWhiteSpace(winDir))
                        return Skip("fasttcp.raw.client.device_invalid", "WinDivert was not found beside the application or in its bundled runtime directory; set fastTcpRaw.winDivertDllPath. Continuing with StreamCore/TLS-TCP without the raw tier.");
                }
                if (string.IsNullOrWhiteSpace(winFilter))
                {
                    try { winFilter = FastTcpRawWinDivertFilter.BuildClient(localAddress, serverAddress, rawPort); }
                    catch (ArgumentException)
                    {
                        return Skip("fasttcp.raw.client.device_invalid", "The WinDivert filter could not be derived from localAddress, serverAddress and serverPort; set winDivertFilter explicitly. Continuing with StreamCore/TLS-TCP without the raw tier.");
                    }
                }
                break;
            default:
                return Skip("fasttcp.raw.client.device_invalid", "Raw FastTCP native packet I/O is supported only on Linux TUN and Windows WinDivert; continuing with StreamCore/TLS-TCP without the raw tier.");
        }

        var device = new FastTcpRawDeviceOptions
        {
            LinuxTunInterface = linuxTun,
            WinDivertDllPath = winDir,
            WinDivertFilter = winFilter,
            ValidateOfficialWinDivertSupply = raw.ValidateOfficialWinDivertSupply,
            WinDivertQueueCapacity = raw.WinDivertQueueCapacity,
            ReceiveBatchSize = raw.ReceiveBatchSize,
            PollMilliseconds = raw.PollMilliseconds,
        };
        try { device.Validate(effectivePlatform); }
        catch (Exception exception) when (exception is FastTcpRawDeviceException or ArgumentException)
        {
            return Skip("fasttcp.raw.client.device_invalid", "Raw FastTCP device settings were rejected: " + exception.Message + " Continuing with StreamCore/TLS-TCP without the raw tier.");
        }

        ClientFastTcpRawConfig resolved = raw with
        {
            CoverBaseUri = coverBaseUri,
            LocalAddress = localAddress.ToString(),
            ServerAddress = serverAddress.ToString(),
            ServerPort = rawPort,
            LinuxTunInterface = linuxTun,
            WinDivertDllPath = winDir,
            WinDivertFilter = winFilter,
            AdmissionKeyEnv = admissionKeyEnv,
        };
        return new FastTcpRawClientResolution(resolved, admissionKey, null);
    }

    private static FastTcpRawClientResolution Skip(string code, string reason) => new(null, null, reason, code);
}