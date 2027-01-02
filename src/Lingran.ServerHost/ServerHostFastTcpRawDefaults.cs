using System.Net;
using Lingran.Config;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;

namespace Lingran.ServerHost;

/// <summary>Resolved raw FastTCP server settings, or the reason the automatic raw listener is skipped.</summary>
internal sealed record ServerHostFastTcpRawResolution(ServerHostFastTcpRawOptions? Options, string? SkipReason, string? SkipCode = null)
{
    internal bool IsAvailable => Options is not null && SkipReason is null;
}

/// <summary>Derives server raw FastTCP port, admission key, device settings and automatic bootstrap authority.</summary>
internal static class ServerHostFastTcpRawDefaults
{
    internal static ServerHostFastTcpRawResolution Resolve(
        ServerConfig configuration,
        ServerFastTcpRawConfig? configured = null,
        bool required = false,
        Func<string, string?>? environment = null,
        FastTcpRawPlatform? platform = null,
        IEnumerable<string>? winDivertSearchRoots = null,
        string? sysClassNetRoot = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        if (configuration.QuicStream is not { } quic)
            return Skip("fasttcp.raw.server.config_invalid", "Raw FastTCP requires quicStream.profile=streamCore.");
        if (quic.Profile != QuicStreamProfile.StreamCore)
            return Skip("fasttcp.raw.server.config_invalid", "Raw FastTCP requires quicStream.profile=streamCore.");
        configured ??= quic.FastTcpRaw ?? new ServerFastTcpRawConfig();
        if (configured.Enabled == false && !required)
            return Skip("fasttcp.raw.server.disabled", "Raw FastTCP is disabled by quicStream.fastTcpRaw.enabled=false.");

        int port;
        if (configured.Port is int explicitPort)
        {
            port = explicitPort;
        }
        else if (!FastTcpRawDefaults.TryGetPort(quic.Port, out port))
        {
            return Skip("fasttcp.raw.server.port_invalid", "The StreamCore port has no room for the default raw FastTCP port (quicStream.port plus one); set fastTcpRaw.port explicitly. StreamCore and TLS-TCP remain available.");
        }
        if (port is < 1 or > 65535 || port == quic.Port)
            return Skip("fasttcp.raw.server.port_invalid", "fastTcpRaw.port must be a distinct TCP port in 1..65535 different from quicStream.port. StreamCore and TLS-TCP remain available.");

        environment ??= Environment.GetEnvironmentVariable;
        string keyEnv = configured.EffectiveAdmissionKeyEnv;
        if (!FastTcpRawAdmissionKey.TryDecode(environment(keyEnv), 16, out byte[] admissionKey))
        {
            return Skip("fasttcp.raw.server.admission_key_invalid", "The FastTCP raw admission key environment variable " + keyEnv + " is missing or does not decode to at least 16 bytes; StreamCore and TLS-TCP remain available.");
        }

        FastTcpRawPlatform effectivePlatform = platform ?? FastTcpRawDeviceOptions.CurrentPlatform;
        string? linuxTun = configured.LinuxTunInterface;
        string? winDivertPath = configured.WinDivertDllPath;
        string? winDivertFilter = configured.WinDivertFilter;
        switch (effectivePlatform)
        {
            case FastTcpRawPlatform.Linux:
                if (string.IsNullOrWhiteSpace(linuxTun))
                    linuxTun = FastTcpRawPlatformDefaults.TryDetectLinuxTunInterface(sysClassNetRoot);
                if (string.IsNullOrWhiteSpace(linuxTun))
                    return Skip("fasttcp.raw.server.device_invalid", "No Linux TUN interface was detected; create a TUN device or set fastTcpRaw.linuxTunInterface. StreamCore and TLS-TCP remain available.");
                break;
            case FastTcpRawPlatform.Windows:
                winDivertPath = FastTcpRawPlatformDefaults.TryFindWinDivertSupply(winDivertPath, winDivertSearchRoots);
                if (string.IsNullOrWhiteSpace(winDivertPath))
                    return Skip("fasttcp.raw.server.device_invalid", "WinDivert was not found beside the server or in its bundled runtime directory; set fastTcpRaw.winDivertDllPath. StreamCore and TLS-TCP remain available.");
                if (string.IsNullOrWhiteSpace(winDivertFilter))
                {
                    try { winDivertFilter = FastTcpRawWinDivertFilter.BuildServer(IPAddress.Parse(quic.Bind), port); }
                    catch (Exception exception) when (exception is ArgumentException or FormatException)
                    {
                        return Skip("fasttcp.raw.server.device_invalid", "The WinDivert filter could not be derived from quicStream.bind and the raw port; set fastTcpRaw.winDivertFilter explicitly. StreamCore and TLS-TCP remain available.");
                    }
                }
                break;
            default:
                return Skip("fasttcp.raw.server.device_invalid", "Raw FastTCP native packet I/O is supported only on Linux TUN and Windows WinDivert; StreamCore and TLS-TCP remain available.");
        }
        var device = new FastTcpRawDeviceOptions
        {
            LinuxTunInterface = linuxTun,
            WinDivertDllPath = winDivertPath,
            WinDivertFilter = winDivertFilter,
            ValidateOfficialWinDivertSupply = configured.ValidateOfficialWinDivertSupply,
        };
        try { device.Validate(effectivePlatform); }
        catch (Exception exception) when (exception is FastTcpRawDeviceException or ArgumentException)
        {
            return Skip("fasttcp.raw.server.device_invalid", "Raw FastTCP device settings were rejected: " + exception.Message + " StreamCore and TLS-TCP remain available.");
        }

        // The bootstrap authority is ephemeral in-process state shared with the cover front door; clients
        // still authenticate to that front door with the existing bearer plan credential.
        var options = new ServerHostFastTcpRawOptions
        {
            Device = device,
            AdmissionKey = admissionKey,
            Authority = new FastTcpBootstrapTokenAuthority(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)),
            Port = port,
            MtuBytes = configured.MtuBytes,
            EnableTcpTimestamps = configured.EnableTcpTimestamps,
            ProtocolProfile = configured.ProtocolProfile,
            Optional = !required,
        };
        try { options.Validate(); }
        catch (ArgumentException exception)
        {
            return Skip("fasttcp.raw.server.options_invalid", "Raw FastTCP options were rejected: " + exception.Message + " StreamCore and TLS-TCP remain available.");
        }
        return new ServerHostFastTcpRawResolution(options, null);
    }

    private static ServerHostFastTcpRawResolution Skip(string code, string reason) => new(null, reason, code);
}