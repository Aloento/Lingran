using System.Globalization;
using System.Security;
using System.Security.Cryptography;
using Lingran.Auth;
using Lingran.Config;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.Cover.Certificates;
using Lingran.MsQuic.Hosting;
using Lingran.QuicStreams;
using Lingran.StreamCore;
using Lingran.L3.Hosts;
using Lingran.L3.Quic;

namespace Lingran.ServerHost;

/// <summary>
/// Command-line composition for the host. It accepts only an explicit --config path, never searches
/// for a default configuration, and never prints secret values or certificate file locations.
/// </summary>
public static class ServerHostCommandLine
{
    public const string Usage =
        "Usage:\n" +
        "  Lingran.ServerHost serve --config <file> [options]\n" +
        "  Lingran.ServerHost check-config --config <file> [options]\n" +
        "  Lingran.ServerHost token <issue|list|revoke|rotate> --store <directory> [options]\n" +
        "  Lingran.ServerHost service install|uninstall|status [options]   (systemd/launchd/SCM service management)\n" +
        "  Lingran.ServerHost service render|install|status|uninstall [options]   (macOS L3 LaunchDaemon helper)\n" +
        "\n" +
        "Options:\n" +
        "  --config <file>                     Explicit ServerConfig JSON file (required)\n" +
        "  --allow-external-certificate-files  Allow manual PEM/PFX material from paths or secrets\n" +
        "  --secret-file-root <directory>      Root directory for SecretReference kind=file\n" +
        "  --tls12-compatibility               Enable TLS 1.2 for legacy/test use (not anti-detection eligible)\n" +
        "  --ephemeral-ports-for-testing       Bind public listeners to unused test ports (testing only)\n" +
        "  --streamcore-rate-control <fate|brutal|bbr>  Explicit StreamCore rate-control strategy (default fate)\n" +
        "  --streamcore-rate-mbps <n>          Fixed StreamCore send rate in Mbps for brutal mode, 0 < n <= 100000\n" +
        "  --streamcore-udp-offload            Opt in to Linux UDP_SEGMENT (GSO) and UDP_GRO on the shared StreamCore listener\n" +
        "  --fasttcp-bootstrap-port <port>      Optional explicit bootstrap target port; raw FastTCP auto-mounts it when omitted\n" +
        "  --fasttcp-bootstrap-key-env <name>   Optional bootstrap HMAC key env (base64/base64url/hex, >=32 bytes); raw uses an ephemeral key when omitted\n" +
        "  --fasttcp-bootstrap-token-store <dir> Durable Bearer token directory shared with the token command (optional; explicit mode defaults to in-memory)\n" +
        "  --fasttcp-raw-linux-tun <if>        Use the raw FastTCP listener on an existing Linux TUN interface (root/CAP_NET_ADMIN)\n" +
        "  --fasttcp-raw-windivert-dir <path>  Use the raw FastTCP listener via WinDivert.dll/directory (Administrator; Windows default: bundled WinDivert beside the executable)\n" +
        "  --fasttcp-raw-windivert-filter <e>  Explicit WinDivert network-layer filter (default derives the raw listener port filter)\n" +
        "  --fasttcp-raw-key-env <name>        Environment variable with the raw FastTCP admission key (base64/base64url/hex, >=16 bytes; default LINGRAN_FASTTCP_ADMISSION_KEY)\n" +
        "  --fasttcp-raw-port <port>           Dedicated raw FastTCP TCP listen port (default quicStream.port + 1, distinct from quicStream.port)\n" +
        "  --fasttcp-raw-protocol-profile <default|lossy-wan>  Raw FastTCP protocol profile (default: lossy-wan; BBR, 100 Mbps initial rate, adaptive lossy-WAN tuning; must match client)\n" +
        "\n" +
        "Windows launcher options (before the command):\n" +
        "  --windows-service <name>            Run serve under the Windows Service Control Manager (SCM)\n" +
        "  --windows-service-log <file>        Append service stdout/stderr to a UTF-8 log file (absolute path)\n" +
        "\n" +
        "  --help, -h                          Show this help\n" +
        "\n" +
        "No ACME issuance is implemented. The host never falls back to plaintext or an upstream site.\n" +
        "A self-signed certificate requires acknowledgeRisk=true and reports HIGH RISK; it is for local development only.\n" +
        "When the server document contains quicStream, serve and check-config use the default StreamCore\n" +
        "carrier: StreamCore+TLS 1.3 sessions over a shared UDP listener: one session per proxied TCP flow\n" +
        "and one authenticated TLS 1.3 + StreamCore admission control session per native UDP association\n" +
        "(ALPN h3, StreamCore admission inside TLS). TCP exits use the existing TcpExit allow-list and\n" +
        "connector; UDP associations carry unordered, authenticated native datagrams directly on the shared\n" +
        "listener and the exit UDP socket is governed by the same numeric allow-list (no exit DNS, no UDP\n" +
        "over TCP, no DATAGRAM or QUIC FEC). By default the server also listens for TLS-TCP on the same bind IP\n" +
        "literal and numeric TCP port, sharing the certificate, bearer store, allow-list and limits; set\n" +
        "quicStream.tcpFallback=false for UDP-only StreamCore. quicStream.profile=tlsTcp selects TLS-TCP-only:\n" +
        "real TCP with TLS 1.3 (ALPN h2), StreamCore admission inside TLS and a length-framed credit-windowed\n" +
        "mux of TCP exit flows (TLS-TCP is TCP-only and UDP ASSOCIATE fails closed on the fallback path).\n" +
        "quicStream.profile=http3Exit is the explicit\n" +
        "opt-in HTTP/3 cover/anti-detection profile and is never the default data plane.\n" +
        "When it contains l3, they validate and use the explicit QUIC-L3 kernel gateway listener\n" +
        "(ALPN h3) beside the cover host on Linux, macOS 14+ or Windows (with l3.winDivertDllDirectory\n" +
        "pointing at a directory containing the pinned WinDivert 2.2.2 files, or using the bundled files in\n" +
        "the Windows server directory); unsupported platforms and missing supply fail closed.\n" +
        "When quicStream.profile=streamCore, the raw FastTCP listener is enabled by default beside StreamCore on\n" +
        "quicStream.port + 1 with the lossy-wan profile; its admission key is read from LINGRAN_FASTTCP_ADMISSION_KEY\n" +
        "(or fastTcpRaw.admissionKeyEnv). When the key, TUN interface or WinDivert supply is unavailable, only the\n" +
        "raw listener is skipped with a warning and StreamCore/TLS-TCP stay available; set\n" +
        "quicStream.fastTcpRaw.enabled=false to disable it explicitly.\n" +
        "--tls12-compatibility is rejected with quicStream or l3.\n";


    private static bool PreferMacOsL3ServiceCommandLine(string[] args)
    {
        if (args.Length < 2)
        {
            return true;
        }
        string operation = args[1];
        if (operation == "render")
        {
            return true;
        }
        ReadOnlySpan<string> options = args.AsSpan(2);
        bool genericOption = false;
        bool hasConfig = false;
        foreach (string option in options)
        {
            if (option is "--label" or "--secret-file-root" or "--server-executable")
            {
                return true;
            }
            if (option == "--config")
            {
                hasConfig = true;
            }
            else if (option is "--name" or "--user" or "--group" or "--log" or "--no-start" or "--dry-run")
            {
                genericOption = true;
            }
        }
        if (operation is not ("install" or "status" or "uninstall"))
        {
            return true;
        }
        if (operation == "install")
        {
            if (!hasConfig)
            {
                return true;
            }
            return OperatingSystem.IsMacOS() && !genericOption;
        }
        if (hasConfig)
        {
            return true;
        }
        return !genericOption;
    }

    public static async Task<int> RunAsync(
        string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken = default)
        => await RunCoreAsync(args, output, error, null, cancellationToken).ConfigureAwait(false);

    /// <summary>Test/embedding overload: CLI flags still apply, while supplied options contribute seams such as L3GatewayBackendFactory.</summary>
    internal static Task<int> RunAsync(
        string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken, ServerHostOptions suppliedOptions)
        => RunCoreAsync(args, output, error, suppliedOptions, cancellationToken);

    private static async Task<int> RunCoreAsync(
        string[] args, TextWriter output, TextWriter error, ServerHostOptions? suppliedOptions, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        if (args.Length == 0)
        {
            error.WriteLine("error: a command is required.");
            WriteUsage(error);
            return 2;
        }
        if (IsHelp(args[0]))
        {
            output.Write(Usage);
            output.Flush();
            return 0;
        }

        var command = args[0];
        if (command == "service")
        {
            if (args.Skip(1).Any(static argument => argument is "--help" or "-h"))
            {
                output.Write(ServerServiceCommandLine.Usage);
                output.Write('\n');
                output.Write(ServerHostMacOsServiceCommandLine.Usage);
                output.Flush();
                return 0;
            }
            if (PreferMacOsL3ServiceCommandLine(args))
            {
                return await ServerHostMacOsServiceCommandLine.RunAsync(args, output, error, suppliedOptions, cancellationToken).ConfigureAwait(false);
            }
            return await ServerServiceCommandLine.RunAsync(args, output, error, cancellationToken).ConfigureAwait(false);
        }
        if (command == "token")
        {
            return await ServerHostTokenCommandLine.RunAsync(args, output, error, cancellationToken).ConfigureAwait(false);
        }
        if (command is not ("serve" or "check-config"))
        {
            error.WriteLine("error: unknown command.");
            WriteUsage(error);
            return 2;
        }

        var parsed = new ParsedCommandLine();
        if (!TryParseOptions(args.AsSpan(1), parsed, out var parseError))
        {
            error.WriteLine("error: " + parseError);
            WriteUsage(error);
            return 2;
        }
        if (parsed.HelpRequested)
        {
            output.Write(Usage);
            output.Flush();
            return 0;
        }
        if (parsed.ConfigPath is null)
        {
            error.WriteLine("error: --config <file> is required.");
            WriteUsage(error);
            return 2;
        }

        ServerHostOptions options;
        try
        {
            options = suppliedOptions is null
                ? new ServerHostOptions
                {
                    AllowExternalCertificateFiles = parsed.AllowExternalCertificateFiles,
                    AllowTls12Compatibility = parsed.Tls12Compatibility,
                    UseEphemeralPortsForTesting = parsed.EphemeralPortsForTesting,
                    StreamCoreRateControlMode = parsed.StreamCoreRateControl,
                    StreamCoreBrutalRateMbps = parsed.StreamCoreRateMbps,
                    StreamCoreUdpOffload = parsed.StreamCoreUdpOffload,
                    FileSecretResolver = parsed.SecretFileRoot is null ? null : new FileSecretResolver(parsed.SecretFileRoot),
                }
                : new ServerHostOptions
                {
                    AllowExternalCertificateFiles = parsed.AllowExternalCertificateFiles || suppliedOptions.AllowExternalCertificateFiles,
                    AllowTls12Compatibility = parsed.Tls12Compatibility || suppliedOptions.AllowTls12Compatibility,
                    UseEphemeralPortsForTesting = parsed.EphemeralPortsForTesting || suppliedOptions.UseEphemeralPortsForTesting,
                    TlsTcpStreamFactory = suppliedOptions.TlsTcpStreamFactory,
                    StreamCoreRateControlMode = parsed.StreamCoreRateControl ?? suppliedOptions.StreamCoreRateControlMode,
                    StreamCoreBrutalRateMbps = parsed.StreamCoreRateMbps ?? suppliedOptions.StreamCoreBrutalRateMbps,
                    StreamCoreUdpOffload = parsed.StreamCoreUdpOffload || suppliedOptions.StreamCoreUdpOffload,
                    FileSecretResolver = parsed.SecretFileRoot is null ? suppliedOptions.FileSecretResolver : new FileSecretResolver(parsed.SecretFileRoot),
                    EnvironmentSecretResolver = suppliedOptions.EnvironmentSecretResolver,
                    CertificateMaterialProvider = suppliedOptions.CertificateMaterialProvider,
                    LoggerFactory = suppliedOptions.LoggerFactory,
                    Acme = suppliedOptions.Acme,
                    L3GatewayBackendFactory = suppliedOptions.L3GatewayBackendFactory,
                    L3MacOsGatewayBackendFactory = suppliedOptions.L3MacOsGatewayBackendFactory,
                    L3WindowsGatewayBackendFactory = suppliedOptions.L3WindowsGatewayBackendFactory,
                    FastTcpBootstrap = suppliedOptions.FastTcpBootstrap,
                    StreamCoreSessionFactory = suppliedOptions.StreamCoreSessionFactory,
                    FastTcpRaw = suppliedOptions.FastTcpRaw,
                    RawEnvironmentReader = suppliedOptions.RawEnvironmentReader,
                    RawPlatformOverride = suppliedOptions.RawPlatformOverride,
                    RawWinDivertSearchRoots = suppliedOptions.RawWinDivertSearchRoots,
                    RawLinuxSysClassNetRoot = suppliedOptions.RawLinuxSysClassNetRoot,
                };
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            error.WriteLine("error: --secret-file-root is invalid.");
            return 2;
        }

        ServerHostFastTcpBootstrapOptions? fastTcpBootstrap = options.FastTcpBootstrap;
        if (parsed.FastTcpBootstrapPort is int bootstrapPort)
        {
            try
            {
                fastTcpBootstrap = CreateFastTcpBootstrapOptions(parsed, bootstrapPort);
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException or IOException or UnauthorizedAccessException)
            {
                error.WriteLine("error: " + exception.Message);
                return 2;
            }
        }
        ServerHostFastTcpRawOptions? fastTcpRaw = options.FastTcpRaw;
        if (parsed.FastTcpRawLinuxTun is not null || parsed.FastTcpRawWinDivertDir is not null || parsed.FastTcpRawKeyEnv is not null || parsed.FastTcpRawWinDivertFilter is not null || parsed.FastTcpRawProtocolProfile is not null || parsed.FastTcpRawPort is not null)
        {
            try
            {
                // Zero-configuration default: without explicit bootstrap flags, generate an in-process bootstrap
                // HMAC authority. ServerHostPlanBuilder mounts the endpoint on the real Cover front door using the
                // configured quicStream Bearer credential store; no short-lived token or HMAC key is configured here.
                string? keyText = Environment.GetEnvironmentVariable(parsed.FastTcpRawKeyEnv!);
                if (!TryDecodeKey(keyText, 16, out byte[] admissionKey))
                    throw new ArgumentException("The raw FastTCP admission key environment variable is missing or is not a valid base64/base64url/hex value of at least 16 bytes.");
                FastTcpBootstrapTokenAuthority rawAuthority = fastTcpBootstrap?.Authority
                    ?? new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
                var device = new FastTcpRawDeviceOptions
                {
                    LinuxTunInterface = parsed.FastTcpRawLinuxTun,
                    WinDivertDllPath = parsed.FastTcpRawWinDivertDir,
                    WinDivertFilter = parsed.FastTcpRawWinDivertFilter,
                };
                device.Validate(parsed.FastTcpRawLinuxTun is not null ? FastTcpRawPlatform.Linux : FastTcpRawPlatform.Windows);
                fastTcpRaw = new ServerHostFastTcpRawOptions
                {
                    Device = device,
                    AdmissionKey = admissionKey,
                    Authority = rawAuthority,
                    ProtocolProfile = parsed.FastTcpRawProtocolProfile ?? FastTcpRawProtocolProfile.LossyWan,
                    Port = parsed.FastTcpRawPort,
                };
                fastTcpRaw.Validate();
            }
            catch (Exception exception) when (exception is ArgumentException or FastTcpRawDeviceException)
            {
                error.WriteLine("error: " + exception.Message);
                return 2;
            }
        }
        if (fastTcpBootstrap is not null || fastTcpRaw is not null)
        {
            if (options.AllowTls12Compatibility)
            {
                error.WriteLine("error: --fasttcp-bootstrap requires TLS 1.3-only; --tls12-compatibility is not permitted.");
                return 2;
            }
            options = new ServerHostOptions
            {
                AllowExternalCertificateFiles = options.AllowExternalCertificateFiles,
                AllowTls12Compatibility = options.AllowTls12Compatibility,
                UseEphemeralPortsForTesting = options.UseEphemeralPortsForTesting,
                StreamCoreRateControlMode = options.StreamCoreRateControlMode,
                StreamCoreBrutalRateMbps = options.StreamCoreBrutalRateMbps,
                StreamCoreUdpOffload = options.StreamCoreUdpOffload,
                EnvironmentSecretResolver = options.EnvironmentSecretResolver,
                FileSecretResolver = options.FileSecretResolver,
                CertificateMaterialProvider = options.CertificateMaterialProvider,
                LoggerFactory = options.LoggerFactory,
                Acme = options.Acme,
                L3GatewayBackendFactory = options.L3GatewayBackendFactory,
                L3MacOsGatewayBackendFactory = options.L3MacOsGatewayBackendFactory,
                L3WindowsGatewayBackendFactory = options.L3WindowsGatewayBackendFactory,
                StreamCoreSessionFactory = options.StreamCoreSessionFactory,
                TlsTcpStreamFactory = options.TlsTcpStreamFactory,
                FastTcpBootstrap = fastTcpBootstrap,
                FastTcpRaw = fastTcpRaw,
                RawEnvironmentReader = options.RawEnvironmentReader,
                RawPlatformOverride = options.RawPlatformOverride,
                RawWinDivertSearchRoots = options.RawWinDivertSearchRoots,
                RawLinuxSysClassNetRoot = options.RawLinuxSysClassNetRoot,
            };
        }

        var loaded = await ServerHostConfigurationLoader.LoadAsync(parsed.ConfigPath, cancellationToken).ConfigureAwait(false);
        if (!loaded.IsValid)
        {
            WriteDiagnostics(error, loaded.Diagnostics);
            output.WriteLine(command + ": rejected");
            Flush(output, error);
            return 1;
        }

        return command == "serve"
            ? await RunServeAsync(loaded.Configuration!, options, output, error, cancellationToken).ConfigureAwait(false)
            : await RunCheckConfigAsync(loaded.Configuration!, options, output, error, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<int> RunCheckConfigAsync(
        ServerConfig configuration, ServerHostOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        var result = await ServerHostCheck.CheckAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            WriteDiagnostics(error, result.Diagnostics);
            output.WriteLine("check-config: rejected");
            Flush(output, error);
            return 1;
        }

        if (configuration.QuicStream is not null)
        {
            if (configuration.QuicStream.Profile == QuicStreamProfile.TlsTcp)
            {
                TlsTcpConfiguredSettings tlsTcp = await TlsTcpServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
                if (!tlsTcp.Succeeded)
                {
                    WriteDiagnostics(error, tlsTcp.Diagnostics);
                    output.WriteLine("check-config: rejected");
                    Flush(output, error);
                    return 1;
                }
            }
            else if (configuration.QuicStream.Profile == QuicStreamProfile.StreamCore)
            {
                StreamCoreConfiguredSettings streamCore = await StreamCoreServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
                if (!streamCore.Succeeded)
                {
                    WriteDiagnostics(error, streamCore.Diagnostics);
                    output.WriteLine("check-config: rejected");
                    Flush(output, error);
                    return 1;
                }
            }
            else
            {
                QuicStreamConfiguredOptions thin = await QuicStreamServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
                if (!thin.Succeeded)
                {
                    WriteDiagnostics(error, thin.Diagnostics);
                    output.WriteLine("check-config: rejected");
                    Flush(output, error);
                    return 1;
                }
            }
        }
        if (configuration.L3 is not null)
        {
            L3ServerConfiguredOptions l3 = await L3ServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
            if (!l3.Succeeded)
            {
                WriteDiagnostics(error, l3.Diagnostics);
                output.WriteLine("check-config: rejected");
                Flush(output, error);
                return 1;
            }
        }
        output.WriteLine("check-config: accepted");
        output.WriteLine("mode: " + (result.Mode?.ToString().ToLowerInvariant() ?? "unknown"));
        output.WriteLine("tls: " + string.Join(", ", result.TlsProtocols));
        ServerHostOptions effectiveOptions = result.Options ?? options;
        WriteFastTcpBootstrapLine(output, effectiveOptions, configuration);
        WriteFastTcpRawLine(output, effectiveOptions);
        foreach (var listener in result.Listeners)
        {
            output.WriteLine("listener: id=" + listener.Id + " address=" + listener.ListenAddress +
                " port=" + listener.ListenPort.ToString(CultureInfo.InvariantCulture) +
                " http=" + string.Join(",", listener.HttpProtocols));
        }
        WriteCertificateLine(output, result.Certificate!, result.AntiDetectionEligible);
        foreach (var warning in result.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        if (configuration.QuicStream is not null)
            WriteThinCheckLines(output, configuration.QuicStream, options);
        if (configuration.L3 is not null)
            WriteL3CheckLines(output, configuration.L3);
        Flush(output, error);
        return 0;
    }

    private static void WriteThinCheckLines(TextWriter output, ServerQuicStreamConfig configured, ServerHostOptions options)
    {
        if (configured.Profile == QuicStreamProfile.TlsTcp)
        {
            output.WriteLine("profile: tlsTcp");
            output.WriteLine("carrier: " + TlsTcpServerConfiguration.CarrierName);
            output.WriteLine("tls-tcp: bind=" + SingleLine(configured.Bind) +
                " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
                " alpn=" + TlsTcpServerConfiguration.AlpnText +
                " tls=TLS 1.3" +
                " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentSessions=" + configured.MaxConcurrentSessions.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentFlowsPerConnection=" + configured.MaxConcurrentFlowsPerConnection.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentFlows=" + configured.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture) +
                " flowReceiveWindowBytes=" + configured.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture) +
                " udpExit=none");
            return;
        }
        if (configured.Profile == QuicStreamProfile.StreamCore)
        {
            output.WriteLine("profile: streamCore");
            output.WriteLine("carrier: " + StreamCoreServerConfiguration.CarrierName);
            output.WriteLine("streamcore: bind=" + SingleLine(configured.Bind) +
                " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
                " alpn=" + StreamCoreServerConfiguration.AlpnText +
                " tls=TLS 1.3" +
                " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentFlows=" + configured.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture) +
                " tlsBackend=" + configured.TlsBackend.ToString().ToLowerInvariant());
            if (configured.TcpFallbackEnabled)
            {
                output.WriteLine("tcp-fallback: carrier=" + TlsTcpServerConfiguration.CarrierName +
                    " bind=" + SingleLine(configured.Bind) +
                    " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
                    " alpn=" + TlsTcpServerConfiguration.AlpnText +
                    " tls=TLS 1.3" +
                    " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
                    " maxConcurrentSessions=" + configured.MaxConcurrentSessions.ToString(CultureInfo.InvariantCulture) +
                    " maxConcurrentFlowsPerConnection=" + configured.MaxConcurrentFlowsPerConnection.ToString(CultureInfo.InvariantCulture) +
                    " maxConcurrentFlows=" + configured.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture) +
                    " flowReceiveWindowBytes=" + configured.TlsTcpFlowWindowBytes.ToString(CultureInfo.InvariantCulture) +
                    " udpExit=none");
            }
            else
            {
                output.WriteLine("tcp-fallback: disabled");
            }
            return;
        }
        if (configured.Profile == QuicStreamProfile.Http3Exit)
        {
            output.WriteLine("profile: http3Exit");
            output.WriteLine("carrier: " + QuicStreamServerConfiguration.CarrierName);
            output.WriteLine("http3-exit: bind=" + SingleLine(configured.Bind) +
                " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
                " alpn=h3 tls=TLS 1.3" +
                " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentSessions=" + configured.MaxConcurrentSessions.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentFlows=" + configured.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture));
        }
    }

    private static void WriteL3CheckLines(TextWriter output, ServerL3Config configured)
    {
        output.WriteLine("carrier: " + L3ServerConfiguration.CarrierName);
        output.WriteLine("quic-l3: bind=" + SingleLine(configured.Bind) +
            " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=" + L3ServerConfiguration.AlpnText +
            " tls=TLS 1.3" +
            " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
            " families=" + (configured.IncludeIpv6 ? "ipv4,ipv6" : "ipv4") +
            " mtu=" + configured.Mtu.ToString(CultureInfo.InvariantCulture) +
            " ttlSeconds=" + configured.TtlSeconds.ToString(CultureInfo.InvariantCulture));
    }

    private static async Task<int> RunServeAsync(
        ServerConfig configuration, ServerHostOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        if (configuration.QuicStream is not null)
        {
            if (configuration.QuicStream.Profile == QuicStreamProfile.TlsTcp)
                return await RunServeTlsTcpAsync(configuration, options, output, error, cancellationToken).ConfigureAwait(false);
            if (configuration.QuicStream.Profile == QuicStreamProfile.StreamCore)
                return await RunServeStreamCoreAsync(configuration, options, output, error, cancellationToken).ConfigureAwait(false);
            return await RunServeThinAsync(configuration, options, output, error, cancellationToken).ConfigureAwait(false);
        }
        if (configuration.L3 is not null)
        {
            return await RunServeL3Async(configuration, options, output, error, cancellationToken).ConfigureAwait(false);
        }

        var created = await ServerHost.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!created.Succeeded)
        {
            WriteDiagnostics(error, created.Diagnostics);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        await using var host = created.Host!;
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ServerHostStartException exception)
        {
            WriteDiagnostics(error, [exception.Diagnostic]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        var status = host.GetStatus();
        output.WriteLine("serve: listening");
        foreach (var listener in status.Listeners)
        {
            output.WriteLine("listener: id=" + listener.Id + " address=" + listener.ListenAddress +
                " port=" + listener.ListenPort.ToString(CultureInfo.InvariantCulture) +
                " http=" + string.Join(",", listener.HttpProtocols));
        }
        output.WriteLine("tls: " + string.Join(", ", status.TlsProtocols));
        output.WriteLine("mode: " + status.Mode.ToString().ToLowerInvariant());
        WriteFastTcpBootstrapLine(output, options, configuration);
        WriteFastTcpRawLine(output, options);
        WriteCertificateLine(output, status.Certificate, status.AntiDetectionEligible);
        foreach (var warning in status.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        Flush(output, error);

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            output.WriteLine("serve: stopping");
            Flush(output, error);
        }

        try
        {
            await host.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var diagnostic = new HostDiagnostic(HostErrorCodes.StopFailed, "$.listeners",
                "The HTTPS server could not be stopped (" + exception.GetType().Name + ").");
            WriteDiagnostics(error, [diagnostic]);
            Flush(output, error);
            return 1;
        }

        output.WriteLine("serve: stopped");
        Flush(output, error);
        return 0;
    }

    private static async Task<int> RunServeThinAsync(
        ServerConfig configuration, ServerHostOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        QuicStreamConfiguredOptions configured = await QuicStreamServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!configured.Succeeded)
        {
            WriteDiagnostics(error, configured.Diagnostics);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        QuicStreamServerHost host;
        try
        {
            host = await QuicStreamServerHost.StartAsync(configuration, configured.Options!, options, cancellationToken).ConfigureAwait(false);
        }
        catch (ServerHostStartException exception)
        {
            WriteDiagnostics(error, [exception.Diagnostic]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (Exception exception) when (exception is PlatformNotSupportedException or NotSupportedException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamRuntimeUnavailable, "$",
                "The HTTP/3 exit native runtime is unavailable; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (ArgumentException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "The HTTP/3 exit cover options were rejected; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (InvalidOperationException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$",
                "The HTTP/3 exit server host could not be composed; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        await using QuicStreamServerHost ownedHost = host;
        var status = host.Host.GetStatus();
        output.WriteLine("serve: listening");
        foreach (var listener in status.Listeners)
        {
            output.WriteLine("listener: id=" + listener.Id + " address=" + listener.ListenAddress +
                " port=" + listener.ListenPort.ToString(CultureInfo.InvariantCulture) +
                " http=" + string.Join(",", listener.HttpProtocols));
        }
        output.WriteLine("carrier: " + QuicStreamServerConfiguration.CarrierName);
        output.WriteLine("profile: http3Exit");
        output.WriteLine("http3-exit: address=" + SingleLine(host.TunnelEndpoint.Address.ToString()) +
            " port=" + host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=h3 tls=TLS 1.3");
        output.WriteLine("tls: " + string.Join(", ", status.TlsProtocols));
        output.WriteLine("mode: " + status.Mode.ToString().ToLowerInvariant());
        WriteCertificateLine(output, status.Certificate, status.AntiDetectionEligible);
        foreach (var warning in status.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        Flush(output, error);

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            output.WriteLine("serve: stopping");
            Flush(output, error);
        }

        try
        {
            await host.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var diagnostic = new HostDiagnostic(HostErrorCodes.StopFailed, "$.quicStream",
                "The HTTP/3 exit server could not be stopped (" + exception.GetType().Name + ").");
            WriteDiagnostics(error, [diagnostic]);
            Flush(output, error);
            return 1;
        }

        output.WriteLine("serve: stopped");
        Flush(output, error);
        return 0;
    }

    private static async Task<int> RunServeStreamCoreAsync(
        ServerConfig configuration, ServerHostOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        StreamCoreConfiguredSettings configured = await StreamCoreServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!configured.Succeeded)
        {
            WriteDiagnostics(error, configured.Diagnostics);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        StreamCoreServerHost host;
        try
        {
            host = await StreamCoreServerHost.StartAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        }
        catch (ServerHostStartException exception)
        {
            WriteDiagnostics(error, [exception.Diagnostic]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (ArgumentException exception)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "The StreamCore listener options were rejected; no listener was started. " + SingleLine(exception.Message))]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (InvalidOperationException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$",
                "The StreamCore server host could not be composed; no thin listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (System.Net.Sockets.SocketException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$.quicStream",
                "The StreamCore shared UDP listener could not be bound; no thin listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        await using StreamCoreServerHost ownedHost = host;
        var status = host.Host.GetStatus();
        output.WriteLine("serve: listening");
        foreach (var listener in status.Listeners)
        {
            output.WriteLine("listener: id=" + listener.Id + " address=" + listener.ListenAddress +
                " port=" + listener.ListenPort.ToString(CultureInfo.InvariantCulture) +
                " http=" + string.Join(",", listener.HttpProtocols));
        }
        output.WriteLine("carrier: " + StreamCoreServerConfiguration.CarrierName);
        output.WriteLine("profile: streamCore");
        output.WriteLine("streamcore: address=" + SingleLine(host.TunnelEndpoint.Address.ToString()) +
            " port=" + host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=" + StreamCoreServerConfiguration.AlpnText + " tls=TLS 1.3" +
            " tlsBackend=" + configuration.QuicStream?.TlsBackend.ToString().ToLowerInvariant());
        if (host.TlsTcpFallbackEndpoint is { } fallbackEndpoint)
        {
            output.WriteLine("tcp-fallback: carrier=" + TlsTcpServerConfiguration.CarrierName +
                " address=" + SingleLine(fallbackEndpoint.Address.ToString()) +
                " port=" + fallbackEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
                " alpn=" + TlsTcpServerConfiguration.AlpnText +
                " tls=TLS 1.3 udpExit=none");
        }
        else
        {
            output.WriteLine("tcp-fallback: disabled");
        }
        output.WriteLine("tls: " + string.Join(", ", status.TlsProtocols));
        output.WriteLine("mode: " + status.Mode.ToString().ToLowerInvariant());
        WriteCertificateLine(output, status.Certificate, status.AntiDetectionEligible);
        WriteFastTcpBootstrapLine(output, host.Host.Options, configuration);
        WriteFastTcpRawLine(output, host.Host.Options);
        foreach (var warning in status.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        foreach (var warning in host.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        Flush(output, error);

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            output.WriteLine("serve: stopping");
            Flush(output, error);
        }

        try
        {
            await host.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var diagnostic = new HostDiagnostic(HostErrorCodes.StopFailed, "$.quicStream",
                "The StreamCore server could not be stopped (" + exception.GetType().Name + ").");
            WriteDiagnostics(error, [diagnostic]);
            Flush(output, error);
            return 1;
        }

        output.WriteLine("serve: stopped");
        Flush(output, error);
        return 0;
    }

    private static async Task<int> RunServeTlsTcpAsync(
        ServerConfig configuration, ServerHostOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        TlsTcpConfiguredSettings configured = await TlsTcpServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!configured.Succeeded)
        {
            WriteDiagnostics(error, configured.Diagnostics);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        TlsTcpServerHost host;
        try
        {
            host = await TlsTcpServerHost.StartAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        }
        catch (ServerHostStartException exception)
        {
            WriteDiagnostics(error, [exception.Diagnostic]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (ArgumentException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "The TLS-TCP listener options were rejected; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (InvalidOperationException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$",
                "The TLS-TCP server host could not be composed; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (System.Net.Sockets.SocketException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$.quicStream",
                "The TLS-TCP listener could not be bound; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        await using TlsTcpServerHost ownedHost = host;
        var status = host.Host.GetStatus();
        output.WriteLine("serve: listening");
        foreach (var listener in status.Listeners)
        {
            output.WriteLine("listener: id=" + listener.Id + " address=" + listener.ListenAddress +
                " port=" + listener.ListenPort.ToString(CultureInfo.InvariantCulture) +
                " http=" + string.Join(",", listener.HttpProtocols));
        }
        output.WriteLine("carrier: " + TlsTcpServerConfiguration.CarrierName);
        output.WriteLine("profile: tlsTcp");
        output.WriteLine("tls-tcp: address=" + SingleLine(host.TunnelEndpoint.Address.ToString()) +
            " port=" + host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=" + TlsTcpServerConfiguration.AlpnText + " tls=TLS 1.3 udpExit=none");
        output.WriteLine("tls: " + string.Join(", ", status.TlsProtocols));
        output.WriteLine("mode: " + status.Mode.ToString().ToLowerInvariant());
        WriteCertificateLine(output, status.Certificate, status.AntiDetectionEligible);
        foreach (var warning in status.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        Flush(output, error);

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            output.WriteLine("serve: stopping");
            Flush(output, error);
        }

        try
        {
            await host.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            var diagnostic = new HostDiagnostic(HostErrorCodes.StopFailed, "$.quicStream",
                "The TLS-TCP server could not be stopped (" + exception.GetType().Name + ").");
            WriteDiagnostics(error, [diagnostic]);
            Flush(output, error);
            return 1;
        }

        output.WriteLine("serve: stopped");
        Flush(output, error);
        return 0;
    }

    private static async Task<int> RunServeL3Async(
        ServerConfig configuration, ServerHostOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        L3ServerConfiguredOptions configured = await L3ServerConfiguration.CreateAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        if (!configured.Succeeded)
        {
            WriteDiagnostics(error, configured.Diagnostics);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        L3ServerHost host;
        try
        {
            host = await L3ServerHost.StartAsync(configuration, options, cancellationToken).ConfigureAwait(false);
        }
        catch (ServerHostStartException exception)
        {
            WriteDiagnostics(error, [exception.Diagnostic]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (MsQuicHostRuntimeException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.L3RuntimeUnavailable, "$",
                "The QUIC-L3 native MsQuic runtime is unavailable; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (PlatformNotSupportedException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.L3PlatformUnsupported, "$.l3",
                "The kernel L3 gateway backend is not available on this platform; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (ArgumentException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.L3OptionsInvalid, "$.l3",
                "The L3 gateway/listener options were rejected; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.L3StartFailed, "$",
                "The QUIC-L3 host could not be composed (" + exception.GetType().Name + "); no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }

        await using L3ServerHost ownedHost = host;
        var status = host.Host.GetStatus();
        output.WriteLine("serve: listening");
        foreach (var listener in status.Listeners)
        {
            output.WriteLine("listener: id=" + listener.Id + " address=" + listener.ListenAddress +
                " port=" + listener.ListenPort.ToString(CultureInfo.InvariantCulture) +
                " http=" + string.Join(",", listener.HttpProtocols));
        }
        output.WriteLine("carrier: " + L3ServerConfiguration.CarrierName);
        output.WriteLine("quic-l3: address=" + SingleLine(host.TunnelEndpoint.Address.ToString()) +
            " port=" + host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=" + L3ServerConfiguration.AlpnText +
            " tls=TLS 1.3");
        output.WriteLine("tls: " + string.Join(", ", status.TlsProtocols));
        output.WriteLine("mode: " + status.Mode.ToString().ToLowerInvariant());
        WriteCertificateLine(output, status.Certificate, status.AntiDetectionEligible);
        foreach (var warning in status.Warnings) output.WriteLine("warning: " + SingleLine(warning));
        Flush(output, error);

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            output.WriteLine("serve: stopping");
            Flush(output, error);
        }

        try
        {
            await host.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.StopFailed, "$.l3",
                "The QUIC-L3 server/gateway could not be stopped cleanly (" + exception.GetType().Name + ").")]);
            Flush(output, error);
            return 1;
        }

        output.WriteLine("serve: stopped");
        Flush(output, error);
        return 0;
    }

    private static void WriteCertificateLine(TextWriter output, CertificateStatus certificate, bool antiDetectionEligible)
    {
        output.WriteLine("certificate: source=" + SingleLine(certificate.SourceName) +
            " trust=" + (certificate.TrustLevel?.ToString() ?? "unknown") +
            " highRiskSelfSigned=" + (certificate.HighRiskSelfSignedInUse ? "true" : "false") +
            " antiDetectionEligible=" + (antiDetectionEligible ? "true" : "false"));
    }

    private static void WriteDiagnostics(TextWriter error, IReadOnlyList<HostDiagnostic> diagnostics)
    {
        foreach (var diagnostic in diagnostics)
        {
            error.WriteLine("error: " + diagnostic.Code + " [" + SingleLine(diagnostic.Path) + "]: " + SingleLine(diagnostic.Message));
        }
    }

    private static string SingleLine(string? value)
        => (value ?? string.Empty).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);

    private static bool IsHelp(string value) => value is "--help" or "-h";

    private static void WriteUsage(TextWriter error)
    {
        error.Write(Usage);
        error.Flush();
    }

    private static void Flush(TextWriter output, TextWriter error)
    {
        output.Flush();
        error.Flush();
    }

    private static void WriteFastTcpBootstrapLine(TextWriter output, ServerHostOptions options, ServerConfig? configuration = null)
    {
        if (options.FastTcpBootstrap is not { } bootstrap)
        {
            if (options.FastTcpRaw is null || configuration?.QuicStream is not { } configured) return;
            output.WriteLine("fasttcp-bootstrap: targetPort=" + (options.FastTcpRaw.Port ?? configured.Port).ToString(CultureInfo.InvariantCulture) +
                " path=" + FastTcpBootstrapEndpoint.DefaultPath + " tls=TLS 1.3 bearerStore=configured auto=true");
            return;
        }
        output.WriteLine("fasttcp-bootstrap: targetPort=" + bootstrap.TargetPort.ToString(CultureInfo.InvariantCulture) +
            " path=" + SingleLine(bootstrap.Path) + " tls=TLS 1.3" +
            (bootstrap.AutoMounted ? " bearerStore=configured auto=true"
                : " bearerStore=" + (bootstrap.BearerTokenStore is null ? "in-memory" : "shared")));
    }

    private static void WriteFastTcpRawLine(TextWriter output, ServerHostOptions options)
    {
        if (options.FastTcpRaw is not { } raw) return;
        string device = raw.Device.LinuxTunInterface is not null
            ? "linux-tun interface=" + SingleLine(raw.Device.LinuxTunInterface)
            : raw.Optional
                ? "windivert supply=bundled-or-configured filter=" + SingleLine(raw.Device.WinDivertFilter ?? "derived")
                : "windivert supply=" + (raw.Device.WinDivertDllPath is null ? "bundled" : "operator-provided") +
                  " filter=" + (string.IsNullOrWhiteSpace(raw.Device.WinDivertFilter) ? "auto" : "explicit");
        output.WriteLine("fasttcp-raw: device=" + device + " cover=real-kestrel tls=TLS 1.3 recordLook=on" +
            " port=" + (raw.Port is int port ? port.ToString(CultureInfo.InvariantCulture) : "quicStream") +
            " mtu=" + raw.MtuBytes.ToString(CultureInfo.InvariantCulture) +
            " maxSessions=" + raw.MaxConcurrentSessions.ToString(CultureInfo.InvariantCulture) +
            " protocolProfile=" + (raw.ProtocolProfile == FastTcpRawProtocolProfile.LossyWan ? "lossy-wan" : "default"));
    }
    private static ServerHostFastTcpBootstrapOptions CreateFastTcpBootstrapOptions(ParsedCommandLine parsed, int bootstrapPort)
    {
        string envName = parsed.FastTcpBootstrapKeyEnv ?? throw new ArgumentException("--fasttcp-bootstrap-port requires --fasttcp-bootstrap-key-env <name>.");
        string? keyText = Environment.GetEnvironmentVariable(envName);
        if (!TryDecodeBootstrapKey(keyText, out byte[] key))
            throw new ArgumentException("The bootstrap authority key environment variable is missing or is not a valid base64/base64url/hex value of at least 32 bytes.");
        IBearerTokenStore? store = parsed.FastTcpBootstrapTokenStore is null ? null : new JsonFileBearerTokenStore(parsed.FastTcpBootstrapTokenStore);
        return new ServerHostFastTcpBootstrapOptions
        {
            Authority = new FastTcpBootstrapTokenAuthority(key),
            TargetPort = bootstrapPort,
            BearerTokenStore = store,
        };
    }

    private static bool TryDecodeBootstrapKey(string? text, out byte[] key) => TryDecodeKey(text, 32, out key);

    private static bool TryDecodeKey(string? text, int minimumBytes, out byte[] key)
    {
        key = [];
        if (string.IsNullOrWhiteSpace(text)) return false;
        string value = text.Trim();
        if (value.StartsWith("base64:", StringComparison.OrdinalIgnoreCase)) value = value["base64:".Length..];
        if (value.StartsWith("hex:", StringComparison.OrdinalIgnoreCase)) value = value["hex:".Length..];
        if (value.Length >= minimumBytes * 2 && value.Length % 2 == 0)
        {
            bool hex = true;
            foreach (char c in value)
            {
                if (!Uri.IsHexDigit(c)) { hex = false; break; }
            }
            if (hex)
            {
                key = Convert.FromHexString(value);
                return key.Length >= minimumBytes;
            }
        }
        string normalized = value.Replace('-', '+').Replace('_', '/');
        int remainder = normalized.Length % 4;
        if (remainder == 2) normalized += "==";
        else if (remainder == 3) normalized += "=";
        else if (remainder != 0) return false;
        try { key = Convert.FromBase64String(normalized); }
        catch (FormatException) { return false; }
        return key.Length >= minimumBytes;
    }

    private static bool TryParseOptions(ReadOnlySpan<string> args, ParsedCommandLine parsed, out string error)
    {
        error = string.Empty;
        for (var index = 0; index < args.Length; index++)
        {
            var argument = args[index];
            switch (argument)
            {
                case "--help":
                case "-h":
                    parsed.HelpRequested = true;
                    return true;
                case "--config":
                    if (!TryTakeValue(args, ref index, "--config", out var configPath))
                    {
                        error = "--config requires a non-empty file path.";
                        return false;
                    }
                    if (parsed.ConfigPath is not null)
                    {
                        error = "--config may be specified only once.";
                        return false;
                    }
                    parsed.ConfigPath = configPath;
                    break;
                case "--secret-file-root":
                    if (!TryTakeValue(args, ref index, "--secret-file-root", out var root))
                    {
                        error = "--secret-file-root requires a non-empty directory.";
                        return false;
                    }
                    if (parsed.SecretFileRoot is not null)
                    {
                        error = "--secret-file-root may be specified only once.";
                        return false;
                    }
                    parsed.SecretFileRoot = root;
                    break;
                case "--allow-external-certificate-files":
                    parsed.AllowExternalCertificateFiles = true;
                    break;
                case "--tls12-compatibility":
                    parsed.Tls12Compatibility = true;
                    break;
                case "--ephemeral-ports-for-testing":
                    parsed.EphemeralPortsForTesting = true;
                    break;
                case "--streamcore-rate-control":
                    if (!TryTakeValue(args, ref index, "--streamcore-rate-control", out var rateModeValue))
                    {
                        error = "--streamcore-rate-control requires fate, brutal or bbr.";
                        return false;
                    }
                    if (parsed.StreamCoreRateControl is not null)
                    {
                        error = "--streamcore-rate-control may be specified only once.";
                        return false;
                    }
                    if (!TryParseStreamCoreRateMode(rateModeValue, out RateControlMode rateMode))
                    {
                        error = "--streamcore-rate-control must be fate, brutal or bbr.";
                        return false;
                    }
                    parsed.StreamCoreRateControl = rateMode;
                    break;
                case "--streamcore-rate-mbps":
                    if (!TryTakeValue(args, ref index, "--streamcore-rate-mbps", out var rateMbpsValue))
                    {
                        error = "--streamcore-rate-mbps requires a rate in (0, 100000].";
                        return false;
                    }
                    if (parsed.StreamCoreRateMbps is not null)
                    {
                        error = "--streamcore-rate-mbps may be specified only once.";
                        return false;
                    }
                    if (!double.TryParse(rateMbpsValue, NumberStyles.Float, CultureInfo.InvariantCulture, out double rateMbps) ||
                        !double.IsFinite(rateMbps) || !(rateMbps > 0) || rateMbps > 100000)
                    {
                        error = "--streamcore-rate-mbps must be a finite number in (0, 100000].";
                        return false;
                    }
                    parsed.StreamCoreRateMbps = rateMbps;
                    break;
                case "--streamcore-udp-offload":
                    if (parsed.StreamCoreUdpOffload)
                    {
                        error = "--streamcore-udp-offload may be specified only once.";
                        return false;
                    }
                    parsed.StreamCoreUdpOffload = true;
                    break;
                case "--fasttcp-bootstrap-port":
                    if (!TryTakeValue(args, ref index, "--fasttcp-bootstrap-port", out var bootstrapPortValue) ||
                        !int.TryParse(bootstrapPortValue, NumberStyles.None, CultureInfo.InvariantCulture, out int bootstrapPort) ||
                        bootstrapPort is < 1 or > 65535)
                    {
                        error = "--fasttcp-bootstrap-port requires a port in 1..65535.";
                        return false;
                    }
                    if (parsed.FastTcpBootstrapPort is not null)
                    {
                        error = "--fasttcp-bootstrap-port may be specified only once.";
                        return false;
                    }
                    parsed.FastTcpBootstrapPort = bootstrapPort;
                    break;
                case "--fasttcp-bootstrap-key-env":
                    if (!TryTakeValue(args, ref index, "--fasttcp-bootstrap-key-env", out var bootstrapKeyEnv))
                    {
                        error = "--fasttcp-bootstrap-key-env requires a non-empty environment variable name.";
                        return false;
                    }
                    if (parsed.FastTcpBootstrapKeyEnv is not null)
                    {
                        error = "--fasttcp-bootstrap-key-env may be specified only once.";
                        return false;
                    }
                    parsed.FastTcpBootstrapKeyEnv = bootstrapKeyEnv;
                    break;
                case "--fasttcp-raw-linux-tun":
                    if (!TryTakeValue(args, ref index, "--fasttcp-raw-linux-tun", out var rawTun))
                    { error = "--fasttcp-raw-linux-tun requires a TUN interface name."; return false; }
                    if (parsed.FastTcpRawLinuxTun is not null) { error = "--fasttcp-raw-linux-tun may be specified only once."; return false; }
                    parsed.FastTcpRawLinuxTun = rawTun;
                    break;
                case "--fasttcp-raw-windivert-dir":
                    if (!TryTakeValue(args, ref index, "--fasttcp-raw-windivert-dir", out var rawWinDivert))
                    { error = "--fasttcp-raw-windivert-dir requires a WinDivert.dll path or directory."; return false; }
                    if (parsed.FastTcpRawWinDivertDir is not null) { error = "--fasttcp-raw-windivert-dir may be specified only once."; return false; }
                    parsed.FastTcpRawWinDivertDir = rawWinDivert;
                    break;
                case "--fasttcp-raw-windivert-filter":
                    if (!TryTakeValue(args, ref index, "--fasttcp-raw-windivert-filter", out var rawFilter))
                    { error = "--fasttcp-raw-windivert-filter requires a non-empty WinDivert filter."; return false; }
                    if (parsed.FastTcpRawWinDivertFilter is not null) { error = "--fasttcp-raw-windivert-filter may be specified only once."; return false; }
                    parsed.FastTcpRawWinDivertFilter = rawFilter;
                    break;
                case "--fasttcp-raw-key-env":
                    if (!TryTakeValue(args, ref index, "--fasttcp-raw-key-env", out var rawKeyEnv))
                    { error = "--fasttcp-raw-key-env requires a non-empty environment variable name."; return false; }
                    if (parsed.FastTcpRawKeyEnv is not null) { error = "--fasttcp-raw-key-env may be specified only once."; return false; }
                    parsed.FastTcpRawKeyEnv = rawKeyEnv;
                    break;
                case "--fasttcp-raw-port":
                    if (!TryTakeValue(args, ref index, "--fasttcp-raw-port", out var rawPortText))
                    { error = "--fasttcp-raw-port requires a TCP port in 1..65535."; return false; }
                    if (parsed.FastTcpRawPort is not null) { error = "--fasttcp-raw-port may be specified only once."; return false; }
                    if (!int.TryParse(rawPortText, NumberStyles.None, CultureInfo.InvariantCulture, out int rawPortValue) || rawPortValue is < 1 or > 65535)
                    { error = "--fasttcp-raw-port requires a TCP port in 1..65535."; return false; }
                    parsed.FastTcpRawPort = rawPortValue;
                    break;
                case "--fasttcp-raw-protocol-profile":
                    if (!TryTakeValue(args, ref index, "--fasttcp-raw-protocol-profile", out var rawProfile))
                    { error = "--fasttcp-raw-protocol-profile requires default or lossy-wan."; return false; }
                    if (parsed.FastTcpRawProtocolProfile is not null) { error = "--fasttcp-raw-protocol-profile may be specified only once."; return false; }
                    if (rawProfile == "default") parsed.FastTcpRawProtocolProfile = FastTcpRawProtocolProfile.Default;
                    else if (rawProfile == "lossy-wan") parsed.FastTcpRawProtocolProfile = FastTcpRawProtocolProfile.LossyWan;
                    else { error = "--fasttcp-raw-protocol-profile must be default or lossy-wan."; return false; }
                    break;
                case "--fasttcp-bootstrap-token-store":
                    if (!TryTakeValue(args, ref index, "--fasttcp-bootstrap-token-store", out var bootstrapStore))
                    {
                        error = "--fasttcp-bootstrap-token-store requires a non-empty directory.";
                        return false;
                    }
                    if (parsed.FastTcpBootstrapTokenStore is not null)
                    {
                        error = "--fasttcp-bootstrap-token-store may be specified only once.";
                        return false;
                    }
                    parsed.FastTcpBootstrapTokenStore = bootstrapStore;
                    break;
                default:
                    error = "unknown option.";
                    return false;
            }
        }
        if (parsed.StreamCoreRateControl is null && parsed.StreamCoreRateMbps is not null)
        {
            error = "--streamcore-rate-mbps requires --streamcore-rate-control brutal.";
            return false;
        }
        if (parsed.StreamCoreRateControl == RateControlMode.Brutal && parsed.StreamCoreRateMbps is null)
        {
            error = "--streamcore-rate-control brutal requires --streamcore-rate-mbps <n>.";
            return false;
        }
        if (parsed.StreamCoreRateControl is not null && parsed.StreamCoreRateControl != RateControlMode.Brutal && parsed.StreamCoreRateMbps is not null)
        {
            error = "--streamcore-rate-mbps is valid only with --streamcore-rate-control brutal.";
            return false;
        }
        if ((parsed.FastTcpBootstrapKeyEnv is not null || parsed.FastTcpBootstrapTokenStore is not null) && parsed.FastTcpBootstrapPort is null)
        {
            error = "--fasttcp-bootstrap-key-env and --fasttcp-bootstrap-token-store require --fasttcp-bootstrap-port <port>.";
            return false;
        }
        if (parsed.FastTcpBootstrapPort is not null && parsed.FastTcpBootstrapKeyEnv is null)
        {
            error = "--fasttcp-bootstrap-port requires --fasttcp-bootstrap-key-env <name>.";
            return false;
        }
        bool hasExplicitRawDevice = parsed.FastTcpRawLinuxTun is not null || parsed.FastTcpRawWinDivertDir is not null;
        bool hasRawOption = hasExplicitRawDevice || parsed.FastTcpRawKeyEnv is not null || parsed.FastTcpRawWinDivertFilter is not null || parsed.FastTcpRawProtocolProfile is not null || parsed.FastTcpRawPort is not null;
        if (parsed.FastTcpRawLinuxTun is not null && parsed.FastTcpRawWinDivertDir is not null)
        {
            error = "--fasttcp-raw-linux-tun and --fasttcp-raw-windivert-dir are mutually exclusive.";
            return false;
        }
        bool implicitBundledWinDivert = OperatingSystem.IsWindows() && !hasExplicitRawDevice && parsed.FastTcpRawKeyEnv is not null;
        bool hasRawDevice = hasExplicitRawDevice || implicitBundledWinDivert;
        if (parsed.FastTcpRawWinDivertFilter is not null && parsed.FastTcpRawWinDivertDir is null && !implicitBundledWinDivert)
        {
            error = OperatingSystem.IsWindows()
                ? "--fasttcp-raw-windivert-filter requires --fasttcp-raw-key-env <name> when no --fasttcp-raw-windivert-dir <path> is given."
                : "--fasttcp-raw-windivert-filter requires --fasttcp-raw-windivert-dir <path>.";
            return false;
        }
        if (hasRawOption && !hasRawDevice)
        {
            error = parsed.FastTcpRawKeyEnv is not null
                ? "--fasttcp-raw-key-env requires --fasttcp-raw-linux-tun <if> or --fasttcp-raw-windivert-dir <path>."
                : "--fasttcp-raw-* options require --fasttcp-raw-linux-tun <if> or --fasttcp-raw-windivert-dir <path>.";
            return false;
        }
        if (hasRawDevice && parsed.FastTcpRawKeyEnv is null)
        {
            error = "--fasttcp-raw-* requires --fasttcp-raw-key-env <name>.";
            return false;
        }
        return true;
    }

    private static bool TryParseStreamCoreRateMode(string value, out RateControlMode mode)
    {
        switch (value.ToLowerInvariant())
        {
            case "fate": mode = RateControlMode.Fate; return true;
            case "brutal": mode = RateControlMode.Brutal; return true;
            case "bbr": mode = RateControlMode.Bbr; return true;
            default: mode = RateControlMode.Fate; return false;
        }
    }

    private static bool TryTakeValue(ReadOnlySpan<string> args, ref int index, string option, out string value)
    {
        value = string.Empty;
        if (index + 1 >= args.Length) return false;
        var candidate = args[index + 1];
        if (string.IsNullOrWhiteSpace(candidate)) return false;
        value = candidate;
        index++;
        return true;
    }

    private sealed class ParsedCommandLine
    {
        public string? ConfigPath { get; set; }
        public string? SecretFileRoot { get; set; }
        public bool AllowExternalCertificateFiles { get; set; }
        public bool Tls12Compatibility { get; set; }
        public bool EphemeralPortsForTesting { get; set; }
        public RateControlMode? StreamCoreRateControl { get; set; }
        public double? StreamCoreRateMbps { get; set; }
        public bool StreamCoreUdpOffload { get; set; }
        public int? FastTcpBootstrapPort { get; set; }
        public string? FastTcpBootstrapKeyEnv { get; set; }
        public string? FastTcpBootstrapTokenStore { get; set; }
        public string? FastTcpRawLinuxTun { get; set; }
        public string? FastTcpRawWinDivertDir { get; set; }
        public string? FastTcpRawWinDivertFilter { get; set; }
        public string? FastTcpRawKeyEnv { get; set; }
        public FastTcpRawProtocolProfile? FastTcpRawProtocolProfile { get; set; }
        public int? FastTcpRawPort { get; set; }
        public bool HelpRequested { get; set; }
    }
}
