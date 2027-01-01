using System.Globalization;
using System.Security;
using Lingran.Config;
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
        "  --quic-fec                          Explicitly enable the opt-in QUIC-FEC/1 ALPN and TCP CDRL profile\n" +
        "  --no-quic-fec                       Explicitly disable QUIC-FEC/1 even if quicStream.fec.enabled is true\n" +
        "  --streamcore-rate-control <fate|brutal|bbr>  Explicit StreamCoreV1 rate-control strategy (default fate)\n" +
        "  --streamcore-rate-mbps <n>          Fixed StreamCoreV1 send rate in Mbps for brutal mode, 0 < n <= 100000\n" +
        "  QUIC-FEC/1 tuning flags (optional; keep config/default values when omitted):\n" +
        QuicFecCommandLine.HelpText +
        UdpFecCommandLine.HelpText +
        "\n" +
        "Windows launcher options (before the command):\n" +
        "  --windows-service <name>            Run serve under the Windows Service Control Manager (SCM)\n" +
        "  --windows-service-log <file>        Append service stdout/stderr to a UTF-8 log file (absolute path)\n" +
        "\n" +
        "  --help, -h                          Show this help\n" +
        "\n" +
        "No ACME issuance is implemented. The host never falls back to plaintext or an upstream site.\n" +
        "A self-signed certificate requires acknowledgeRisk=true and reports HIGH RISK; it is for local development only.\n" +
        "When the server document contains quicStream, serve and check-config validate and use the\n" +
        "QUIC-STREAM/1 TLS 1.3 listener (ALPN ts1-quic-stream/1) beside the cover host.\n" +
        "quicStream.profile=streamCoreV1 selects the explicit StreamCoreV1 carrier instead: one StreamCore+TLS 1.3\n" +
        "session per proxied TCP flow over a shared UDP listener (ALPN ts1-streamcore/1, TS1Q inside TLS, existing\n" +
        "TcpExit allow-list/connector; no mux, HTTP/3 cover, UDP exit, DATAGRAM or QUIC FEC; default stays legacyV0).\n" +
        "quicStream.profile=tlsTcpV1 selects the explicit T1/TLS-TCP carrier: real TCP with TLS 1.3 (ALPN\n" +
        "ts1-tls-tcp/1), TS1Q admission inside TLS and a length-framed credit-windowed mux of TCP exit flows\n" +
        "(existing TcpExit allow-list/connector; no custom TCP header, per-frame ACK/retransmit, UDP exit, DATAGRAM\n" +
        "or QUIC FEC; T1 cannot carry UDP datagrams). Platform Schannel needs TLS 1.3 (Windows 11/Server 2022+).\n" +
        "With the legacyV0 profile, quicStream.tcpFallback=true additionally listens for T1/TLS-TCP on the same\n" +
        "bind IP literal and numeric TCP port, sharing the certificate, bearer store, TCP allow-list and limits\n" +
        "(UDP exits remain on the QUIC listener; enable this on the server when clients set tcpFallback=true).\n" +
        "When it contains l3, they validate and use the explicit QUIC-L3/1 kernel gateway listener\n" +
        "(ALPN ts1-quic-l3/1) beside the cover host on Linux, macOS 14+ or Windows (with an operator-supplied pinned\n" +
        "WinDivert directory in l3.winDivertDllDirectory); unsupported platforms and missing supply fail closed.\n" +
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
                    FileSecretResolver = parsed.SecretFileRoot is null ? null : new FileSecretResolver(parsed.SecretFileRoot),
                }
                : new ServerHostOptions
                {
                    AllowExternalCertificateFiles = parsed.AllowExternalCertificateFiles || suppliedOptions.AllowExternalCertificateFiles,
                    AllowTls12Compatibility = parsed.Tls12Compatibility || suppliedOptions.AllowTls12Compatibility,
                    UseEphemeralPortsForTesting = parsed.EphemeralPortsForTesting || suppliedOptions.UseEphemeralPortsForTesting,
                    StreamCoreRateControlMode = parsed.StreamCoreRateControl ?? suppliedOptions.StreamCoreRateControlMode,
                    StreamCoreBrutalRateMbps = parsed.StreamCoreRateMbps ?? suppliedOptions.StreamCoreBrutalRateMbps,
                    FileSecretResolver = parsed.SecretFileRoot is null ? suppliedOptions.FileSecretResolver : new FileSecretResolver(parsed.SecretFileRoot),
                    EnvironmentSecretResolver = suppliedOptions.EnvironmentSecretResolver,
                    CertificateMaterialProvider = suppliedOptions.CertificateMaterialProvider,
                    LoggerFactory = suppliedOptions.LoggerFactory,
                    Acme = suppliedOptions.Acme,
                    L3GatewayBackendFactory = suppliedOptions.L3GatewayBackendFactory,
                    L3MacOsGatewayBackendFactory = suppliedOptions.L3MacOsGatewayBackendFactory,
                    L3WindowsGatewayBackendFactory = suppliedOptions.L3WindowsGatewayBackendFactory,
                };
            options = suppliedOptions is null
                ? new ServerHostOptions
                {
                    AllowExternalCertificateFiles = parsed.AllowExternalCertificateFiles,
                    AllowTls12Compatibility = parsed.Tls12Compatibility,
                    UseEphemeralPortsForTesting = parsed.EphemeralPortsForTesting,
                    EnableQuicFec = parsed.EnableQuicFec,
                    QuicFec = parsed.QuicFecOverrides,
                    UdpFec = parsed.UdpFecOverrides,
                    StreamCoreRateControlMode = parsed.StreamCoreRateControl,
                    StreamCoreBrutalRateMbps = parsed.StreamCoreRateMbps,
                    FileSecretResolver = parsed.SecretFileRoot is null ? null : new FileSecretResolver(parsed.SecretFileRoot),
                }
                : new ServerHostOptions
                {
                    AllowExternalCertificateFiles = parsed.AllowExternalCertificateFiles || suppliedOptions.AllowExternalCertificateFiles,
                    AllowTls12Compatibility = parsed.Tls12Compatibility || suppliedOptions.AllowTls12Compatibility,
                    UseEphemeralPortsForTesting = parsed.EphemeralPortsForTesting || suppliedOptions.UseEphemeralPortsForTesting,
                    TlsTcpStreamFactory = suppliedOptions.TlsTcpStreamFactory,
                    EnableQuicFec = parsed.EnableQuicFec ?? suppliedOptions.EnableQuicFec,
                    QuicFec = parsed.QuicFecOverrides ?? suppliedOptions.QuicFec,
                    UdpFec = parsed.UdpFecOverrides ?? suppliedOptions.UdpFec,
                    StreamCoreRateControlMode = parsed.StreamCoreRateControl ?? suppliedOptions.StreamCoreRateControlMode,
                    StreamCoreBrutalRateMbps = parsed.StreamCoreRateMbps ?? suppliedOptions.StreamCoreBrutalRateMbps,
                    FileSecretResolver = parsed.SecretFileRoot is null ? suppliedOptions.FileSecretResolver : new FileSecretResolver(parsed.SecretFileRoot),
                    EnvironmentSecretResolver = suppliedOptions.EnvironmentSecretResolver,
                    CertificateMaterialProvider = suppliedOptions.CertificateMaterialProvider,
                    LoggerFactory = suppliedOptions.LoggerFactory,
                    Acme = suppliedOptions.Acme,
                    L3GatewayBackendFactory = suppliedOptions.L3GatewayBackendFactory,
                    L3MacOsGatewayBackendFactory = suppliedOptions.L3MacOsGatewayBackendFactory,
                    L3WindowsGatewayBackendFactory = suppliedOptions.L3WindowsGatewayBackendFactory,
                };
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or SecurityException)
        {
            error.WriteLine("error: --secret-file-root is invalid.");
            return 2;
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
            if (configuration.QuicStream.Profile == QuicStreamProfile.TlsTcpV1)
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
            else if (configuration.QuicStream.Profile == QuicStreamProfile.StreamCoreV1)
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
        if (configured.Profile == QuicStreamProfile.TlsTcpV1)
        {
            output.WriteLine("profile: tlsTcpV1");
            output.WriteLine("carrier: " + TlsTcpServerConfiguration.CarrierName);
            output.WriteLine("tls-tcp: bind=" + SingleLine(configured.Bind) +
                " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
                " alpn=" + TlsTcpServerConfiguration.AlpnText +
                " tls=TLS 1.3" +
                " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentSessions=" + configured.MaxConcurrentSessions.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentFlowsPerConnection=" + configured.MaxConcurrentFlowsPerConnection.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentFlows=" + configured.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture) +
                " flowReceiveWindowBytes=" + configured.StreamReceiveBufferBytes.ToString(CultureInfo.InvariantCulture) +
                " udpExit=none");
            return;
        }
        if (configured.Profile == QuicStreamProfile.StreamCoreV1)
        {
            output.WriteLine("profile: streamCoreV1");
            output.WriteLine("carrier: " + StreamCoreServerConfiguration.CarrierName);
            output.WriteLine("streamcore: bind=" + SingleLine(configured.Bind) +
                " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
                " alpn=" + StreamCoreServerConfiguration.AlpnText +
                " tls=TLS 1.3" +
                " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
                " maxConcurrentFlows=" + configured.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture) +
                " tlsBackend=" + configured.TlsBackend.ToString().ToLowerInvariant());
            return;
        }
        bool http3 = configured.Profile == QuicStreamProfile.Http3Exit;
        if (http3) output.WriteLine("profile: http3Exit");
        output.WriteLine("carrier: " + QuicStreamServerConfiguration.CarrierName);
        output.WriteLine("quic-stream: bind=" + SingleLine(configured.Bind) +
            " port=" + configured.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=" + (http3 ? "h3" : QuicStreamServerConfiguration.AlpnText) +
            " tls=TLS 1.3" +
            " allowRules=" + configured.Allow.Length.ToString(CultureInfo.InvariantCulture) +
            " maxConcurrentSessions=" + configured.MaxConcurrentSessions.ToString(CultureInfo.InvariantCulture) +
            " maxConcurrentFlows=" + configured.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture));
        output.WriteLine(QuicFecConfiguration.Describe(configured.Fec, options.EnableQuicFec, options.QuicFec));
        output.WriteLine(UdpFecConfiguration.Describe(configured.UdpFec, options.UdpFec));
        if (configured.TcpFallback)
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
                " flowReceiveWindowBytes=" + configured.StreamReceiveBufferBytes.ToString(CultureInfo.InvariantCulture) +
                " udpExit=none");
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
            if (configuration.QuicStream.Profile == QuicStreamProfile.TlsTcpV1)
                return await RunServeTlsTcpAsync(configuration, options, output, error, cancellationToken).ConfigureAwait(false);
            if (configuration.QuicStream.Profile == QuicStreamProfile.StreamCoreV1)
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
        catch (MsQuicHostRuntimeException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamRuntimeUnavailable, "$",
                "The QUIC-STREAM/1 native runtime is unavailable; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (ArgumentException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "The QUIC-STREAM/1 listener options were rejected; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (InvalidOperationException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$",
                "The QUIC-STREAM/1 server host could not be composed; no thin listener was started.")]);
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
        if (host.IsHttp3Exit) output.WriteLine("profile: http3Exit");
        output.WriteLine("quic-stream: address=" + SingleLine(host.TunnelEndpoint.Address.ToString()) +
            " port=" + host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=" + (host.IsHttp3Exit ? "h3" : QuicStreamServerConfiguration.AlpnText) +
            " tls=TLS 1.3");
        if (host.TlsTcpFallbackEndpoint is { } fallbackEndpoint)
        {
            output.WriteLine("tcp-fallback: carrier=" + TlsTcpServerConfiguration.CarrierName +
                " address=" + SingleLine(fallbackEndpoint.Address.ToString()) +
                " port=" + fallbackEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
                " alpn=" + TlsTcpServerConfiguration.AlpnText +
                " tls=TLS 1.3 udpExit=none");
        }
        output.WriteLine(QuicFecConfiguration.Describe(configuration.QuicStream!.Fec, options.EnableQuicFec, options.QuicFec));
        output.WriteLine(UdpFecConfiguration.Describe(configuration.QuicStream.UdpFec, options.UdpFec));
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
                "The QUIC-STREAM/1 server could not be stopped (" + exception.GetType().Name + ").");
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
                "The StreamCoreV1 listener options were rejected; no listener was started. " + SingleLine(exception.Message))]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (InvalidOperationException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$",
                "The StreamCoreV1 server host could not be composed; no thin listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (System.Net.Sockets.SocketException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$.quicStream",
                "The StreamCoreV1 shared UDP listener could not be bound; no thin listener was started.")]);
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
        output.WriteLine("profile: streamCoreV1");
        output.WriteLine("streamcore: address=" + SingleLine(host.TunnelEndpoint.Address.ToString()) +
            " port=" + host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) +
            " alpn=" + StreamCoreServerConfiguration.AlpnText + " tls=TLS 1.3" +
            " tlsBackend=" + configuration.QuicStream?.TlsBackend.ToString().ToLowerInvariant());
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
                "The StreamCoreV1 server could not be stopped (" + exception.GetType().Name + ").");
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
                "The T1/TLS-TCP listener options were rejected; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (InvalidOperationException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$",
                "The T1/TLS-TCP server host could not be composed; no listener was started.")]);
            output.WriteLine("serve: rejected");
            Flush(output, error);
            return 1;
        }
        catch (System.Net.Sockets.SocketException)
        {
            WriteDiagnostics(error, [new HostDiagnostic(HostErrorCodes.QuicStreamStartFailed, "$.quicStream",
                "The T1/TLS-TCP listener could not be bound; no listener was started.")]);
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
        output.WriteLine("profile: tlsTcpV1");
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
                "The T1/TLS-TCP server could not be stopped (" + exception.GetType().Name + ").");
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
                "The QUIC-L3/1 native MsQuic runtime is unavailable; no listener was started.")]);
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
                "The QUIC-L3/1 host could not be composed (" + exception.GetType().Name + "); no listener was started.")]);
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
                "The QUIC-L3/1 server/gateway could not be stopped cleanly (" + exception.GetType().Name + ").")]);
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
                case "--quic-fec":
                    if (parsed.EnableQuicFec == true)
                    {
                        error = "--quic-fec may be specified only once.";
                        return false;
                    }
                    parsed.EnableQuicFec = true;
                    break;
                case "--no-quic-fec":
                    if (parsed.EnableQuicFec == false)
                    {
                        error = "--no-quic-fec may be specified only once.";
                        return false;
                    }
                    parsed.EnableQuicFec = false;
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
                default:
                {
                    QuicFecOverrides? fecOverrides = parsed.QuicFecOverrides;
                    QuicFecOptionParseResult fecResult = QuicFecCommandLine.TryParse(
                        argument, args, ref index, ref fecOverrides, parsed.QuicFecSeen, out var fecError);
                    parsed.QuicFecOverrides = fecOverrides;
                    if (fecResult == QuicFecOptionParseResult.Parsed) break;
                    if (fecResult == QuicFecOptionParseResult.Error)
                    {
                        error = fecError ?? "invalid QUIC-FEC option.";
                        return false;
                    }
                    UdpFecOverrides? udpFecOverrides = parsed.UdpFecOverrides;
                    QuicFecOptionParseResult udpFecResult = UdpFecCommandLine.TryParse(
                        argument, args, ref index, ref udpFecOverrides, parsed.UdpFecSeen, out var udpFecError);
                    parsed.UdpFecOverrides = udpFecOverrides;
                    if (udpFecResult == QuicFecOptionParseResult.Parsed) break;
                    if (udpFecResult == QuicFecOptionParseResult.Error)
                    {
                        error = udpFecError ?? "invalid QUIC-UDP-FEC option.";
                        return false;
                    }
                    error = "unknown option.";
                    return false;
                }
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
        public bool? EnableQuicFec { get; set; }
        public QuicFecOverrides? QuicFecOverrides { get; set; }
        public HashSet<string> QuicFecSeen { get; } = new(StringComparer.Ordinal);
        public UdpFecOverrides? UdpFecOverrides { get; set; }
        public HashSet<string> UdpFecSeen { get; } = new(StringComparer.Ordinal);
        public RateControlMode? StreamCoreRateControl { get; set; }
        public double? StreamCoreRateMbps { get; set; }
        public bool HelpRequested { get; set; }
    }
}
