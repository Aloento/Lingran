using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Core.Tunneling;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Crypto;
using TsubasaSharp.Tun;
using TsubasaSharp.Transport;
using TsubasaSharp.TunnelHost;
using TsubasaSharp.Carrier;
using TsubasaSharp.Telemetry;
using TsubasaSharp.Telemetry.Report;
using TsubasaSharp.Telemetry.Management;

namespace TsubasaSharp.Cli;

/// <summary>Explicit reconnect CLI overrides, kept nullable so profile reconnect fields seed unspecified values.</summary>
internal sealed record TunReconnectOverrides(
    bool? Enabled = null,
    int? InitialDelayMs = null,
    int? MaxDelayMs = null,
    int? MaxAttempts = null,
    int? AttemptTimeoutMs = null,
    int? HealthCheckIntervalMs = null);

/// <summary>Parsed options of the latest-only raw-IP desktop <c>tun</c> command.</summary>
internal sealed record TunCliOptions(
    string ProfilePath,
    string? PasswordOverride,
    string InterfaceName,
    int Mtu,
    string? JournalPath,
    string? WintunDllPath,
    LinuxDnsBackend LinuxDnsBackend = LinuxDnsBackend.Resolvectl,
    int? RunSeconds = null,
    bool Control = false,
    bool StopOnStdinEof = false,
    TunnelIpv6Policy Ipv6Policy = TunnelIpv6Policy.Auto,
    IPAddress? TunnelAddress = null,
    IPAddress? Ipv6TunnelAddress = null,
    CarrierSelectionMode? Transport = null,
    int Paths = 1,
    string? FecMode = null,
    int? FecRepairs = null,
    int? FecGeneration = null,
    int? FecFlushMs = null,
    bool? Harq = null,
    bool? Reorder = null,
    int? ReorderHoldMs = null,
    int? ReorderDepth = null,
    int? KeepaliveMs = null,
    int? ConnectTimeoutMs = null,
    int? IdleTimeoutMs = null,
    string? MetricsAddress = null,
    TimeSpan? ReportInterval = null,
    bool? ObfsEnabled = null,
    ObfsPrefix? ObfsStyle = null,
    string? LookName = null,
    bool? CongestionControl = null,
    string? ServerList = null,
    int? FecMinRepairs = null,
    double? FecResidualTarget = null,
    bool? PathMtuCalibration = null,
    bool? PathMtuDiscovery = null,
    string? SizingPolicy = null,
    int? MaxWireDatagram = null,
    string? PathMtuWindow = null,
    IReadOnlyList<TunnelCidr>? Routes = null,
    bool ReconnectEnabled = true,
    int ReconnectInitialDelayMs = 1000,
    int ReconnectMaxDelayMs = 30000,
    int ReconnectAttempts = 0,
    int ReconnectTimeoutMs = 30000,
    int ReconnectHealthMs = 2000,
    IPEndPoint? Via = null,
    string? ViaPassword = null,
    bool RoutesReset = false,
    TunReconnectOverrides? ReconnectOverrides = null);

/// <summary>Validated raw-IP tunnel and transport options; owns the derived PSK until disposal.</summary>
internal sealed record TunPreparedOptions : IDisposable
{
    public required RawIpTunnelHostOptions HostOptions { get; init; }
    public required TransportOptions TransportOptions { get; init; }
    public required IPEndPoint ServerEndPoint { get; init; }
    /// <summary>Ordered relay endpoints selected from the profile, or overridden by --server.</summary>
    public required IReadOnlyList<IPEndPoint> ServerEndPoints { get; init; }
    /// <summary>Original host names, ports and typed endpoints for DNS refresh and recovery re-resolution.</summary>
    public required IReadOnlyList<EndpointSpec> ServerSpecs { get; init; }
    public required TunnelIpv6Policy Ipv6Policy { get; init; }
    public required CarrierSelectionMode Transport { get; init; }
    public int Paths { get; init; } = 1;
    public ObfsPrefix ObfsStyle { get; init; } = ObfsPrefix.Off;
    public string? LookName { get; init; }
    /// <summary>Outer relay PSK when --via is used. ServerEndPoints then contains the ordered via endpoints, not the final server.</summary>
    public byte[]? ViaPsk { get; init; }
    public bool UsingVia => ViaPsk is not null;

    public void Dispose()
    {
        if (TransportOptions.Psk is { } psk) CryptographicOperations.ZeroMemory(psk);
        if (ViaPsk is { } viaPsk) CryptographicOperations.ZeroMemory(viaPsk);
    }
}

/// <summary>
/// Foreground latest-only desktop TUN command. It opens a real OS TUN adapter through
/// <see cref="RawIpTunnelHost"/>, owns OS routes/DNS/journal restoration, and exchanges complete raw
/// IPv4/IPv6 packets (TCP, UDP and ICMP) with a server over <see cref="UdpTransportClient"/> using UDP, the
/// unreliable fake-TCP DatagramTcp carrier, or measured auto selection. There is no local TCP stack, no
/// reliable legacy fake-TCP, no TSLV/TSMS path and no server capability negotiation. IPv6 Auto
/// is activated only by an actual gateway-local ICMPv6 echo reply; otherwise the OS IPv6 identity,
/// routes and DNS are rolled back to leak-block routes and reported as blocked.
/// </summary>
internal static class TunCommand
{
    public const int DefaultMtu = RawIpTunnelHostOptions.DefaultMtu;

    public static void WriteHelp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp tun recover [--journal PATH] [--linux-dns-backend resolvectl|resolvconf]");
        writer.WriteLine("       tsubasa-sharp tun --profile PATH [--password PW] [--interface NAME] [--mtu N]");
        writer.WriteLine("           [--address IPv4] [--ipv6-address IPv6] [--ipv6 [auto|off|require]] [--journal PATH]");
        writer.WriteLine("           [--routes CIDR[,CIDR...]|default] [--wintun-dll PATH] [--linux-dns-backend resolvectl|resolvconf]");
        writer.WriteLine("           [--run-seconds N]");
        writer.WriteLine("           [--control] [--stop-on-stdin-eof]");
        writer.WriteLine("           [--metrics ADDRESS] [--report DURATION]");
        writer.WriteLine("           [--transport udp|faketcp|auto] [--paths N] [--fec-repairs N] [--fec-generation N]");
        writer.WriteLine("           [--fec-flush-ms N] [--harq on|off] [--reorder on|off] [--reorder-hold-ms N]");
        writer.WriteLine("           [--reorder-depth N] [--keepalive-ms N] [--connect-timeout-ms N] [--idle-timeout-ms N]");
        writer.WriteLine("           [--fec-min N] [--fec-target FRACTION] [--calibrate on|off] [--pmtu on|off]");
        writer.WriteLine("           [--policy auto|padup|split] [--wire-mtu N] [--window auto|none|LO-HI]");
        writer.WriteLine("           [--cc on|off] [--obfs] [--obfs-prefix none|random|tls] [--look-name NAME]");
        writer.WriteLine("           [--server HOST:PORT[,HOST:PORT...]]");
        writer.WriteLine("           [--reconnect on|off] [--reconnect-initial-delay-ms N] [--reconnect-max-delay-ms N]");
        writer.WriteLine("           [--reconnect-attempts N] [--reconnect-timeout-ms N] [--reconnect-health-ms N]");
        writer.WriteLine("           [--via HOST:PORT --via-password PW]");
        writer.WriteLine("");
        writer.WriteLine("tun recover restores a pending TUN recovery journal without opening a device or transport,");
        writer.WriteLine("holding the same exclusive lock and idempotent platform restore used at host startup.");
        writer.WriteLine("Opens a real OS TUN adapter and pumps complete raw IPv4/IPv6 packets (TCP, UDP, ICMP) over");
        writer.WriteLine("the latest authenticated raw-IP transport over UDP or the unreliable fake-TCP DatagramTcp carrier.");
        writer.WriteLine("This is a Layer 3 VPN, not a local TCP stack or proxy.");
        writer.WriteLine("Ordered relay endpoints come from the profile servers[] list, or --server replaces that list");
        writer.WriteLine("(comma-separated, 1..16 entries). Each host is resolved preferring IPv4, then IPv6 when that");
        writer.WriteLine("is the only resolved family. Bypass routes for all resolved relay addresses are captured with");
        writer.WriteLine("the other OS state. One relay session is active; when it is lost a fresh session is opened on");
        writer.WriteLine("the next server in order, then earlier candidates. Existing streams are not migrated.");
        writer.WriteLine("--reconnect on (default) also re-resolves endpoint names on failure and when the active name");
        writer.WriteLine("moves to another address, applies routes, bypass and DNS again while the TUN device and");
        writer.WriteLine("journal stay in place. Backoff is bounded by --reconnect-initial-delay-ms, --reconnect-max-delay-ms,");
        writer.WriteLine("--reconnect-attempts (0 means unlimited) and --reconnect-timeout-ms; --reconnect-health-ms sets the");
        writer.WriteLine("liveness/DNS poll interval. --reconnect off attempts only the first endpoint once and stops on");
        writer.WriteLine("transport failure; it performs no DNS-change or failover recovery. Profile routes/reconnect seed the host;");
        writer.WriteLine("explicit flags override only the matching values. --routes default clears profile routes and restores the");
        writer.WriteLine("full-tunnel defaults; reconnect off keeps ordered failover off. The profile password comes from its environment");
        writer.WriteLine("variable or --password and is derived into the transport PSK with Argon2id. Profile FEC/HARQ/");
        writer.WriteLine("reorder values configure the latest transport; FEC repair counts above 64 are rejected. Every");
        writer.WriteLine("session uses hybrid post-quantum key establishment; there is no policy switch to disable it.");
        writer.WriteLine("--via HOST:PORT --via-password PW replaces --server and instead joins the final raw-IP relay through an");
        writer.WriteLine("explicit CapCarry chain at this one outer relay (plain or obfuscated UDP). The outer password also");
        writer.WriteLine("comes from TSUBASA_VIA_PASSWORD and must differ from the inner --password; the profile must name one");
        writer.WriteLine("server. Via cannot combine with Look, explicit fake-TCP or a multi-server profile, and uses a single");
        writer.WriteLine("carried outer link with --paths applied when it connects. CapHops reports and session rotation are not");
        writer.WriteLine("available on carried raw-IP sessions. --hop DURATION is rejected: session rotation with continuing streams is not implemented.");
        writer.WriteLine("--transport selects the latest carrier policy (default: the profile carrier). udp uses only UDP.");
        writer.WriteLine("faketcp uses only the raw-TCP-shaped fake-TCP carrier and requires Linux raw sockets with RST");
        writer.WriteLine("suppression (CAP_NET_RAW/CAP_NET_ADMIN) or Windows x64 WinDivert as Administrator. auto prefers UDP");
        writer.WriteLine("and, when fake-TCP is available, attaches it and enables measured carrier selection. Auto tries UDP");
        writer.WriteLine("for half of --connect-timeout-ms, then falls back to a fake-TCP primary within the same budget and");
        writer.WriteLine("keeps probing UDP; auto stays UDP-only when fake-TCP is unavailable. Explicit unsupported fake-TCP");
        writer.WriteLine("fails with the capability reason before any device or OS route is opened. --paths N adds N-1");
        writer.WriteLine("extra local UDP paths to the same session (1..16, default 1); all use the resolved server endpoint.");
        writer.WriteLine("Extra paths require a server UDP listener; the selected carrier policy remains unchanged.");
        writer.WriteLine("--obfs and --obfs-prefix select the latest envelope wrapper, overriding the profile's obfsPrefix.");
        writer.WriteLine("Obfuscated UDP sessions stay on UDP even under --transport auto; obfuscation cannot combine with");
        writer.WriteLine("fake-TCP. --look-name NAME (or a profile lookName) enables the QUIC Look handshake over UDP and");
        writer.WriteLine("cannot combine with obfs. With an explicit --transport fake-tcp, lookName selects TLS-record");
        writer.WriteLine("Look over fake-TCP instead and requires raw fake-TCP privileges. Auto look sessions stay on UDP.");
        writer.WriteLine("Look sessions do not support --paths above 1; obfuscated UDP extra paths use wrapped UDP sockets.");
        writer.WriteLine("The server must enable the matching outer front using the same derived PSK.");
        writer.WriteLine("--fec-repairs, --fec-generation and --fec-flush-ms override the profile transport FEC settings.");
        writer.WriteLine("FEC is adaptive whenever enabled and there is no fixed-mode switch. --fec auto keeps the profile");
        writer.WriteLine("repairs and --fec off disables FEC (and HARQ unless --harq on is rejected explicitly). --harq");
        writer.WriteLine("on|off, --reorder on|off, --reorder-hold-ms and --reorder-depth override profile resequencing.");
        writer.WriteLine("--fec-min sets the adaptive FEC repair floor (0..64) and --fec-target sets its residual loss target");
        writer.WriteLine("as a fraction strictly between 0 and 1. --calibrate on|off enables measured path-MTU calibration;");
        writer.WriteLine("--pmtu on|off enables discovery; --policy auto|padup|split selects how inner packets are sized.");
        writer.WriteLine("--wire-mtu N sets the outer datagram ceiling (128..65507, default 1452); it is distinct from --mtu,");
        writer.WriteLine("which remains the TUN inner MTU (576..1380 by default). --window auto|none clears a profile-pinned");
        writer.WriteLine("drop window; LO-HI pins it within the outer ceiling. Tuning fields not overridden come from the");
        writer.WriteLine("profile's optional tuning object. Pinning a window survives calibration of the wire size.");
        writer.WriteLine("--keepalive-ms, --connect-timeout-ms and --idle-timeout-ms tune session liveness. A hop limit");
        writer.WriteLine("is not a current TransportOptions setting and --hop-limit is rejected. All values are validated");
        writer.WriteLine("before a TUN device or OS route is opened.");
        writer.WriteLine("--cc on enables the experimental upstream-style per-path congestion controller and pacer");
        writer.WriteLine("using delivery-rate, RTT, queue-delay and loss reports with bounded send queues. It is off");
        writer.WriteLine("by default and should be enabled on both peers. STREAM traffic bypasses the app pacer but");
        writer.WriteLine("still counts as carrying traffic.");
        writer.WriteLine("");
        writer.WriteLine("--address sets the unicast IPv4 tunnel identity (default 10.111.222.1, /30).");
        writer.WriteLine("--ipv6-address (or the accepted alias --l3-ipv6-address) sets the unicast IPv6 identity (default");
        writer.WriteLine("fd74:7375:6261::1, /64); it is rejected with --ipv6 off. DNS uses the gateway peers derived from");
        writer.WriteLine("those prefixes. Non-default identities require matching gateway localAddresses and gateway peer");
        writer.WriteLine("addresses in the server config.");
        writer.WriteLine("");
        writer.WriteLine("--ipv6 auto (default) installs the IPv6 identity, routes and DNS, then probes the gateway-local");
        writer.WriteLine("ICMPv6 echo address derived from the IPv6 prefix (/64 peer). Only a valid echo reply activates");
        writer.WriteLine("IPv6. On timeout or silent drop, IPv6 address/routes/DNS are rolled back and leak-block routes");
        writer.WriteLine("are installed; IPv4 continues and the ready event reports ipv6=false ipv6Status=blocked. With");
        writer.WriteLine("an IPv6-only server endpoint the bypass route cannot survive that rollback, so tun fails and");
        writer.WriteLine("restores OS state rather than continuing blackholed. --ipv6 require fails startup and restores");
        writer.WriteLine("OS state when the probe is unanswered. --ipv6 off never offers or sends IPv6; it installs");
        writer.WriteLine("IPv6 block routes and reports ipv6Status=disabled. A bare --ipv6 means auto. No server");
        writer.WriteLine("capability negotiation is implied; reachability is measured by the echo reply. MTU defaults");
        writer.WriteLine("to 1380 and is 1280..1380 for auto/require, 576..1380 only with --ipv6 off.");
        writer.WriteLine("");
        writer.WriteLine("--routes CIDR[,CIDR...] selects split-tunnel destinations. Only the listed prefixes are sent through");
        writer.WriteLine("the interface; 0.0.0.0/0 or ::/0 selects full IPv4 or IPv6 tunnel. When --routes is omitted the full");
        writer.WriteLine("IPv4 tunnel and the IPv6 half-default block are installed as before. A listed IPv6 route with only IPv4");
        writer.WriteLine("routes is not implied. Split routes add to existing routes; nothing else is captured and moved.");
        writer.WriteLine("The relay endpoint bypass is always pinned through the original upstream path and wins over an equal");
        writer.WriteLine("host route in --routes. Routes are recorded in the journal and removed on restore.");
        writer.WriteLine("");
        writer.WriteLine("The interface defaults to tsubasa0 on Linux/Windows and utun on macOS. --journal overrides the");
        writer.WriteLine("recovery journal. OS address/route/DNS state captured before changes is restored on Ctrl+C,");
        writer.WriteLine("stop or failure. Linux needs CAP_NET_ADMIN/root plus iproute2 and resolvectl or resolvconf;");
        writer.WriteLine("macOS needs root or the networking entitlement and uses utun/ifconfig/route/networksetup.");
        writer.WriteLine("Windows uses Wintun with the bundled driver next to the executable (or --wintun-dll PATH),");
        writer.WriteLine("creates the adapter automatically, and opens an existing adapter when it already exists.");
        writer.WriteLine("");
        writer.WriteLine("--control writes newline-delimited JSON on stdout: ready (command=tun, interface, ipv6,");
        writer.WriteLine("ipv6Mode, ipv6Status=active|blocked|disabled, mtu, l3=true, backend=raw-ip-udp|raw-ip-faketcp|");
        writer.WriteLine("raw-ip-auto, transport=udp|faketcp|auto, activePaths, postQuantum=true, server), stats every 500 ms");
        writer.WriteLine("and front=off|obfs-tls|obfs-random|look-quic|look-tls identifies the active outer front.");
        writer.WriteLine("(timestampMs, activeConnections, totalConnections, bytesUp, bytesDown, packetsUp, packetsDown,");
        writer.WriteLine("ipv6BlockedPackets, droppedPackets, activePaths, effective transport and measured carrier auto state,");
        writer.WriteLine("selected Transport counters and per-path carrier/delivery/loss/RTT measurements), and stopped.");
        writer.WriteLine("Human status lines are used without --control; logs and errors stay on stderr.");
        writer.WriteLine("--run-seconds N (1..86400) stops cleanly after N seconds. Without it tun runs until Ctrl+C;");
        writer.WriteLine("--stop-on-stdin-eof also treats stdin EOF as a graceful stop. No firewall rules are changed.");
        writer.WriteLine("--metrics ADDRESS serves telemetry once the tunnel is running on a loopback HTTP endpoint");
        writer.WriteLine("(127.0.0.1:PORT, [::1]:PORT or localhost:PORT) or unix:PATH: measured JSON at /, Prometheus");
        writer.WriteLine("text at /metrics, liveness at /healthz and readiness at /readyz. The bound address is logged");
        writer.WriteLine("on stderr. --report DURATION prints a link report every interval (for example 30s or 5m;");
        writer.WriteLine("0 disables it). With --control the report goes to stderr so stdout stays JSONL.");
        writer.WriteLine("Errors: E_TUN_OPTIONS_INVALID, E_TUN_SERVER_ADDRESS, E_TUN_CONNECT_FAILED,");
        writer.WriteLine("E_TUN_IPV6_UNAVAILABLE, E_TUN_RUN_FAILED, E_TUN_METRICS_FAILED, E_TUN_STOP_FAILED, E_TUN_RESTORE_PENDING.");
        writer.WriteLine("Exit codes: 0 stopped cleanly, 1 operation failed, 2 usage error.");
    }

    internal static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken,
        Func<string, string?>? environment = null,
        Func<string, IPAddress[]>? resolveHost = null,
        TextReader? standardInput = null,
        ITunnelPlatform? platform = null,
        Func<TunDeviceOptions, ITunDevice>? deviceFactory = null,
        TimeSpan? ipv6ProbeTimeout = null)
    {
        environment ??= static name => Environment.GetEnvironmentVariable(name);
        TunCliOptions parsed = Parse(args);
        await using StdinStopWatcher? stdinWatcher = parsed.StopOnStdinEof
            ? new StdinStopWatcher(standardInput ?? Console.In, cancellationToken, useBlockingConsoleReader: standardInput is null)
            : null;
        CancellationToken operationToken = stdinWatcher?.Token ?? cancellationToken;
        using TunPreparedOptions prepared = await PrepareAsync(parsed, operationToken, resolveHost, environment,
            platform, deviceFactory, ipv6ProbeTimeout).ConfigureAwait(false);
        using CancellationTokenSource? runCancellation = CreateRunCancellation(operationToken, parsed.RunSeconds);
        CancellationToken runToken = runCancellation?.Token ?? operationToken;
        TunCarrierFailover connected;
        try
        {
            connected = await TunCarrierFailover.ConnectAsync(prepared, runToken,
                message => stderr.WriteLine("tsubasa-sharp: " + message),
                (spec, token) => ResolveServerEndPointAsync(spec, token, resolveHost)).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (runToken.IsCancellationRequested)
        {
            return 0;
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"tsubasa-sharp: E_TUN_CONNECT_FAILED: {ServerText(prepared.ServerEndPoint)}: {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
        await using TunCarrierFailover carried = connected;
        if (parsed.Paths > 1)
        {
            try
            {
                await carried.AddAdditionalUdpPathsAsync(parsed.Paths, runToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (runToken.IsCancellationRequested)
            {
                return 0;
            }
            catch (Exception ex)
            {
                stderr.WriteLine($"tsubasa-sharp: E_TUN_CONNECT_FAILED: {prepared.ServerEndPoint}: requested {parsed.Paths} paths: {ex.GetType().Name}: {ex.Message}");
                return 1;
            }
        }

        await using var host = new RawIpTunnelHost(prepared.HostOptions, carried);
        int exitCode = 0;
        bool started = false;
        string activeInterface = prepared.HostOptions.InterfaceName;
        string server = ServerText(prepared.ServerEndPoint);
        using TunControlStream? control = parsed.Control ? new TunControlStream(stdout) : null;
        try
        {
            await host.StartAsync(runToken).ConfigureAwait(false);
            started = true;
            activeInterface = host.EffectiveInterfaceName ?? activeInterface;
            string ipv6Mode = FormatIpv6Mode(parsed.Ipv6Policy);
            string ipv6Status = FormatIpv6Status(host.Ipv6Status);
            if (control is not null)
            {
                control.WriteReady(activeInterface, host.Ipv6Active, server, ipv6Mode, ipv6Status, prepared.HostOptions.Mtu,
                    transport: carried.Transport, backend: carried.Backend, activePaths: carried.Client.GetActivePaths().Count, front: carried.Front);
            }
            else
            {
                stdout.WriteLine($"tun: running interface={activeInterface} state={host.State} l3=true backend={carried.Backend} transport={carried.Transport} front={carried.Front} activePaths={carried.Client.GetActivePaths().Count.ToString(CultureInfo.InvariantCulture)} postQuantum=true ipv6={host.Ipv6Active.ToString().ToLowerInvariant()} ipv6Status={ipv6Status} mtu={prepared.HostOptions.Mtu.ToString(CultureInfo.InvariantCulture)} server={server}");
            }

            if (parsed.Ipv6Policy == TunnelIpv6Policy.Auto && host.Ipv6Status == TunnelIpv6Status.Blocked &&
                prepared.ServerEndPoints.Any(endpoint => endpoint.AddressFamily == AddressFamily.InterNetworkV6))
            {
                stderr.WriteLine("tsubasa-sharp: E_TUN_IPV6_UNAVAILABLE: IPv6 is blocked because the gateway did not answer the reachability probe, but the relay uses an IPv6 endpoint whose bypass route was rolled back. Stopping and restoring OS state.");
                exitCode = 1;
            }
            else
            {
                using var statsCancellation = CancellationTokenSource.CreateLinkedTokenSource(runToken);
                Task stats = control is null ? Task.CompletedTask : PumpControlStatsAsync(host, carried, control, statsCancellation.Token);
                TunObservability? observability = null;
                ClientScorecardObservability? scorecard = null;
                ManagementHost? metricsHost = null;
                using CancellationTokenSource? reportCancellation = parsed.ReportInterval is null ? null : CancellationTokenSource.CreateLinkedTokenSource(runToken);
                Task report = Task.CompletedTask;
                try
                {
                    if (parsed.MetricsAddress is not null || parsed.ReportInterval is not null)
                    {
                        observability = new TunObservability(prepared.TransportOptions, () => carried.Client, () => host.Statistics,
                            () => host.State == TunnelHostState.Running);
                    }
                    if (parsed.ReportInterval is not null)
                        scorecard = new ClientScorecardObservability(() => carried.Client);
                    if (parsed.MetricsAddress is not null)
                    {
                        try
                        {
                            var state = new ManagementState
                            {
                                Snapshot = observability!.Snapshot,
                                Hops = observability.Hops,
                                Health = observability.Health,
                            };
                            metricsHost = ManagementHost.Start(new ManagementRouter(state), new ManagementHostOptions { Address = parsed.MetricsAddress });
                        }
                        catch (Exception ex)
                        {
                            stderr.WriteLine($"tsubasa-sharp: E_TUN_METRICS_FAILED: {ex.Message.ReplaceLineEndings(" ")}");
                            exitCode = 1;
                        }
                        if (metricsHost is not null) stderr.WriteLine($"tsubasa-sharp: metrics listening at {metricsHost.Where}");
                    }
                    if (exitCode == 0 && parsed.ReportInterval is TimeSpan reportInterval)
                    {
                        report = ScorecardRunner.RunAsync(scorecard!.Sample, reportInterval,
                            control is null ? stdout : stderr, reportCancellation!.Token);
                    }
                    if (exitCode == 0)
                    {
                        bool stoppedUnexpectedly = await WaitForHostExitAsync(host, runToken).ConfigureAwait(false);
                        if (stoppedUnexpectedly)
                        {
                            stderr.WriteLine($"tsubasa-sharp: E_TUN_RUN_FAILED: {host.LastErrorCode ?? TunnelHostErrorCode.DataPlaneExited}: {host.LastError ?? "raw-IP data plane stopped unexpectedly"}");
                            exitCode = 1;
                        }
                    }
                }
                finally
                {
                    if (control is not null) await statsCancellation.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        await stats.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    if (reportCancellation is not null) await reportCancellation.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        await report.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    if (metricsHost is not null) await metricsHost.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (runToken.IsCancellationRequested)
        {
        }
        catch (TunnelHostException ex)
        {
            stderr.WriteLine(FormatRunFailure(ex));
            exitCode = 1;
        }
        catch (ArgumentException ex)
        {
            stderr.WriteLine($"tsubasa-sharp: E_TUN_OPTIONS_INVALID: {ex.Message}");
            exitCode = 1;
        }
        finally
        {
            if (started)
            {
                try
                {
                    await host.StopAsync(CancellationToken.None).ConfigureAwait(false);
                    control?.WriteStopped();
                    if (control is null) stdout.WriteLine($"tun: stopped interface={activeInterface}");
                }
                catch (TunnelHostException ex)
                {
                    stderr.WriteLine($"tsubasa-sharp: E_TUN_STOP_FAILED: {ex.Code}: {ex.Message}");
                    exitCode = 1;
                }
            }
        }
        if (host.State == TunnelHostState.Blocked)
        {
            stderr.WriteLine($"tsubasa-sharp: E_TUN_RESTORE_PENDING: {host.LastError ?? host.LastErrorCode?.ToString() ?? "OS state restoration is pending."}");
            exitCode = 1;
        }
        return exitCode;
    }

    private static async Task<bool> WaitForHostExitAsync(RawIpTunnelHost host, CancellationToken cancellationToken)
    {
        while (host.State == TunnelHostState.Running)
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        return host.State != TunnelHostState.Stopped;
    }

    /// <summary>Formats the configured IPv6 policy for status and diagnostics.</summary>
    internal static string FormatIpv6Mode(TunnelIpv6Policy policy) => policy switch
    {
        TunnelIpv6Policy.Off => "off",
        TunnelIpv6Policy.Require => "require",
        _ => "auto",
    };

    /// <summary>Formats the confirmed IPv6 data-path state for status and diagnostics.</summary>
    internal static string FormatIpv6Status(TunnelIpv6Status status) => status switch
    {
        TunnelIpv6Status.Active => "active",
        TunnelIpv6Status.Blocked => "blocked",
        _ => "disabled",
    };

    internal static (long ActiveConnections, long TotalConnections, long BytesUp, long BytesDown) ReadControlStats(RawIpTunnelHost host)
    {
        RawIpTunnelStatistics stats = host.Statistics;
        return (host.State == TunnelHostState.Running ? 1 : 0, 1, stats.BytesUp, stats.BytesDown);
    }

    private static async Task PumpControlStatsAsync(RawIpTunnelHost host, TunCarrierFailover carried, TunControlStream control, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            await Task.Delay(500, cancellationToken).ConfigureAwait(false);

            UdpTransportClient transport = carried.Client;
            RawIpTunnelStatistics stats = host.Statistics;
            (long active, long total, long bytesUp, long bytesDown) = ReadControlStats(host);
            int activePaths = transport.GetActivePaths().Count;
            control.WriteStats(
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), active, total, bytesUp, bytesDown,
                stats.PacketsUp, stats.PacketsDown, stats.Ipv6BlockedPackets, stats.DroppedPackets,
                activePaths, transport.Statistics, transport.PathStatistics, carried.GetMetrics());
        }
    }

    /// <summary>
    /// Opt-in child-process stop signal for hosts that close standard input. EOF requests the same
    /// graceful cancellation as Ctrl+C so the tunnel host restores OS state and exits cleanly.
    /// </summary>
    internal static async Task WatchStandardInputEofAsync(TextReader input, CancellationTokenSource sessionCancellation, CancellationToken readCancellation)
    {
        try
        {
            char[] buffer = new char[256];
            while (await input.ReadAsync(buffer.AsMemory(), readCancellation).ConfigureAwait(false) > 0)
            {
            }
        }
        catch (OperationCanceledException) when (readCancellation.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
        }
        try { await sessionCancellation.CancelAsync().ConfigureAwait(false); }
        catch (ObjectDisposedException) { }
    }

    private sealed class StdinStopWatcher : IAsyncDisposable
    {
        private readonly CancellationTokenSource _readCancellation = new();
        private readonly CancellationTokenSource _sessionCancellation;
        private readonly Task _watch;
        private readonly bool _useBlockingConsoleReader;
        private int _cancelRequested;

        public StdinStopWatcher(TextReader input, CancellationToken outer, bool useBlockingConsoleReader)
        {
            _sessionCancellation = CancellationTokenSource.CreateLinkedTokenSource(outer);
            _useBlockingConsoleReader = useBlockingConsoleReader;
            _watch = useBlockingConsoleReader
                // Console.In.ReadAsync is the base synchronous TextReader read on redirected pipes: it
                // blocks its caller and ignores the token before returning a Task. Start the blocking
                // read on the thread pool so preparation and teardown are never held behind stdin.
                ? Task.Run(() => WatchBlockingConsoleInput(input))
                : WatchStandardInputEofAsync(input, _sessionCancellation, _readCancellation.Token);
        }

        public CancellationToken Token => _sessionCancellation.Token;

        private void WatchBlockingConsoleInput(TextReader input)
        {
            try
            {
                char[] buffer = new char[256];
                while (Volatile.Read(ref _cancelRequested) == 0)
                {
                    if (input.Read(buffer, 0, buffer.Length) <= 0) break;
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
            {
            }
            if (Volatile.Read(ref _cancelRequested) != 0) return;
            try { _sessionCancellation.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        public async ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref _cancelRequested, 1);
            await _readCancellation.CancelAsync().ConfigureAwait(false);
            if (!_useBlockingConsoleReader)
            {
                try { await _watch.ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
            // A blocking console read can only finish when the OS delivers EOF or data. It runs on a
            // pool background task and is abandoned on other exit paths; the CLI process can exit, and
            // it never cancels the session after this watcher is disposed.
            _sessionCancellation.Dispose();
            _readCancellation.Dispose();
        }
    }

    internal static CancellationTokenSource? CreateRunCancellation(CancellationToken cancellationToken, int? runSeconds)
    {
        if (runSeconds is null)
            return null;
        if (runSeconds is < 1 or > 86400)
            throw new ArgumentOutOfRangeException(nameof(runSeconds), runSeconds, "run seconds must be in 1..86400.");
        CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        try
        {
            linked.CancelAfter(TimeSpan.FromSeconds(runSeconds.Value));
        }
        catch
        {
            linked.Dispose();
            throw;
        }
        return linked;
    }

    /// <summary>Composes validated raw-IP tunnel and transport options without opening a device or OS state.</summary>
    internal static async Task<TunPreparedOptions> PrepareAsync(
        TunCliOptions parsed,
        CancellationToken cancellationToken,
        Func<string, IPAddress[]>? resolveHost = null,
        Func<string, string?>? environment = null,
        ITunnelPlatform? platform = null,
        Func<TunDeviceOptions, ITunDevice>? deviceFactory = null,
        TimeSpan? ipv6ProbeTimeout = null)
    {
        environment ??= static name => Environment.GetEnvironmentVariable(name);
        if (!Enum.IsDefined(parsed.LinuxDnsBackend))
            throw new CommandLineException("--linux-dns-backend: unknown value. Expected resolvectl or resolvconf.");
        if (!Enum.IsDefined(parsed.Ipv6Policy))
            throw new CommandLineException("--ipv6: unknown value. Expected auto, off or require.");
        if (parsed.Mtu is < RawIpTunnelHostOptions.MinimumMtu or > RawIpTunnelHostOptions.MaximumMtu)
            throw new CommandLineException($"--mtu: expected an integer in {RawIpTunnelHostOptions.MinimumMtu}..{RawIpTunnelHostOptions.MaximumMtu}.");
        if (parsed.Ipv6Policy != TunnelIpv6Policy.Off && parsed.Mtu < RawIpTunnelHostOptions.MinimumIpv6Mtu)
            throw new CommandLineException($"--mtu: IPv6 auto or require needs at least {RawIpTunnelHostOptions.MinimumIpv6Mtu}; use --ipv6 off to run with a smaller MTU.");
        if (parsed.Ipv6Policy == TunnelIpv6Policy.Off && parsed.Ipv6TunnelAddress is not null)
            throw new CommandLineException("--ipv6-address cannot be combined with --ipv6 off because IPv6 is never offered in that mode.");
        if (parsed.LinuxDnsBackend == LinuxDnsBackend.ResolvConf && !OperatingSystem.IsLinux())
            throw new CommandLineException("--linux-dns-backend resolvconf is only supported on Linux. No tunnel was started.");

        ClientProfile profile;
        try
        {
            profile = new ProfileStore(parsed.ProfilePath).Load();
        }
        catch (ProfileStoreException ex)
        {
            throw new CommandLineException($"--profile '{parsed.ProfilePath}': {ex.Message}");
        }
        catch (ArgumentException ex)
        {
            throw new CommandLineException($"--profile: {ex.Message}");
        }
        if (profile.FecRepairs > 64)
            throw new CommandLineException($"profile '{profile.Name}': fecRepairs {profile.FecRepairs} exceeds the latest transport maximum of 64. No tunnel was started.");
        if (profile.FecGeneration is < 1 or > 256)
            throw new CommandLineException($"profile '{profile.Name}': fecGeneration must be in 1..256 for the latest transport. No tunnel was started.");
        if (parsed.Via is not null && parsed.ServerList is not null)
            throw new CommandLineException("--via replaces --server and cannot be combined with it. No tunnel was started.");
        if (parsed.Via is null && parsed.ViaPassword is not null)
            throw new CommandLineException("--via-password, when used, requires --via HOST:PORT. No tunnel was started.");
        if (parsed.Via is not null && profile.GetServerEndpoints().Count > 1)
            throw new CommandLineException("--via replaces --server and cannot be combined with a multi-server profile; pass --server HOST:PORT as the one carried endpoint or use a single-server profile. No tunnel was started.");
        ObfsPrefix obfsStyle = parsed.ObfsStyle is { } requestedStyle
            ? (parsed.ObfsEnabled == true && requestedStyle == ObfsPrefix.Off ? ObfsPrefix.Random : requestedStyle)
            : parsed.ObfsEnabled == true && profile.ObfsPrefix == ObfsPrefix.Off ? ObfsPrefix.Random : profile.ObfsPrefix;
        string? lookName = parsed.LookName ?? profile.LookName;
        if (lookName is not null && obfsStyle != ObfsPrefix.Off)
            throw new CommandLineException("Look cannot be combined with obfuscation: set --obfs-prefix none or use a profile whose obfsPrefix is off. No tunnel was started.");
        CarrierSelectionMode effectiveTransport = parsed.Transport ?? profile.Carrier;
        if (parsed.Via is not null)
        {
            if (lookName is not null)
                throw new CommandLineException("--via cannot be combined with Look: existing carried outer hops support plain or obfuscated UDP only. No tunnel was started.");
            if (effectiveTransport == CarrierSelectionMode.FakeTcp)
                throw new CommandLineException("--via cannot use fake-TCP on its outer hop: existing carried hops support plain or obfuscated UDP only; use --transport udp or auto. No tunnel was started.");
            // Existing carried hops are UDP-based; Auto uses their plain UDP outer path.
            effectiveTransport = CarrierSelectionMode.Udp;
        }
        if (lookName is not null && effectiveTransport == CarrierSelectionMode.Auto)
        {
            effectiveTransport = CarrierSelectionMode.Udp;
        }
        if (obfsStyle != ObfsPrefix.Off)
        {
            if (effectiveTransport == CarrierSelectionMode.FakeTcp)
                throw new CommandLineException("obfuscation is not supported over fake-TCP: use --transport udp or auto. No tunnel was started.");
            if (effectiveTransport == CarrierSelectionMode.Auto) effectiveTransport = CarrierSelectionMode.Udp;
        }
        if (lookName is not null && parsed.Paths > 1)
            throw new CommandLineException("--paths above 1 is not supported with Look: raw-IP Look uses one look path. No tunnel was started.");
        string fecMode = parsed.FecMode ?? "auto";
        if (fecMode is not ("auto" or "adaptive" or "off"))
            throw new CommandLineException($"--fec: expected auto or off, got '{fecMode}'. No tunnel was started.");
        int fecGeneration = parsed.FecGeneration ?? profile.FecGeneration;
        int fecRepairs = parsed.FecRepairs ?? profile.FecRepairs;
        TuningOptions tuning = profile.Tuning ?? new TuningOptions();
        int fecFlushMs = parsed.FecFlushMs ?? tuning.FecFlushMs;
        int fecMinRepairs = parsed.FecMinRepairs ?? tuning.FecMinRepairs;
        double fecResidualTarget = parsed.FecResidualTarget ?? tuning.FecResidualTarget;
        if (fecGeneration is < 1 or > 256)
            throw new CommandLineException("--fec-generation: expected an integer in 1..256. No tunnel was started.");
        if (fecRepairs is < 0 or > 64)
            throw new CommandLineException("--fec-repairs: expected an integer in 0..64. No tunnel was started.");
        if (fecFlushMs < 1)
            throw new CommandLineException("--fec-flush-ms: expected a positive integer number of milliseconds. No tunnel was started.");
        if (fecMinRepairs is < 0 or > 64)
            throw new CommandLineException("--fec-min: expected an integer in 0..64. No tunnel was started.");
        if (!(fecResidualTarget > 0 && fecResidualTarget < 1))
            throw new CommandLineException("--fec-target: expected a fraction greater than 0 and less than 1. No tunnel was started.");
        bool fecEnabled = fecMode != "off" && fecRepairs > 0;
        if (!fecEnabled && parsed.Harq == true)
            throw new CommandLineException("--harq on requires enabled FEC with at least one repair; use --fec auto with --fec-repairs above zero. No tunnel was started.");
        bool harq = fecEnabled && (parsed.Harq ?? profile.Harq);
        bool reorder = parsed.Reorder ?? profile.Reorder;
        int reorderHoldMs = parsed.ReorderHoldMs ?? tuning.ReorderHoldMs;
        int reorderDepth = parsed.ReorderDepth ?? tuning.ReorderDepth;
        int keepaliveMs = parsed.KeepaliveMs ?? tuning.KeepaliveMs;
        int connectTimeoutMs = parsed.ConnectTimeoutMs ?? tuning.ConnectTimeoutMs;
        int idleTimeoutMs = parsed.IdleTimeoutMs ?? tuning.SessionIdleTimeoutMs;
        if (reorderHoldMs < 1)
            throw new CommandLineException("--reorder-hold-ms: expected a positive integer number of milliseconds. No tunnel was started.");
        if (reorderDepth is < 8 or > 1 << 20)
            throw new CommandLineException("--reorder-depth: expected an integer in 8..1048576. No tunnel was started.");
        if (keepaliveMs < 10)
            throw new CommandLineException("--keepalive-ms: expected an integer of at least 10 milliseconds. No tunnel was started.");
        if (connectTimeoutMs < 1)
            throw new CommandLineException("--connect-timeout-ms: expected a positive integer number of milliseconds. No tunnel was started.");
        if (idleTimeoutMs < 1)
            throw new CommandLineException("--idle-timeout-ms: expected a positive integer number of milliseconds. No tunnel was started.");

        bool calibration = parsed.PathMtuCalibration ?? tuning.PathMtuCalibrationEnabled;
        bool pmtuDiscovery = parsed.PathMtuDiscovery ?? tuning.PathMtuDiscoveryEnabled;
        string sizingPolicyText = parsed.SizingPolicy ?? tuning.SizingPolicy;
        PathMtuPolicy sizingPolicy = sizingPolicyText switch
        {
            "auto" => PathMtuPolicy.Auto,
            "padup" => PathMtuPolicy.PadUp,
            "split" => PathMtuPolicy.Split,
            _ => throw new CommandLineException("--policy/profile sizingPolicy: expected auto, padup or split. No tunnel was started."),
        };
        int maxWireDatagram = parsed.MaxWireDatagram ?? tuning.MaxWireDatagram;
        if (maxWireDatagram is < 128 or > 65507)
            throw new CommandLineException("--wire-mtu: expected an integer in 128..65507. No tunnel was started.");
        if (maxWireDatagram < parsed.Mtu)
            throw new CommandLineException("--wire-mtu must be at least the inner --mtu (the wire ceiling includes the transport overhead). No tunnel was started.");
        int? windowLow = tuning.PathMtuWindowLow;
        int? windowHigh = tuning.PathMtuWindowHigh;
        if (parsed.PathMtuWindow is "auto" or "none")
        {
            windowLow = null;
            windowHigh = null;
        }
        else if (parsed.PathMtuWindow is not null)
        {
            if (!TryParsePathMtuWindow(parsed.PathMtuWindow, out int parsedLow, out int parsedHigh))
                throw new CommandLineException("--window: expected auto, none or LO-HI inclusive wire sizes. No tunnel was started.");
            windowLow = parsedLow;
            windowHigh = parsedHigh;
        }
        if ((windowLow is null) != (windowHigh is null))
            throw new CommandLineException("profile/pathMtu window requires both pathMtuWindowLow and pathMtuWindowHigh, or --window auto to clear it. No tunnel was started.");
        if (windowLow is { } low && windowHigh is { } high)
        {
            if (low < 0 || high < low || high >= maxWireDatagram)
                throw new CommandLineException("--window: expected non-negative LO <= HI below the wire MTU. No tunnel was started.");
        }

        string? credential = parsed.PasswordOverride ?? environment(profile.PasswordEnvironmentVariable);
        if (string.IsNullOrEmpty(credential))
            throw new CommandLineException($"missing password: environment variable {profile.PasswordEnvironmentVariable} named by profile '{profile.Name}' is not set or empty (or pass --password PW)");

        EndpointSpec[] serverSpecs;
        if (parsed.Via is not null)
        {
            serverSpecs = new[] { new EndpointSpec(parsed.Via.Address.ToString(), parsed.Via.Port) };
        }
        else if (parsed.ServerList is not null)
        {
            if (!EndpointSpecs.TryParseClientEndpoints(parsed.ServerList, out serverSpecs, out string serverError))
                throw new CommandLineException("--server: " + serverError);
        }
        else
        {
            serverSpecs = profile.GetServerEndpoints().ToArray();
        }
        var serverEndPoints = new List<IPEndPoint>(serverSpecs.Length);
        try
        {
            foreach (EndpointSpec spec in serverSpecs)
                serverEndPoints.Add(await ResolveServerEndPointAsync(spec, cancellationToken, resolveHost).ConfigureAwait(false));
        }
        catch (CliOperationException ex)
        {
            throw new CommandLineException(ex.Message);
        }
        IPEndPoint serverEndPoint = serverEndPoints[0];
        if (serverEndPoints.Any(endpoint => endpoint.AddressFamily == AddressFamily.InterNetworkV6) && parsed.Ipv6Policy == TunnelIpv6Policy.Off)
            throw new CommandLineException("--ipv6 off cannot be used with an IPv6 server endpoint: the relay bypass route would be removed. Use --ipv6 auto or require with an IPv4 endpoint.");

        IPAddress tunnelAddress = parsed.TunnelAddress ?? IPAddress.Parse("10.111.222.1");
        IPAddress ipv6Address = parsed.Ipv6TunnelAddress ?? IPAddress.Parse(RawIpTunnelHostOptions.DefaultIpv6Address);
        IPAddress? v4Gateway = TsubasaSharp.TunnelHost.TunnelHostOptions.GetTunnelPeerAddress(tunnelAddress, RawIpTunnelHostOptions.DefaultPrefixLength);
        IPAddress? v6Gateway = TsubasaSharp.TunnelHost.TunnelHostOptions.GetTunnelPeerAddress(ipv6Address, RawIpTunnelHostOptions.DefaultIpv6PrefixLength);
        if (v4Gateway is null || v6Gateway is null)
            throw new CommandLineException("--address/--ipv6-address: the configured prefix has no usable gateway peer address.");

        string? viaCredential = null;
        if (parsed.Via is not null)
        {
            viaCredential = parsed.ViaPassword ?? environment("TSUBASA_VIA_PASSWORD");
            if (string.IsNullOrEmpty(viaCredential))
                throw new CommandLineException("--via requires --via-password PW or TSUBASA_VIA_PASSWORD. No tunnel was started.");
            if (string.Equals(viaCredential, credential, StringComparison.Ordinal))
                throw new CommandLineException("--via-password, if set, must differ from the inner session password. No tunnel was started.");
        }
        byte[] psk = PasswordKeyDerivation.DerivePsk(credential!);
        byte[]? viaPsk = null;
        try
        {
            if (viaCredential is not null) viaPsk = PasswordKeyDerivation.DerivePsk(viaCredential);
            var innerPrefixes = new List<InnerPrefix> { new(tunnelAddress, 32) };
            if (parsed.Ipv6Policy != TunnelIpv6Policy.Off) innerPrefixes.Add(new InnerPrefix(ipv6Address, 128));
            var transportOptions = new TransportOptions
            {
                Psk = psk,
                InnerPrefixes = innerPrefixes,
                FecEnabled = fecEnabled,
                FecGeneration = fecGeneration,
                FecRepairs = fecEnabled ? fecRepairs : 0,
                FecMinRepairs = fecMinRepairs,
                FecResidualTarget = fecResidualTarget,
                FecFlushInterval = TimeSpan.FromMilliseconds(fecFlushMs),
                HarqEnabled = harq,
                ReorderEnabled = reorder,
                ReorderHold = TimeSpan.FromMilliseconds(reorderHoldMs),
                ReorderDepth = reorderDepth,
                KeepaliveInterval = TimeSpan.FromMilliseconds(keepaliveMs),
                ConnectTimeout = TimeSpan.FromMilliseconds(connectTimeoutMs),
                SessionIdleTimeout = TimeSpan.FromMilliseconds(idleTimeoutMs),
                RestRetention = TimeSpan.FromSeconds(tuning.RestRetentionSeconds),
                RestOnCarrierLoss = tuning.RestOnCarrierLoss,
                MaxRetainedSessions = tuning.MaxRetainedSessions,
                PathMtuCalibrationEnabled = calibration,
                PathMtuDiscoveryEnabled = pmtuDiscovery,
                SizingPolicy = sizingPolicy,
                MaxWireDatagram = maxWireDatagram,
                PathMtuWindowLow = windowLow,
                PathMtuWindowHigh = windowHigh,
                InnerMtu = parsed.Mtu,
                IPv6Enabled = parsed.Ipv6Policy != TunnelIpv6Policy.Off,
                CongestionControlEnabled = parsed.CongestionControl == true,
            };
            var deviceOptions = new TunDeviceOptions { WintunDllPath = parsed.WintunDllPath };
            TunReconnectOverrides reconnectOverrides = parsed.ReconnectOverrides ?? new TunReconnectOverrides();
            ProfileReconnectOptions? profileReconnect = profile.Reconnect;
            var reconnectOptions = new TunnelReconnectOptions
            {
                Enabled = reconnectOverrides.Enabled ?? profileReconnect?.Enabled ?? parsed.ReconnectEnabled,
                InitialDelay = TimeSpan.FromMilliseconds(reconnectOverrides.InitialDelayMs ?? profileReconnect?.InitialDelayMs ?? parsed.ReconnectInitialDelayMs),
                MaxDelay = TimeSpan.FromMilliseconds(reconnectOverrides.MaxDelayMs ?? profileReconnect?.MaxDelayMs ?? parsed.ReconnectMaxDelayMs),
                MaxAttempts = reconnectOverrides.MaxAttempts ?? profileReconnect?.MaxAttempts ?? parsed.ReconnectAttempts,
                AttemptTimeout = TimeSpan.FromMilliseconds(reconnectOverrides.AttemptTimeoutMs ?? profileReconnect?.AttemptTimeoutMs ?? parsed.ReconnectTimeoutMs),
                HealthCheckInterval = TimeSpan.FromMilliseconds(reconnectOverrides.HealthCheckIntervalMs ?? profileReconnect?.HealthCheckIntervalMs ?? parsed.ReconnectHealthMs),
            };
            if (reconnectOptions.MaxDelay < reconnectOptions.InitialDelay)
                throw new CommandLineException("--reconnect-max-delay-ms: effective maximum delay must be at least the effective initial delay after profile/CLI precedence. No tunnel was started.");
            IReadOnlyList<TunnelCidr> effectiveRoutes = parsed.RoutesReset
                ? Array.Empty<TunnelCidr>()
                : parsed.Routes ?? profile.Routes ?? Array.Empty<TunnelCidr>();
            if (effectiveRoutes.Count > 256)
                throw new CommandLineException("--routes: effective route list exceeds 256 prefixes. No tunnel was started.");
            var hostOptions = new RawIpTunnelHostOptions
            {
                InterfaceName = parsed.InterfaceName,
                TunnelAddress = tunnelAddress,
                PrefixLength = RawIpTunnelHostOptions.DefaultPrefixLength,
                Mtu = parsed.Mtu,
                Ipv6Policy = parsed.Ipv6Policy,
                Ipv6TunnelAddress = ipv6Address,
                Ipv6PrefixLength = RawIpTunnelHostOptions.DefaultIpv6PrefixLength,
                DnsServers = [v4Gateway, v6Gateway],
                BypassAddresses = serverEndPoints.Select(endpoint => endpoint.Address).Distinct().ToArray(),
                LinuxDnsBackend = parsed.LinuxDnsBackend,
                Routes = effectiveRoutes,
                Reconnect = reconnectOptions,
                JournalPath = parsed.JournalPath,
                DeviceOptions = deviceOptions,
                AutoCreateWindowsAdapter = true,
                Platform = platform,
                DeviceFactory = deviceFactory,
                Ipv6ProbeTimeout = ipv6ProbeTimeout ?? TimeSpan.FromSeconds(3),
            };
            try
            {
                hostOptions.Validate();
            }
            catch (ArgumentException ex)
            {
                throw new CommandLineException("invalid tun options: " + ex.Message);
            }
            return new TunPreparedOptions
            {
                HostOptions = hostOptions,
                TransportOptions = transportOptions,
                ServerEndPoint = serverEndPoint,
                ServerEndPoints = serverEndPoints.ToArray(),
                ServerSpecs = serverSpecs,
                Ipv6Policy = parsed.Ipv6Policy,
                Transport = effectiveTransport,
                Paths = parsed.Paths,
                ObfsStyle = obfsStyle,
                LookName = lookName,
                ViaPsk = viaPsk,
            };
        }
        catch
        {
            if (viaPsk is not null) CryptographicOperations.ZeroMemory(viaPsk);
            CryptographicOperations.ZeroMemory(psk);
            throw;
        }
    }

    internal static string FormatRunFailure(TunnelHostException exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        string detail = exception.Code is TunnelHostErrorCode.DeviceOpenFailed or TunnelHostErrorCode.UnsupportedPlatform &&
            exception.InnerException is { } inner && !string.IsNullOrWhiteSpace(inner.Message)
                ? " " + inner.Message
                : string.Empty;
        return $"tsubasa-sharp: E_TUN_RUN_FAILED: {exception.Code}: {exception.Message}{detail}";
    }

    private static string ServerText(IPEndPoint endpoint) => endpoint.AddressFamily == AddressFamily.InterNetworkV6
        ? $"[{endpoint.Address}]:{endpoint.Port.ToString(CultureInfo.InvariantCulture)}"
        : $"{endpoint.Address}:{endpoint.Port.ToString(CultureInfo.InvariantCulture)}";

    private static Task<IPEndPoint> ResolveServerEndPointAsync(
        EndpointSpec spec,
        CancellationToken cancellationToken,
        Func<string, IPAddress[]>? resolveHost) =>
        ResolveServerEndpointAsync(spec.Host, spec.Port, cancellationToken, resolveHost);

    /// <summary>Resolves a profile server host (literal or DNS name) and port to the preferred unicast endpoint.</summary>
    internal static async Task<IPEndPoint> ResolveServerEndpointAsync(
        string serverHost,
        int serverPort,
        CancellationToken cancellationToken,
        Func<string, IPAddress[]>? resolveHost)
    {
        string host = serverHost.Trim('[', ']');
        if (IPAddress.TryParse(host, out IPAddress? literal))
        {
            if (literal.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 &&
                !literal.Equals(IPAddress.Any) && !literal.Equals(IPAddress.IPv6Any))
                return new IPEndPoint(literal, serverPort);
            throw new CliOperationException("E_TUN_SERVER_ADDRESS", "profile server host must be a unicast IPv4 or IPv6 address or a resolvable DNS name.");
        }
        IPAddress[] addresses;
        try
        {
            addresses = resolveHost is not null
                ? resolveHost(host)
                : await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            throw new CliOperationException("E_TUN_SERVER_ADDRESS", $"profile server host could not be resolved: {ex.Message}");
        }
        IPAddress? selected = addresses.FirstOrDefault(static a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));
        selected ??= addresses.FirstOrDefault(static a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.Equals(IPAddress.IPv6Any));
        if (selected is null)
            throw new CliOperationException("E_TUN_SERVER_ADDRESS", "profile server host has no IPv4 or IPv6 address.");
        return new IPEndPoint(selected, serverPort);
    }

    internal static TunCliOptions Parse(string[] args)
    {
        string? profilePath = null;
        string? password = null;
        string interfaceName = OperatingSystem.IsMacOS() ? "utun" : RawIpTunnelHostOptions.DefaultInterfaceName;
        int mtu = DefaultMtu;
        string? journalPath = null;
        string? wintunDll = null;
        string linuxDnsBackendText = "resolvectl";
        int? runSeconds = null;
        bool control = false;
        bool stopOnStdinEof = false;
        TunnelIpv6Policy ipv6Policy = TunnelIpv6Policy.Auto;
        IPAddress? tunnelAddress = null;
        IPAddress? ipv6Address = null;
        CarrierSelectionMode? transport = null;
        int paths = 1;
        string? fecMode = null;
        int? fecRepairs = null;
        int? fecGeneration = null;
        int? fecFlushMs = null;
        bool? harq = null;
        bool? reorder = null;
        int? reorderHoldMs = null;
        int? reorderDepth = null;
        int? keepaliveMs = null;
        int? connectTimeoutMs = null;
        int? idleTimeoutMs = null;
        string? metricsAddress = null;
        TimeSpan? reportInterval = null;
        bool? obfsEnabled = null;
        ObfsPrefix? obfsStyle = null;
        string? lookName = null;
        bool? congestionControl = null;
        string? serverList = null;
        int? fecMinRepairs = null;
        double? fecResidualTarget = null;
        bool? pathMtuCalibration = null;
        bool? pathMtuDiscovery = null;
        string? sizingPolicy = null;
        int? maxWireDatagram = null;
        string? pathMtuWindow = null;
        List<TunnelCidr>? routes = null;
        bool reconnectEnabled = true;
        int reconnectInitialDelayMs = 1000, reconnectMaxDelayMs = 30000, reconnectAttempts = 0, reconnectTimeoutMs = 30000, reconnectHealthMs = 2000;
        bool routesReset = false;
        TunReconnectOverrides? reconnectOverrides = null;
        IPEndPoint? via = null;
        string? viaPassword = null;
        for (int i = 0; i < args.Length; i++)
        {
            string raw = args[i];
            int equals = raw.IndexOf('=');
            string name = equals >= 0 ? raw[..equals] : raw;
            string? inline = equals >= 0 ? raw[(equals + 1)..] : null;
            string TakeValue()
            {
                if (inline is not null) return inline;
                if (i + 1 >= args.Length) throw new CommandLineException($"option {name} requires a value");
                return args[++i];
            }
            switch (name)
            {
                case "--profile":
                    profilePath = TakeValue();
                    break;
                case "--routes":
                case "--route":
                    string routesText = TakeValue();
                    if (routesText == "default")
                    {
                        routes = null;
                        routesReset = true;
                        break;
                    }
                    if (routesText.Length == 0)
                        throw new CommandLineException($"{name}: expected at least one CIDR prefix or 'default'");
                    foreach (string part in routesText.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        if (!TunnelCidr.TryParse(part, out TunnelCidr cidr))
                            throw new CommandLineException($"{name}: expected a comma-separated IPv4 or IPv6 CIDR such as 10.0.0.0/8 or 0.0.0.0/0, or 'default', got '{part}'");
                        routes ??= new List<TunnelCidr>();
                        routes.Add(cidr);
                    }
                    routesReset = false;
                    break;
                case "--reconnect":
                    reconnectEnabled = ParseToggle(TakeValue(), name);
                    reconnectOverrides = (reconnectOverrides ?? new()) with { Enabled = reconnectEnabled };
                    break;
                case "--reconnect-initial-delay-ms":
                    reconnectInitialDelayMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    reconnectOverrides = (reconnectOverrides ?? new()) with { InitialDelayMs = reconnectInitialDelayMs };
                    break;
                case "--reconnect-max-delay-ms":
                    reconnectMaxDelayMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    reconnectOverrides = (reconnectOverrides ?? new()) with { MaxDelayMs = reconnectMaxDelayMs };
                    break;
                case "--reconnect-attempts":
                    reconnectAttempts = ParseBoundedInteger(TakeValue(), name, 0, int.MaxValue);
                    reconnectOverrides = (reconnectOverrides ?? new()) with { MaxAttempts = reconnectAttempts };
                    break;
                case "--reconnect-timeout-ms":
                    reconnectTimeoutMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    reconnectOverrides = (reconnectOverrides ?? new()) with { AttemptTimeoutMs = reconnectTimeoutMs };
                    break;
                case "--reconnect-health-ms":
                    reconnectHealthMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    reconnectOverrides = (reconnectOverrides ?? new()) with { HealthCheckIntervalMs = reconnectHealthMs };
                    break;
                case "--password":
                    password = TakeValue();
                    break;
                case "--server":
                    serverList = TakeValue();
                    break;
                case "--via":
                    via = CommandLine.ParseEndpoint(TakeValue(), "--via");
                    break;
                case "--via-password":
                    viaPassword = TakeValue();
                    break;
                case "--interface":
                    interfaceName = TakeValue();
                    break;
                case "--mtu":
                    string mtuText = TakeValue();
                    if (!int.TryParse(mtuText, NumberStyles.None, CultureInfo.InvariantCulture, out mtu) || mtu < RawIpTunnelHostOptions.MinimumMtu || mtu > RawIpTunnelHostOptions.MaximumMtu)
                        throw new CommandLineException($"--mtu: expected an integer in {RawIpTunnelHostOptions.MinimumMtu}..{RawIpTunnelHostOptions.MaximumMtu}, got '{mtuText}'");
                    break;
                case "--transport":
                    string transportText = TakeValue().ToLowerInvariant();
                    transport = transportText switch
                    {
                        "udp" => CarrierSelectionMode.Udp,
                        "faketcp" or "fake-tcp" => CarrierSelectionMode.FakeTcp,
                        "auto" => CarrierSelectionMode.Auto,
                        _ => throw new CommandLineException($"--transport: expected udp, faketcp or auto, got '{transportText}'"),
                    };
                    break;
                case "--paths":
                    paths = ParseBoundedInteger(TakeValue(), name, 1, 16);
                    break;
                case "--fec":
                    string fecText = TakeValue().ToLowerInvariant();
                    if (fecText is not ("auto" or "adaptive" or "off"))
                        throw new CommandLineException($"--fec: expected auto or off, got '{fecText}'");
                    fecMode = fecText == "adaptive" ? "auto" : fecText;
                    break;
                case "--fec-mode":
                    string fecModeText = TakeValue().ToLowerInvariant();
                    if (fecModeText == "fixed")
                        throw new CommandLineException("--fec-mode fixed is not supported: the current latest TransportOptions uses adaptive FEC whenever FEC is enabled. Use --fec auto|off or --fec-repairs N. No tunnel was started.");
                    if (fecModeText is not ("auto" or "adaptive" or "off"))
                        throw new CommandLineException($"--fec-mode: expected adaptive or off, got '{fecModeText}'");
                    fecMode = fecModeText == "adaptive" ? "auto" : fecModeText;
                    break;
                case "--fec-repairs":
                    fecRepairs = ParseBoundedInteger(TakeValue(), name, 0, 64);
                    break;
                case "--fec-generation":
                    fecGeneration = ParseBoundedInteger(TakeValue(), name, 1, 256);
                    break;
                case "--fec-flush-ms":
                    fecFlushMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    break;
                case "--fec-min":
                    fecMinRepairs = ParseBoundedInteger(TakeValue(), name, 0, 64);
                    break;
                case "--fec-target":
                    string targetText = TakeValue();
                    if (!double.TryParse(targetText, NumberStyles.Float, CultureInfo.InvariantCulture, out double target) || !double.IsFinite(target) || target <= 0 || target >= 1)
                        throw new CommandLineException("--fec-target: expected a fraction greater than 0 and less than 1 (for example 0.001). No tunnel was started.");
                    fecResidualTarget = target;
                    break;
                case "--calibrate":
                    pathMtuCalibration = ParseToggle(TakeValue(), name);
                    break;
                case "--pmtu":
                    pathMtuDiscovery = ParseToggle(TakeValue(), name);
                    break;
                case "--policy":
                    sizingPolicy = TakeValue().ToLowerInvariant();
                    if (sizingPolicy is not ("auto" or "padup" or "split"))
                        throw new CommandLineException("--policy: expected auto, padup or split. No tunnel was started.");
                    break;
                case "--wire-mtu":
                    maxWireDatagram = ParseBoundedInteger(TakeValue(), name, 128, 65507);
                    break;
                case "--window":
                    pathMtuWindow = TakeValue().ToLowerInvariant();
                    if (pathMtuWindow is not ("auto" or "none") && !TryParsePathMtuWindow(pathMtuWindow, out _, out _))
                        throw new CommandLineException("--window: expected auto, none or LO-HI inclusive wire sizes. No tunnel was started.");
                    break;
                case "--harq":
                    harq = ParseToggle(TakeValue(), name);
                    break;
                case "--reorder":
                    reorder = ParseToggle(TakeValue(), name);
                    break;
                case "--cc":
                    congestionControl = ParseToggle(TakeValue(), name);
                    break;
                case "--reorder-hold-ms":
                    reorderHoldMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    break;
                case "--reorder-depth":
                    reorderDepth = ParseBoundedInteger(TakeValue(), name, 8, 1 << 20);
                    break;
                case "--keepalive-ms":
                    keepaliveMs = ParseBoundedInteger(TakeValue(), name, 10, int.MaxValue);
                    break;
                case "--connect-timeout-ms":
                    connectTimeoutMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    break;
                case "--idle-timeout-ms":
                    idleTimeoutMs = ParseBoundedInteger(TakeValue(), name, 1, int.MaxValue);
                    break;
                case "--hop-limit":
                    throw new CommandLineException("--hop-limit is not supported: it is not a current TransportOptions setting. Use --server/--via endpoint lists for failover. No tunnel was started.");
                case "--hop":
                    throw new CommandLineException("--hop (upstream session rotation duration) is not implemented: rotating a session while streams continue needs new session-handover dataplane support. --hop does not select a hop; use --server or --via for endpoint selection. No tunnel was started.");
                case "--journal":
                    journalPath = TakeValue();
                    break;
                case "--wintun-dll":
                    wintunDll = TakeValue();
                    break;
                case "--linux-dns-backend":
                    linuxDnsBackendText = TakeValue();
                    break;
                case "--run-seconds":
                    string runSecondsText = TakeValue();
                    if (!int.TryParse(runSecondsText, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedRunSeconds) || parsedRunSeconds is < 1 or > 86400)
                        throw new CommandLineException($"--run-seconds: expected an integer in 1..86400, got '{runSecondsText}'");
                    runSeconds = parsedRunSeconds;
                    break;
                case "--control":
                    if (inline is not null) throw new CommandLineException("--control takes no value");
                    control = true;
                    break;
                case "--stop-on-stdin-eof":
                    if (inline is not null) throw new CommandLineException("--stop-on-stdin-eof takes no value");
                    stopOnStdinEof = true;
                    break;
                case "--metrics":
                    metricsAddress = TakeValue();
                    if (metricsAddress.Length == 0) throw new CommandLineException("--metrics requires a non-empty ADDRESS");
                    break;
                case "--report":
                    reportInterval = ParseReportInterval(TakeValue());
                    break;
                case "--obfs":
                    if (inline is not null) throw new CommandLineException("--obfs takes no value; use --obfs-prefix none|tls to select the prefix style");
                    obfsEnabled = true;
                    break;
                case "--obfs-prefix":
                    string styleText = TakeValue().ToLowerInvariant();
                    obfsStyle = styleText switch
                    {
                        "none" or "off" => ObfsPrefix.Off,
                        "random" => ObfsPrefix.Random,
                        "tls" => ObfsPrefix.Tls,
                        _ => throw new CommandLineException($"--obfs-prefix: expected none or tls, got '{styleText}'"),
                    };
                    break;
                case "--look-name":
                    lookName = TakeValue();
                    break;
                case "--ipv6":
                    string ipv6Text;
                    if (inline is not null) ipv6Text = inline;
                    else if (i + 1 < args.Length && args[i + 1].ToLowerInvariant() is "auto" or "off" or "require") ipv6Text = args[++i];
                    else ipv6Text = "auto";
                    ipv6Policy = ipv6Text.ToLowerInvariant() switch
                    {
                        "auto" => TunnelIpv6Policy.Auto,
                        "off" => TunnelIpv6Policy.Off,
                        "require" => TunnelIpv6Policy.Require,
                        var other => throw new CommandLineException($"--ipv6: expected auto, off or require, got '{other}'"),
                    };
                    break;
                case "--address":
                    tunnelAddress = ParseTunnelAddress(TakeValue(), "--address", AddressFamily.InterNetwork);
                    break;
                case "--ipv6-address":
                case "--l3-ipv6-address":
                    ipv6Address = ParseTunnelAddress(TakeValue(), name, AddressFamily.InterNetworkV6);
                    break;
                case "--l3-address":
                    tunnelAddress = ParseTunnelAddress(TakeValue(), "--l3-address", AddressFamily.InterNetwork);
                    break;
                case "--l3":
                case "--l3-vpn":
                case "--relay-ip":
                case "--create-adapter":
                case "--pq":
                    throw new CommandLineException($"{name} is not supported by the latest raw-IP tun command; see tsubasa-sharp tun --help. No tunnel was started.");
                case "--rules":
                case "--rule-manifest":
                case "--dns":
                case "--dns-protocol":
                case "--doh-url":
                case "--dot-host":
                case "--dot-port":
                case "--dns-bootstrap":
                case "--dns-server-name":
                case "--system-dns":
                    throw new CommandLineException($"{name} is not supported: tun is a raw-IP Layer 3 VPN and does not run a local rule, fake-IP or DNS-interception pipeline. Use the HTTP/SOCKS5 proxy for rule-based routing. No tunnel was started.");
                default:
                    throw new CommandLineException($"unknown option '{name}'");
            }
        }
        if (string.IsNullOrEmpty(profilePath)) throw new CommandLineException("missing required option --profile PATH");
        if (journalPath is not null && journalPath.Length == 0) throw new CommandLineException("--journal requires a non-empty path");
        if (wintunDll is not null && wintunDll.Length == 0) throw new CommandLineException("--wintun-dll requires a non-empty path");
        if (password is not null && password.Length == 0) throw new CommandLineException("--password: value must not be empty");
        if (lookName is not null && !ClientProfile.IsValidLookName(lookName))
            throw new CommandLineException("--look-name: expected a DNS host name of ASCII letters, digits, hyphens and dots, not an IP address.");
        if (lookName is not null && obfsEnabled == true)
            throw new CommandLineException("--look-name cannot be combined with --obfs; Look replaces outer obfuscation. No tunnel was started.");
        if (lookName is not null && obfsStyle is { } explicitStyle && explicitStyle != ObfsPrefix.Off)
            throw new CommandLineException("--look-name cannot be combined with --obfs-prefix random|tls; Look replaces outer obfuscation. No tunnel was started.");
        if (ipv6Policy == TunnelIpv6Policy.Off && ipv6Address is not null)
            throw new CommandLineException("--ipv6-address cannot be combined with --ipv6 off because IPv6 is never offered in that mode.");
        if (ipv6Policy != TunnelIpv6Policy.Off && mtu < RawIpTunnelHostOptions.MinimumIpv6Mtu)
            throw new CommandLineException($"--mtu: IPv6 auto or require needs at least {RawIpTunnelHostOptions.MinimumIpv6Mtu}; use --ipv6 off to run with a smaller MTU.");
        if (linuxDnsBackendText.Length == 0 || linuxDnsBackendText.All(char.IsDigit) ||
            !Enum.TryParse<LinuxDnsBackend>(linuxDnsBackendText, ignoreCase: true, out LinuxDnsBackend linuxDnsBackend) ||
            !Enum.IsDefined(linuxDnsBackend))
        {
            throw new CommandLineException($"--linux-dns-backend: expected resolvectl or resolvconf, got '{linuxDnsBackendText}'");
        }
        // Only compare values explicitly supplied on this command line. The profile may seed
        // either side; PrepareAsync validates the effective merged pair after precedence.
        if (reconnectOverrides?.InitialDelayMs is not null && reconnectOverrides.MaxDelayMs is not null
            && reconnectMaxDelayMs < reconnectInitialDelayMs)
            throw new CommandLineException("--reconnect-max-delay-ms: expected a value of at least --reconnect-initial-delay-ms.");
        return new TunCliOptions(profilePath, password, interfaceName, mtu, journalPath, wintunDll, linuxDnsBackend,
            runSeconds, control, stopOnStdinEof, ipv6Policy, tunnelAddress, ipv6Address, transport, paths, fecMode,
            fecRepairs, fecGeneration, fecFlushMs, harq, reorder, reorderHoldMs, reorderDepth, keepaliveMs,
            connectTimeoutMs, idleTimeoutMs, metricsAddress, reportInterval, obfsEnabled, obfsStyle, lookName,
            congestionControl, serverList, fecMinRepairs, fecResidualTarget, pathMtuCalibration, pathMtuDiscovery,
            sizingPolicy, maxWireDatagram, pathMtuWindow, routes, reconnectEnabled, reconnectInitialDelayMs,
            reconnectMaxDelayMs, reconnectAttempts, reconnectTimeoutMs, reconnectHealthMs, via, viaPassword,
            routesReset, reconnectOverrides);
    }

    /// <summary>
    /// Parses a Go-style positive duration for <c>--report</c>: decimal compounds of ns, us, ms, s, m and
    /// h. "0" disables reporting. The interval must be positive and at most 24 hours.
    /// </summary>
    internal static TimeSpan? ParseReportInterval(string text)
    {
        const string Expected = "expected a positive duration such as 30s or 5m (0 disables), got";
        if (text == "0") return null;
        if (string.IsNullOrEmpty(text)) throw new CommandLineException($"--report: {Expected} '{text}'");
        double totalMilliseconds = 0;
        int index = 0;
        while (index < text.Length)
        {
            int start = index;
            bool sawDigit = false;
            bool sawDot = false;
            while (index < text.Length && (char.IsAsciiDigit(text[index]) || (!sawDot && text[index] == '.')))
            {
                if (text[index] == '.') sawDot = true;
                else sawDigit = true;
                index++;
            }
            if (!sawDigit) throw new CommandLineException($"--report: {Expected} '{text}'");
            string number = text[start..index];
            int unitStart = index;
            while (index < text.Length && char.IsAsciiLetter(text[index])) index++;
            double multiplier = text[unitStart..index] switch
            {
                "ns" => 1e-6,
                "us" => 1e-3,
                "ms" => 1,
                "s" => 1000,
                "m" => 60_000,
                "h" => 3_600_000,
                _ => throw new CommandLineException($"--report: {Expected} '{text}'"),
            };
            if (!double.TryParse(number, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out double amount) ||
                !double.IsFinite(amount))
                throw new CommandLineException($"--report: {Expected} '{text}'");
            totalMilliseconds += amount * multiplier;
            if (!double.IsFinite(totalMilliseconds)) throw new CommandLineException($"--report: {Expected} '{text}'");
        }
        if (totalMilliseconds <= 0) throw new CommandLineException($"--report: {Expected} '{text}'");
        TimeSpan interval = TimeSpan.FromMilliseconds(totalMilliseconds);
        if (interval <= TimeSpan.Zero || interval > TimeSpan.FromHours(24))
            throw new CommandLineException($"--report: {Expected} '{text}'");
        return interval;
    }

    private static int ParseBoundedInteger(string text, string optionName, int minimum, int maximum)
    {
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value) || value < minimum || value > maximum)
            throw new CommandLineException($"{optionName}: expected an integer in {minimum.ToString(CultureInfo.InvariantCulture)}..{maximum.ToString(CultureInfo.InvariantCulture)}, got '{text}'");
        return value;
    }

    private static bool TryParsePathMtuWindow(string text, out int low, out int high)
    {
        low = high = 0;
        int dash = text.IndexOf('-');
        return dash > 0 && dash == text.LastIndexOf('-') &&
            int.TryParse(text[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out low) &&
            int.TryParse(text[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out high) &&
            low >= 0 && high >= low;
    }

    private static bool ParseToggle(string text, string optionName)
    {
        return text.ToLowerInvariant() switch
        {
            "on" => true,
            "off" => false,
            _ => throw new CommandLineException($"{optionName}: expected on or off, got '{text}'"),
        };
    }

    private static IPAddress ParseTunnelAddress(string text, string optionName, AddressFamily family)
    {
        if (!IPAddress.TryParse(text, out IPAddress? address) || address.AddressFamily != family ||
            !TsubasaSharp.L3Vpn.L3VpnPacketCodec.IsUnicast(address))
            throw new CommandLineException($"{optionName}: expected a unicast {(family == AddressFamily.InterNetwork ? "IPv4" : "IPv6")} address, got '{text}'");
        return address;
    }
}
