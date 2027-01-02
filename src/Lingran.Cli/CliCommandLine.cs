using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Tun.Host;
using Lingran.Tun.Windows;
using Lingran.L3.Hosts;
using Lingran.L3;
using Lingran.SplitTun.Routing;
using Lingran.Config;
using Lingran.FastTcp.Raw;
using Lingran.QuicStreams;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;
using Lingran.MsQuic.Hosting;
using Lingran.Dns.Host;
using Lingran.Policy;
using Lingran.Policy.RuleSets;
using Lingran.RuleSets.Feed;
using Lingran.RuleSets.Update;
using Lingran.SystemProxy.Host;
using Lingran.SystemDns.Host;
using Lingran.SystemTuning;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.Cli;

internal enum CliCommandKind
{
    CheckConfig,
    SimulatePolicy,
    Run,
    SystemProxyRestore,
    SystemProxyRecover,
    SystemDnsRestore,
    SystemDnsRecover,
    RuleSetsBootstrap,
    NetworkTuningStatus,
    NetworkTuningApply,
    NetworkTuningRestore,
}

internal sealed record CliOptions(
    CliCommandKind Command,
    string? ConfigPath,
    string? SecretFileRoot,
    bool CheckSecrets,
    string? TrustRootPath,
    string? DnsTrustRootPath = null,
    CliSystemProxyConsent? SystemProxyConsent = null,
    string? SystemProxyAppData = null,
    string? SystemProxyService = null,
    string? RuleSetStorePath = null,
    string? BootstrapStorePath = null,
    string? FactsPath = null,
    bool NetworkTuningConsent = false,
    bool NetworkTuningPersist = false,
    string? TunAdapter = null,
    bool TunCreate = false,
    string? TunStateDirectory = null,
    string? TunWintunDllPath = null,
    bool L3 = false,
    string? L3StateDirectory = null,
    RateControlMode? StreamCoreRateControl = null,
    double? StreamCoreRateMbps = null,
    bool StreamCoreUdpOffload = false,
    bool SystemDns = false,
    string? SystemDnsStateDirectory = null,
    string? SystemDnsInterface = null,
    string? SystemDnsService = null);

internal static class CliCommandLine
{
    internal const string UsageText = """
Lingran v1 client CLI

Usage:
  lingran check-config --config <file> [--secret-file-root <directory>] [--check-secrets] [--trust-root <file>]
      [--dns-trust-root <file>]
      [--system-dns --system-dns-state-dir <directory> [--system-dns-interface <name>] [--system-dns-service <name>]]
      [--l3 --l3-state-dir <directory>]
      [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
      [--rule-set-store <directory>]
  lingran simulate-policy --config <file> --facts <file> [--rule-set-store <directory>]
  lingran run --config <file> [--secret-file-root <directory>] [--trust-root <file>]
      [--dns-trust-root <file>]
      [--system-dns --system-dns-state-dir <directory> [--system-dns-interface <name>] [--system-dns-service <name>]]
      [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
      [--rule-set-store <directory>]
      [--tun-adapter <name> --tun-state-dir <directory> [--tun-create] [--tun-wintun-dll <file>]]
      [--l3 --l3-state-dir <directory>]
  lingran system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
      [--system-proxy-service <name>]
  lingran system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
      [--system-proxy-service <name>]
  lingran system-dns-restore --system-dns-state-dir <directory> [--system-dns-interface <name>] [--system-dns-service <name>]
  lingran system-dns-recover --system-dns-state-dir <directory> [--system-dns-interface <name>] [--system-dns-service <name>]
  lingran rule-sets-bootstrap --store <directory>
  lingran network-tuning status
  lingran network-tuning apply --consent [--persist]
  lingran network-tuning restore --consent
  lingran help

Commands:
  check-config  Parse, validate and probe the default route policy. With --check-secrets,
                also resolve credentials and validate host composition without opening sockets.
  simulate-policy  Offline what-if only: evaluate caller-supplied synthetic flow facts against
                the compiled policy and print the decision with its ordered explanation. Uses
                synthetic all-Healthy exits, reads no secrets, opens no sockets or listeners,
                sends no DNS query or rule-set feed request, and never connects.
  run           Compose the configured client host (default: StreamCore UDP primary with
                TLS-TCP fallback, tcpFallback=true; native UDP while StreamCore is active),
                start the loopback SOCKS5/HTTP CONNECT listener and wait for Ctrl+C.
  system-proxy-restore  Explicitly restore the captured values from the journal, then return.
  system-proxy-recover  Explicitly recover the journal from a crashed managed run, then return.
  system-dns-restore    Explicitly restore the captured system DNS settings from the journal, then return.
  system-dns-recover    Explicitly recover the system DNS journal left by an abnormal exit, then return.
  rule-sets-bootstrap  Offline: validate the embedded v20261227 canonical sets, write an app-owned
                       update manifest to a new local store, and make it the initial active bundle.
  network-tuning status  Read-only Linux preview: show current tcp_wmem/tcp_rmem, the bounded
                       target, ownership state and pending recovery. Never changes anything.
  network-tuning apply   Explicit administrator-only Linux sysctl change: raise only the
                       tcp_wmem/tcp_rmem maximum to 32 MiB, verify both read-backs, and journal
                       the previous values. Requires effective root and --consent.
  network-tuning restore  Explicit/admin-confirmed exact restore of the recorded tcp_wmem/tcp_rmem
                       baseline and the owned drop-in. Requires effective root and --consent.
  help          Show this help.

Options:
  --config <file>              Client configuration JSON file.
  --facts <file>               (simulate-policy) Strict synthetic flow-facts JSON document. Omitted
                               flow fields stay unknown; no resolution or probing is performed.
  --secret-file-root <dir>     Owner-only directory containing file credential references.
  --check-secrets              (check-config) Resolve credentials and validate composition.
  --trust-root <file>          PEM CERTIFICATE bundle (1-64 anchors) replacing platform trust for
                               StreamCore, TLS-TCP and the opt-in HTTP/3 cover exit; required
                               by run and check-config --check-secrets.
  --streamcore-rate-control <fate|brutal|bbr>
                               (run, check-config) Explicit StreamCore pacing/congestion strategy for
                               streamCore flows; omitted keeps fate. brutal requires --streamcore-rate-mbps.
  --streamcore-rate-mbps <n>   Fixed StreamCore send rate in Mbps (0 < n <= 100000); requires
                               --streamcore-rate-control brutal. Other rate-control modes reject it.
  --streamcore-udp-offload     (run, check-config) Opt in to Linux UDP_SEGMENT (GSO) and UDP_GRO on
                               owned StreamCore connected UDP sockets. Default off; unsupported kernels
                               fall back to the existing sendmmsg/recvmmsg or managed path.
  --dns-trust-root <file>      PEM CERTIFICATE bundle (1-64 anchors) for DoH/DoT DNS upstreams; required
                               when a custom DNS configuration uses either encrypted upstream type.
  --system-proxy-consent <windows|linux-gnome|macos>
                               Explicit per-run consent for managed OS proxy changes. Required
                               together with systemProxy.enabled=true; never implied by config.
  --system-proxy-app-data <directory>
                               Existing absolute non-reparse directory for the system-proxy journal.
  --system-proxy-service <name> macOS networksetup service name; valid only with macos consent.
  --system-dns                 (run, check-config) Explicit opt-in to system DNS takeover for this run. Requires
                               --system-dns-state-dir and a custom DNS configuration with explicit pools. The
                               local listener binds 127.0.0.1 and ::1 on UDP and TCP port 53 before the
                               operating-system DNS servers are changed. The listener resolves domains directly
                               through the configured upstreams: encrypted DoH/DoT over direct TLS connections
                               (IP-literal endpoints and --dns-trust-root required), or loopback-only plain DNS.
                               These queries do not go through the proxy tunnel. Fake-IP is rejected. Mutually
                               exclusive with --l3 and --tun-* options. The previous DNS configuration is saved in
                               a checksummed journal and restored before the listeners stop on normal exit,
                               cancellation or failure; if restore cannot be verified the journal is retained and
                               system-dns-restore or system-dns-recover can restore it with administrator privileges.
  --system-dns-state-dir <directory>
                               Existing absolute non-reparse directory for the system DNS single-writer lock and
                               recovery journal. Required with --system-dns and for system-dns-restore/recover.
  --system-dns-interface <name>
                               (Windows) Optional explicit interface name; omitted selects the active IPv4
                               default-route interface. Valid only with --system-dns or system-dns maintenance.
  --system-dns-service <name>  (macOS) Required explicit enabled networksetup network service name, for
                               example "Wi-Fi". Valid only with --system-dns or system-dns maintenance.
  --rule-set-store <directory> Compile the active bundle of an initialized local update store instead of
                               the embedded rule sets. check-config validates it without network access.
                               simulate-policy loads it read-only without any feed access.
                               run also checks the authorized public GitHub feed when due; a successful
                               update is compiled into the store for the next run (restart), not hot reloaded.
  --store <directory>          (rule-sets-bootstrap) Destination for the explicit offline initialization.
                               It must be a new empty directory or an already initialized store. This command
                               reads no config or secrets and makes no network request.
  --consent                    (network-tuning apply/restore) Explicit consent to a host-global Linux
                               network-namespace TCP sysctl change. Required; never implied by run/config.
  --persist                    (network-tuning apply) Also install the owned sysctl.d drop-in at
                               /etc/sysctl.d/90-lingran-tcp-autotune.conf so the boot sysctl loader may
                               reapply the values after reboot. Without it the change is runtime-only.
                               Repeat apply with the same persistence flag, or restore first.
  --tun-adapter <name>         (run, Windows only) Explicit opt-in to the TUN host slice for an existing
                               Wintun adapter name, or the name to create with --tun-create. Requires a
                               config with tun.mode split or full and --tun-state-dir. No Windows service,
                               driver installer, DNS proxy or UDP transport is provided.
  --tun-state-dir <directory>  Absolute, non-reparse state directory for the exclusive TUN host lock and
                               durable route-transaction journals. Required with --tun-adapter.
  --tun-create                 Create the Wintun adapter (elevated, official Wintun driver) instead of
                               opening an existing adapter. Only valid with --tun-adapter.
  --tun-wintun-dll <file>      Absolute path to the official wintun.dll; omitted loads only the DLL next to
                               the executable. Only valid with --tun-adapter.
  --l3                         Explicit opt-in to the QUIC-L3 raw-IP TUN host for a config with an l3
                               section. Requires --l3-state-dir and --trust-root. Mutually exclusive with
                               --tun-* options, legacy tun, systemProxy.enabled, custom DNS and --rule-set-store.
                               The L3 host never changes OS DNS or proxy settings. Client route/address
                               configuration is implemented and verified on Linux only in this build.
  --l3-state-dir <directory>   Absolute, non-reparse state directory for the exclusive L3 client TUN
                               lock and route-transaction journal. Required with --l3.
  -h, --help                   Show this help.

Elevation: interactive runs request UAC on Windows or sudo on Linux/macOS when a required or
optional FastTCP raw privilege is missing. Non-interactive runs, or LINGRAN_NO_ELEVATION=1, print
a copy-pasteable command instead. Required elevation denial exits 126; optional raw denial falls
back to StreamCore/TLS-TCP with a warning.

Runtime scope: explicit numeric IPv4/IPv6 TCP CONNECT and SOCKS5 UDP ASSOCIATE destinations
go through the configured default pool and its selected exit. With an explicit custom DNS
configuration (dns.mode custom with pools), domain-name TCP CONNECT and SOCKS5 UDP targets are
resolved in-process by the restricted DNS host using only the configured pools. Each resolved
address is re-evaluated by the real compiled policy; only an address routed to a policy exit is
dispatched through the selected exit. No DNS listener is started. Encrypted DNS upstreams
(DoH/DoT) require --dns-trust-root; the platform trust store is never used implicitly. Hostname
DoH/DoT upstreams require a bootstrap address, which this schema does not carry, and fail
closed. Without custom DNS pools, domain-name TCP CONNECT and UDP targets fail closed.

SOCKS5 UDP ASSOCIATE uses native unreliable StreamCore datagrams only while StreamCore is the
active carrier; user datagrams are never carried over TCP. UDP ASSOCIATE replies for a resolved
domain preserve the original domain name in the SOCKS5 UDP response header. Domain UDP is
resolved only through custom DNS on the client; the exit performs no DNS lookup and without
custom DNS no OS-resolver fallback is used. UDP/53 is not a DNS proxy: a datagram to port 53 is
only an ordinary policy-routed payload and never goes to the system resolver or direct.
Loopback/private UDP, including a resolved DNS answer, follows the same built-in policy
protection and is not sent direct. One native datagram carries at most 65468 payload bytes
(65507 bytes on the wire); there is no IP fragmentation, so larger datagrams are dropped.
UDP payloads are unordered and are not retransmitted. The exit applies the configured numeric
allow-list to UDP destinations. When the active carrier is TLS-TCP, FastTCP raw or HTTP/3,
UDP ASSOCIATE fails closed and existing UDP associations are closed. Direct DNS, fake-IP, LAN sharing, rule-set
references and other unwired features fail closed when configured. The Windows TUN slice is an
explicit per-run opt-in: check-config and a plain run still reject a configured tun section; run
with --tun-adapter and --tun-state-dir accepts IPv4 tun.mode split (including explicit private
routes as private opt-ins) or full (mapped to 0.0.0.0/0), opens or creates Wintun, journals and
applies adapter MTU/address/metric/routes, protects loopback, local addresses and broadcasts,
relay endpoints, private defaults outside explicit capture and platform-reserved prefixes, and
rolls the transaction back on startup failure or normal/Ctrl+C exit. It serves IPv4 TCP only
through the existing policy-dispatched client host (default StreamCore with TLS-TCP fallback); UDP and DNS are rejected,
IPv6 is not captured, and custom DNS, managed system proxy and --rule-set-store are refused on
this path. A failed rollback retains the journal and exits nonzero; startup recovery requires the
adapter to exist. No live Wintun evidence is claimed by the repository's ordinary tests. A managed system proxy is
opt-in only: systemProxy.enabled requires --system-proxy-consent and --system-proxy-app-data on
every run, and the listener must be ready before Apply. Normal exit restores the previous values
before releasing the listener; failure retains the journal and exits nonzero, and there is no
crash auto-restore, watchdog, service or WinINet broadcast. Use system-proxy-restore and
system-proxy-recover explicitly. The CLI is a foreground host: no installer, GUI, service or
supervisor.
System DNS takeover is a separate explicit per-run opt-in (--system-dns). It is supported on Windows,
Linux and macOS with a custom DNS configuration, and binds local UDP/TCP DNS listeners on 127.0.0.1 and
::1 port 53 before changing the operating-system DNS servers. Windows uses netsh on the active default-
route interface or --system-dns-interface and captures IPv4/IPv6 static or DHCP state; Linux atomically
replaces /etc/resolv.conf and restores its original content or symbolic link; macOS uses networksetup
with the required --system-dns-service. Changing system DNS requires administrator/root privileges and
fails without changing settings when they are missing. The local listener forwards only to the explicitly
configured custom upstreams and is never an open recursive resolver: encrypted DoH/DoT must use an IP-
literal endpoint with --dns-trust-root, plain UDP/TCP upstreams must be loopback-only, and Fake-IP is
rejected. Upstream connections are made directly by the DNS host and are not carried through the proxy
tunnel. On normal exit, cancellation or apply failure the captured DNS configuration is restored and
verified before the listeners stop. An active or unfinished journal is never overwritten; recovery does
not run automatically after a crash. Use system-dns-restore or system-dns-recover with the same state
directory and target options (--system-dns-interface/--system-dns-service) to restore explicitly. The
CLI never runs a GUI, service or watchdog for this.
TCP autotuning is separate, explicit-administrator, Linux-only, and never invoked by check-config
or run. It reads only /proc/sys/net/ipv4/tcp_wmem and tcp_rmem. Apply keeps the current minimum and
default, raises only a lower maximum to 32 MiB (never lowering a larger existing maximum), writes
the verification journal under /var/lib/lingran/tcp-autotune, and installs the owned
sysctl.d drop-in only with --persist. It never reads or writes net.core.*. The effect is
host-global for the current Linux network namespace and applies to every TCP socket, not just
Lingran. A journal conflict, corrupt journal, foreign/tampered drop-in or any failed
read-back is rejected without overwriting foreign state; a failed apply attempts verified rollback
to the exact recorded baseline and exits nonzero. Runtime-only apply does not survive reboot
(status then reports applied_inactive; apply again or restore). --persist relies on the system's
boot-time sysctl loader and is not a guarantee; Lingran never schedules an automatic restore
at logout or reboot. Run network-tuning restore --consent to revert explicitly. status is
read-only and needs no consent or root; apply/restore require effective root plus --consent.
Explicit trust roots still require TLS 1.3 and hostname validation. The default carrier is
StreamCore (ALPN h3): one StreamCore + TLS 1.3 session per TCP exit flow and a
TLS 1.3 + StreamCore admission authenticated control session per native UDP association over a
shared UDP listener, with mandatory caller-supplied trust anchors. The default streamCore configuration
also enables TLS-TCP fallback (quicStream.tcpFallback=true): UDP starts first and must pass a
real readiness probe; when UDP startup, handshake or transport is unavailable or loses
connectivity, bounded exponential backoff and a circuit breaker switch new flows to the TLS-TCP
listener on the same endpoint host and numeric port. Established flows are never migrated or
replayed, transport Open failures are not replayed, and background recovery probes only affect
new flows. TLS-TCP carries TCP exits only: UDP ASSOCIATE fails closed on the fallback path, active UDP
associations are closed when the carrier switches away from StreamCore, and no DIRECT path is
introduced. Set quicStream.tcpFallback=false to disable fallback.
Setting quicStream.profile to tlsTcp selects TLS-TCP only: one real TCP + TLS 1.3 session
(ALPN h2, StreamCore admission inside TLS, strict caller-supplied trust roots) multiplexing TCP
exit flows with bounded credit windows; quicStream.tlsTcpFlowWindowBytes is the per-flow receive
window. It is TCP-exit only, never falls back to DIRECT and never uses a custom TCP header or
per-frame ACK/retransmit.
Setting quicStream.profile to http3Exit explicitly selects the opt-in HTTP/3 cover exit; it is not a
default or speed candidate.
""";

    internal static async Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken = default,
        CliSystemProxyRuntime? systemProxyRuntime = null,
        CliRuleSetRuntime? ruleSetRuntime = null,
        ICliNetworkTuningRuntime? networkTuningRuntime = null,
        Action? onEntryEnvironmentPrepared = null,
        CliTunRuntime? tunRuntime = null,
        CliL3Runtime? l3Runtime = null,
        CliSystemDnsRuntime? systemDnsRuntime = null,
        CliPrivilegeGate? privilegeGate = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        int? parseExitCode = Parse(args, output, error, out CliOptions? options);
        if (parseExitCode is int earlyExit)
            return earlyExit;
        onEntryEnvironmentPrepared?.Invoke();
        CliSystemProxyRuntime runtime = systemProxyRuntime ?? CliSystemProxyRuntime.Live;
        CliRuleSetRuntime feedRuntime = ruleSetRuntime ?? CliRuleSetRuntime.Live;
        CliSystemDnsRuntime dnsRuntime = systemDnsRuntime ?? CliSystemDnsRuntime.Live;
        CliPrivilegeGate privilege = privilegeGate ?? CliPrivilegeGate.Disabled;
        try
        {
            return options!.Command switch
            {
                CliCommandKind.CheckConfig => await CheckConfigAsync(options, output, error, cancellationToken, runtime, feedRuntime, dnsRuntime).ConfigureAwait(false),
                CliCommandKind.SimulatePolicy => await SimulatePolicyAsync(options, output, error, cancellationToken, feedRuntime).ConfigureAwait(false),
                CliCommandKind.Run => await RunHostCommandAsync(options, output, error, cancellationToken, runtime, feedRuntime, tunRuntime ?? CliTunRuntime.Live, l3Runtime ?? CliL3Runtime.Live, dnsRuntime, privilege, args).ConfigureAwait(false),
                CliCommandKind.RuleSetsBootstrap => await RunRuleSetBootstrapAsync(options, output, error, cancellationToken, feedRuntime).ConfigureAwait(false),
                CliCommandKind.SystemProxyRestore => await RunSystemProxyMaintenanceAsync(
                    options, output, error, cancellationToken, runtime).ConfigureAwait(false),
                CliCommandKind.SystemProxyRecover => await RunSystemProxyMaintenanceAsync(
                    options, output, error, cancellationToken, runtime).ConfigureAwait(false),
                CliCommandKind.SystemDnsRestore or CliCommandKind.SystemDnsRecover =>
                    await RunSystemDnsMaintenanceAsync(options, output, error, cancellationToken, dnsRuntime, privilege, args).ConfigureAwait(false),
                CliCommandKind.NetworkTuningStatus or CliCommandKind.NetworkTuningApply or CliCommandKind.NetworkTuningRestore =>
                    await RunNetworkTuningCommandAsync(options, output, error, cancellationToken,
                        networkTuningRuntime ?? CliNetworkTuningRuntime.Live, privilege, args).ConfigureAwait(false),
                _ => throw new InvalidOperationException("The CLI command kind is not supported."),
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            error.WriteLine($"error: cli.internal [$]: The command failed ({exception.GetType().Name}).");
            return 1;
        }
    }

    /// <summary>
    /// The test seam for an already composed host: start it, announce the bound loopback
    /// endpoint, wait for cancellation, then stop. No configuration or secret is read here.
    /// </summary>
    internal static async Task<int> ServeHostAsync(ClientHostType host, TextWriter output, TextWriter error, CancellationToken cancellationToken = default) =>
        await ServeHostAsync(host, output, error, null, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Starts the composed host, optionally applies one explicit system-proxy session only after
    /// the loopback listener is running, and restores it before stopping the host on exit.
    /// </summary>
    internal static async Task<int> ServeHostAsync(
        ClientHostType host,
        TextWriter output,
        TextWriter error,
        CliSystemProxySession? systemProxy,
        CancellationToken cancellationToken = default,
        RuleSetFeedScheduler? ruleSetScheduler = null,
        SystemDnsSession? systemDns = null)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        output.WriteLine("run: starting");
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ClientHostStartException exception)
        {
            CliOutput.Error(error, exception.Code, "$", exception.Message);
            error.WriteLine("run: rejected");
            return 1;
        }
        catch (MsQuicHostBindingException exception)
        {
            CliOutput.Error(error, exception.Code, "$", exception.Message);
            error.WriteLine("run: rejected");
            return 1;
        }
        catch (MsQuicHostRuntimeException)
        {
            CliOutput.Error(error, "cli.quic_stream_runtime_unavailable", "$",
                "The configured carrier native runtime is unavailable; no listener was started.");
            error.WriteLine("run: rejected");
            return 1;
        }

        ClientHostStatus status = host.Status;
        if (status.State != ClientHostState.Running || status.LocalProxyEndPoint is null)
        {
            error.WriteLine("error: cli.internal [$]: The client host did not reach the running state.");
            error.WriteLine("run: rejected");
            return 1;
        }
        output.WriteLine($"run: listening on {status.LocalProxyEndPoint}");
        ClientCarrierKind? composedCarrier = status.Exits.Select(static exit => exit.CurrentCarrier).FirstOrDefault(static carrier => carrier is not null);
        output.WriteLine("carrier: " + FormatCarrier(composedCarrier));
        foreach (var exit in status.Exits)
            output.WriteLine($"exit: {exit.NodeId} state={exit.State} carrier={FormatCarrier(exit.CurrentCarrier)} health={exit.Health}");

        int exitCode = 0;
        bool systemDnsActive = false;
        bool systemProxyApplied = false;
        Task? schedulerTask = null;
        bool schedulerObserved = false;
        try
        {
            bool proceed = true;
            if (systemDns is not null)
            {
                SystemDnsStartResult dnsStart;
                try
                {
                    dnsStart = await systemDns.StartAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    if (Path.Exists(systemDns.JournalFilePath))
                    {
                        error.WriteLine("error: cli.system_dns_apply_failed [$]: System DNS takeover was interrupted and an unfinished journal remains (outcome=unknown). The previous operating-system DNS values were not verified as restored; explicit system-dns-recover is required.");
                        exitCode = 1;
                    }
                    dnsStart = new SystemDnsStartResult(null, null, null);
                    proceed = false;
                }
                if (proceed)
                {
                    if (!dnsStart.Succeeded || dnsStart.Session is null)
                    {
                        exitCode = 1;
                        string reason = dnsStart.Error
                            ?? ("System DNS takeover was not applied (outcome=" + (dnsStart.Apply?.Outcome.ToString() ?? "unknown") + "). " + (dnsStart.Apply?.Message ?? ""));
                        error.WriteLine($"error: cli.system_dns_apply_failed [$]: {reason} The listener is stopping.");
                        if (Path.Exists(systemDns.JournalFilePath))
                            error.WriteLine("error: cli.system_dns_recovery_required [$]: An unfinished system DNS journal remains; run system-dns-recover with the same --system-dns-state-dir and target options. The previous DNS values were not verified as restored.");
                        proceed = false;
                    }
                    else
                    {
                        systemDnsActive = true;
                        output.WriteLine($"system-dns: apply {CliSystemDns.FormatOutcome(dnsStart.Apply!)}");
                    }
                }
            }

            if (proceed && systemProxy is not null)
            {
                SystemProxyOperationResult? applyResult = null;
                try
                {
                    applyResult = await systemProxy.Manager.ApplyAsync(systemProxy.Plan, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    if (Path.Exists(systemProxy.Manager.JournalFilePath))
                    {
                        error.WriteLine("error: cli.system_proxy_apply_failed [$]: System-proxy apply was interrupted and an unfinished journal remains (outcome=unknown state=unknown). The previous operating-system proxy values were not verified as restored; the listener is stopping and explicit system-proxy-recover is required.");
                        exitCode = 1;
                    }
                    proceed = false;
                }
                catch (Exception)
                {
                    error.WriteLine("error: cli.system_proxy_apply_failed [$]: System-proxy apply did not complete (outcome=unknown state=unknown). An unfinished journal may remain; the listener is stopping and explicit system-proxy-recover may be required.");
                    exitCode = 1;
                    proceed = false;
                }
                if (proceed && applyResult is not null)
                {
                    output.WriteLine($"system-proxy: apply {CliSystemProxy.FormatOutcome(applyResult)}");
                    if (!applyResult.Succeeded)
                    {
                        error.WriteLine($"error: cli.system_proxy_apply_failed [$]: The system-proxy apply did not succeed ({CliSystemProxy.FormatOutcome(applyResult)}). The listener is stopping; an unfinished journal may remain and explicit system-proxy-recover may be required.");
                        exitCode = 1;
                        proceed = false;
                    }
                    else
                    {
                        systemProxyApplied = true;
                    }
                }
            }

            if (proceed)
            {
                if (ruleSetScheduler is not null)
                    schedulerTask = ruleSetScheduler.RunAsync(cancellationToken);
                try
                {
                    if (schedulerTask is null)
                    {
                        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        Task waitTask = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                        Task completed = await Task.WhenAny(waitTask, schedulerTask).ConfigureAwait(false);
                        if (ReferenceEquals(completed, schedulerTask))
                        {
                            schedulerObserved = true;
                            await ObserveRuleSetSchedulerAsync(schedulerTask, error, cancellationToken).ConfigureAwait(false);
                            if (!cancellationToken.IsCancellationRequested)
                                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
                        }
                        else
                        {
                            await waitTask.ConfigureAwait(false);
                        }
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                }
            }
        }
        finally
        {
            output.WriteLine("run: stopping");
            if (schedulerTask is not null && !schedulerObserved)
                await ObserveRuleSetSchedulerAsync(schedulerTask, error, cancellationToken).ConfigureAwait(false);
            bool restoreSucceeded = true;
            if (systemProxyApplied && systemProxy is not null)
            {
                SystemProxyOperationResult? restoreResult = null;
                try
                {
                    restoreResult = await systemProxy.Manager.RestoreAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    restoreSucceeded = false;
                    error.WriteLine("error: cli.system_proxy_restore_failed [$]: System-proxy restore did not complete (outcome=unknown state=unknown). Previous operating-system proxy values were not verified as restored; an unfinished journal may require explicit system-proxy-recover.");
                }
                if (restoreResult is not null)
                {
                    output.WriteLine($"system-proxy: restore {CliSystemProxy.FormatOutcome(restoreResult)}");
                    restoreSucceeded = restoreResult.Succeeded;
                    if (!restoreResult.Succeeded)
                    {
                        error.WriteLine($"error: cli.system_proxy_restore_failed [$]: The system-proxy restore did not succeed ({CliSystemProxy.FormatOutcome(restoreResult)}). Previous operating-system proxy values were not verified as restored; a retained journal requires explicit system-proxy-recover.");
                    }
                }
            }
            if (systemDns is not null && (systemDnsActive || Path.Exists(systemDns.JournalFilePath)))
            {
                SystemDnsOperationResult? dnsRestore = null;
                try
                {
                    dnsRestore = await systemDns.StopAsync().ConfigureAwait(false);
                }
                catch (Exception)
                {
                    restoreSucceeded = false;
                    error.WriteLine("error: cli.system_dns_restore_failed [$]: System-dns restore did not complete (outcome=unknown). The previous operating-system DNS values were not verified as restored; an unfinished journal may require explicit system-dns-recover.");
                }
                if (dnsRestore is not null)
                {
                    if (systemDnsActive || dnsRestore.Outcome != SystemDnsOutcome.AlreadyRestored)
                        output.WriteLine($"system-dns: restore {CliSystemDns.FormatOutcome(dnsRestore)} {dnsRestore.Message}");
                    if (!dnsRestore.Succeeded)
                    {
                        restoreSucceeded = false;
                        error.WriteLine($"error: cli.system_dns_restore_failed [$]: The system-dns restore did not succeed ({CliSystemDns.FormatOutcome(dnsRestore)}). The previous operating-system DNS values were not verified as restored; a retained journal requires explicit system-dns-recover with the same state directory and target options.");
                    }
                }
            }
            await host.StopAsync().ConfigureAwait(false);
            output.WriteLine("run: stopped");
            if (!restoreSucceeded)
                exitCode = 1;
        }
        return exitCode;
    }

    private static async Task ObserveRuleSetSchedulerAsync(
        Task schedulerTask,
        TextWriter error,
        CancellationToken cancellationToken)
    {
        try
        {
            await schedulerTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            error.WriteLine($"error: cli.rule_set_feed_scheduler [$]: The rule-set feed scheduler stopped unexpectedly ({exception.GetType().Name}); the host remains active on its last validated policy snapshot.");
        }
    }

    /// <summary>Maps a validated http3Exit configuration to explicit opt-in HTTP/3 cover client options.</summary>
    internal static QuicStreamClientOptions CreateHttp3ExitClientOptions(
        ClientQuicStreamConfig configured,
        IReadOnlyList<X509Certificate2> trustRoots)
    {
        ArgumentNullException.ThrowIfNull(configured);
        ArgumentNullException.ThrowIfNull(trustRoots);
        return new QuicStreamClientOptions
        {
            Profile = QuicStreamProfile.Http3Exit,
            LookProfile = configured.LookProfile,
            TrustRoots = trustRoots,
        };
    }

    /// <summary>Resolves the declared secrets, then composes the configured real client host.</summary>
    internal static async Task<(ClientHostType? Host, IReadOnlyList<CliDiagnostic> Diagnostics)> ComposeHostAsync(
        ClientHostPlan plan,
        CliPolicyBuild policy,
        CliOptions options,
        IReadOnlyList<X509Certificate2>? trustRoots = null,
        CancellationToken cancellationToken = default,
        IClientHostDomainResolver? domainResolver = null,
        ClientQuicStreamConfig? quicStream = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(options);
        if (!policy.IsValid || policy.Snapshot is null || policy.RuntimeContext is null)
        {
            IReadOnlyList<CliDiagnostic> invalid = policy.Errors.Count != 0
                ? policy.Errors
                : [new CliDiagnostic("cli.policy_invalid", "$.policy", "The compiled default route policy is unavailable.")];
            return (null, invalid);
        }

        if (trustRoots is null || trustRoots.Count == 0)
        {
            QuicStreamProfile effectiveProfile = (quicStream ?? new ClientQuicStreamConfig()).Profile;
            string requirement = effectiveProfile switch
            {
                QuicStreamProfile.StreamCore => "The streamCore profile requires --trust-root <file> with at least one PEM trust anchor.",
                QuicStreamProfile.TlsTcp => "The tlsTcp profile requires --trust-root <file> with at least one PEM trust anchor.",
                _ => "The http3Exit profile requires --trust-root <file> with at least one PEM CA anchor.",
            };
            return (null, [new CliDiagnostic("cli.trust_root_required", "$", requirement)]);
        }

        var configured = quicStream ?? new ClientQuicStreamConfig();
        if (configured.FastTcpRaw is not null && configured.Profile != QuicStreamProfile.StreamCore)
        {
            return (null, [new CliDiagnostic("cli.fasttcp_raw_config_invalid", "$.quicStream.fastTcpRaw",
                "Raw FastTCP requires quicStream.profile=streamCore.")]);
        }
        if (configured.FastTcpFallback == true && !configured.FastTcpFallbackEnabled)
        {
            return (null, [new CliDiagnostic("cli.fasttcp_raw_config_invalid", "$.quicStream.fastTcpFallback",
                "fastTcpFallback=true requires quicStream.profile=streamCore with tcpFallback enabled.")]);
        }
        if (configured.Profile == QuicStreamProfile.StreamCore)
            return await ComposeStreamCoreHostAsync(plan, policy, options, trustRoots, configured, domainResolver, cancellationToken).ConfigureAwait(false);
        if (options.StreamCoreRateControl is not null || options.StreamCoreUdpOffload)
        {
            return (null, [new CliDiagnostic("cli.streamcore_rate_config_invalid", "$.quicStream.profile",
                "StreamCore rate-control and UDP offload options require quicStream.profile=streamCore.")]);
        }
        if (configured.Profile == QuicStreamProfile.TlsTcp)
            return await ComposeTlsTcpHostAsync(plan, policy, options, trustRoots, configured, domainResolver, cancellationToken).ConfigureAwait(false);
        if (configured.Profile != QuicStreamProfile.Http3Exit)
        {
            return (null, [new CliDiagnostic("cli.host_composition_failed", "$.quicStream.profile",
                "The configured carrier profile is not supported.")]);
        }
        QuicStreamClientOptions http3Options = CreateHttp3ExitClientOptions(configured, trustRoots);
        using CliSecretResolver resolver = await CliSecretResolver.PrepareAsync(plan, options.SecretFileRoot, cancellationToken).ConfigureAwait(false);
        if (!resolver.IsValid)
            return (null, resolver.Diagnostics);
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
        if (!secretResult.IsValid || secretResult.Secrets is null)
        {
            return (null, secretResult.Diagnostics.Select(static diagnostic => new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message)).ToArray());
        }
        ClientHostSecrets secrets = secretResult.Secrets;
        bool ownershipTransferred = false;
        try
        {
            ClientHostType host = QuicStreamClientHostComposer.CreateHost(
                plan,
                policy.Snapshot,
                secrets,
                http3Options,
                new ClientHostOptions { PolicyContext = policy.RuntimeContext, DomainResolver = domainResolver });
            ownershipTransferred = true;
            return (host, []);
        }
        catch (MsQuicHostBindingException exception)
        {
            return (null, [new CliDiagnostic(exception.Code, "$", exception.Message)]);
        }
        catch (MsQuicHostRuntimeException)
        {
            return (null, [new CliDiagnostic("cli.quic_stream_runtime_unavailable", "$",
                "The HTTP/3 exit native runtime is unavailable; no client host was composed.")]);
        }
        catch (ArgumentException)
        {
            return (null, [new CliDiagnostic("cli.host_composition_failed", "$", "The validated plan could not be composed into a client host.")]);
        }
        finally
        {
            if (!ownershipTransferred)
                secrets.Dispose();
        }
    }

    private static async Task<(ClientHostType? Host, IReadOnlyList<CliDiagnostic> Diagnostics)> ComposeStreamCoreHostAsync(
        ClientHostPlan plan,
        CliPolicyBuild policy,
        CliOptions options,
        IReadOnlyList<X509Certificate2> trustRoots,
        ClientQuicStreamConfig configured,
        IClientHostDomainResolver? domainResolver,
        CancellationToken cancellationToken)
    {
        using CliSecretResolver resolver = await CliSecretResolver.PrepareAsync(plan, options.SecretFileRoot, cancellationToken).ConfigureAwait(false);
        if (!resolver.IsValid)
            return (null, resolver.Diagnostics);

        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
        if (!secretResult.IsValid || secretResult.Secrets is null)
        {
            IReadOnlyList<CliDiagnostic> secretDiagnostics = secretResult.Diagnostics
                .Select(static diagnostic => new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
                .ToArray();
            return (null, secretDiagnostics);
        }

        ClientHostSecrets secrets = secretResult.Secrets;
        bool ownershipTransferred = false;
        try
        {
            ProtocolConfig? protocolConfig = null;
            if (options.StreamCoreRateControl is not null || options.StreamCoreUdpOffload)
            {
                // Diagnostic environment overrides; unset reproduces product defaults.
                string? diagSymbolRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_SYMBOL");
                int? diagSymbol = int.TryParse(diagSymbolRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedSymbol) ? parsedSymbol : null;
                string? diagFactorRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_FLOW_FACTOR");
                double? diagFactor = double.TryParse(diagFactorRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsedFactor) ? parsedFactor : null;
                string? diagFloorRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_FLOW_FLOOR_KIB");
                long? diagFloorBytes = long.TryParse(diagFloorRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedFloor) ? parsedFloor << 10 : null;
                string? diagBurstRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_BURST");
                int? diagBurst = int.TryParse(diagBurstRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedBurst) ? parsedBurst : null;
                var protocolDefaults = new ProtocolConfig();
                protocolConfig = new ProtocolConfig
                {
                    RateControlMode = options.StreamCoreRateControl ?? RateControlMode.Fate,
                    BrutalRateMbps = options.StreamCoreRateControl == RateControlMode.Brutal ? options.StreamCoreRateMbps ?? 0.0 : 0.0,
                    EnableLinuxUdpOffload = options.StreamCoreUdpOffload,
                    EnableWireV3 = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_V2") != "1",
                    EnableSharedBatchReceive = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_ASYNC") != "1",
                    SymbolBytes = diagSymbol ?? protocolDefaults.SymbolBytes,
                    FlowWindowRttFactor = diagFactor ?? protocolDefaults.FlowWindowRttFactor,
                    FlowWindowMinBytes = diagFloorBytes ?? protocolDefaults.FlowWindowMinBytes,
                    BurstPackets = diagBurst ?? protocolDefaults.BurstPackets,
                };
                try
                {
                    protocolConfig.Validate();
                }
                catch (ArgumentOutOfRangeException)
                {
                    return (null, [new CliDiagnostic("cli.streamcore_rate_config_invalid", "$",
                        "The StreamCore rate-control options were rejected; brutal requires a fixed rate in (0, 100000] Mbps.")]);
                }
            }
            var streamCoreOptions = new StreamCoreClientOptions
            {
                TrustRoots = trustRoots,
                ProtocolConfig = protocolConfig,
                TlsBackend = configured.TlsBackend switch
                {
                    QuicStreamTlsBackend.Auto => StreamCoreTlsBackend.Auto,
                    QuicStreamTlsBackend.Platform => StreamCoreTlsBackend.Platform,
                    QuicStreamTlsBackend.Portable => StreamCoreTlsBackend.Portable,
                    _ => throw new ArgumentOutOfRangeException(nameof(configured), configured.TlsBackend, "Unknown StreamCore TLS backend."),
                },
            };
            var hostOptions = new ClientHostOptions
            {
                PolicyContext = policy.RuntimeContext!,
                DomainResolver = domainResolver,
                RelayBufferSize = 256 * 1024,
                RelaySocketBufferBytes = 128 * 1024,
            };
            ClientHostCompositeExitOptions? twoTierCompositeOptions = configured.QualityFallback is { } twoTierQuality
                ? new ClientHostCompositeExitOptions { Quality = ClientHostQualityPolicy.FromConfig(twoTierQuality) }
                : null;
            ClientHostCompositeExitOptions? threeTierCompositeOptions = configured.QualityFallback is { } threeTierQuality
                ? new ClientHostCompositeExitOptions
                {
                    InitialCarrierKindHint = ClientCarrierKind.StreamCore,
                    Quality = ClientHostQualityPolicy.FromConfig(threeTierQuality),
                }
                : null;
            var hostDiagnostics = new List<CliDiagnostic>();
            bool rateOrOffload = options.StreamCoreRateControl is not null || options.StreamCoreUdpOffload;
            ClientHostType CreateOrdinaryHost()
            {
                if (configured.TcpFallbackEnabled)
                {
                    var fallbackOptions = new TlsTcpClientOptions
                    {
                        TrustRoots = trustRoots,
                        FlowReceiveWindowBytes = configured.TlsTcpFlowWindowBytes,
                        StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                    };
                    return StreamCoreTcpFallbackClientHostComposer.CreateHost(
                        plan, policy.Snapshot!, secrets, streamCoreOptions, fallbackOptions, compositeOptions: twoTierCompositeOptions, hostOptions);
                }
                return StreamCoreClientHostComposer.CreateHost(plan, policy.Snapshot!, secrets, streamCoreOptions, hostOptions);
            }

            ClientHostType? composedHost = null;
            bool wantsThreeTier = configured.FastTcpFallbackEnabled;
            bool rawOnly = configured.FastTcpRawOnlyEnabled;
            if (wantsThreeTier || rawOnly)
            {
                string? unavailable = rateOrOffload
                    ? "Raw FastTCP does not support --streamcore-rate-control or --streamcore-udp-offload flags."
                    : null;
                ClientFastTcpRawConfig? effectiveRaw = null;
                byte[]? admissionKey = null;
                if (unavailable is null)
                {
                    FastTcpRawClientResolution resolution = await FastTcpRawClientDefaults.ResolveAsync(
                        plan, configured.EffectiveFastTcpRaw, rawOnly, cancellationToken: cancellationToken).ConfigureAwait(false);
                    if (resolution.IsAvailable)
                    {
                        effectiveRaw = resolution.Config;
                        admissionKey = resolution.AdmissionKey;
                    }
                    else
                    {
                        unavailable = (resolution.SkipReason ?? "Raw FastTCP is unavailable.")
                            + (resolution.SkipCode is null ? string.Empty : " (" + resolution.SkipCode + ")");
                        if (rawOnly)
                        {
                            string code = resolution.SkipCode == "fasttcp.raw.client.admission_key_invalid"
                                ? "cli.fasttcp_raw_admission_key_invalid" : "cli.fasttcp_raw_unavailable";
                            return (null, [new CliDiagnostic(code, "$.quicStream.fastTcpRaw", unavailable)]);
                        }
                    }
                }
                if (unavailable is not null)
                {
                    if (rawOnly)
                    {
                        return (null, [new CliDiagnostic("cli.fasttcp_raw_config_invalid", "$.quicStream.fastTcpRaw", unavailable)]);
                    }
                    hostDiagnostics.Add(new CliDiagnostic("cli.fasttcp_raw_skipped", "$.quicStream.fastTcpRaw", unavailable));
                }
                else if (wantsThreeTier)
                {
                    var threeTierFallbackOptions = new TlsTcpClientOptions
                    {
                        TrustRoots = trustRoots,
                        FlowReceiveWindowBytes = configured.TlsTcpFlowWindowBytes,
                        StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                    };
                    try
                    {
                        composedHost = StreamCoreFastTcpTcpFallbackClientHostComposer.CreateHost(
                            plan, policy.Snapshot!, secrets, streamCoreOptions, effectiveRaw!, admissionKey!, threeTierFallbackOptions,
                            compositeOptions: threeTierCompositeOptions, hostOptions);
                    }
                    catch (FastTcpRawClientHostBindingException exception)
                    {
                        hostDiagnostics.Add(new CliDiagnostic("cli.fasttcp_raw_skipped", "$.quicStream.fastTcpRaw",
                            "Raw FastTCP could not be bound (" + exception.Code + "); continuing with StreamCore/TLS-TCP without the raw tier."));
                    }
                }
                else
                {
                    composedHost = FastTcpRawClientHostComposer.CreateHost(
                        plan, policy.Snapshot!, secrets, trustRoots, effectiveRaw!, admissionKey!, out _,
                        streamCoreOptions.TlsBackend, hostOptions);
                }
            }
            ClientHostType host = composedHost ?? CreateOrdinaryHost();
            ownershipTransferred = true;
            return (host, hostDiagnostics);
        }
        catch (StreamCoreClientHostBindingException exception)
        {
            return (null, [new CliDiagnostic(exception.Code, "$", exception.Message)]);
        }
        catch (TlsTcpClientHostBindingException exception)
        {
            return (null, [new CliDiagnostic(exception.Code, "$", exception.Message)]);
        }
        catch (FastTcpRawClientHostBindingException exception)
        {
            return (null, [new CliDiagnostic(exception.Code, "$", exception.Message)]);
        }
        catch (ArgumentException)
        {
            return (null, [new CliDiagnostic("cli.host_composition_failed", "$", "The validated plan could not be composed into a client host.")]);
        }
        finally
        {
            if (!ownershipTransferred)
                secrets.Dispose();
        }
    }

    private static async Task<(ClientHostType? Host, IReadOnlyList<CliDiagnostic> Diagnostics)> ComposeTlsTcpHostAsync(
        ClientHostPlan plan,
        CliPolicyBuild policy,
        CliOptions options,
        IReadOnlyList<X509Certificate2> trustRoots,
        ClientQuicStreamConfig configured,
        IClientHostDomainResolver? domainResolver,
        CancellationToken cancellationToken)
    {
        using CliSecretResolver resolver = await CliSecretResolver.PrepareAsync(plan, options.SecretFileRoot, cancellationToken).ConfigureAwait(false);
        if (!resolver.IsValid)
            return (null, resolver.Diagnostics);
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
        if (!secretResult.IsValid || secretResult.Secrets is null)
        {
            IReadOnlyList<CliDiagnostic> secretDiagnostics = secretResult.Diagnostics
                .Select(static diagnostic => new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message))
                .ToArray();
            return (null, secretDiagnostics);
        }
        ClientHostSecrets secrets = secretResult.Secrets;
        bool ownershipTransferred = false;
        try
        {
            var tlsTcpOptions = new TlsTcpClientOptions
            {
                TrustRoots = trustRoots,
                FlowReceiveWindowBytes = configured.TlsTcpFlowWindowBytes,
                StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
            };
            ClientHostType host = TlsTcpClientHostComposer.CreateHost(
                plan,
                policy.Snapshot!,
                secrets,
                tlsTcpOptions,
                new ClientHostOptions
                {
                    PolicyContext = policy.RuntimeContext!,
                    DomainResolver = domainResolver,
                    RelayBufferSize = 256 * 1024,
                });
            ownershipTransferred = true;
            return (host, []);
        }
        catch (TlsTcpClientHostBindingException exception)
        {
            return (null, [new CliDiagnostic(exception.Code, "$", exception.Message)]);
        }
        catch (ArgumentException)
        {
            return (null, [new CliDiagnostic("cli.host_composition_failed", "$", "The validated plan could not be composed into a client host.")]);
        }
        finally
        {
            if (!ownershipTransferred)
                secrets.Dispose();
        }
    }

    private static async Task<int> CheckConfigAsync(        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliSystemProxyRuntime systemProxyRuntime,        CliRuleSetRuntime ruleSetRuntime,
        CliSystemDnsRuntime systemDnsRuntime)
    {
        CliLoadedConfig? loaded = LoadConfig(options.ConfigPath!, error, "check-config");
        if (loaded is null)
            return 1;
        ClientHostPlan plan = loaded.Plan;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        CliL3Preparation l3Preparation = new(null, []);
        if (loaded.L3 is not null || options.L3)
        {
            l3Preparation = CliL3.Prepare(options, loaded);
            if (!l3Preparation.IsValid)
            {
                WriteDiagnostics(error, l3Preparation.Diagnostics);
                error.WriteLine("check-config: rejected");
                return 1;
            }
        }
        if ((options.StreamCoreRateControl is not null || options.StreamCoreUdpOffload) && loaded.QuicStream?.Profile != QuicStreamProfile.StreamCore)
        {
            error.WriteLine("error: cli.streamcore_rate_config_invalid [$.quicStream.profile]: StreamCore rate-control and UDP offload options require quicStream.profile=streamCore.");
            error.WriteLine("check-config: rejected");
            return 1;
        }
        CliSystemProxyPreparation systemProxy = CliSystemProxy.ValidateAndPrepare(options, loaded, systemProxyRuntime);
        if (systemProxy.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, systemProxy.Diagnostics);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        IReadOnlyList<CliDiagnostic> dnsGates = CliDnsConfiguration.Validate(loaded.Dns, options.DnsTrustRootPath is not null);
        if (dnsGates.Count != 0)
        {
            WriteDiagnostics(error, dnsGates);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        CliRuleSetActivation? ruleSetActivation = null;
        if (options.RuleSetStorePath is not null)
        {
            (ruleSetActivation, CliDiagnostic? ruleSetDiagnostic) =
                await LoadRuleSetActivationAsync(options.RuleSetStorePath, ruleSetRuntime, writable: false, cancellationToken).ConfigureAwait(false);
            if (ruleSetDiagnostic is not null)
            {
                WriteDiagnostics(error, [ruleSetDiagnostic]);
                error.WriteLine("check-config: rejected");
                return 1;
            }
        }
        CliPolicyBuild policy = CliPolicyBridge.Build(plan, ruleSetActivation?.Catalog);
        WriteWarnings(error, policy.Warnings);
        if (!policy.IsValid)
        {
            WriteDiagnostics(error, policy.Errors);
            error.WriteLine("check-config: rejected");
            return 1;
        }

        CliTrustRootLoadResult trustRootResult = LoadTrustRoots(options);
        if (!trustRootResult.IsValid)
        {
            WriteDiagnostics(error, trustRootResult.Diagnostics);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        using CliTrustRoots? trustRoots = trustRootResult.Roots;

        CliTrustRootLoadResult dnsTrustRootResult = LoadDnsTrustRoots(options);
        if (!dnsTrustRootResult.IsValid)
        {
            WriteDiagnostics(error, dnsTrustRootResult.Diagnostics);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        using CliTrustRoots? dnsTrustRoots = dnsTrustRootResult.Roots;

        CliSystemDnsPreparation systemDns = CliSystemDns.ValidateAndPrepare(
            options, loaded, systemDnsRuntime, dnsTrustRoots?.Certificates, createSession: false);
        if (systemDns.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, systemDns.Diagnostics);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        if (systemDns.Manager is not null && l3Preparation.Plan is not null)
        {
            WriteDiagnostics(error, [new CliDiagnostic(CliSystemDns.ConflictCode, "$",
                "System DNS takeover is mutually exclusive with the QUIC-L3 host path; no operating-system DNS setting was changed.")]);
            error.WriteLine("check-config: rejected");
            return 1;
        }

        if (l3Preparation.Plan is { } l3Plan)
        {
            if (options.CheckSecrets)
            {
                (string? token, IReadOnlyList<CliDiagnostic> tokenDiagnostics) =
                    await CliL3.ResolveTokenAsync(options, loaded, l3Plan.NodeId, cancellationToken).ConfigureAwait(false);
                if (token is null)
                {
                    WriteDiagnostics(error, tokenDiagnostics);
                    error.WriteLine("check-config: rejected");
                    return 1;
                }
                (L3TunHostOptions? hostOptions, IReadOnlyList<CliDiagnostic> l3Diagnostics) =
                    CliL3.ValidateOffline(l3Plan, token, trustRoots?.Certificates);
                if (hostOptions is null)
                {
                    WriteDiagnostics(error, l3Diagnostics);
                    error.WriteLine("check-config: rejected");
                    return 1;
                }
                output.WriteLine("check-config: accepted");
                WritePlanSummary(output, plan);
                WriteL3Summary(output, loaded.L3!, l3Plan);
                output.WriteLine("secrets: resolved");
                output.WriteLine("composition: accepted");
                return 0;
            }
            output.WriteLine("check-config: accepted");
            WritePlanSummary(output, plan);
            WriteL3Summary(output, loaded.L3!, l3Plan);
            return 0;
        }

        CliDnsRuntime? dnsRuntime = null;
        if (loaded.HasCustomDns)
        {
            (CliDnsRuntime? runtime, CliDiagnostic? dnsDiagnostic) =
                CliDnsRuntime.Create(loaded.Dns, dnsTrustRoots?.Certificates);
            if (runtime is null)
            {
                WriteDiagnostics(error, [dnsDiagnostic ?? new CliDiagnostic(
                    CliDnsConfiguration.HostRejectedCode, "$.dns", "The explicit DNS configuration was rejected.")]);
                error.WriteLine("check-config: rejected");
                return 1;
            }
            dnsRuntime = runtime;
        }
        await using (dnsRuntime)
        {
            if (options.CheckSecrets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                (ClientHostType? host, IReadOnlyList<CliDiagnostic> composeDiagnostics) =
                    await ComposeHostAsync(
                        plan, policy, options, trustRoots?.Certificates, cancellationToken, dnsRuntime?.Resolver,
                        loaded.QuicStream).ConfigureAwait(false);
                if (host is null)
                {
                    WriteDiagnostics(error, composeDiagnostics);
                    error.WriteLine("check-config: rejected");
                    return 1;
                }
                WriteWarnings(error, composeDiagnostics);
                await host.DisposeAsync().ConfigureAwait(false);
                output.WriteLine("check-config: accepted");
                WritePlanSummary(output, plan);
                output.WriteLine("carrier: " + FormatConfiguredCarrier(loaded.QuicStream));
                if (ruleSetActivation is not null)
                    WriteRuleSetActivation(output, ruleSetActivation);
                if (systemProxy.Session is not null)
                    output.WriteLine($"system-proxy: configured consent={CliSystemProxy.ConsentName(systemProxy.Session.Consent)}");
                if (systemDns.TargetDescription is not null)
                    output.WriteLine($"system-dns: configured target={systemDns.TargetDescription} listeners=127.0.0.1:53,[::1]:53 udp,tcp upstream=direct");
                if (loaded.HasCustomDns)
                    output.WriteLine("dns: custom in-process");
                output.WriteLine("secrets: resolved");
                output.WriteLine("composition: accepted");
                return 0;
            }

            output.WriteLine("check-config: accepted");
            WritePlanSummary(output, plan);
            output.WriteLine("carrier: " + FormatConfiguredCarrier(loaded.QuicStream));
            if (ruleSetActivation is not null)
                WriteRuleSetActivation(output, ruleSetActivation);
            if (systemProxy.Session is not null)
                output.WriteLine($"system-proxy: configured consent={CliSystemProxy.ConsentName(systemProxy.Session.Consent)}");
            if (systemDns.TargetDescription is not null)
                output.WriteLine($"system-dns: configured target={systemDns.TargetDescription} listeners=127.0.0.1:53,[::1]:53 udp,tcp upstream=direct");
            if (loaded.HasCustomDns)
                output.WriteLine("dns: custom in-process");
            return 0;
        }
    }

    private static async Task<int> SimulatePolicyAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliRuleSetRuntime ruleSetRuntime)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CliLoadedConfig? loaded = LoadConfig(options.ConfigPath!, error, "simulate-policy");
        if (loaded is null)
            return 1;
        ClientHostPlan plan = loaded.Plan;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("simulate-policy: rejected");
            return 1;
        }

        CliRuleSetActivation? ruleSetActivation = null;
        if (options.RuleSetStorePath is not null)
        {
            (ruleSetActivation, CliDiagnostic? ruleSetDiagnostic) =
                await LoadRuleSetActivationAsync(options.RuleSetStorePath, ruleSetRuntime, writable: false, cancellationToken).ConfigureAwait(false);
            if (ruleSetDiagnostic is not null)
            {
                WriteDiagnostics(error, [ruleSetDiagnostic]);
                error.WriteLine("simulate-policy: rejected");
                return 1;
            }
        }

        CliPolicyBuild policy = CliPolicyBridge.Build(plan, ruleSetActivation?.Catalog);
        WriteWarnings(error, policy.Warnings);
        if (!policy.IsValid)
        {
            WriteDiagnostics(error, policy.Errors);
            error.WriteLine("simulate-policy: rejected");
            return 1;
        }

        CliPolicyFactsLoadResult facts = CliPolicyFacts.LoadFile(options.FactsPath!);
        if (!facts.IsValid)
        {
            WriteDiagnostics(error, facts.Diagnostics);
            error.WriteLine("simulate-policy: rejected");
            return 1;
        }

        CompiledPolicySnapshot snapshot = policy.Snapshot!;
        PolicyEvaluationContext validationContext = policy.ValidationContext!;
        var steps = new List<PolicySimulationStep>(facts.Flows.Count);
        foreach (FlowFacts flow in facts.Flows)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PolicySimulationReport report = PolicySimulator.Simulate(
                snapshot, [flow], validationContext, isolateStickyState: true);
            steps.Add(report.Steps[0]);
        }

        output.WriteLine("simulate-policy: offline what-if only; no network, DNS, sockets, listeners, process scan, rule-set feed or OS changes.");
        output.WriteLine($"policy: id={snapshot.PolicyId} mode={snapshot.Mode} rules={snapshot.RuleCount.ToString(CultureInfo.InvariantCulture)} fingerprint={snapshot.Fingerprint}");
        if (ruleSetActivation is not null)
        {
            output.WriteLine($"rule-sets: active {ruleSetActivation.Catalog.Version} sets={ruleSetActivation.Catalog.Entries.Count.ToString(CultureInfo.InvariantCulture)} bundle={ruleSetActivation.Catalog.Descriptor.BundleId} (loaded read-only; no feed access)");
        }
        else
        {
            output.WriteLine("rule-sets: embedded catalog when the policy references a rule set");
        }
        if (loaded.SystemProxyEnabled)
            output.WriteLine("runtime-only: systemProxy.enabled is present in the config and ignored by this offline policy simulation; it does not authorize an OS change.");
        output.WriteLine("assumptions: synthetic exit context = all Healthy, unknown latency/success measurements, fresh sticky state per flow; no runtime health is observed.");
        output.WriteLine("facts: caller supplied only; no DNS resolution or address correlation is performed. A domain plus destinationAddress models a separate post-resolution what-if fact, not a verified DNS answer.");
        output.WriteLine("dispatch: the CLI host dispatches only a Route to a Selected exit. Block, Reject, Direct, Dns and FailClosed are not dispatched; a simulated Route is not authorization to connect.");
        output.WriteLine("flows: " + facts.Flows.Count.ToString(CultureInfo.InvariantCulture));

        for (int index = 0; index < steps.Count; index++)
        {
            PolicyDecision decision = steps[index].Decision;
            bool hostPermits = !decision.IsFailClosed && decision.UsesPolicyExit && decision.Exit is not null;
            output.WriteLine();
            output.WriteLine("flow [" + index.ToString(CultureInfo.InvariantCulture) + "]: " +
                CliPolicySimulation.SummarizeDecision(decision, hostPermits));
            output.Write(steps[index].Explanation);
            if (!steps[index].Explanation.EndsWith('\n'))
                output.WriteLine();
        }
        output.WriteLine("simulate-policy: completed");
        return 0;
    }

    private static async Task<int> RunHostCommandAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliSystemProxyRuntime systemProxyRuntime,
        CliRuleSetRuntime ruleSetRuntime,
        CliTunRuntime tunRuntime,
        CliL3Runtime l3Runtime,
        CliSystemDnsRuntime systemDnsRuntime,
        CliPrivilegeGate privilegeGate,
        string[] originalArgs)
    {
        bool tunOptIn = options.TunAdapter is not null;
        CliLoadedConfig? loaded = LoadConfig(options.ConfigPath!, error, "run", allowTun: tunOptIn);
        if (loaded is null)
            return 1;
        ClientHostPlan plan = loaded.Plan;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("run: rejected");
            return 1;
        }
        CliL3Preparation l3Preparation = new(null, []);
        if (loaded.L3 is not null || options.L3)
        {
            l3Preparation = CliL3.Prepare(options, loaded);
            if (!l3Preparation.IsValid)
            {
                WriteDiagnostics(error, l3Preparation.Diagnostics);
                error.WriteLine("run: rejected");
                return 1;
            }
        }
        if ((options.StreamCoreRateControl is not null || options.StreamCoreUdpOffload) && loaded.QuicStream?.Profile != QuicStreamProfile.StreamCore)
        {
            error.WriteLine("error: cli.streamcore_rate_config_invalid [$.quicStream.profile]: StreamCore rate-control and UDP offload options require quicStream.profile=streamCore.");
            error.WriteLine("run: rejected");
            return 1;
        }
        CliTunPreparation tunPreparation = new(null, []);
        if (tunOptIn)
        {
            tunPreparation = CliTun.Prepare(options, loaded);
            if (!tunPreparation.IsValid)
            {
                WriteDiagnostics(error, tunPreparation.Diagnostics);
                error.WriteLine("run: rejected");
                return 1;
            }
        }
        CliSystemProxyPreparation systemProxy = CliSystemProxy.ValidateAndPrepare(options, loaded, systemProxyRuntime);
        if (systemProxy.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, systemProxy.Diagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        IReadOnlyList<CliDiagnostic> dnsGates = CliDnsConfiguration.Validate(loaded.Dns, options.DnsTrustRootPath is not null);
        if (dnsGates.Count != 0)
        {
            WriteDiagnostics(error, dnsGates);
            error.WriteLine("run: rejected");
            return 1;
        }
        CliRuleSetActivation? ruleSetActivation = null;
        if (options.RuleSetStorePath is not null)
        {
            (ruleSetActivation, CliDiagnostic? ruleSetDiagnostic) =
                await LoadRuleSetActivationAsync(options.RuleSetStorePath, ruleSetRuntime, writable: true, cancellationToken).ConfigureAwait(false);
            if (ruleSetDiagnostic is not null)
            {
                WriteDiagnostics(error, [ruleSetDiagnostic]);
                error.WriteLine("run: rejected");
                return 1;
            }
        }
        CliPolicyBuild policy = CliPolicyBridge.Build(plan, ruleSetActivation?.Catalog);
        WriteWarnings(error, policy.Warnings);
        if (!policy.IsValid)
        {
            WriteDiagnostics(error, policy.Errors);
            error.WriteLine("run: rejected");
            return 1;
        }

        CliTrustRootLoadResult trustRootResult = LoadTrustRoots(options);
        if (!trustRootResult.IsValid)
        {
            WriteDiagnostics(error, trustRootResult.Diagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        using CliTrustRoots? trustRoots = trustRootResult.Roots;

        CliTrustRootLoadResult dnsTrustRootResult = LoadDnsTrustRoots(options);
        if (!dnsTrustRootResult.IsValid)
        {
            WriteDiagnostics(error, dnsTrustRootResult.Diagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        using CliTrustRoots? dnsTrustRoots = dnsTrustRootResult.Roots;

        CliSystemDnsPreparation systemDns = CliSystemDns.ValidateAndPrepare(
            options, loaded, systemDnsRuntime, dnsTrustRoots?.Certificates, createSession: true);
        if (systemDns.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, systemDns.Diagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        if (systemDns.Session is not null && (l3Preparation.Plan is not null || tunPreparation.Plan is not null))
        {
            WriteDiagnostics(error, [new CliDiagnostic(CliSystemDns.ConflictCode, "$",
                "System DNS takeover is mutually exclusive with the QUIC-L3 and TUN host paths; no operating-system DNS setting was changed.")]);
            error.WriteLine("run: rejected");
            return 1;
        }

        // L3 validates its trust roots and host options below before asking for elevation, so a configuration
        // error never triggers an administrator prompt ahead of the diagnostic that explains how to fix it.
        CliPrivilegeNeed? privilegeNeed = l3Preparation.Plan is null
            ? CliPrivilegeRules.ForExplicitRun(
                    systemDns.Session is not null, tunPreparation.Plan is not null, l3: false)
                ?? await CliPrivilegeRules.RawFastTcpAsync(loaded, options, cancellationToken).ConfigureAwait(false)
            : null;
        if (privilegeNeed is not null)
        {
            CliPrivilegeDecision privilegeDecision = privilegeGate.Check(
                privilegeNeed, originalArgs, error, CliPrivilegeRules.PreservedEnvironmentNames(loaded));
            if (privilegeDecision.Handled)
                return privilegeDecision.ExitCode;
        }

        if (l3Preparation.Plan is { } l3Plan)
        {
            if (trustRoots is null || trustRoots.Count == 0)
            {
                WriteDiagnostics(error, [new CliDiagnostic(CliL3.TrustRootRequiredCode, "$",
                    "QUIC-L3 requires --trust-root <file> with at least one PEM CA anchor.")]);
                error.WriteLine("run: rejected");
                return 1;
            }
            (L3TunHostOptions? l3Options, IReadOnlyList<CliDiagnostic> l3Diagnostics) =
                await CliL3.ResolveHostOptionsAsync(options, loaded, l3Plan, trustRoots.Certificates, l3Runtime, cancellationToken).ConfigureAwait(false);
            if (l3Options is null)
            {
                WriteDiagnostics(error, l3Diagnostics);
                error.WriteLine("run: rejected");
                return 1;
            }
            CliPrivilegeNeed? l3PrivilegeNeed = CliPrivilegeRules.ForExplicitRun(
                systemDns: false, tun: false, l3: true);
            if (l3PrivilegeNeed is not null)
            {
                CliPrivilegeDecision l3PrivilegeDecision = privilegeGate.Check(
                    l3PrivilegeNeed, originalArgs, error, CliPrivilegeRules.PreservedEnvironmentNames(loaded));
                if (l3PrivilegeDecision.Handled)
                    return l3PrivilegeDecision.ExitCode;
            }
            return await RunL3HostAsync(l3Options, l3Runtime, output, error, cancellationToken).ConfigureAwait(false);
        }

        if (tunPreparation.Plan is { } tunPlan)
        {
            return await RunTunHostAsync(
                plan, policy, options, loaded, tunPlan, trustRoots?.Certificates, tunRuntime,
                output, error, cancellationToken).ConfigureAwait(false);
        }

        CliDnsRuntime? dnsRuntime = null;
        if (loaded.HasCustomDns)
        {
            (CliDnsRuntime? runtime, CliDiagnostic? dnsDiagnostic) =
                CliDnsRuntime.Create(loaded.Dns, dnsTrustRoots?.Certificates);
            if (runtime is null)
            {
                WriteDiagnostics(error, [dnsDiagnostic ?? new CliDiagnostic(
                    CliDnsConfiguration.HostRejectedCode, "$.dns", "The explicit DNS configuration was rejected.")]);
                error.WriteLine("run: rejected");
                return 1;
            }
            dnsRuntime = runtime;
        }
        await using (dnsRuntime)
        {
            (ClientHostType? host, IReadOnlyList<CliDiagnostic> composeDiagnostics) =
                await ComposeHostAsync(
                    plan, policy, options, trustRoots?.Certificates, cancellationToken, dnsRuntime?.Resolver,
                    loaded.QuicStream).ConfigureAwait(false);
            if (host is null)
            {
                WriteDiagnostics(error, composeDiagnostics);
                error.WriteLine("run: rejected");
                return 1;
            }
            WriteWarnings(error, composeDiagnostics);

            await using (host)
            {
                return await ServeComposedHostAsync(
                    host, ruleSetActivation, ruleSetRuntime, systemProxy.Session, output, error, cancellationToken,
                    systemDns.Session).ConfigureAwait(false);
            }
        }
    }

    private static async Task<int> RunTunHostAsync(
        ClientHostPlan plan,
        CliPolicyBuild policy,
        CliOptions options,
        CliLoadedConfig loaded,
        CliTunPlan tunPlan,
        IReadOnlyList<X509Certificate2>? trustRoots,
        CliTunRuntime tunRuntime,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken)
    {
        (ClientHostType? host, IReadOnlyList<CliDiagnostic> composeDiagnostics) = await tunRuntime.ComposeHost(
            plan, policy, options, trustRoots, cancellationToken, null, loaded.QuicStream).ConfigureAwait(false);
        if (host is null)
        {
            WriteDiagnostics(error, composeDiagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }
        WriteWarnings(error, composeDiagnostics);

        await using (host)
        {
            output.WriteLine("run: starting");
            try
            {
                await host.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ClientHostStartException exception)
            {
                CliOutput.Error(error, exception.Code, "$", exception.Message);
                error.WriteLine("run: rejected");
                return 1;
            }
            catch (MsQuicHostBindingException exception)
            {
                CliOutput.Error(error, exception.Code, "$", exception.Message);
                error.WriteLine("run: rejected");
                return 1;
            }
            catch (MsQuicHostRuntimeException)
            {
                CliOutput.Error(error, "cli.quic_stream_runtime_unavailable", "$",
                    "The configured carrier native runtime is unavailable; no TUN adapter was opened and no route was changed.");
                error.WriteLine("run: rejected");
                return 1;
            }
            ClientHostStatus hostStatus = host.Status;
            if (hostStatus.State != ClientHostState.Running || hostStatus.LocalProxyEndPoint is null)
            {
                CliOutput.Error(error, "cli.client_host_not_running", "$", "The client host did not reach the running state; no TUN adapter was opened.");
                error.WriteLine("run: rejected");
                return 1;
            }
            output.WriteLine($"run: listening on {hostStatus.LocalProxyEndPoint}");
            ClientCarrierKind? tunCarrier = hostStatus.Exits.Select(static exit => exit.CurrentCarrier).FirstOrDefault(static carrier => carrier is not null);
            output.WriteLine("carrier: " + FormatCarrier(tunCarrier));
            foreach (var exit in hostStatus.Exits)
                output.WriteLine($"exit: {exit.NodeId} state={exit.State} carrier={FormatCarrier(exit.CurrentCarrier)} health={exit.Health}");

            IPAddress[] relayAddresses = host.GetConnectedDirectExitEndPoints()
                .Select(static endpoint => endpoint.Address)
                .Distinct()
                .ToArray();
            if (relayAddresses.Length == 0)
            {
                CliOutput.Error(error, CliTun.RelayUnavailableCode, "$.nodes",
                    "No connected direct exit reported its actual remote endpoint; no TUN adapter was opened and no route was changed.");
                await host.StopAsync().ConfigureAwait(false);
                error.WriteLine("run: rejected");
                return 1;
            }

            FilePlatformJournalStore journalStore;
            try
            {
                journalStore = tunRuntime.OpenJournalStore(tunPlan.StateDirectory);
            }
            catch (WindowsTunHostException exception)
            {
                CliTun.WriteHostFailure(error, exception);
                await host.StopAsync().ConfigureAwait(false);
                error.WriteLine("run: rejected");
                return 1;
            }
            catch (ArgumentException)
            {
                CliOutput.Error(error, CliTun.InvalidStateDirectoryCode, "$.tun",
                    "The TUN state directory path is invalid.");
                await host.StopAsync().ConfigureAwait(false);
                error.WriteLine("run: rejected");
                return 1;
            }
            using (journalStore)
            {
                WindowsTunHost tunHost;
                try
                {
                    tunHost = tunRuntime.CreateHost(new WindowsTunHostOptions
                    {
                        InterfaceName = tunPlan.AdapterName,
                        AdapterMode = tunPlan.CreateAdapter ? WindowsTunAdapterMode.Create : WindowsTunAdapterMode.OpenExisting,
                        WintunDllPath = tunPlan.WintunDllPath,
                        Capture = tunPlan.Capture,
                        RelayEndpoints = relayAddresses,
                        JournalStore = journalStore,
                        OpenTcpFlow = (source, destination, token) => host.DispatchTunTcpAsync(source, destination, token),
                    });
                }
                catch (Exception)
                {
                    CliOutput.Error(error, "cli.tun_host_create_failed", "$", "The Windows TUN host could not be created.");
                    await host.StopAsync().ConfigureAwait(false);
                    error.WriteLine("run: rejected");
                    return 1;
                }
                await using (tunHost)
                {
                    output.WriteLine($"tun: starting adapter={CliOutput.SingleLine(tunPlan.AdapterName)} mode={(tunPlan.CreateAdapter ? "create" : "open-existing")}");
                    try
                    {
                        await tunHost.StartAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (WindowsTunHostException exception)
                    {
                        CliTun.WriteHostFailure(error, exception);
                        await host.StopAsync().ConfigureAwait(false);
                        error.WriteLine("run: rejected");
                        return 1;
                    }
                    WindowsTunHostStatus tunStatus = tunHost.Status;
                    if (tunStatus.State != WindowsTunHostState.Running)
                    {
                        CliOutput.Error(error, "cli.tun_host_not_running", "$", "The Windows TUN host did not reach the running state.");
                        await host.StopAsync().ConfigureAwait(false);
                        error.WriteLine("run: rejected");
                        return 1;
                    }
                    output.WriteLine($"tun: ready adapter={tunStatus.InterfaceName} mtu={tunStatus.Mtu} capture-routes={tunStatus.CaptureRoutes.Count} bypass-routes={tunStatus.BypassRoutes.Count}");
                    output.WriteLine("tun-data-path: IPv4 TCP only; UDP and DNS rejected; IPv6 not captured");
                    using var runCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    Task tunRunTask = tunHost.RunAsync(runCancellation.Token);
                    Task cancellationTask = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                    await Task.WhenAny(tunRunTask, cancellationTask).ConfigureAwait(false);
                    runCancellation.Cancel();
                    output.WriteLine("run: stopping");
                    bool succeeded = true;
                    try
                    {
                        await tunRunTask.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                    }
                    catch (WindowsTunHostException exception)
                    {
                        CliTun.WriteHostFailure(error, exception);
                        succeeded = false;
                    }
                    catch (Exception)
                    {
                        CliOutput.Error(error, "cli.tun_host_failed", "$", "The Windows TUN host ended unexpectedly.");
                        succeeded = false;
                    }
                    await host.StopAsync().ConfigureAwait(false);
                    output.WriteLine("run: stopped");
                    return succeeded ? 0 : 1;
                }
            }
        }
    }

    private static string FormatCarrier(ClientCarrierKind? carrier) => carrier switch
    {
        null => "none",
        ClientCarrierKind.QuicStream => "HTTP/3 exit (cover)",
        ClientCarrierKind.StreamCore => "StreamCore",
        ClientCarrierKind.TlsTcp => "TLS-TCP",
        ClientCarrierKind.FastTcpRaw => "FastTCP raw",
        _ => carrier.Value.ToString(),
    };

    private static string FormatConfiguredCarrier(ClientQuicStreamConfig? quicStream) => (quicStream ?? new ClientQuicStreamConfig()) switch
    {
        { FastTcpRawOnlyEnabled: true } => "StreamCore over FastTCP raw packet carrier (explicit; no TLS-TCP fallback)",
        { Profile: QuicStreamProfile.StreamCore, FastTcpFallbackEnabled: true, FastTcpFallback: true } => "StreamCore → FastTCP raw → TLS-TCP fallback (explicit three-tier)",
        { Profile: QuicStreamProfile.StreamCore, FastTcpFallbackEnabled: true } => "StreamCore → FastTCP raw → TLS-TCP fallback",
        null or { TcpFallbackEnabled: true } => "StreamCore + TLS-TCP fallback (native UDP while StreamCore active)",
        { Profile: QuicStreamProfile.StreamCore } => "StreamCore",
        { Profile: QuicStreamProfile.TlsTcp } => "TLS-TCP",
        _ => "HTTP/3 exit (cover)",
    };

    private static void WriteL3Summary(TextWriter output, ClientL3Config configured, CliL3Plan plan)
    {
        int routes = configured.Capture.Routes.Length;
        string capture = configured.Capture.Mode == L3ClientCaptureMode.Full ? "full" : "split";
        output.WriteLine("carrier: QUIC-L3");
        output.WriteLine(
            "l3: node=" + plan.NodeId + " port=" + plan.Port.ToString(CultureInfo.InvariantCulture) +
            " capture=" + capture + " routes=" + routes.ToString(CultureInfo.InvariantCulture) +
            " requestedMtu=" + configured.RequestedMtu.ToString(CultureInfo.InvariantCulture));
        output.WriteLine("l3-protection: dns_takeover=False dns_policy=system_untouched os_kill_switch=False fault_policy=blackhole_retain_tun_routes");
    }

    private static async Task<int> RunL3HostAsync(
        L3TunHostOptions hostOptions,
        CliL3Runtime runtime,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken)
    {
        output.WriteLine("run: starting");
        output.Flush();
        L3TunHost host;
        try
        {
            host = await runtime.StartHost(hostOptions, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (L3TunHostStartException startException)
        {
            CliL3.WriteHostFailure(error, startException);
            try
            {
                // The host still owns the TUN/platform/journal because startup rollback did not complete.
                // Retry the full stop path here; if it still fails, report it and let the process retain the
                // durable recovery journal rather than pretending cleanup succeeded.
                await startException.RetainedHost.StopAsync(CancellationToken.None).ConfigureAwait(false);
                error.WriteLine("run: cleanup-completed");
            }
            catch (Exception cleanupException)
            {
                CliL3.WriteHostFailure(error, cleanupException);
                error.WriteLine("run: cleanup-retained");
            }
            error.WriteLine("run: rejected");
            error.Flush();
            return 1;
        }
        catch (Exception exception)
        {
            CliL3.WriteHostFailure(error, exception);
            error.WriteLine("run: rejected");
            error.Flush();
            return 1;
        }
        await using (host)
        {
            runtime.HostStarted?.Invoke(host);
            L3LeaseSnapshot? offered = host.Lease;
            if (offered is not { } lease)
            {
                CliOutput.Error(error, CliL3.HostFailedCode, "$.l3", "The QUIC-L3 client host started without an accepted lease.");
                error.WriteLine("run: rejected");
                error.Flush();
                return 1;
            }
            string captureMode = hostOptions.Capture.Mode == CaptureMode.FullTunnel ? "full" : "split";
            int routeCount = hostOptions.Capture.IncludedRoutes?.Count ?? 0;
            output.WriteLine("carrier: QUIC-L3");
            output.WriteLine(
                "l3: interface=" + host.InterfaceName +
                " remote=" + hostOptions.RemoteEndPoint +
                " alpn=" + L3Protocol.Alpn + " capture=" + captureMode +
                " routes=" + routeCount.ToString(CultureInfo.InvariantCulture) +
                " mtu=" + lease.Mtu.ToString(CultureInfo.InvariantCulture) +
                " ttl=" + lease.TtlSeconds.ToString(CultureInfo.InvariantCulture) +
                " lease=" + lease.LeaseId.ToString(CultureInfo.InvariantCulture));
            output.WriteLine("l3-protection: dns_takeover=False dns_policy=system_untouched os_kill_switch=False fault_policy=blackhole_retain_tun_routes");
            output.WriteLine("run: ready");
            output.Flush();
            bool faulted = false;
            try
            {
                Task delay = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                Task winner = await Task.WhenAny(delay, host.Completion).ConfigureAwait(false);
                if (winner == host.Completion && !cancellationToken.IsCancellationRequested)
                {
                    // Completion stays completed: report the fault exactly once and wait only for explicit Ctrl+C.
                    // Re-awaiting host.Completion here would spin at 100% CPU and flood cli.l3_* diagnostics.
                    faulted = true;
                    string detail = host.LastError ?? "The QUIC-L3 session closed unexpectedly; TUN and owned routes remain installed.";
                    CliOutput.Error(error, "cli." + (host.LastErrorCode ?? "l3_session_closed").Replace('.', '_'), "$", detail);
                    error.Flush();
                }
                try { await delay.ConfigureAwait(false); }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            output.WriteLine("run: stopping");
            output.Flush();
            try
            {
                await host.StopAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                CliL3.WriteHostFailure(error, exception);
                error.WriteLine("run: faulted");
                error.Flush();
                return 1;
            }
            output.WriteLine("run: stopped");
            output.Flush();
            return faulted ? 1 : 0;
        }
    }

    /// <summary>
    /// Owns the optional rule-set feed scheduler for one already-composed host: prints the startup
    /// snapshot, wires due checks and their result callback, then disposes the service after the host
    /// has stopped and the scheduler has been observed. The host's live policy remains the startup
    /// snapshot; a successful store update is reported as requiring a restart.
    /// </summary>
    internal static async Task<int> ServeComposedHostAsync(
        ClientHostType host,
        CliRuleSetActivation? ruleSetActivation,
        CliRuleSetRuntime ruleSetRuntime,
        CliSystemProxySession? systemProxy,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken = default,
        SystemDnsSession? systemDns = null)
    {
        RuleSetFeedService? feedService = null;
        RuleSetFeedScheduler? scheduler = null;
        if (ruleSetActivation is not null)
        {
            WriteRuleSetActivation(output, ruleSetActivation);
            string startupVersion = ruleSetActivation.Catalog.Version;
            if (ruleSetActivation.Store is not { } activationStore)
                throw new InvalidOperationException("A writable rule-set store is required for the composed host scheduler.");
            try
            {
                feedService = new RuleSetFeedService(
                    activationStore,
                    ruleSetRuntime.FeedOptions,
                    ruleSetRuntime.TimeProvider,
                    ruleSetRuntime.HttpMessageHandler,
                    ruleSetRuntime.Random);
                scheduler = new RuleSetFeedScheduler(
                    feedService,
                    result => WriteRuleSetFeedResult(output, error, result, startupVersion));
            }
            catch (RuleSetFeedException exception)
            {
                feedService?.Dispose();
                feedService = null;
                error.WriteLine($"error: cli.rule_set_feed_unavailable [$]: The rule-set feed scheduler is disabled because persisted feed state could not be read ({exception.Reason}). The configured active bundle remains in use; no update was attempted.");
            }
        }
        try
        {
            return await ServeHostAsync(
                host, output, error, systemProxy, cancellationToken, scheduler, systemDns).ConfigureAwait(false);
        }
        finally
        {
            feedService?.Dispose();
        }
    }

    private static async Task<int> RunSystemProxyMaintenanceAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliSystemProxyRuntime systemProxyRuntime)
    {
        bool recover = options.Command == CliCommandKind.SystemProxyRecover;
        string operation = recover ? "recover" : "restore";
        string commandName = recover ? "system-proxy-recover" : "system-proxy-restore";
        CliSystemProxyMaintenancePreparation preparation = CliSystemProxy.PrepareMaintenance(options, systemProxyRuntime);
        if (preparation.Manager is null || preparation.Diagnostics.Count != 0)
        {
            WriteDiagnostics(error, preparation.Diagnostics);
            error.WriteLine($"{commandName}: rejected");
            return 1;
        }
        SystemProxyOperationResult result = recover
            ? await preparation.Manager.RecoverAsync(cancellationToken).ConfigureAwait(false)
            : await preparation.Manager.RestoreAsync(cancellationToken).ConfigureAwait(false);
        output.WriteLine($"system-proxy: {operation} {CliSystemProxy.FormatOutcome(result)}");
        if (!result.Succeeded)
        {
            string code = recover ? "cli.system_proxy_recover_failed" : "cli.system_proxy_restore_failed";
            error.WriteLine($"error: {code} [$]: The system-proxy {operation} did not succeed ({CliSystemProxy.FormatOutcome(result)}). Previous operating-system proxy values were not verified as restored; resolve the reported outcome before retrying and use system-proxy-recover if a journal remains.");
            error.WriteLine($"{commandName}: failed");
            return 1;
        }
        output.WriteLine($"{commandName}: completed");
        return 0;
    }

    private static async Task<int> RunSystemDnsMaintenanceAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliSystemDnsRuntime systemDnsRuntime,
        CliPrivilegeGate privilegeGate,
        string[] originalArgs)
    {
        bool recover = options.Command == CliCommandKind.SystemDnsRecover;
        string operation = recover ? "recover" : "restore";
        string commandName = recover ? "system-dns-recover" : "system-dns-restore";
        (SystemDnsTransactionManager? manager, IReadOnlyList<CliDiagnostic> diagnostics) =
            CliSystemDns.PrepareMaintenance(options, systemDnsRuntime);
        if (manager is null || diagnostics.Count != 0)
        {
            WriteDiagnostics(error, diagnostics);
            error.WriteLine($"{commandName}: rejected");
            return 1;
        }
        CliPrivilegeDecision privilegeDecision = privilegeGate.Check(
            CliPrivilegeRules.SystemDns, originalArgs, error);
        if (privilegeDecision.Handled)
            return privilegeDecision.ExitCode;
        SystemDnsOperationResult result;
        try
        {
            result = recover
                ? await manager.RecoverAsync(cancellationToken).ConfigureAwait(false)
                : await manager.RestoreAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            result = new SystemDnsOperationResult(false, SystemDnsOutcome.Failed,
                "The system DNS operation failed unexpectedly; the journal was retained.");
        }
        output.WriteLine($"system-dns: {operation} {CliSystemDns.FormatOutcome(result)} {result.Message}");
        if (!result.Succeeded)
        {
            string code = recover ? "cli.system_dns_recover_failed" : "cli.system_dns_restore_failed";
            error.WriteLine($"error: {code} [$]: The system DNS {operation} did not succeed (outcome={result.Outcome}). The previous DNS values were not verified as restored; resolve the reported outcome before retrying and use system-dns-recover with the same state directory and target options if a journal remains.");
            error.WriteLine($"{commandName}: failed");
            return 1;
        }
        output.WriteLine($"{commandName}: completed");
        return 0;
    }

    private static async Task<int> RunNetworkTuningCommandAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        ICliNetworkTuningRuntime runtime,
        CliPrivilegeGate privilegeGate,
        string[] originalArgs)
    {
        if (OperatingSystem.IsLinux() && CliPrivilegeRules.ForMaintenance(options) is { } need)
        {
            CliPrivilegeDecision decision = privilegeGate.Check(need, originalArgs, error);
            if (decision.Handled)
                return decision.ExitCode;
        }
        return await CliNetworkTuning.RunAsync(options, output, error, cancellationToken, runtime).ConfigureAwait(false);
    }

    private static CliLoadedConfig? LoadConfig(string configPath, TextWriter error, string command, bool allowTun = false)
    {
        CliConfigLoadResult result = CliConfigLoader.LoadFile(configPath, allowTun);
        if (!result.IsValid)
        {
            WriteDiagnostics(error, result.Diagnostics);
            error.WriteLine($"{command}: rejected");
            return null;
        }
        return result.Config;
    }

    private static CliTrustRootLoadResult LoadDnsTrustRoots(CliOptions options) =>
        options.DnsTrustRootPath is { } path
            ? CliTrustRoots.LoadDns(path)
            : new CliTrustRootLoadResult(null, []);

    private static async Task<(CliRuleSetActivation? Activation, CliDiagnostic? Diagnostic)> LoadRuleSetActivationAsync(
        string path,
        CliRuleSetRuntime runtime,
        bool writable,
        CancellationToken cancellationToken)
    {
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return (null, RuleSetStoreInvalid("The configured rule-set store path is invalid."));
        }

        if (!File.Exists(Path.Combine(fullPath, "state.json")))
            return (null, RuleSetStoreInvalid("The configured rule-set store has no initialized state."));

        try
        {
            ActiveBundlePolicyRuleSetCatalog catalog;
            if (writable)
            {
                var store = new RuleSetBundleStore(fullPath, runtime.FeedOptions.RuleSetLimits);
                catalog = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(
                    store, runtime.FeedOptions.MaxManifestBytes, cancellationToken).ConfigureAwait(false);
                return (new CliRuleSetActivation(store, catalog), null);
            }
            catalog = await ActiveBundlePolicyRuleSetCatalog.LoadReadOnlyAsync(
                fullPath, runtime.FeedOptions.RuleSetLimits, runtime.FeedOptions.MaxManifestBytes, cancellationToken).ConfigureAwait(false);
            return (new CliRuleSetActivation(null, catalog), null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (RuleSetBundleException exception)
        {
            return (null, RuleSetStoreInvalid("The configured rule-set store's active bundle is invalid (" + exception.Reason + ")."));
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return (null, RuleSetStoreInvalid("The configured rule-set store could not be loaded."));
        }
    }

    private static CliDiagnostic RuleSetStoreInvalid(string message) =>
        new("cli.policy_rule_set_store_invalid", "$.ruleSetStore", message);

    private static async Task<int> RunRuleSetBootstrapAsync(
        CliOptions options,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        CliRuleSetRuntime runtime)
    {
        if (string.IsNullOrWhiteSpace(options.BootstrapStorePath))
            throw new InvalidOperationException("The bootstrap store path is missing after parsing.");
        try
        {
            RuleSetEmbeddedBootstrapResult result = await RuleSetEmbeddedStoreBootstrap.InitializeAsync(
                options.BootstrapStorePath, runtime.FeedOptions, cancellationToken).ConfigureAwait(false);
            RuleSetBundleDescriptor builtin = result.BuiltinBundle;
            RuleSetBundleDescriptor active = result.ActiveBundle;
            if (result.AlreadyInitialized)
            {
                output.WriteLine($"rule-sets: bootstrap already initialized builtin v{builtin.BundleVersion.ToString(CultureInfo.InvariantCulture)} bundle={builtin.BundleId}; active v{active.BundleVersion.ToString(CultureInfo.InvariantCulture)} bundle={active.BundleId}");
            }
            else
            {
                output.WriteLine($"rule-sets: bootstrap initialized v{active.BundleVersion.ToString(CultureInfo.InvariantCulture)} sets={active.SetCount.ToString(CultureInfo.InvariantCulture)} bundle={active.BundleId}");
            }
            output.WriteLine("rule-sets-bootstrap: completed");
            return 0;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (RuleSetBundleException exception)
        {
            WriteDiagnostics(error, [new CliDiagnostic(
                "cli.rule_set_store_bootstrap_invalid", "$.store",
                "The rule-set bootstrap store was rejected (" + exception.Reason + ").")]);
            error.WriteLine("rule-sets-bootstrap: rejected");
            return 1;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            error.WriteLine("error: cli.rule_set_store_bootstrap_invalid [$]: The rule-set bootstrap could not initialize the store.");
            error.WriteLine("rule-sets-bootstrap: rejected");
            return 1;
        }
    }

    private static void WriteDiagnostics(TextWriter error, IEnumerable<CliDiagnostic> diagnostics)
    {
        foreach (CliDiagnostic diagnostic in diagnostics)
            CliOutput.Error(error, diagnostic.Code, diagnostic.Path, diagnostic.Message);
    }

    private static void WriteWarnings(TextWriter error, IEnumerable<CliDiagnostic> warnings)
    {
        foreach (CliDiagnostic warning in warnings)
            CliOutput.Warning(error, warning.Code, warning.Path, warning.Message);
    }

    private static void WritePlanSummary(TextWriter output, ClientHostPlan plan)
    {
        output.WriteLine($"local-proxy: {plan.LocalProxyEndPoint}");
        output.WriteLine($"nodes: {plan.Nodes.Count.ToString(CultureInfo.InvariantCulture)}");
        output.WriteLine($"pools: {plan.Pools.Count.ToString(CultureInfo.InvariantCulture)}");
        output.WriteLine($"default-pool: {plan.DefaultPoolId}");
    }

    private static void WriteRuleSetActivation(TextWriter output, CliRuleSetActivation activation)
    {
        output.WriteLine($"rule-sets: active {activation.Catalog.Version} sets={activation.Catalog.Entries.Count.ToString(CultureInfo.InvariantCulture)} bundle={activation.Catalog.Descriptor.BundleId}");
    }

    private static void WriteRuleSetFeedResult(
        TextWriter output,
        TextWriter error,
        RuleSetFeedResult result,
        string startupVersion)
    {
        string activeBundle = result.ActiveBundle?.BundleId ?? "none";
        switch (result.Status)
        {
            case RuleSetFeedStatus.Updated:
                string setCount = result.ActiveBundle is { } bundle
                    ? bundle.SetCount.ToString(CultureInfo.InvariantCulture)
                    : "unknown";
                output.WriteLine($"rule-sets: updated {result.ReleaseTag ?? "unknown"} bundle={activeBundle} sets={setCount}; restart required, live policy remains {startupVersion}.");
                break;
            case RuleSetFeedStatus.NoUpdate:
                output.WriteLine($"rule-sets: checked reason={result.Reason} bundle={activeBundle}; live policy remains {startupVersion}.");
                break;
            case RuleSetFeedStatus.Failed:
                output.WriteLine($"rule-sets: failed reason={result.Reason} active-bundle={activeBundle}; live policy remains {startupVersion}.");
                error.WriteLine($"error: cli.rule_set_feed_failed [$]: The rule-set feed check failed ({result.Reason}); the active store bundle and live policy remain in use.");
                break;
            case RuleSetFeedStatus.Cancelled:
                output.WriteLine("rule-sets: check cancelled");
                break;
            default:
                throw new InvalidOperationException("The rule-set feed result status is not supported.");
        }
    }

    private static CliTrustRootLoadResult LoadTrustRoots(CliOptions options) =>
        options.TrustRootPath is { } path
            ? CliTrustRoots.Load(path)
            : new CliTrustRootLoadResult(null, []);

    private static int? Parse(string[] args, TextWriter output, TextWriter error, out CliOptions? options)
    {
        options = null;
        if (args.Length == 0)
            return UsageError(error, "a command is required.");
        string commandText = args[0];
        if (commandText is "-h" or "--help" or "help")
        {
            output.Write(UsageText);
            return 0;
        }
        int firstOptionIndex = 1;
        CliCommandKind command;
        if (commandText == "network-tuning")
        {
            if (args.Length < 2)
                return UsageError(error, "network-tuning requires status, apply or restore.");
            string networkCommand = args[1];
            if (networkCommand is "-h" or "--help")
            {
                output.Write(UsageText);
                return 0;
            }
            if (networkCommand == "status")
                command = CliCommandKind.NetworkTuningStatus;
            else if (networkCommand == "apply")
                command = CliCommandKind.NetworkTuningApply;
            else if (networkCommand == "restore")
                command = CliCommandKind.NetworkTuningRestore;
            else
                return UsageError(error, "unknown network-tuning command.");
            firstOptionIndex = 2;
        }
        else switch (commandText)
        {
            case "check-config":
                command = CliCommandKind.CheckConfig;
                break;
            case "simulate-policy":
                command = CliCommandKind.SimulatePolicy;
                break;
            case "run":
                command = CliCommandKind.Run;
                break;
            case "system-proxy-restore":
                command = CliCommandKind.SystemProxyRestore;
                break;
            case "system-proxy-recover":
                command = CliCommandKind.SystemProxyRecover;
                break;
            case "system-dns-restore":
                command = CliCommandKind.SystemDnsRestore;
                break;
            case "system-dns-recover":
                command = CliCommandKind.SystemDnsRecover;
                break;
            case "rule-sets-bootstrap":
                command = CliCommandKind.RuleSetsBootstrap;
                break;
            default:
                return UsageError(error, "unknown command.");
        }
        bool maintenance = command is CliCommandKind.SystemProxyRestore or CliCommandKind.SystemProxyRecover;
        bool systemDnsMaintenance = command is CliCommandKind.SystemDnsRestore or CliCommandKind.SystemDnsRecover;
        bool bootstrap = command == CliCommandKind.RuleSetsBootstrap;
        bool simulate = command == CliCommandKind.SimulatePolicy;
        bool networkTuning = command is CliCommandKind.NetworkTuningStatus or CliCommandKind.NetworkTuningApply or CliCommandKind.NetworkTuningRestore;
        bool networkTuningMutation = command is CliCommandKind.NetworkTuningApply or CliCommandKind.NetworkTuningRestore;

        for (int index = firstOptionIndex; index < args.Length; index++)
        {
            if (args[index] is "-h" or "--help")
            {
                output.Write(UsageText);
                return 0;
            }
        }

        string? configPath = null;
        string? secretFileRoot = null;
        string? trustRootPath = null;
        string? dnsTrustRootPath = null;
        bool checkSecrets = false;
        CliSystemProxyConsent? systemProxyConsent = null;
        string? systemProxyAppData = null;
        string? systemProxyService = null;
        string? ruleSetStorePath = null;
        string? bootstrapStorePath = null;
        string? factsPath = null;
        bool networkTuningConsent = false;
        bool networkTuningPersist = false;
        string? tunAdapter = null;
        bool tunCreate = false;
        string? tunStateDirectory = null;
        string? tunWintunDllPath = null;
        bool l3 = false;
        string? l3StateDirectory = null;
        RateControlMode? streamCoreRateControl = null;
        double? streamCoreRateMbps = null;
        bool streamCoreUdpOffload = false;
        bool systemDns = false;
        string? systemDnsStateDirectory = null;
        string? systemDnsInterface = null;
        string? systemDnsService = null;
        for (int index = firstOptionIndex; index < args.Length; index++)
        {
            string argument = args[index];
            switch (argument)
            {
                case "--config":
                    if (configPath is not null)
                        return UsageError(error, "--config may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? configValue))
                        return UsageError(error, "--config requires a non-empty file path.");
                    configPath = configValue;
                    index++;
                    break;
                case "--facts":
                    if (!simulate)
                        return UsageError(error, "unknown option.");
                    if (factsPath is not null)
                        return UsageError(error, "--facts may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? factsValue))
                        return UsageError(error, "--facts requires a non-empty file path.");
                    factsPath = factsValue;
                    index++;
                    break;
                case "--secret-file-root":
                    if (secretFileRoot is not null)
                        return UsageError(error, "--secret-file-root may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? rootValue))
                        return UsageError(error, "--secret-file-root requires a non-empty directory path.");
                    secretFileRoot = rootValue;
                    index++;
                    break;
                case "--consent":
                    if (!networkTuningMutation)
                        return UsageError(error, "unknown option.");
                    if (networkTuningConsent)
                        return UsageError(error, "--consent may be specified only once.");
                    networkTuningConsent = true;
                    break;
                case "--persist":
                    if (command != CliCommandKind.NetworkTuningApply)
                        return UsageError(error, "unknown option.");
                    if (networkTuningPersist)
                        return UsageError(error, "--persist may be specified only once.");
                    networkTuningPersist = true;
                    break;
                case "--check-secrets":
                    if (command != CliCommandKind.CheckConfig)
                        return UsageError(error, "unknown option.");
                    if (checkSecrets)
                        return UsageError(error, "--check-secrets may be specified only once.");
                    checkSecrets = true;
                    break;
                case "--trust-root":
                    if (trustRootPath is not null)
                        return UsageError(error, "--trust-root may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? trustRootValue))
                        return UsageError(error, "--trust-root requires a non-empty PEM file path.");
                    trustRootPath = trustRootValue;
                    index++;
                    break;
                case "--dns-trust-root":
                    if (dnsTrustRootPath is not null)
                        return UsageError(error, "--dns-trust-root may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? dnsTrustRootValue))
                        return UsageError(error, "--dns-trust-root requires a non-empty PEM file path.");
                    dnsTrustRootPath = dnsTrustRootValue;
                    index++;
                    break;
                case "--system-proxy-consent":
                    if (systemProxyConsent is not null)
                        return UsageError(error, "--system-proxy-consent may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? consentValue))
                        return UsageError(error, "--system-proxy-consent requires windows, linux-gnome or macos.");
                    if (!CliSystemProxy.TryParseConsent(consentValue!, out CliSystemProxyConsent parsedConsent))
                        return UsageError(error, "--system-proxy-consent must be windows, linux-gnome or macos.");
                    systemProxyConsent = parsedConsent;
                    index++;
                    break;
                case "--system-proxy-app-data":
                    if (systemProxyAppData is not null)
                        return UsageError(error, "--system-proxy-app-data may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? appDataValue))
                        return UsageError(error, "--system-proxy-app-data requires a non-empty directory path.");
                    systemProxyAppData = appDataValue;
                    index++;
                    break;
                case "--system-proxy-service":
                    if (systemProxyService is not null)
                        return UsageError(error, "--system-proxy-service may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? serviceValue))
                        return UsageError(error, "--system-proxy-service requires a non-empty networksetup service name.");
                    systemProxyService = serviceValue;
                    index++;
                    break;
                case "--system-dns":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig))
                        return UsageError(error, "unknown option.");
                    if (systemDns)
                        return UsageError(error, "--system-dns may be specified only once.");
                    systemDns = true;
                    break;
                case "--system-dns-state-dir":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig or CliCommandKind.SystemDnsRestore or CliCommandKind.SystemDnsRecover))
                        return UsageError(error, "unknown option.");
                    if (systemDnsStateDirectory is not null)
                        return UsageError(error, "--system-dns-state-dir may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? systemDnsStateValue))
                        return UsageError(error, "--system-dns-state-dir requires a non-empty directory path.");
                    systemDnsStateDirectory = systemDnsStateValue;
                    index++;
                    break;
                case "--system-dns-interface":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig or CliCommandKind.SystemDnsRestore or CliCommandKind.SystemDnsRecover))
                        return UsageError(error, "unknown option.");
                    if (systemDnsInterface is not null)
                        return UsageError(error, "--system-dns-interface may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? systemDnsInterfaceValue))
                        return UsageError(error, "--system-dns-interface requires a non-empty interface name.");
                    systemDnsInterface = systemDnsInterfaceValue;
                    index++;
                    break;
                case "--system-dns-service":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig or CliCommandKind.SystemDnsRestore or CliCommandKind.SystemDnsRecover))
                        return UsageError(error, "unknown option.");
                    if (systemDnsService is not null)
                        return UsageError(error, "--system-dns-service may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? systemDnsServiceValue))
                        return UsageError(error, "--system-dns-service requires a non-empty networksetup service name.");
                    systemDnsService = systemDnsServiceValue;
                    index++;
                    break;
                case "--rule-set-store":
                    if (ruleSetStorePath is not null)
                        return UsageError(error, "--rule-set-store may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? storeValue))
                        return UsageError(error, "--rule-set-store requires a non-empty directory path.");
                    ruleSetStorePath = storeValue;
                    index++;
                    break;
                case "--store":
                    if (command != CliCommandKind.RuleSetsBootstrap)
                        return UsageError(error, "unknown option.");
                    if (bootstrapStorePath is not null)
                        return UsageError(error, "--store may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? bootstrapStoreValue))
                        return UsageError(error, "--store requires a non-empty directory path.");
                    bootstrapStorePath = bootstrapStoreValue;
                    index++;
                    break;
                case "--tun-adapter":
                    if (command != CliCommandKind.Run)
                        return UsageError(error, "unknown option.");
                    if (tunAdapter is not null)
                        return UsageError(error, "--tun-adapter may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? tunAdapterValue))
                        return UsageError(error, "--tun-adapter requires a non-empty adapter name.");
                    tunAdapter = tunAdapterValue;
                    index++;
                    break;
                case "--tun-create":
                    if (command != CliCommandKind.Run)
                        return UsageError(error, "unknown option.");
                    if (tunCreate)
                        return UsageError(error, "--tun-create may be specified only once.");
                    tunCreate = true;
                    break;
                case "--tun-state-dir":
                    if (command != CliCommandKind.Run)
                        return UsageError(error, "unknown option.");
                    if (tunStateDirectory is not null)
                        return UsageError(error, "--tun-state-dir may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? tunStateValue))
                        return UsageError(error, "--tun-state-dir requires a non-empty directory path.");
                    tunStateDirectory = tunStateValue;
                    index++;
                    break;
                case "--tun-wintun-dll":
                    if (command != CliCommandKind.Run)
                        return UsageError(error, "unknown option.");
                    if (tunWintunDllPath is not null)
                        return UsageError(error, "--tun-wintun-dll may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? tunDllValue))
                        return UsageError(error, "--tun-wintun-dll requires a non-empty file path.");
                    tunWintunDllPath = tunDllValue;
                    index++;
                    break;
                case "--l3":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig))
                        return UsageError(error, "unknown option.");
                    if (l3)
                        return UsageError(error, "--l3 may be specified only once.");
                    l3 = true;
                    break;
                case "--l3-state-dir":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig))
                        return UsageError(error, "unknown option.");
                    if (l3StateDirectory is not null)
                        return UsageError(error, "--l3-state-dir may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? l3StateValue))
                        return UsageError(error, "--l3-state-dir requires a non-empty directory path.");
                    l3StateDirectory = l3StateValue;
                    index++;
                    break;
                case "--streamcore-rate-control":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig))
                        return UsageError(error, "unknown option.");
                    if (streamCoreRateControl is not null)
                        return UsageError(error, "--streamcore-rate-control may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? rateModeValue) ||
                        !TryParseStreamCoreRateMode(rateModeValue!, out RateControlMode parsedRateMode))
                        return UsageError(error, "--streamcore-rate-control must be fate, brutal or bbr.");
                    streamCoreRateControl = parsedRateMode;
                    index++;
                    break;
                case "--streamcore-rate-mbps":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig))
                        return UsageError(error, "unknown option.");
                    if (streamCoreRateMbps is not null)
                        return UsageError(error, "--streamcore-rate-mbps may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? rateMbpsValue) ||
                        !double.TryParse(rateMbpsValue, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsedRateMbps) ||
                        !double.IsFinite(parsedRateMbps) || !(parsedRateMbps > 0) || parsedRateMbps > 100000)
                        return UsageError(error, "--streamcore-rate-mbps must be a finite number in (0, 100000].");
                    streamCoreRateMbps = parsedRateMbps;
                    index++;
                    break;
                case "--streamcore-udp-offload":
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig))
                        return UsageError(error, "unknown option.");
                    if (streamCoreUdpOffload)
                        return UsageError(error, "--streamcore-udp-offload may be specified only once.");
                    streamCoreUdpOffload = true;
                    break;
                default:
                {
                    if (command is not (CliCommandKind.Run or CliCommandKind.CheckConfig))
                        return UsageError(error, "unknown option.");
                    return UsageError(error, "unknown option.");
                }
            }
        }

        if (streamCoreRateControl is null && streamCoreRateMbps is not null)
            return UsageError(error, "--streamcore-rate-mbps requires --streamcore-rate-control brutal.");
        if (streamCoreRateControl == RateControlMode.Brutal && streamCoreRateMbps is null)
            return UsageError(error, "--streamcore-rate-control brutal requires --streamcore-rate-mbps <n>.");
        if (streamCoreRateControl is not null && streamCoreRateControl != RateControlMode.Brutal && streamCoreRateMbps is not null)
            return UsageError(error, "--streamcore-rate-mbps is valid only with --streamcore-rate-control brutal.");

        if (networkTuning)
        {
            if (configPath is not null || secretFileRoot is not null || checkSecrets || trustRootPath is not null ||
                dnsTrustRootPath is not null || systemProxyConsent is not null || systemProxyAppData is not null ||
                systemProxyService is not null || ruleSetStorePath is not null || bootstrapStorePath is not null || factsPath is not null ||
                systemDns || systemDnsStateDirectory is not null || systemDnsInterface is not null || systemDnsService is not null)
                return UsageError(error, "unknown option for this command.");
            if (networkTuningMutation && !networkTuningConsent)
                return UsageError(error, "network-tuning apply/restore requires --consent.");
            options = new CliOptions(
                command, null, null, false, null, null, null, null, null, null, null, null,
                networkTuningConsent, networkTuningPersist);
            return null;
        }
        if (bootstrap)
        {
            if (configPath is not null || secretFileRoot is not null || checkSecrets || trustRootPath is not null ||
                dnsTrustRootPath is not null ||
                systemProxyConsent is not null || systemProxyAppData is not null || systemProxyService is not null ||
                ruleSetStorePath is not null || systemDns || systemDnsStateDirectory is not null ||
                systemDnsInterface is not null || systemDnsService is not null)
                return UsageError(error, "unknown option for this command.");
            if (bootstrapStorePath is null)
                return UsageError(error, "rule-sets-bootstrap requires --store <directory>.");
            options = new CliOptions(
                command, configPath, secretFileRoot, checkSecrets, trustRootPath, dnsTrustRootPath,
                systemProxyConsent, systemProxyAppData, systemProxyService, ruleSetStorePath, bootstrapStorePath);
            return null;
        }
        if (maintenance && (configPath is not null || secretFileRoot is not null || trustRootPath is not null ||
            dnsTrustRootPath is not null || checkSecrets || ruleSetStorePath is not null ||
            systemDns || systemDnsStateDirectory is not null || systemDnsInterface is not null || systemDnsService is not null))
            return UsageError(error, "unknown option for this command.");
        if (systemDnsMaintenance && (configPath is not null || secretFileRoot is not null || checkSecrets ||
            trustRootPath is not null || dnsTrustRootPath is not null || ruleSetStorePath is not null ||
            systemProxyConsent is not null || systemProxyAppData is not null || systemProxyService is not null ||
            systemDns || l3 || l3StateDirectory is not null || tunAdapter is not null || tunCreate ||
            tunStateDirectory is not null || tunWintunDllPath is not null))
            return UsageError(error, "unknown option for this command.");
        if (simulate && (secretFileRoot is not null || trustRootPath is not null || dnsTrustRootPath is not null ||
            systemProxyConsent is not null || systemProxyAppData is not null || systemProxyService is not null ||
            systemDns || systemDnsStateDirectory is not null || systemDnsInterface is not null || systemDnsService is not null))
            return UsageError(error, "unknown option for this command.");
        if (!maintenance && !systemDnsMaintenance)
        {
            if (configPath is null)
                return UsageError(error, "--config <file> is required.");
            if (simulate && factsPath is null)
                return UsageError(error, "--facts <file> is required.");
        }
        if (maintenance)
        {
            if (systemProxyConsent is null || systemProxyAppData is null)
                return UsageError(error, "system-proxy restore/recover requires --system-proxy-consent and --system-proxy-app-data.");
        }
        else if (!systemDnsMaintenance && ((systemProxyConsent is null) != (systemProxyAppData is null)))
        {
            return UsageError(error, "--system-proxy-consent and --system-proxy-app-data must be specified together.");
        }
        if (systemProxyService is not null && systemProxyConsent is null)
            return UsageError(error, "--system-proxy-service requires --system-proxy-consent macos and --system-proxy-app-data.");
        if (systemDnsMaintenance && systemDnsStateDirectory is null)
            return UsageError(error, "system-dns restore/recover requires --system-dns-state-dir <directory>.");
        if (systemDns && systemDnsStateDirectory is null)
            return UsageError(error, "--system-dns requires --system-dns-state-dir <directory>.");
        if (systemDnsStateDirectory is not null && !systemDns && !systemDnsMaintenance)
            return UsageError(error, "--system-dns-state-dir requires --system-dns.");
        if (systemDnsInterface is not null && !systemDns && !systemDnsMaintenance)
            return UsageError(error, "--system-dns-interface requires --system-dns.");
        if (systemDnsService is not null && !systemDns && !systemDnsMaintenance)
            return UsageError(error, "--system-dns-service requires --system-dns.");
        if (systemDns && (l3 || l3StateDirectory is not null || tunAdapter is not null || tunCreate ||
            tunStateDirectory is not null || tunWintunDllPath is not null))
            return UsageError(error, "--system-dns cannot be combined with --l3 or --tun-* options.");
        if (tunAdapter is null && (tunCreate || tunStateDirectory is not null || tunWintunDllPath is not null))
            return UsageError(error, "--tun-create, --tun-state-dir and --tun-wintun-dll require --tun-adapter <name>.");
        if (tunAdapter is not null && tunStateDirectory is null)
            return UsageError(error, "--tun-adapter requires --tun-state-dir <directory>.");
        if (l3StateDirectory is not null && !l3)
            return UsageError(error, "--l3-state-dir requires --l3.");
        if (l3 && l3StateDirectory is null)
            return UsageError(error, "--l3 requires --l3-state-dir <directory>.");
        if (l3 && (tunAdapter is not null || tunCreate || tunStateDirectory is not null || tunWintunDllPath is not null))
            return UsageError(error, "--l3 cannot be combined with --tun-* options.");
        options = new CliOptions(
            command, configPath, secretFileRoot, checkSecrets, trustRootPath, dnsTrustRootPath,
            systemProxyConsent, systemProxyAppData, systemProxyService, ruleSetStorePath,
            null, factsPath, false, false, tunAdapter, tunCreate, tunStateDirectory, tunWintunDllPath,
            l3, l3StateDirectory, streamCoreRateControl, streamCoreRateMbps, streamCoreUdpOffload,
            systemDns, systemDnsStateDirectory, systemDnsInterface, systemDnsService);
        return null;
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

    private static bool TryReadOptionValue(string[] args, int index, out string? value)
    {
        value = null;
        if (index + 1 >= args.Length)
            return false;
        string candidate = args[index + 1];
        if (string.IsNullOrWhiteSpace(candidate) || candidate.StartsWith("--", StringComparison.Ordinal))
            return false;
        value = candidate;
        return true;
    }

    private static int UsageError(TextWriter error, string message)
    {
        error.WriteLine("error: " + message);
        error.Write(UsageText);
        return 2;
    }
}
