using System.Net;
using System.Net.Sockets;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Telemetry.Management;

namespace TsubasaSharp.Cli;

/// <summary>One named preflight check with a stable status: <c>pass</c>, <c>fail</c> or <c>skip</c>.</summary>
internal sealed record ServePreflightCheck(string Name, string Status, string Message, string? Code = null);

/// <summary>The complete result of <c>serve --check</c>: all checks in fixed order and whether a start would be attempted.</summary>
internal sealed record ServePreflightReport(bool Passed, IReadOnlyList<ServePreflightCheck> Checks);

/// <summary>Result of checking the carrier's platform prerequisites.</summary>
internal sealed record ServePlatformResult(bool Supported, string Detail);

/// <summary>Testing seams for deterministic preflight tests; production uses the real loader, probes and listeners.</summary>
internal sealed class ServePreflightHooks
{
    public Func<ServerConfigFile, ServePlatformResult>? Platform { get; init; }
    public Func<ServeOptions, ServerConfigFile, ServerCredentialSet, CancellationToken, ValueTask>? BindGateway { get; init; }
    public Func<string, CancellationToken, ValueTask>? BindControl { get; init; }
}

/// <summary>
/// Non-mutating start preflight behind <c>serve --check</c>: loads and validates the strict config,
/// derives credentials, checks carrier platform privileges, then binds and immediately releases the
/// configured gateway and control listeners. It writes no state, emits no log line and creates no
/// durable listener, route or firewall change. A passed check is a point-in-time observation: it
/// does not reserve the port, so another process can claim it before serve starts.
/// </summary>
internal sealed class ServePreflight
{
    private static readonly string[] Order = ["config", "credentials", "platform", "bind", "control"];
    private readonly ServePreflightHooks _hooks;

    public ServePreflight(ServePreflightHooks? hooks = null) => _hooks = hooks ?? new ServePreflightHooks();

    public async Task<ServePreflightReport> RunAsync(ServeOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var checks = new List<ServePreflightCheck>(Order.Length);
        cancellationToken.ThrowIfCancellationRequested();

        ServerConfigFile config;
        try
        {
            config = ServerConfigFile.Load(options.ConfigPath);
        }
        catch (CliOperationException ex)
        {
            checks.Add(Fail("config", ex.Message, ex.Code));
            return Stopped(checks, "config");
        }
        catch (Exception ex)
        {
            checks.Add(Fail("config", $"{ex.GetType().Name}: {ex.Message}"));
            return Stopped(checks, "config");
        }
        checks.Add(Pass("config", $"loaded strict v4 server config: name={config.Name} transport={config.TransportText} listen={config.ListenText}"));
        cancellationToken.ThrowIfCancellationRequested();

        ServerCredentialSet credentials;
        try
        {
            credentials = ServerCredentialSet.Derive(config);
        }
        catch (CliOperationException ex)
        {
            checks.Add(Fail("credentials", ex.Message, ex.Code));
            return Stopped(checks, "credentials");
        }
        catch (Exception ex)
        {
            checks.Add(Fail("credentials", $"credentials could not be derived ({ex.GetType().Name})"));
            return Stopped(checks, "credentials");
        }
        using (credentials)
        {
            checks.Add(Pass("credentials", $"derived credentials for {credentials.PeerCount} client(s)"));
            cancellationToken.ThrowIfCancellationRequested();

            ServePlatformResult platform;
            try
            {
                platform = _hooks.Platform is not null ? _hooks.Platform(config) : CheckPlatform(config);
            }
            catch (Exception ex)
            {
                checks.Add(Fail("platform", $"platform probe failed: {ex.GetType().Name}: {ex.Message}", "E_SERVE_PLATFORM_UNSUPPORTED"));
                return Stopped(checks, "platform");
            }
            if (!platform.Supported)
            {
                checks.Add(Fail("platform", string.IsNullOrWhiteSpace(platform.Detail) ? "carrier platform support is unavailable" : platform.Detail, "E_SERVE_PLATFORM_UNSUPPORTED"));
                return Stopped(checks, "platform");
            }
            checks.Add(Pass("platform", string.IsNullOrWhiteSpace(platform.Detail) ? "carrier platform prerequisites are satisfied" : platform.Detail));
            cancellationToken.ThrowIfCancellationRequested();

            ServePreflightCheck bind;
            try
            {
                if (_hooks.BindGateway is not null)
                {
                    await _hooks.BindGateway(options, config, credentials, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    LatestLayer3Gateway? probe = ServeCommand.CreateGateway(options, config, credentials);
                    try
                    {
                        await probe.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        bind = Fail("bind", $"gateway probe did not release its listener cleanly: {ex.GetType().Name}: {ex.Message}", "E_SERVE_LISTEN_FAILED");
                        checks.Add(bind);
                        return Stopped(checks, "bind");
                    }
                }
                bind = Pass("bind", $"bound and released {config.ListenText} ({config.TransportText})");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                string message = $"could not bind gateway listener {config.ListenText} ({config.TransportText}): {ex.GetType().Name}: {ex.Message}";
                checks.Add(Fail("bind", message, ex is CliOperationException operation ? operation.Code : "E_SERVE_LISTEN_FAILED"));
                return Stopped(checks, "bind");
            }
            checks.Add(bind);
            cancellationToken.ThrowIfCancellationRequested();

            if (options.ControlAddress is null)
            {
                checks.Add(new ServePreflightCheck("control", "skip", "not requested (no --control ADDRESS)"));
                return new ServePreflightReport(true, checks);
            }
            try
            {
                if (_hooks.BindControl is not null)
                {
                    await _hooks.BindControl(options.ControlAddress, cancellationToken).ConfigureAwait(false);
                    checks.Add(Pass("control", $"bound and released {options.ControlAddress}"));
                }
                else
                {
                    ManagementHost host = ManagementHost.Start(new ManagementRouter(new ManagementState()),
                        new ManagementHostOptions { Address = options.ControlAddress });
                    string where = host.Where;
                    try
                    {
                        await host.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        checks.Add(Fail("control", $"control probe did not release its listener cleanly: {ex.GetType().Name}: {ex.Message}", "E_SERVE_CONTROL_FAILED"));
                        return new ServePreflightReport(false, checks);
                    }
                    checks.Add(Pass("control", $"bound and released {where}"));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                checks.Add(Fail("control", $"control endpoint could not be bound: {ex.GetType().Name}: {ex.Message}", "E_SERVE_CONTROL_FAILED"));
                return new ServePreflightReport(false, checks);
            }
            return new ServePreflightReport(true, checks);
        }
    }

    /// <summary>Writes the human-readable report: one headline plus one status line per check.</summary>
    public static void WriteReport(TextWriter writer, ServePreflightReport report)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(report);
        writer.WriteLine(report.Passed ? "preflight: PASS" : "preflight: FAIL");
        foreach (ServePreflightCheck check in report.Checks)
        {
            string code = string.IsNullOrEmpty(check.Code) ? "" : $" ({check.Code})";
            writer.WriteLine($"[{check.Status}] {check.Name}{code}: {SingleLine(check.Message)}");
        }
        writer.Flush();
    }

    private static ServePlatformResult CheckPlatform(ServerConfigFile config)
    {
        if (string.Equals(config.TransportText, "udp", StringComparison.Ordinal))
            return new ServePlatformResult(true, "carrier udp needs no privileged platform features");
        var families = new List<AddressFamily>();
        if (config.ListenAddress.Equals(IPAddress.IPv6Any))
        {
            families.Add(AddressFamily.InterNetworkV6);
            families.Add(AddressFamily.InterNetwork);
        }
        else
        {
            families.Add(config.ListenAddress.AddressFamily);
        }
        foreach (AddressFamily family in families)
        {
            FakeTcpCapability capability = FakeTcpCapabilities.Probe(family);
            if (!capability.Supported)
                return new ServePlatformResult(false, "fake-TCP is unavailable: " + capability.Detail);
        }
        return new ServePlatformResult(true, $"fake-TCP platform support is available for {config.TransportText}");
    }

    private static ServePreflightCheck Pass(string name, string message) =>
        new(name, "pass", SingleLine(message));

    private static ServePreflightCheck Fail(string name, string message, string? code = null) =>
        new(name, "fail", SingleLine(message), code);

    private static ServePreflightReport Stopped(List<ServePreflightCheck> checks, string failedName)
    {
        int failedIndex = Array.IndexOf(Order, failedName);
        for (int index = failedIndex + 1; index < Order.Length; index++)
            checks.Add(new ServePreflightCheck(Order[index], "skip", $"not checked because {failedName} failed"));
        return new ServePreflightReport(false, checks);
    }

    private static string SingleLine(string? message, int maxLength = 1024)
    {
        if (string.IsNullOrWhiteSpace(message)) return "";
        var characters = new char[Math.Min(message.Length, maxLength)];
        int length = 0;
        foreach (char c in message)
        {
            if (length == maxLength) break;
            char next = char.IsControl(c) ? ' ' : c;
            if (next == ' ' && length > 0 && characters[length - 1] == ' ') continue;
            characters[length++] = next;
        }
        return new string(characters, 0, length).Trim();
    }
}
