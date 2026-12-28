using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.ClientHost.Http2;
using TsubasaSharp.V1.Policy;
using ClientHostType = TsubasaSharp.V1.ClientHost.ClientHost;

namespace TsubasaSharp.V1.Cli;

internal enum CliCommandKind
{
    CheckConfig,
    Run,
}

internal sealed record CliOptions(
    CliCommandKind Command,
    string ConfigPath,
    string? SecretFileRoot,
    bool CheckSecrets,
    string? TrustRootPath);

internal static class CliCommandLine
{
    internal const string UsageText = """
TsubasaSharp v1 client CLI

Usage:
  tsubasa check-config --config <file> [--secret-file-root <directory>] [--check-secrets] [--trust-root <file>]
  tsubasa run --config <file> [--secret-file-root <directory>] [--trust-root <file>]
  tsubasa help

Commands:
  check-config  Parse, validate and probe the default route policy. With --check-secrets,
                also resolve credentials and validate host composition without opening sockets.
  run           Compose the real HTTP/2 client host, start the loopback SOCKS5/HTTP CONNECT
                listener and wait for Ctrl+C.
  help          Show this help.

Options:
  --config <file>              Client configuration JSON file.
  --secret-file-root <dir>     Owner-only directory containing file credential references.
  --check-secrets              (check-config) Resolve credentials and validate composition.
  --trust-root <file>          PEM CERTIFICATE bundle (1-64 anchors) replacing platform trust for the lane.
  -h, --help                   Show this help.

Runtime scope: numeric IP TCP CONNECT destinations only, through the configured default pool.
The loopback listener accepts SOCKS5 and HTTP CONNECT. Domain targets are not resolved by this
slice. Direct DNS, UDP, TUN, fake-IP, LAN sharing, system proxy and rule-set references fail
closed when configured. The CLI is a foreground host: no installer, GUI, service or supervisor.
Explicit trust roots still require HTTPS, HTTP/2, TLS 1.3 and hostname validation.
""";

    internal static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        int? parseExitCode = Parse(args, output, error, out CliOptions? options);
        if (parseExitCode is int earlyExit)
            return earlyExit;
        try
        {
            return options!.Command == CliCommandKind.CheckConfig
                ? await CheckConfigAsync(options, output, error, cancellationToken).ConfigureAwait(false)
                : await RunHostCommandAsync(options, output, error, cancellationToken).ConfigureAwait(false);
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
    internal static async Task<int> ServeHostAsync(ClientHostType host, TextWriter output, TextWriter error, CancellationToken cancellationToken = default)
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
        catch (HttpLaneBindingException exception)
        {
            CliOutput.Error(error, exception.Code, "$", exception.Message);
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
        foreach (var exit in status.Exits)
            output.WriteLine($"exit: {exit.NodeId} state={exit.State} carrier={exit.CurrentCarrier?.ToString() ?? "none"}");

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        output.WriteLine("run: stopping");
        await host.StopAsync().ConfigureAwait(false);
        output.WriteLine("run: stopped");
        return 0;
    }

    /// <summary>Resolves the declared secrets, then composes the real HTTP/2 carrier host.</summary>
    internal static async Task<(ClientHostType? Host, IReadOnlyList<CliDiagnostic> Diagnostics)> ComposeHostAsync(
        ClientHostPlan plan,
        CliPolicyBuild policy,
        string? secretFileRoot,
        IReadOnlyList<X509Certificate2>? trustRoots = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(policy);
        if (!policy.IsValid || policy.Snapshot is null || policy.Context is null)
        {
            IReadOnlyList<CliDiagnostic> invalid = policy.Errors.Count != 0
                ? policy.Errors
                : [new CliDiagnostic("cli.policy_invalid", "$.policy", "The compiled default route policy is unavailable.")];
            return (null, invalid);
        }

        using CliSecretResolver resolver = await CliSecretResolver.PrepareAsync(plan, secretFileRoot, cancellationToken).ConfigureAwait(false);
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
            ClientHostType host = HttpLaneClientHostComposer.CreateHost(
                plan,
                policy.Snapshot,
                secrets,
                new HttpLaneClientHostOptions { TrustRoots = trustRoots },
                new ClientHostOptions { PolicyContext = policy.Context });
            ownershipTransferred = true;
            return (host, []);
        }
        catch (HttpLaneBindingException exception)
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

    private static async Task<int> CheckConfigAsync(CliOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        ClientHostPlan? plan = LoadPlan(options.ConfigPath, error, "check-config");
        if (plan is null)
            return 1;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("check-config: rejected");
            return 1;
        }
        CliPolicyBuild policy = CliPolicyBridge.Build(plan);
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

        if (options.CheckSecrets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            (ClientHostType? host, IReadOnlyList<CliDiagnostic> composeDiagnostics) =
                await ComposeHostAsync(plan, policy, options.SecretFileRoot, trustRoots?.Certificates, cancellationToken).ConfigureAwait(false);
            if (host is null)
            {
                WriteDiagnostics(error, composeDiagnostics);
                error.WriteLine("check-config: rejected");
                return 1;
            }
            await host.DisposeAsync().ConfigureAwait(false);
            output.WriteLine("check-config: accepted");
            WritePlanSummary(output, plan);
            output.WriteLine("secrets: resolved");
            output.WriteLine("composition: accepted");
            return 0;
        }

        output.WriteLine("check-config: accepted");
        WritePlanSummary(output, plan);
        return 0;
    }

    private static async Task<int> RunHostCommandAsync(CliOptions options, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        ClientHostPlan? plan = LoadPlan(options.ConfigPath, error, "run");
        if (plan is null)
            return 1;
        IReadOnlyList<CliDiagnostic> gates = CliConfigurationGate.Validate(plan);
        if (gates.Count != 0)
        {
            WriteDiagnostics(error, gates);
            error.WriteLine("run: rejected");
            return 1;
        }
        CliPolicyBuild policy = CliPolicyBridge.Build(plan);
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

        (ClientHostType? host, IReadOnlyList<CliDiagnostic> composeDiagnostics) =
            await ComposeHostAsync(plan, policy, options.SecretFileRoot, trustRoots?.Certificates, cancellationToken).ConfigureAwait(false);
        if (host is null)
        {
            WriteDiagnostics(error, composeDiagnostics);
            error.WriteLine("run: rejected");
            return 1;
        }

        await using (host)
        {
            return await ServeHostAsync(host, output, error, cancellationToken).ConfigureAwait(false);
        }
    }

    private static ClientHostPlan? LoadPlan(string configPath, TextWriter error, string command)
    {
        ClientHostConfigResult result = ClientHostConfigLoader.LoadFile(configPath);
        if (!result.IsValid)
        {
            WriteDiagnostics(error, result.Diagnostics.Select(static diagnostic =>
                new CliDiagnostic(diagnostic.Code, diagnostic.Path, diagnostic.Message)).ToArray());
            error.WriteLine($"{command}: rejected");
            return null;
        }
        return result.GetPlanOrThrow();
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
        CliCommandKind command;
        switch (commandText)
        {
            case "check-config":
                command = CliCommandKind.CheckConfig;
                break;
            case "run":
                command = CliCommandKind.Run;
                break;
            default:
                return UsageError(error, "unknown command.");
        }

        for (int index = 1; index < args.Length; index++)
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
        bool checkSecrets = false;
        for (int index = 1; index < args.Length; index++)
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
                case "--secret-file-root":
                    if (secretFileRoot is not null)
                        return UsageError(error, "--secret-file-root may be specified only once.");
                    if (!TryReadOptionValue(args, index, out string? rootValue))
                        return UsageError(error, "--secret-file-root requires a non-empty directory path.");
                    secretFileRoot = rootValue;
                    index++;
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
                default:
                    return UsageError(error, "unknown option.");
            }
        }

        if (configPath is null)
            return UsageError(error, "--config <file> is required.");
        options = new CliOptions(command, configPath, secretFileRoot, checkSecrets, trustRootPath);
        return null;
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
