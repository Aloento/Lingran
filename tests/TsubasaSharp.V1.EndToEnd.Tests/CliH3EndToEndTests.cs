using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Exit;

namespace TsubasaSharp.V1.EndToEnd.Tests;

/// <summary>
/// Opt-in real HTTP/3 evidence: the actual compiled CLI child uses its H3 client composer and
/// Go h3-client helper against a real ServerHost H3 sidecar (h3-edge) and the production TS1
/// runtime plus the repository TCP exit service. All certificates, tokens and destinations are
/// synthetic loopback fixtures. No evidence is claimed while the environment gate skips the fact.
/// </summary>
public sealed class CliH3EndToEndTests
{
    private const string EnvironmentTokenName = "TSUBASA_V1_CLI_H3_E2E_TOKEN";
    private static readonly TimeSpan NetworkTimeout = TimeSpan.FromSeconds(90);

    [H3CliEndToEndFact]
    public async Task Compiled_cli_runs_socks5_flow_over_real_http3_ts1_exit()
    {
        string helperPath = CliH3EndToEndEnvironment.Required(CliH3EndToEndEnvironment.HelperVariable);
        string edgePath = CliH3EndToEndEnvironment.Required(CliH3EndToEndEnvironment.EdgeVariable);
        await using CliEndToEndServer server = await CliEndToEndServer.StartH3Async(edgePath);
        int helperBaseline = CountHelperProcesses(helperPath);
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int proxyPort = ReserveLoopbackPort();
        JsonObject document = CreateClientConfiguration(
            proxyPort, server.H3Port, "environment", EnvironmentTokenName);
        string configPath = workspace.WriteText("client.json", document.ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        Assert.False(File.ReadAllText(configPath).Contains(server.Token, StringComparison.Ordinal),
            "The client configuration must not contain the token.");
        var childEnvironment = new Dictionary<string, string> { [EnvironmentTokenName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(
            configPath,
            trustRootPath,
            environment: childEnvironment,
            additionalArguments:
            [
                "--carrier", "h3",
                "--h3-helper", helperPath,
                "--h3-server-name", "localhost",
            ]);

        Assert.DoesNotContain(child.Arguments, argument => argument.Contains(server.Token, StringComparison.Ordinal));
        Assert.DoesNotContain(child.Arguments, argument => argument == EnvironmentTokenName);
        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);
        Assert.False(child.HasExited, "The compiled CLI exited after announcing the loopback listener.");

        byte[] payload = EndToEndWireClient.CreatePayload(8193);
        (TcpClient client, byte reply) = await EndToEndWireClient.Socks5Async(
            proxyPort, TcpExitEndToEndHost.RoutedDestination, server.UpstreamPort, cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

            await TestWait.AssertEventuallyAsync(
                () => server.Connector.Calls == 1,
                "The HTTP/3 exit connector was not reached by the compiled CLI flow.",
                cancellationToken: cancellationToken);
            TcpExitRequest request = Assert.Single(server.Connector.Requests);
            Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
            Assert.Equal(server.UpstreamPort, request.DestinationPort);
            Assert.Equal(1, server.Authorizer.Calls);

            Task write = stream.WriteAsync(payload, cancellationToken).AsTask();
            byte[] echoed = new byte[payload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(payload, echoed);

            EndToEndWireClient.ShutdownSend(client);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        await TestWait.AssertEventuallyAsync(
            () => server.Upstream.ReceivedBytes == payload.Length,
            "The loopback upstream did not receive exactly the bytes sent through the compiled CLI.",
            cancellationToken: cancellationToken);
        Assert.Equal(1, server.Upstream.AcceptedConnections);
        Assert.Null(server.Upstream.UnexpectedError);
        ObservedTcpExitConnection connection = Assert.Single(server.Connector.Connections);
        await TestWait.AssertEventuallyAsync(
            () => connection.IsDisposed,
            "The exit connection was not disposed after the compiled CLI flow finished.",
            cancellationToken: cancellationToken);

        AssertNoTokenInOutput(child, server.Token);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=QuicHttp3", child.StandardOutput);
        await TestWait.AssertEventuallyAsync(
            () => CountHelperProcesses(helperPath) == helperBaseline,
            "The compiled CLI did not release its HTTP/3 helper process after shutdown.",
            cancellationToken: cancellationToken);
        AssertNoTokenInOutput(child, server.Token);
        foreach (string file in Directory.EnumerateFiles(workspace.Root, "*", SearchOption.AllDirectories))
        {
            Assert.False(File.ReadAllText(file).Contains(server.Token, StringComparison.Ordinal),
                "The compiled CLI wrote the token into a test workspace file.");
        }
    }

    private static JsonObject CreateClientConfiguration(
        int proxyPort, int h3Port, string credentialKind, string credentialName)
    {
        // serverName is deliberately omitted: the CLI's explicit --h3-server-name override
        // supplies the SNI and certificate hostname target for this flow.
        return new JsonObject
        {
            ["version"] = 1,
            ["localProxy"] = new JsonObject { ["bind"] = "127.0.0.1", ["port"] = proxyPort },
            ["nodes"] = new JsonArray(new JsonObject
            {
                ["id"] = "edge-a",
                ["name"] = "Synthetic CLI HTTP/3 exit",
                ["endpoint"] = "https://127.0.0.1:" + h3Port + "/",
                ["credential"] = new JsonObject { ["kind"] = credentialKind, ["name"] = credentialName },
            }),
            ["pools"] = new JsonArray(new JsonObject
            {
                ["id"] = "primary",
                ["members"] = new JsonArray("edge-a"),
                ["selector"] = "failover",
            }),
            ["policy"] = new JsonObject { ["defaultPool"] = "primary" },
        };
    }

    private static int CountHelperProcesses(string helperPath)
    {
        Process[] processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(helperPath));
        try
        {
            return processes.Length;
        }
        finally
        {
            foreach (Process process in processes)
                process.Dispose();
        }
    }

    private static int ReserveLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static void AssertNoTokenInOutput(CliChildProcess child, string value)
    {
        Assert.DoesNotContain(value, child.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(value, child.StandardError, StringComparison.Ordinal);
    }
}

/// <summary>Explicit environment gate for the compiled CLI HTTP/3 end-to-end fact.</summary>
internal static class CliH3EndToEndEnvironment
{
    internal const string EnableVariable = "TSUBASA_H3_CLI_E2E";
    internal const string HelperVariable = "TSUBASA_H3_CLI_E2E_HELPER";
    internal const string EdgeVariable = "TSUBASA_H3_CLI_E2E_EDGE";

    internal static string? UnavailableReason
    {
        get
        {
            if (!string.Equals(Environment.GetEnvironmentVariable(EnableVariable), "1", StringComparison.Ordinal))
                return "Set TSUBASA_H3_CLI_E2E=1, TSUBASA_H3_CLI_E2E_HELPER to a built Go h3-client helper and "
                    + "TSUBASA_H3_CLI_E2E_EDGE to a built Go h3-edge executable to run the compiled CLI HTTP/3 "
                    + "end-to-end fact (see .github/workflows/ci.yml h3-client job and the V1.Cli README).";

            if (!IsUsable(HelperVariable))
                return "TSUBASA_H3_CLI_E2E_HELPER must name an existing absolute path to the built h3-client helper.";
            if (!IsUsable(EdgeVariable))
                return "TSUBASA_H3_CLI_E2E_EDGE must name an existing absolute path to the built h3-edge executable.";
            return null;
        }
    }

    internal static string Required(string variable)
    {
        if (!IsUsable(variable))
            throw new InvalidOperationException("The " + variable + " test environment variable does not name an existing absolute file.");
        return Environment.GetEnvironmentVariable(variable)!;
    }

    private static bool IsUsable(string variable)
    {
        string? path = Environment.GetEnvironmentVariable(variable);
        return !string.IsNullOrWhiteSpace(path) && Path.IsPathFullyQualified(path) && File.Exists(path);
    }
}

internal sealed class H3CliEndToEndFactAttribute : FactAttribute
{
    public H3CliEndToEndFactAttribute()
    {
        if (CliH3EndToEndEnvironment.UnavailableReason is { Length: > 0 } reason)
            Skip = reason;
    }
}