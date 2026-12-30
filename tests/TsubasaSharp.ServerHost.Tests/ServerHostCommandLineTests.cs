using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using TsubasaSharp.Config;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class ServerHostCommandLineTests
{
    private const string HostName = HostConfigJson.Domain;

    private static readonly TimeSpan OutputTimeout = TimeSpan.FromSeconds(30);

    private static int ParseListenerPort(string output)
    {
        var listener = output.Split('\n')
            .Select(line => line.TrimEnd('\r'))
            .First(line => line.StartsWith("listener:", StringComparison.Ordinal));
        var portToken = listener.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .First(token => token.StartsWith("port=", StringComparison.Ordinal));
        return int.Parse(portToken["port=".Length..], NumberStyles.None, CultureInfo.InvariantCulture);
    }

    private static bool IsPlatformTls13Unsupported(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (OperatingSystem.IsWindows())
            {
                if (current is System.ComponentModel.Win32Exception { NativeErrorCode: unchecked((int)0x80090331) }) return true;
                if (current is AuthenticationException && current.Message.Contains("ALGORITHMS", StringComparison.OrdinalIgnoreCase)) return true;
            }
            if (OperatingSystem.IsMacOS() && !IsMacOsNetworkFrameworkEnabled() &&
                current is PlatformNotSupportedException &&
                current.Message.Contains("security protocol", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsMacOsNetworkFrameworkEnabled()
    {
        if (!OperatingSystem.IsMacOS()) return false;
        if (AppContext.TryGetSwitch("System.Net.Security.UseNetworkFramework", out bool enabled) && enabled)
            return true;
        string? value = Environment.GetEnvironmentVariable("DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK");
        return string.Equals(value, "1", StringComparison.Ordinal) ||
            string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("-h")]
    public async Task RunAsync_Help_PrintsUsageWithoutConfigAndReturnsZero(string argument)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync([argument], output, error);
        Assert.Equal(0, exit);
        Assert.Contains("Usage:", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, error.ToString());
    }

    [Fact]
    public async Task RunAsync_SubcommandHelp_PrintsUsageAndReturnsZero()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(["check-config", "--help"], output, error);
        Assert.Equal(0, exit);
        Assert.Contains("Usage:", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, error.ToString());
    }

    [Fact]
    public async Task RunAsync_MissingCommandAndMissingConfig_ReturnsUsageErrorExitTwo()
    {
        foreach (var arguments in new[] { Array.Empty<string>(), new[] { "check-config" }, new[] { "nonsense-command" } })
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            var exit = await ServerHostCommandLine.RunAsync(arguments, output, error);
            Assert.Equal(2, exit);
            Assert.Equal(string.Empty, output.ToString());
            Assert.Contains("Usage:", error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RunAsync_UnknownOption_ReturnsExitTwoWithoutEchoingTheArgument()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(
            ["check-config", "--config", "would-be-config.json", "--UNKNOWN_SECRET_SENTINEL"], output, error);
        Assert.Equal(2, exit);
        Assert.Equal(string.Empty, output.ToString());
        Assert.Contains("unknown option", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("UNKNOWN_SECRET_SENTINEL", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_MissingExplicitConfigFile_IsRejectedWithoutPathInDiagnostics()
    {
        using var directory = new TestDirectory();
        var missing = Path.Combine(directory.Root, "missing-config-sentinel.json");
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", missing], output, error);
        Assert.Equal(1, exit);
        Assert.Contains("check-config: rejected", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.ConfigFileNotFound, error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("missing-config-sentinel", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Root, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_CheckConfig_SelfSignedTls12_PrintsHighRiskWarningsWithoutReadinessClaims()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: 18443));
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(
            ["check-config", "--config", path, "--tls12-compatibility", "--ephemeral-ports-for-testing"], output, error);
        var stdout = output.ToString();
        Assert.Equal(0, exit);
        Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
        Assert.Contains("tls: TLS 1.3, TLS 1.2", stdout, StringComparison.Ordinal);
        Assert.Contains("listener: id=primary address=127.0.0.1 port=0", stdout, StringComparison.Ordinal);
        Assert.Contains("highRiskSelfSigned=true", stdout, StringComparison.Ordinal);
        Assert.Contains("antiDetectionEligible=false", stdout, StringComparison.Ordinal);
        Assert.Contains("warning: HIGH RISK", stdout, StringComparison.Ordinal);
        Assert.Contains("warning: TLS 1.2 is explicitly enabled for legacy or test compatibility", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("production-ready", stdout, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("all checks passed", stdout, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(string.Empty, error.ToString());
    }

    [Fact]
    public async Task RunAsync_CheckConfig_DoesNotBindThePlannedListenerPort()
    {
        using var directory = new TestDirectory();
        using var occupied = new TcpListener(IPAddress.Loopback, 0);
        occupied.Start();
        var port = ((IPEndPoint)occupied.LocalEndpoint).Port;
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: port));
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error);
        Assert.Equal(0, exit);
        Assert.Contains("check-config: accepted", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("port=" + port.ToString(CultureInfo.InvariantCulture), output.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, error.ToString());
        occupied.Stop();
    }

    [Fact]
    public async Task RunAsync_UnacknowledgedSelfSigned_CheckConfigRejectedWithHostDiagnostic()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(acknowledgeRisk: false));
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error);
        Assert.Equal(1, exit);
        Assert.Contains("check-config: rejected", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.SelfSignedNotAcknowledged, error.ToString(), StringComparison.Ordinal);
        Assert.Contains("$.certificate.acknowledgeRisk", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Root, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_Acme_IsRejectedBeforeAnyIssuanceOrSecretLookup()
    {
        using var directory = new TestDirectory();
        var document = HostConfigJson.SelfSigned();
        document["certificate"] = HostConfigJson.Acme(HostConfigJson.Secret("environment", "ACMECLI_ACCOUNT_SECRET_SENTINEL"));
        var path = HostConfigJson.Write(directory, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error);
        Assert.Equal(1, exit);
        Assert.Contains("check-config: rejected", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.AcmeAccountSecretUnavailable, error.ToString(), StringComparison.Ordinal);
        Assert.Contains("$.certificate", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("ACMECLI_ACCOUNT_SECRET_SENTINEL", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, error.ToString().Contains("warning:", StringComparison.Ordinal) ? "unexpected" : string.Empty);
    }

    [Fact]
    public async Task RunAsync_ManualPemWithoutOptIn_CheckConfigRejectedWithoutPathInDiagnostics()
    {
        using var directory = new TestDirectory();
        var document = HostConfigJson.WithCertificate(
            HostConfigJson.SelfSigned(),
            HostConfigJson.ManualPem(
                HostConfigJson.PathReference(Path.Combine(directory.Root, "cli-cert-sentinel.pem")),
                HostConfigJson.PathReference(Path.Combine(directory.Root, "cli-key-sentinel.pem"))));
        var path = HostConfigJson.Write(directory, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error);
        Assert.Equal(1, exit);
        Assert.Contains("check-config: rejected", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.ExternalCertificatePathNotAllowed, error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("cli-cert-sentinel", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Root, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_Serve_InvalidConfig_PrintsServeRejectedAndReturnsOne()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(acknowledgeRisk: false));
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exit = await ServerHostCommandLine.RunAsync(["serve", "--config", path], output, error);
        Assert.Equal(1, exit);
        Assert.Contains("serve: rejected", output.ToString(), StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.SelfSignedNotAcknowledged, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_Serve_CancellationStopsKestrelAndReleasesEphemeralPort()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: 18443, brandName: "Cli Cancellation Brand"));
        using var output = new CapturingTextWriter();
        using var error = new CapturingTextWriter();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        var run = ServerHostCommandLine.RunAsync(
            ["serve", "--config", path, "--tls12-compatibility", "--ephemeral-ports-for-testing"],
            output, error, cancellation.Token);
        try
        {
            await HostProcess.WaitUntilAsync(
                () =>
                {
                    string startup = output.Text;
                    return startup.Contains("serve: listening", StringComparison.Ordinal)
                        && startup.Contains("listener:", StringComparison.Ordinal)
                        && startup.Contains("certificate:", StringComparison.Ordinal)
                        && startup.Contains("warning: HIGH RISK", StringComparison.Ordinal)
                        && startup.Contains("tls: TLS 1.3, TLS 1.2", StringComparison.Ordinal)
                        && startup.Contains("mode: welcome", StringComparison.Ordinal);
                },
                OutputTimeout,
                "The host did not print its complete startup summary.");
            var stdout = output.Text;
            Assert.Contains("serve: listening", stdout, StringComparison.Ordinal);
            Assert.Contains("warning: HIGH RISK", stdout, StringComparison.Ordinal);
            Assert.Contains("tls: TLS 1.3, TLS 1.2", stdout, StringComparison.Ordinal);
            Assert.Contains("mode: welcome", stdout, StringComparison.Ordinal);
            Assert.DoesNotContain("production-ready", stdout, StringComparison.OrdinalIgnoreCase);
            var port = ParseListenerPort(stdout);
            Assert.True(port > 0);
            await using (var tls = await RawTlsConnection.ConnectAsync(
                port, HostName, SslProtocols.Tls12, "http/1.1", cancellation.Token))
            {
                Assert.Equal(SslProtocols.Tls12, tls.SslProtocol);
                await tls.SendRequestAsync("GET", "/", HostName, cancellationToken: cancellation.Token);
                var response = await tls.ReadResponseAsync(cancellationToken: cancellation.Token);
                Assert.Equal(200, response.StatusCode);
                Assert.Contains("Cli Cancellation Brand", response.BodyText, StringComparison.Ordinal);
            }
            cancellation.Cancel();
            var exit = await run.WaitAsync(OutputTimeout);
            Assert.Equal(0, exit);
            Assert.Contains("serve: stopping", output.Text, StringComparison.Ordinal);
            Assert.Contains("serve: stopped", output.Text, StringComparison.Ordinal);
            HostProcess.WaitUntilPortCanBindAsync(port);
        }
        finally
        {
            if (!run.IsCompleted)
            {
                cancellation.Cancel();
                try { await run.WaitAsync(TimeSpan.FromSeconds(10)); }
                catch (Exception) { }
            }
        }
    }
}
