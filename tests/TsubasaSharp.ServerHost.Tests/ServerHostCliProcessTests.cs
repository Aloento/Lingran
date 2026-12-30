using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.Authentication;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class ServerHostCliProcessTests
{
    private const string HostName = HostConfigJson.Domain;
    private static readonly TimeSpan OutputTimeout = TimeSpan.FromSeconds(30);

    private static async Task DrainAsync(StreamReader reader, ConcurrentQueue<string> lines)
    {
        while (await reader.ReadLineAsync() is { } line) lines.Enqueue(line);
    }

    private static async Task WaitUntilAsync(
        Process process,
        ConcurrentQueue<string> lines,
        Func<IReadOnlyCollection<string>, bool> predicate,
        string failureMessage)
    {
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < OutputTimeout)
        {
            if (predicate(lines.ToArray())) return;
            if (process.HasExited)
            {
                await Task.Delay(200);
                if (predicate(lines.ToArray())) return;
                break;
            }
            await Task.Delay(25);
        }
        throw new TimeoutException(failureMessage + " ---- stdout: " + string.Join(" | ", lines));
    }

    private static int ParseListenerPort(IEnumerable<string> lines)
    {
        var listener = lines.First(line => line.StartsWith("listener:", StringComparison.Ordinal));
        var portToken = listener.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .First(token => token.StartsWith("port=", StringComparison.Ordinal));
        return int.Parse(portToken["port=".Length..], NumberStyles.None, CultureInfo.InvariantCulture);
    }

    [Fact]
    public async Task ServeProcess_Tls12Loopback_IsAFunctionalRealProcessSmokeNotTls13Evidence()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: 18443, brandName: "Cli Process Brand"));
        var stdout = new ConcurrentQueue<string>();
        var stderr = new ConcurrentQueue<string>();
        using var process = HostProcess.Start(
            ["serve", "--config", path, "--tls12-compatibility", "--ephemeral-ports-for-testing"]);
        var outDrain = DrainAsync(process.StandardOutput, stdout);
        var errDrain = DrainAsync(process.StandardError, stderr);
        var stopped = false;
        try
        {
            await WaitUntilAsync(
                process, stdout,
                startup => startup.Any(line => line.StartsWith("listener: id=primary address=127.0.0.1 port=", StringComparison.Ordinal))
                    && startup.Any(line => line.StartsWith("certificate:", StringComparison.Ordinal))
                    && startup.Any(line => line.StartsWith("warning: HIGH RISK", StringComparison.Ordinal))
                    && startup.Any(line => line.StartsWith("warning: TLS 1.2 is explicitly enabled", StringComparison.Ordinal))
                    && startup.Any(line => line == "serve: listening")
                    && startup.Any(line => line == "mode: welcome")
                    && startup.Any(line => line == "tls: TLS 1.3, TLS 1.2"),
                "The child host did not print its complete startup summary.");
            var lines = stdout.ToArray();
            var port = ParseListenerPort(lines);
            Assert.True(port > 0);
            Assert.NotEqual(18443, port);
            Assert.Contains(lines, line => line == "serve: listening");
            Assert.Contains(lines, line => line.StartsWith("warning: HIGH RISK", StringComparison.Ordinal));
            Assert.Contains(lines, line => line.StartsWith("warning: TLS 1.2 is explicitly enabled", StringComparison.Ordinal));
            Assert.Contains(lines, line => line == "mode: welcome");
            Assert.Contains(lines, line => line == "tls: TLS 1.3, TLS 1.2");
            Assert.DoesNotContain(lines, line => line.Contains("production-ready", StringComparison.OrdinalIgnoreCase));

            // TLS 1.2 here is a Windows 10 functional compatibility path only; it is not TLS 1.3 evidence.
            await using (var tls = await RawTlsConnection.ConnectAsync(port, HostName, SslProtocols.Tls12))
            {
                Assert.Equal(SslProtocols.Tls12, tls.SslProtocol);
                await tls.SendRequestAsync("GET", "/", HostName);
                var response = await tls.ReadResponseAsync();
                Assert.Equal(200, response.StatusCode);
                Assert.Contains("Cli Process Brand", response.BodyText, StringComparison.Ordinal);
            }

            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync().WaitAsync(OutputTimeout);
            stopped = true;
            await Task.WhenAll(outDrain, errDrain).WaitAsync(OutputTimeout);
            Assert.False(process.HasExited && process.ExitCode == 0, "A killed process should not report a clean exit.");
            HostProcess.WaitUntilPortCanBindAsync(port);
        }
        finally
        {
            if (!stopped && !process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
            try { await Task.WhenAll(outDrain, errDrain).WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
        }
    }

    [Fact]
    public async Task CheckConfigProcess_AcceptsExplicitSelfSignedTls12_WithExitZeroAndHighRiskWarning()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: 18443));
        var outcome = await HostProcess.RunAsync(
            ["check-config", "--config", path, "--tls12-compatibility", "--ephemeral-ports-for-testing"]);
        Assert.Equal(0, outcome.ExitCode);
        Assert.Contains("check-config: accepted", outcome.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("warning: HIGH RISK", outcome.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("port=0", outcome.StandardOutput, StringComparison.Ordinal);
        Assert.Equal(string.Empty, outcome.StandardError);
    }

    [Fact]
    public async Task CheckConfigProcess_AcmeRefusal_IsExitOneAndDoesNotEchoSecretName()
    {
        using var directory = new TestDirectory();
        var document = HostConfigJson.SelfSigned();
        document["certificate"] = HostConfigJson.Acme(
            HostConfigJson.Secret("environment", "PROCESS_ACME_ACCOUNT_SECRET_SENTINEL"));
        var path = HostConfigJson.Write(directory, document);
        var outcome = await HostProcess.RunAsync(["check-config", "--config", path]);
        Assert.Equal(1, outcome.ExitCode);
        Assert.Contains("check-config: rejected", outcome.StandardOutput, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.AcmeAccountSecretUnavailable, outcome.StandardError, StringComparison.Ordinal);
        Assert.DoesNotContain("PROCESS_ACME_ACCOUNT_SECRET_SENTINEL", outcome.StandardError, StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Root, outcome.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ServeProcess_UnacknowledgedSelfSigned_ExitsOneWithoutBinding()
    {
        using var directory = new TestDirectory();
        var path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(acknowledgeRisk: false));
        var outcome = await HostProcess.RunAsync(["serve", "--config", path]);
        Assert.Equal(1, outcome.ExitCode);
        Assert.Contains("serve: rejected", outcome.StandardOutput, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.SelfSignedNotAcknowledged, outcome.StandardError, StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Root, outcome.StandardError, StringComparison.Ordinal);
    }
}
