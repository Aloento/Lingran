// privacy-scan: allow-file ip.cgnat reason="Synthetic macOS LaunchDaemon L3 tunnel test-fixture pool and gateway literals; not deployed hosts"
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using TsubasaSharp.Auth;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Guarded macOS root gate for a real, self-contained ServerHost launched by launchd from the production LaunchDaemon
/// installer. It synthesizes a private PKI, bearer token store and IPv4 L3 configuration under an absolute temp path,
/// installs the daemon, verifies the live launchd-owned process and HTTPS/UDP listeners, then boots out gracefully and
/// uninstalls. It is not a routed client traffic test and does not use a /bin/sleep substitute for ServerHost.
/// </summary>
public sealed class ServerHostMacOsLaunchDaemonIntegrationTests
{
    private const string GateVariable = "TSUBASA_MACOS_L3_SERVICE_E2E";
    private const string ExecutableVariable = "TSUBASA_MACOS_L3_SERVICE_E2E_EXECUTABLE";
    private const string EgressVariable = "TSUBASA_MACOS_L3_SERVICE_E2E_EGRESS";
    private const string EvidenceDirectoryVariable = "TSUBASA_MACOS_L3_SERVICE_E2E_EVIDENCE_DIR";
    private const string BrandName = "LaunchDaemon E2E Brand";

    [Fact]
    public async Task Real_serverhost_runs_under_launchd_serves_https_and_gateway_udp_then_boots_out_and_uninstalls_cleanly()
    {
        if (Environment.GetEnvironmentVariable(GateVariable) != "1") return;
        if (!OperatingSystem.IsMacOS()) return;
        Assert.True(Environment.IsPrivilegedProcess, "The real LaunchDaemon ServerHost gate requires root on macOS.");
        string executable = RequiredVariable(ExecutableVariable);
        string egress = RequiredVariable(EgressVariable);
        string evidenceDirectory = Environment.GetEnvironmentVariable(EvidenceDirectoryVariable) ?? string.Empty;
        if (evidenceDirectory.Length > 0) Directory.CreateDirectory(evidenceDirectory);
        Assert.True(File.Exists(executable), "The published ServerHost executable does not exist: " + executable);
        Assert.True(Path.IsPathFullyQualified(executable) && executable.StartsWith('/'), "The published ServerHost path must be absolute.");

        string label = "com.tsubasasharp.l3serve." + Guid.NewGuid().ToString("N")[..12];
        string anchor = "tsl3s" + Guid.NewGuid().ToString("N")[..6];
        var layout = new L3MacOsLaunchDaemonLayout { Label = label };
        WriteEvidence(evidenceDirectory, "label.txt", label + "\n");
        WriteEvidence(evidenceDirectory, "anchor.txt", anchor + "\n");
        WriteEvidence(evidenceDirectory, "executable.txt", executable + "\n");
        WriteEvidence(evidenceDirectory, "egress.txt", egress + "\n");

        using var workspace = new TestDirectory();
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf, prefix: "launchd-cover");
        string tokenStore = workspace.DirectoryOf("tokens");
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(tokenStore));
        using IssuedBearerToken issued = await tokens.IssueAsync("launchd-e2e", TimeSpan.FromMinutes(30));
        Assert.False(string.IsNullOrWhiteSpace(issued.RevealSecret()));

        int coverPort = FindFreeTcpPort();
        int l3Port = FindFreeUdpPort();
        string stateDirectory = workspace.PathOf("l3-state");
        JsonObject document = HostConfigJson.SelfSigned(port: coverPort, brandName: BrandName);
        document["certificate"] = HostConfigJson.ManualPem(
            HostConfigJson.PathReference(pki.CertificatePath), HostConfigJson.PathReference(pki.KeyPath));
        document["l3"] = new JsonObject
        {
            ["bind"] = "127.0.0.1",
            ["port"] = l3Port,
            ["tokenStoreDirectory"] = tokenStore,
            ["allow"] = new JsonArray
            {
                new JsonObject { ["cidr"] = "0.0.0.0/0", ["protocols"] = new JsonArray("tcp", "udp"), ["anyPorts"] = true },
                new JsonObject { ["cidr"] = "0.0.0.0/0", ["protocols"] = new JsonArray("icmp") },
            },
            ["egressInterface"] = egress,
            ["stateDirectory"] = stateDirectory,
            ["includeIpv6"] = false,
            ["ipv4Pool"] = "100.64.10.0/24",
            ["ipv4Gateway"] = "100.64.10.1",
            ["pfAnchorName"] = anchor,
            ["maxSessions"] = 4,
            ["mtu"] = 1500,
            ["ttlSeconds"] = 30,
        };
        string configPath = HostConfigJson.Write(workspace, document, "server.json");
        L3MacOsLaunchDaemonDefinition definition = L3MacOsLaunchDaemonDefinition.ForL3Gateway(
            executable, configPath, allowExternalCertificateFiles: true, layout: layout);
        string outputLog = layout.StandardOutputPath;
        string errorLog = layout.StandardErrorPath;
        WriteEvidence(evidenceDirectory, "config.txt", configPath + "\ncoverPort=" + coverPort.ToString(CultureInfo.InvariantCulture)
            + "\nl3Port=" + l3Port.ToString(CultureInfo.InvariantCulture) + "\n");

        string? serverPid = null;
        bool installed = false;
        try
        {
            var installer = new L3MacOsLaunchDaemonInstaller();
            L3MacOsLaunchDaemonInstallOutcome outcome = await installer.InstallAsync(definition);
            installed = true;
            Assert.Equal(L3MacOsLaunchDaemonInstallOutcome.Installed, outcome);
            Assert.True(File.Exists(layout.PlistPath));
            Assert.True(File.Exists(layout.OwnershipPath));
            await AssertUnixOwnershipAsync(layout.PlistPath, "root:wheel");
            await AssertUnixOwnershipAsync(layout.OwnershipPath, "root:wheel");
            Assert.Equal(
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead,
                File.GetUnixFileMode(layout.PlistPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(layout.OwnershipPath));
            CommandResult lint = await RunCommandAsync("/usr/bin/plutil", ["-lint", layout.PlistPath]);
            Assert.Equal(0, lint.ExitCode);

            L3MacOsLaunchDaemonStatus status = await installer.GetStatusAsync(layout);
            Assert.Equal(L3MacOsLaunchDaemonOwnership.Owned, status.Ownership);
            Assert.True(status.Loaded);

            string lastProbe = "not attempted";
            try
            {
                await WaitUntilAsync(async () =>
                {
                    (bool success, string detail) = await ProbeHttpsCoverAsync(coverPort, authority.Certificate, CancellationToken.None);
                    lastProbe = detail;
                    return success;
                }, TimeSpan.FromSeconds(90), "The launchd-managed ServerHost did not serve the HTTPS cover page within 90 seconds.");
            }
            catch (TimeoutException exception)
            {
                CommandResult printedAtFailure = await TryRunAsync("/bin/launchctl", ["print", "system/" + label]);
                string diagnostics = "launchctl print exit=" + printedAtFailure.ExitCode.ToString(CultureInfo.InvariantCulture)
                    + "\n" + Tail(printedAtFailure.StandardOutput + printedAtFailure.StandardError, 4000)
                    + "\nlast cover probe=" + lastProbe
                    + "\nserver stdout:\n" + Tail(ReadTextOrEmpty(outputLog), 6000)
                    + "\nserver stderr:\n" + Tail(ReadTextOrEmpty(errorLog), 6000);
                CaptureLogs(outputLog, errorLog, evidenceDirectory);
                WriteEvidence(evidenceDirectory, "timeout-diagnostics.txt", diagnostics);
                throw new TimeoutException(exception.Message + "\n" + diagnostics, exception);
            }

            await WaitUntilAsync(() => Task.FromResult(
                ReadTextOrEmpty(outputLog).Contains("serve: listening", StringComparison.Ordinal)),
                TimeSpan.FromSeconds(30), "The ServerHost launchd job did not log serve: listening.");
            CommandResult printed = await RunCommandAsync("/bin/launchctl", ["print", "system/" + label]);
            Assert.Equal(0, printed.ExitCode);
            Assert.Matches("(?m)^[ \\t]*state = running[ \\t]*$", printed.StandardOutput);
            Match pidMatch = Regex.Match(printed.StandardOutput, "(?m)^[ \\t]*pid = ([0-9]+)[ \\t]*$");
            Assert.True(pidMatch.Success, "launchctl print did not report a PID:\n" + printed.StandardOutput);
            serverPid = pidMatch.Groups[1].Value;

            CommandResult ps = await RunCommandAsync("/bin/ps", ["-ww", "-p", serverPid, "-o", "uid=,args="]);
            Assert.Equal(0, ps.ExitCode);
            Assert.Matches("^0\\s", ps.StandardOutput.TrimStart());
            Assert.Contains(executable, ps.StandardOutput, StringComparison.Ordinal);
            Assert.Contains("serve", ps.StandardOutput, StringComparison.Ordinal);
            Assert.Contains(configPath, ps.StandardOutput, StringComparison.Ordinal);

            CommandResult tcpListener = await RunCommandAsync("/usr/sbin/lsof",
                ["-nP", "-a", "-p", serverPid, "-iTCP:" + coverPort.ToString(CultureInfo.InvariantCulture), "-sTCP:LISTEN"]);
            Assert.Equal(0, tcpListener.ExitCode);
            Assert.Contains("LISTEN", tcpListener.StandardOutput, StringComparison.Ordinal);
            CommandResult udpListener = await RunCommandAsync("/usr/sbin/lsof",
                ["-nP", "-a", "-p", serverPid, "-iUDP:" + l3Port.ToString(CultureInfo.InvariantCulture)]);
            Assert.Equal(0, udpListener.ExitCode);
            Assert.Contains("UDP", udpListener.StandardOutput, StringComparison.Ordinal);

            string outputText = ReadTextOrEmpty(outputLog);
            Assert.Contains("serve: listening", outputText, StringComparison.Ordinal);
            Assert.Contains("listener: id=primary address=127.0.0.1 port=" + coverPort.ToString(CultureInfo.InvariantCulture), outputText, StringComparison.Ordinal);
            Assert.Contains("carrier: QUIC-L3/1", outputText, StringComparison.Ordinal);
            Assert.Contains("quic-l3: address=127.0.0.1 port=" + l3Port.ToString(CultureInfo.InvariantCulture), outputText, StringComparison.Ordinal);
            string errorText = ReadTextOrEmpty(errorLog);
            Assert.DoesNotContain("serve: rejected", errorText, StringComparison.Ordinal);
            WriteEvidence(evidenceDirectory, "live.txt",
                "pid=" + serverPid + "\nstate=running\ncoverPort=" + coverPort.ToString(CultureInfo.InvariantCulture)
                + "\nl3Port=" + l3Port.ToString(CultureInfo.InvariantCulture)
                + "\nps=" + ps.StandardOutput.Trim() + "\nlsof-tcp=" + tcpListener.StandardOutput.Trim()
                + "\nlsof-udp=" + udpListener.StandardOutput.Trim() + "\n");

            CommandResult bootout = await RunCommandAsync("/bin/launchctl", ["bootout", "system/" + label]);
            Assert.Equal(0, bootout.ExitCode);
            await WaitUntilAsync(async () => (await RunCommandAsync("/bin/kill", ["-0", serverPid!])).ExitCode != 0,
                TimeSpan.FromSeconds(45), "ServerHost PID " + serverPid + " did not exit after launchctl bootout.");
            CommandResult afterPrint = await RunCommandAsync("/bin/launchctl", ["print", "system/" + label]);
            Assert.NotEqual(0, afterPrint.ExitCode);
            await WaitUntilAsync(() => Task.FromResult(
                ReadTextOrEmpty(outputLog).Contains("serve: stopping", StringComparison.Ordinal)
                && ReadTextOrEmpty(outputLog).Contains("serve: stopped", StringComparison.Ordinal)),
                TimeSpan.FromSeconds(30), "ServerHost did not log graceful serve: stopping/stopped after SIGTERM.");
            outputText = ReadTextOrEmpty(outputLog);
            Assert.Contains("serve: stopping", outputText, StringComparison.Ordinal);
            Assert.Contains("serve: stopped", outputText, StringComparison.Ordinal);
            Assert.DoesNotContain("serve: rejected", ReadTextOrEmpty(errorLog), StringComparison.Ordinal);
            Assert.DoesNotContain("could not be stopped", ReadTextOrEmpty(errorLog), StringComparison.Ordinal);

            CommandResult uninstall = await RunCommandAsync(executable, ["service", "uninstall", "--label", label]);
            Assert.Equal(0, uninstall.ExitCode);
            Assert.Contains("service: uninstalled label=" + label, uninstall.StandardOutput, StringComparison.Ordinal);
            Assert.False(File.Exists(layout.PlistPath));
            Assert.False(File.Exists(layout.OwnershipPath));
            CommandResult finalStatus = await RunCommandAsync(executable, ["service", "status", "--label", label]);
            Assert.Equal(0, finalStatus.ExitCode);
            Assert.Contains("plist=false", finalStatus.StandardOutput, StringComparison.Ordinal);
            Assert.Contains("record=false", finalStatus.StandardOutput, StringComparison.Ordinal);
            Assert.Contains("ownership=absent", finalStatus.StandardOutput, StringComparison.Ordinal);
            Assert.Contains("loaded=false", finalStatus.StandardOutput, StringComparison.Ordinal);

            CommandResult pgrep = await RunCommandAsync("/usr/bin/pgrep", ["-f", configPath]);
            Assert.Equal(1, pgrep.ExitCode);
            await WaitUntilAsync(async () => (await RunCommandAsync("/usr/sbin/lsof",
                    ["-nP", "-iTCP:" + coverPort.ToString(CultureInfo.InvariantCulture), "-sTCP:LISTEN"])).ExitCode == 1
                && (await RunCommandAsync("/usr/sbin/lsof", ["-nP", "-iUDP:" + l3Port.ToString(CultureInfo.InvariantCulture)])).ExitCode == 1,
                TimeSpan.FromSeconds(15), "ServerHost TCP/UDP listeners did not disappear after uninstall.");
            using (var tcpProbe = new TcpListener(IPAddress.Loopback, coverPort)) { tcpProbe.Start(); }
            using (var udpProbe = new UdpClient(new IPEndPoint(IPAddress.Loopback, l3Port))) { }

            WriteEvidence(evidenceDirectory, "stopped.txt",
                "bootoutExit=" + bootout.ExitCode.ToString(CultureInfo.InvariantCulture)
                + "\nlaunchctlPrintExit=" + afterPrint.ExitCode.ToString(CultureInfo.InvariantCulture)
                + "\nuninstallExit=" + uninstall.ExitCode.ToString(CultureInfo.InvariantCulture)
                + "\nstatus=" + finalStatus.StandardOutput.Trim() + "\npidGone=true\nportsFreed=true\ngracefulStopped=true\n");
            AppendEvidence(evidenceDirectory, "markers.txt", "[macos-service-gate] real-serverhost-under-launchd completed\n");
        }
        finally
        {
            CaptureLogs(outputLog, errorLog, evidenceDirectory);
            await CleanupAsync(layout, executable, serverPid, installed, outputLog, errorLog, evidenceDirectory);
            try { if (File.Exists(layout.StandardOutputPath)) File.Delete(layout.StandardOutputPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(layout.StandardErrorPath)) File.Delete(layout.StandardErrorPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            CaptureLogs(outputLog, errorLog, evidenceDirectory);
        }
    }

    private static async Task CleanupAsync(
        L3MacOsLaunchDaemonLayout layout, string executable, string? knownPid, bool installed,
        string outputLog, string errorLog, string evidenceDirectory)
    {
        try
        {
            string? pid = knownPid;
            CommandResult printed = await TryRunAsync("/bin/launchctl", ["print", "system/" + layout.Label]);
            if (printed.ExitCode == 0 && pid is null)
            {
                Match match = Regex.Match(printed.StandardOutput, "(?m)^[ \\t]*pid = ([0-9]+)[ \\t]*$");
                if (match.Success) pid = match.Groups[1].Value;
            }
            if (installed || File.Exists(layout.PlistPath) || File.Exists(layout.OwnershipPath) || printed.ExitCode == 0)
            {
                if (File.Exists(layout.PlistPath) && evidenceDirectory.Length > 0)
                {
                    try { File.Copy(layout.PlistPath, Path.Combine(evidenceDirectory, "installed.plist"), overwrite: true); }
                    catch (IOException) { } catch (UnauthorizedAccessException) { }
                }
                if (File.Exists(layout.OwnershipPath) && evidenceDirectory.Length > 0)
                {
                    try { File.Copy(layout.OwnershipPath, Path.Combine(evidenceDirectory, "ownership.json"), overwrite: true); }
                    catch (IOException) { } catch (UnauthorizedAccessException) { }
                }
                await TryRunAsync("/bin/launchctl", ["bootout", "system/" + layout.Label]);
                if (pid is not null)
                {
                    await WaitForExitBestEffortAsync(pid, TimeSpan.FromSeconds(15));
                    if ((await TryRunAsync("/bin/kill", ["-0", pid])).ExitCode == 0)
                    {
                        await TryRunAsync("/bin/kill", ["-TERM", pid]);
                        await WaitForExitBestEffortAsync(pid, TimeSpan.FromSeconds(10));
                        if ((await TryRunAsync("/bin/kill", ["-0", pid])).ExitCode == 0)
                        {
                            await TryRunAsync("/bin/kill", ["-KILL", pid]);
                            await WaitForExitBestEffortAsync(pid, TimeSpan.FromSeconds(5));
                        }
                    }
                }
                try { await new L3MacOsLaunchDaemonInstaller().UninstallAsync(layout); } catch (Exception) { }
                await TryRunAsync(executable, ["service", "uninstall", "--label", layout.Label]);
                if (File.Exists(layout.PlistPath)) try { File.Delete(layout.PlistPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                if (File.Exists(layout.OwnershipPath)) try { File.Delete(layout.OwnershipPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            CaptureLogs(outputLog, errorLog, evidenceDirectory);
        }
        catch (Exception) { }
    }

    private static async Task WaitForExitBestEffortAsync(string pid, TimeSpan timeout)
    {
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < timeout)
        {
            CommandResult check = await TryRunAsync("/bin/kill", ["-0", pid]);
            if (check.ExitCode != 0) return;
            await Task.Delay(200);
        }
    }

    private static async Task<CommandResult> TryRunAsync(string executable, IReadOnlyList<string> arguments)
    {
        try { return await RunCommandAsync(executable, arguments, TimeSpan.FromSeconds(20)); }
        catch (Exception exception) { return new CommandResult(-1, string.Empty, exception.GetType().Name); }
    }

    private static async Task<CommandResult> RunCommandAsync(string executable, IReadOnlyList<string> arguments, TimeSpan? timeout = null)
    {
        var info = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) info.ArgumentList.Add(argument);
        using Process process = Process.Start(info) ?? throw new InvalidOperationException("Failed to start " + executable + ".");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        using var cancellation = new CancellationTokenSource(timeout ?? TimeSpan.FromSeconds(30));
        try
        {
            await process.WaitForExitAsync(cancellation.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            await process.WaitForExitAsync();
            throw new TimeoutException("Command timed out: " + executable);
        }
        return new CommandResult(process.ExitCode, await stdout, await stderr);
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> condition, TimeSpan timeout, string failureMessage)
    {
        var watch = Stopwatch.StartNew();
        while (watch.Elapsed < timeout)
        {
            if (await condition()) return;
            await Task.Delay(250);
        }
        throw new TimeoutException(failureMessage);
    }

    private static async Task<(bool Success, string Detail)> ProbeHttpsCoverAsync(
        int port, X509Certificate2 rootCertificate, CancellationToken cancellationToken)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
            await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                (_, certificate, _, sslPolicyErrors) => ValidateCoverCertificate(certificate, sslPolicyErrors, rootCertificate));
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = HostConfigJson.Domain,
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            }, timeout.Token);
            if (ssl.SslProtocol != SslProtocols.Tls13)
                return (false, "unexpected TLS protocol " + ssl.SslProtocol);
            byte[] request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: " + HostConfigJson.Domain + "\r\nConnection: close\r\n\r\n");
            await ssl.WriteAsync(request, timeout.Token);
            await ssl.FlushAsync(timeout.Token);
            using var reader = new StreamReader(ssl, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
            string response = await reader.ReadToEndAsync(timeout.Token);
            bool success = response.Contains(" 200 ", StringComparison.Ordinal) && response.Contains(BrandName, StringComparison.Ordinal);
            return (success, success ? "TLS 1.3 HTTPS cover response OK" : "unexpected response: " + Tail(response, 300));
        }
        catch (Exception exception) when (exception is IOException or SocketException or OperationCanceledException or AuthenticationException)
        {
            return (false, exception.GetType().Name + ": " + exception.Message);
        }
    }

    private static bool ValidateCoverCertificate(
        X509Certificate? certificate, SslPolicyErrors sslPolicyErrors, X509Certificate2 rootCertificate)
    {
        if (certificate is null) return false;
        if ((sslPolicyErrors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0)
            return false;
        using X509Certificate2 presented = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(rootCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        return chain.Build(presented);
    }

    private static string RequiredVariable(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        Assert.False(string.IsNullOrWhiteSpace(value), "Required environment variable is missing: " + name);
        return value!;
    }

    private static async Task AssertUnixOwnershipAsync(string path, string expected)
    {
        CommandResult stat = await RunCommandAsync("/usr/bin/stat", ["-f", "%Su:%Sg", path]);
        Assert.Equal(0, stat.ExitCode);
        Assert.Equal(expected, stat.StandardOutput.Trim());
    }

    private static int FindFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static int FindFreeUdpPort()
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
    }

    private static string ReadTextOrEmpty(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path) : string.Empty; }
        catch (IOException) { return string.Empty; }
        catch (UnauthorizedAccessException) { return string.Empty; }
    }

    private static string Tail(string value, int maxLength)
        => value.Length <= maxLength ? value : value[^maxLength..];

    private static void CaptureLogs(string outputLog, string errorLog, string evidenceDirectory)
    {
        if (evidenceDirectory.Length == 0) return;
        try
        {
            if (File.Exists(outputLog)) File.Copy(outputLog, Path.Combine(evidenceDirectory, "launchd.out.log"), overwrite: true);
            if (File.Exists(errorLog)) File.Copy(errorLog, Path.Combine(evidenceDirectory, "launchd.err.log"), overwrite: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void WriteEvidence(string evidenceDirectory, string name, string content)
    {
        if (evidenceDirectory.Length == 0) return;
        try
        {
            Directory.CreateDirectory(evidenceDirectory);
            File.WriteAllText(Path.Combine(evidenceDirectory, name), content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void AppendEvidence(string evidenceDirectory, string name, string content)
    {
        if (evidenceDirectory.Length == 0) return;
        try
        {
            Directory.CreateDirectory(evidenceDirectory);
            File.AppendAllText(Path.Combine(evidenceDirectory, name), content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed record CommandResult(int ExitCode, string StandardOutput, string StandardError);
}
