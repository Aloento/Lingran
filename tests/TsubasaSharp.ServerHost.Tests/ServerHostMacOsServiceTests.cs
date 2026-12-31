using System.Text.Json.Nodes;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.ServerHost.Tests;

public sealed class ServerHostMacOsServiceTests
{
    private static (JsonObject Document, string Store, string State) CreateMacOsL3Document(TestDirectory directory, string? nftTableName = null)
    {
        var created = ServerHostL3Tests.CreateDocument(directory);
        if (nftTableName is not null)
            ((JsonObject)created.Document["l3"]!)["nftTableName"] = nftTableName;
        return created;
    }

    private static ServerHostOptions MacOsMappingOptions => new()
    {
        L3MacOsGatewayBackendFactory = static _ => throw new InvalidOperationException("The validation seam must not construct a backend."),
    };

    [Fact]
    public async Task Service_help_unknown_and_missing_subcommands_have_value_free_usage_errors()
    {
        using var helpOut = new StringWriter();
        using var helpErr = new StringWriter();
        Assert.Equal(0, await ServerHostCommandLine.RunAsync(["service", "--help"], helpOut, helpErr));
        Assert.Contains("service render", helpOut.ToString(), StringComparison.Ordinal);
        Assert.Contains("com.tsubasasharp.l3-gateway", helpOut.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, helpErr.ToString());

        foreach (string[] args in new[] { new[] { "service" }, new[] { "service", "bogus" } })
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            Assert.Equal(2, await ServerHostCommandLine.RunAsync(args, output, error));
            Assert.Equal(string.Empty, output.ToString());
            Assert.Contains("Usage:", error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Service_render_and_install_require_explicit_config_and_reject_unknown_option_without_echo()
    {
        foreach (string operation in new[] { "render", "install" })
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            Assert.Equal(2, await ServerHostCommandLine.RunAsync(["service", operation], output, error));
            Assert.Contains("--config <file> is required", error.ToString(), StringComparison.Ordinal);
            Assert.Equal(string.Empty, output.ToString());
        }
        using (var output = new StringWriter())
        using (var error = new StringWriter())
        {
            Assert.Equal(2, await ServerHostCommandLine.RunAsync(
                ["service", "render", "--config", "placeholder.json", "--UNKNOWN_SECRET_SENTINEL"], output, error));
            Assert.Contains("unknown option", error.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("UNKNOWN_SECRET_SENTINEL", error.ToString(), StringComparison.Ordinal);
            Assert.Equal(string.Empty, output.ToString());
        }
        using (var output = new StringWriter())
        using (var error = new StringWriter())
        {
            Assert.Equal(2, await ServerHostCommandLine.RunAsync(["service", "status", "--config", "placeholder.json"], output, error));
            Assert.Contains("--config is accepted only", error.ToString(), StringComparison.Ordinal);
        }
        using (var output = new StringWriter())
        using (var error = new StringWriter())
        {
            Assert.Equal(2, await ServerHostCommandLine.RunAsync(["service", "install", "--server-executable", "/tmp/other"], output, error));
            Assert.Contains("--server-executable is accepted only", error.ToString(), StringComparison.Ordinal);
        }
        using (var output = new StringWriter())
        using (var error = new StringWriter())
        {
            Assert.Equal(2, await ServerHostCommandLine.RunAsync(["service", "status", "--label", "Bad_Label"], output, error));
            Assert.Contains("--label is invalid", error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Service_render_rejects_non_l3_document_without_writing_plist()
    {
        using var directory = new TestDirectory();
        string path = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: 18443));
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(
            ["service", "render", "--config", path], output, error, CancellationToken.None, MacOsMappingOptions);
        Assert.Equal(1, exit);
        Assert.Contains("service: rejected", error.ToString(), StringComparison.Ordinal);
        Assert.Contains("host.l3_options_invalid", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, output.ToString());
        Assert.DoesNotContain(directory.Root, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Service_render_rejects_linux_only_gateway_override_under_macos_mapping()
    {
        using var directory = new TestDirectory();
        (JsonObject document, _, _) = CreateMacOsL3Document(directory, nftTableName: "custom");
        string path = HostConfigJson.Write(directory, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(
            ["service", "render", "--config", path], output, error, CancellationToken.None, MacOsMappingOptions);
        Assert.Equal(1, exit);
        Assert.Contains("service: rejected", error.ToString(), StringComparison.Ordinal);
        Assert.Contains("host.l3_options_invalid", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, output.ToString());
    }

    [Fact]
    public async Task Service_render_rejects_non_macos_path_after_valid_configuration()
    {
        if (OperatingSystem.IsMacOS()) return;
        using var directory = new TestDirectory();
        (JsonObject document, _, _) = CreateMacOsL3Document(directory);
        string path = HostConfigJson.Write(directory, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        // A leading slash is absolute on both Windows and POSIX, but the ".." segment is non-canonical on both,
        // unlike /usr/local/... which is a valid canonical POSIX path on Linux.
        const string nonCanonicalExecutable = "/usr/../local/libexec/tsubasa/TsubasaSharp.ServerHost";
        Assert.Throws<ArgumentException>(() => L3MacOsLaunchDaemonDefinition.ForL3Gateway(nonCanonicalExecutable, path));
        int exit = await ServerHostCommandLine.RunAsync(
            ["service", "render", "--config", path, "--server-executable", nonCanonicalExecutable],
            output, error, CancellationToken.None, MacOsMappingOptions);
        Assert.Equal(2, exit);
        Assert.Contains("canonical absolute macOS paths", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, output.ToString());
    }

    [Fact]
    public async Task Service_status_fails_closed_outside_macos()
    {
        if (OperatingSystem.IsMacOS()) return;
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(["service", "status"], output, error);
        Assert.Equal(1, exit);
        Assert.Contains(L3MacOsLaunchDaemonErrorCodes.UnsupportedHost, error.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, output.ToString());
    }

    [Fact]
    public async Task Service_render_on_macos_outputs_only_a_validated_l3_gateway_plist_and_warns_on_stderr()
    {
        if (Environment.GetEnvironmentVariable("TSUBASA_MACOS_L3_SERVICE_GATE") != "1") return;
        Assert.True(OperatingSystem.IsMacOS(), "The macOS service gate is macOS-only.");
        using var directory = new TestDirectory();
        (JsonObject document, _, _) = CreateMacOsL3Document(directory);
        string path = HostConfigJson.Write(directory, document);
        string secretRoot = directory.PathOf("secrets");
        Directory.CreateDirectory(secretRoot);
        const string label = "com.tsubasasharp.l3gate.rendertest";
        const string executable = "/usr/local/libexec/tsubasa/TsubasaSharp.ServerHost";
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(
            ["service", "render", "--config", path, "--allow-external-certificate-files", "--secret-file-root", secretRoot,
             "--label", label, "--server-executable", executable], output, error);
        Assert.Equal(0, exit);
        string plist = output.ToString();
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"utf-8\"?>", plist, StringComparison.Ordinal);
        Assert.Contains("<string>" + label + "</string>", plist, StringComparison.Ordinal);
        Assert.Contains("<string>serve</string>", plist, StringComparison.Ordinal);
        Assert.Contains("<string>--config</string>", plist, StringComparison.Ordinal);
        Assert.Contains("<string>" + path + "</string>", plist, StringComparison.Ordinal);
        Assert.Contains("<string>--allow-external-certificate-files</string>", plist, StringComparison.Ordinal);
        Assert.Contains("<string>--secret-file-root</string>", plist, StringComparison.Ordinal);
        Assert.Contains("<string>" + executable + "</string>", plist, StringComparison.Ordinal);
        Assert.DoesNotContain("warning:", plist, StringComparison.Ordinal);
        Assert.Contains("warning: HIGH RISK", error.ToString(), StringComparison.Ordinal);
        string? evidence = Environment.GetEnvironmentVariable("TSUBASA_MACOS_L3_SERVICE_GATE_EVIDENCE");
        if (!string.IsNullOrEmpty(evidence))
            File.AppendAllText(evidence, "[macos-service-gate] serverhost-service-render completed\n");
    }
}
