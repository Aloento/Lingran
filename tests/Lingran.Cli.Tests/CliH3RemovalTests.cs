using System.Text.Json.Nodes;

namespace Lingran.Cli.Tests;

public sealed class CliH3RemovalTests
{
    [Fact]
    public async Task Removed_h3_options_are_unknown_usage_errors_before_config_is_read()
    {
        const string missingConfig = "h3-removal-missing-config.json";
        var cases = new string[][]
        {
            ["check-config", "--config", missingConfig, "--carrier", "h3"],
            ["check-config", "--config", missingConfig, "--carrier", "http2"],
            ["check-config", "--config", missingConfig, "--h3-helper", "/private/h3-helper-sentinel"],
            ["check-config", "--config", missingConfig, "--h3-server-name", "h3-sni-sentinel"],
            ["run", "--config", missingConfig, "--carrier", "h3", "--h3-helper", "/private/h3-helper-sentinel"],
        };

        foreach (string[] args in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args);

            Assert.True(result.ExitCode == 2, "Expected exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: unknown option.", result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
            Assert.DoesNotContain("h3-helper-sentinel", result.AllOutput);
            Assert.DoesNotContain("h3-sni-sentinel", result.AllOutput);
        }
    }

    [Fact]
    public async Task Help_advertises_streamcore_with_t1_fallback_and_opt_in_http3_cover_without_removed_options()
    {
        CliHarnessResult result = await CliHarness.RunAsync(["help"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("--trust-root <file>", result.StandardOutput);
        Assert.Contains("StreamCoreV1", result.StandardOutput);
        Assert.Contains("T1/TLS-TCP", result.StandardOutput);
        Assert.Contains("opt-in HTTP/3 cover", result.StandardOutput);
        Assert.DoesNotContain("--carrier", result.StandardOutput);
        Assert.DoesNotContain("--h3-helper", result.StandardOutput);
        Assert.DoesNotContain("--h3-server-name", result.StandardOutput);
        Assert.DoesNotContain("--quic-fec", result.StandardOutput);
        Assert.DoesNotContain("--quic-udp-fec", result.StandardOutput);
        Assert.Contains("removed", result.StandardOutput, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Client_config_with_an_h3_member_is_rejected_strictly()
    {
        using var directory = new CliTempDirectory();
        JsonObject document = CliTestConfig.SingleNode();
        document["h3"] = new JsonObject { ["port"] = 18443 };
        string path = directory.WriteConfig(document);

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: config.unknown_field [$.h3]:", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
    }
}
