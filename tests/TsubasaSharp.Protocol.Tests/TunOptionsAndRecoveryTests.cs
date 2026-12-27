using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core.Tunneling;

namespace TsubasaSharp.Protocol.Tests;

public sealed class TunOptionsAndRecoveryTests
{
    [Fact]
    public void Parser_RoutesAndReconnectOptions_AreParsedAndDefaultsArePreserved()
    {
        TunCliOptions defaults = TunCommand.Parse(["--profile", "profile.json"]);
        Assert.Null(defaults.Routes);
        Assert.True(defaults.ReconnectEnabled);
        Assert.Equal(1000, defaults.ReconnectInitialDelayMs);
        Assert.Equal(30000, defaults.ReconnectMaxDelayMs);
        Assert.Equal(0, defaults.ReconnectAttempts);
        Assert.Equal(30000, defaults.ReconnectTimeoutMs);
        Assert.Equal(2000, defaults.ReconnectHealthMs);

        TunCliOptions parsed = TunCommand.Parse([
            "--profile", "profile.json",
            "--routes", "10.0.0.0/8, 2001:db8::/32",
            "--route=192.168.0.0/16",
            "--reconnect", "off",
            "--reconnect-initial-delay-ms", "50",
            "--reconnect-max-delay-ms", "500",
            "--reconnect-attempts", "7",
            "--reconnect-timeout-ms", "1234",
            "--reconnect-health-ms", "200",
        ]);
        Assert.Equal(new[] { TunnelCidr.Parse("10.0.0.0/8"), TunnelCidr.Parse("2001:db8::/32"), TunnelCidr.Parse("192.168.0.0/16") }, parsed.Routes);
        Assert.False(parsed.ReconnectEnabled);
        Assert.Equal(50, parsed.ReconnectInitialDelayMs);
        Assert.Equal(500, parsed.ReconnectMaxDelayMs);
        Assert.Equal(7, parsed.ReconnectAttempts);
        Assert.Equal(1234, parsed.ReconnectTimeoutMs);
        Assert.Equal(200, parsed.ReconnectHealthMs);
    }

    [Theory]
    [InlineData("--routes", "")]
    [InlineData("--routes", "10.0.0.1/33")]
    [InlineData("--routes", "not-a-cidr")]
    [InlineData("--reconnect", "maybe")]
    [InlineData("--reconnect-attempts", "-1")]
    [InlineData("--reconnect-health-ms", "0")]
    public void Parser_RejectsInvalidRouteAndReconnectValues(string option, string value)
    {
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(["--profile", "profile.json", option, value]));
    }

    [Fact]
    public void Parser_RejectsReconnectMaxDelayBelowInitialDelay()
    {
        Assert.Throws<CommandLineException>(() => TunCommand.Parse([
            "--profile", "profile.json", "--reconnect-initial-delay-ms", "100", "--reconnect-max-delay-ms", "99",
        ]));
    }

    [Fact]
    public async Task RecoverCommand_NoJournal_ReportsNothingToRecover()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-recover-cli-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string path = Path.Combine(directory, "journal.json");
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = await TunRecoverCommand.RunAsync(["--journal", path], stdout, stderr, CancellationToken.None);
            Assert.Equal(0, exit);
            Assert.Contains("tun: recovery=none journal=" + path, stdout.ToString(), StringComparison.Ordinal);
            Assert.Equal(string.Empty, stderr.ToString());
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task RecoverCommand_CorruptJournal_FailsWithRecoveryErrorAndPreservesJournal()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-recover-cli-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string path = Path.Combine(directory, "journal.json");
            await File.WriteAllTextAsync(path, "{ not valid json");
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = await TunRecoverCommand.RunAsync(["--journal", path], stdout, stderr, CancellationToken.None);
            Assert.Equal(1, exit);
            Assert.Equal(string.Empty, stdout.ToString());
            Assert.Contains("E_TUN_RECOVER_FAILED", stderr.ToString(), StringComparison.Ordinal);
            Assert.True(File.Exists(path));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task RecoverCommand_UnknownOption_ThrowsCommandLineException()
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        await Assert.ThrowsAsync<CommandLineException>(() =>
            TunRecoverCommand.RunAsync(["--unknown"], stdout, stderr, CancellationToken.None));
    }
}