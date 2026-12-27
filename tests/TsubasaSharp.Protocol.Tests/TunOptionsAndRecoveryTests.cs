using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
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

    private static ClientProfile L3Profile() => new()
    {
        Name = "l3-profile", ServerHost = "127.0.0.1", ServerPort = 443,
        PasswordEnvironmentVariable = "TSUBASA_TEST_PASSWORD", FecGeneration = 16, FecRepairs = 0, Harq = false, Reorder = false,
        ObfsPrefix = ObfsPrefix.Off,
    };

    private static string? TestEnvironment(string name) => name == "TSUBASA_TEST_PASSWORD" ? "correct horse battery staple" : null;

    private static string SaveTestProfile(string directory, ClientProfile profile)
    {
        profile.Validate();
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, "profile.json");
        new ProfileStore(path).Save(profile);
        return path;
    }

    [Fact]
    public async Task Prepare_ProfileRoutesAndReconnectSeedHost_AndCliOverridesOnlyExplicitFields()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-l3-profile-" + Guid.NewGuid().ToString("N"));
        try
        {
            ClientProfile profile = L3Profile() with
            {
                Routes = [TunnelCidr.Parse("10.0.0.0/8")],
                Reconnect = new ProfileReconnectOptions { Enabled = true, InitialDelayMs = 100, MaxDelayMs = 5000, MaxAttempts = 9, AttemptTimeoutMs = 3000, HealthCheckIntervalMs = 250 },
            };
            string path = SaveTestProfile(directory, profile);

            using (TunPreparedOptions seeded = await TunCommand.PrepareAsync(TunCommand.Parse(["--profile", path]), CancellationToken.None, environment: TestEnvironment))
            {
                Assert.Equal([TunnelCidr.Parse("10.0.0.0/8")], seeded.HostOptions.Routes);
                Assert.True(seeded.HostOptions.Reconnect.Enabled);
                Assert.Equal(TimeSpan.FromMilliseconds(100), seeded.HostOptions.Reconnect.InitialDelay);
                Assert.Equal(TimeSpan.FromMilliseconds(5000), seeded.HostOptions.Reconnect.MaxDelay);
                Assert.Equal(9, seeded.HostOptions.Reconnect.MaxAttempts);
                Assert.Equal(TimeSpan.FromMilliseconds(3000), seeded.HostOptions.Reconnect.AttemptTimeout);
                Assert.Equal(TimeSpan.FromMilliseconds(250), seeded.HostOptions.Reconnect.HealthCheckInterval);
            }

            using (TunPreparedOptions overridden = await TunCommand.PrepareAsync(TunCommand.Parse([
                "--profile", path, "--route", "192.168.0.0/16", "--reconnect", "off", "--reconnect-attempts", "2",
            ]), CancellationToken.None, environment: TestEnvironment))
            {
                Assert.Equal([TunnelCidr.Parse("192.168.0.0/16")], overridden.HostOptions.Routes);
                Assert.False(overridden.HostOptions.Reconnect.Enabled);
                Assert.Equal(2, overridden.HostOptions.Reconnect.MaxAttempts);
                Assert.Equal(TimeSpan.FromMilliseconds(5000), overridden.HostOptions.Reconnect.MaxDelay);
                Assert.Equal(TimeSpan.FromMilliseconds(250), overridden.HostOptions.Reconnect.HealthCheckInterval);
            }

            using (TunPreparedOptions defaults = await TunCommand.PrepareAsync(TunCommand.Parse([
                "--profile", path, "--routes", "default", "--reconnect-health-ms", "600", "--reconnect-max-delay-ms", "8000",
            ]), CancellationToken.None, environment: TestEnvironment))
            {
                Assert.Empty(defaults.HostOptions.Routes);
                Assert.True(defaults.HostOptions.Reconnect.Enabled);
                Assert.Equal(9, defaults.HostOptions.Reconnect.MaxAttempts);
                Assert.Equal(TimeSpan.FromMilliseconds(8000), defaults.HostOptions.Reconnect.MaxDelay);
                Assert.Equal(TimeSpan.FromMilliseconds(600), defaults.HostOptions.Reconnect.HealthCheckInterval);
            }
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task Prepare_ProfileWithoutL3_KeepsLegacyDefaults_AndReconnectOffDisablesRecovery()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-l3-default-" + Guid.NewGuid().ToString("N"));
        try
        {
            string path = SaveTestProfile(directory, L3Profile());
            using (TunPreparedOptions defaults = await TunCommand.PrepareAsync(TunCommand.Parse(["--profile", path]), CancellationToken.None, environment: TestEnvironment))
            {
                Assert.Empty(defaults.HostOptions.Routes);
                Assert.True(defaults.HostOptions.Reconnect.Enabled);
                Assert.Equal(TimeSpan.FromSeconds(1), defaults.HostOptions.Reconnect.InitialDelay);
                Assert.Equal(TimeSpan.FromSeconds(30), defaults.HostOptions.Reconnect.MaxDelay);
                Assert.Equal(0, defaults.HostOptions.Reconnect.MaxAttempts);
            }
            using (TunPreparedOptions off = await TunCommand.PrepareAsync(TunCommand.Parse(["--profile", path, "--reconnect", "off"]), CancellationToken.None, environment: TestEnvironment))
                Assert.False(off.HostOptions.Reconnect.Enabled);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task Prepare_OverridesPairWithProfileValues_AndRejectOnlyInvalidEffectiveDelayRange()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-l3-range-" + Guid.NewGuid().ToString("N"));
        try
        {
            ClientProfile profile = L3Profile() with
            {
                Reconnect = new ProfileReconnectOptions { InitialDelayMs = 500, MaxDelayMs = 50000 },
            };
            string path = SaveTestProfile(directory, profile);

            // Each override is valid only with the profile-provided counterpart.
            using (TunPreparedOptions maxOnly = await TunCommand.PrepareAsync(TunCommand.Parse(["--profile", path, "--reconnect-max-delay-ms", "800"]), CancellationToken.None, environment: TestEnvironment))
            {
                Assert.Equal(TimeSpan.FromMilliseconds(500), maxOnly.HostOptions.Reconnect.InitialDelay);
                Assert.Equal(TimeSpan.FromMilliseconds(800), maxOnly.HostOptions.Reconnect.MaxDelay);
            }
            using (TunPreparedOptions initialOnly = await TunCommand.PrepareAsync(TunCommand.Parse(["--profile", path, "--reconnect-initial-delay-ms", "40000"]), CancellationToken.None, environment: TestEnvironment))
            {
                Assert.Equal(TimeSpan.FromMilliseconds(40000), initialOnly.HostOptions.Reconnect.InitialDelay);
                Assert.Equal(TimeSpan.FromMilliseconds(50000), initialOnly.HostOptions.Reconnect.MaxDelay);
            }
            Assert.ThrowsAny<CommandLineException>(() => TunCommand.Parse(["--profile", path, "--reconnect-initial-delay-ms", "100", "--reconnect-max-delay-ms", "99"]));

            TunCliOptions invalid = TunCommand.Parse(["--profile", path, "--reconnect-max-delay-ms", "200"]);
            var error = await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(invalid, CancellationToken.None, environment: TestEnvironment));
            Assert.Contains("effective maximum delay", error.Message, StringComparison.Ordinal);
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
