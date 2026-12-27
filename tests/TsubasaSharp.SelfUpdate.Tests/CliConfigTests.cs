using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.Update;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class CliConfigTests
{
    private static Func<string, string?> EmptyEnvironment => _ => null;

    private static string WriteTrustJson(SelfUpdateHarness harness, string fileName = "trust.json")
    {
        var store = new JsonObject
        {
            ["schema"] = "tsubasa.self-update-trust",
            ["version"] = 1,
            ["keys"] = new JsonArray(new JsonObject
            {
                ["keyId"] = harness.Key.KeyId,
                ["publicKeyPem"] = harness.Key.Key.ExportSubjectPublicKeyInfoPem(),
            }),
        };
        string path = Path.Combine(harness.Root, fileName);
        File.WriteAllText(path, store.ToJsonString(), new UTF8Encoding(false));
        return path;
    }

    [Fact]
    public async Task CreateLocal_ReadsAndWritesStateWithoutFeedOrTrust()
    {
        using var h = new SelfUpdateHarness();
        using SelfUpdateService local = SelfUpdateService.CreateLocal(h.Layout, "1.0.0", TimeSpan.FromSeconds(30), h.Clock.Read);
        SelfUpdateState state = await local.GetStateAsync();
        Assert.Equal("1.0.0", state.InstalledVersion);
        Assert.Equal(0, state.Generation);
        Assert.Null(state.Trial);
        Assert.Null(state.InstalledBinarySha256);

        SelfUpdateResult result = await local.TriggerAsync();
        Assert.False(result.IsSuccess);
        Assert.Equal(SelfUpdateOperation.Trigger, result.Operation);
        Assert.Equal(SelfUpdateFailureCode.FeedRejected, result.FailureCode);
        Assert.Contains("No signed update feed", result.Detail, StringComparison.Ordinal);
        Assert.Equal(0, h.Handler.RequestCount);
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
    }

    [Fact]
    public void NormalOptions_StillRequireFeedAndTrustAnchor()
    {
        using var h = new SelfUpdateHarness();
        ArgumentException noFeed = Assert.Throws<ArgumentException>(() =>
            new SelfUpdateService(h.Layout, new SelfUpdateOptions { InstalledVersion = "1.0.0" }));
        Assert.Contains("FeedUrl", noFeed.Message, StringComparison.Ordinal);
        ArgumentException noTrust = Assert.Throws<ArgumentException>(() =>
            new SelfUpdateService(h.Layout, new SelfUpdateOptions
            {
                FeedUrl = h.FeedUri.AbsoluteUri,
                InstalledVersion = "1.0.0",
                RuntimeIdentifier = "linux-x64",
            }));
        Assert.Contains("TrustStore", noTrust.Message, StringComparison.Ordinal);
        Assert.Contains("no default trust anchor", noTrust.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TrustFile_LoadsJsonStoreAndSinglePemAnchor()
    {
        using var h = new SelfUpdateHarness();
        string json = WriteTrustJson(h);
        UpdateTrustStore store = SelfUpdateTrustFile.Load(json, null);
        Assert.True(store.TryGetKey(h.Key.KeyId, out _));
        Assert.Single(store.Keys);

        string pemPath = Path.Combine(h.Root, "anchor.pem");
        File.WriteAllText(pemPath, h.Key.Key.ExportSubjectPublicKeyInfoPem(), new UTF8Encoding(false));
        UpdateTrustStore pem = SelfUpdateTrustFile.Load(pemPath, h.Key.KeyId);
        Assert.True(pem.TryGetKey(h.Key.KeyId, out _));

        CommandLineException noKeyId = Assert.Throws<CommandLineException>(() => SelfUpdateTrustFile.Load(pemPath, null));
        Assert.Contains("--key-id", noKeyId.Message, StringComparison.Ordinal);
        CommandLineException keyIdWithStore = Assert.Throws<CommandLineException>(() => SelfUpdateTrustFile.Load(json, h.Key.KeyId));
        Assert.Contains("JSON trust store", keyIdWithStore.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TrustFile_RejectsMalformedStoresWithFixedMessages()
    {
        using var h = new SelfUpdateHarness();
        string goodPem = h.Key.Key.ExportSubjectPublicKeyInfoPem();
        var cases = new (string Name, string Text)[]
        {
            ("unknown-field", new JsonObject { ["schema"] = "tsubasa.self-update-trust", ["version"] = 1, ["keys"] = new JsonArray(), ["extra"] = true }.ToJsonString()),
            ("wrong-schema", new JsonObject { ["schema"] = "wrong", ["version"] = 1, ["keys"] = new JsonArray(new JsonObject { ["keyId"] = "k", ["publicKeyPem"] = goodPem }) }.ToJsonString()),
            ("wrong-version", new JsonObject { ["schema"] = "tsubasa.self-update-trust", ["version"] = 2, ["keys"] = new JsonArray(new JsonObject { ["keyId"] = "k", ["publicKeyPem"] = goodPem }) }.ToJsonString()),
            ("empty-keys", new JsonObject { ["schema"] = "tsubasa.self-update-trust", ["version"] = 1, ["keys"] = new JsonArray() }.ToJsonString()),
            ("duplicate-key-id", new JsonObject
            {
                ["schema"] = "tsubasa.self-update-trust", ["version"] = 1,
                ["keys"] = new JsonArray(new JsonObject { ["keyId"] = "k", ["publicKeyPem"] = goodPem }, new JsonObject { ["keyId"] = "k", ["publicKeyPem"] = goodPem }),
            }.ToJsonString()),
            ("bad-key", new JsonObject { ["schema"] = "tsubasa.self-update-trust", ["version"] = 1, ["keys"] = new JsonArray(new JsonObject { ["keyId"] = "k", ["publicKeyPem"] = "not a key" }) }.ToJsonString()),
            ("not-json", "{"),
        };
        foreach ((string name, string text) in cases)
        {
            string path = Path.Combine(h.Root, name + ".json");
            File.WriteAllText(path, text, new UTF8Encoding(false));
            CommandLineException error = Assert.Throws<CommandLineException>(() => SelfUpdateTrustFile.Load(path, null));
            Assert.DoesNotContain(goodPem, error.Message, StringComparison.Ordinal);
        }

        CommandLineException missing = Assert.Throws<CommandLineException>(() => SelfUpdateTrustFile.Load(Path.Combine(h.Root, "absent.json"), null));
        Assert.Contains("could not be read", missing.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Builder_ResolvesEnvironmentAndFlagsOverEnvironment()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrustJson(h);
        var env = new Dictionary<string, string?>
        {
            ["TSUBASA_SELF_UPDATE_FEED"] = h.FeedUri.AbsoluteUri,
            ["TSUBASA_SELF_UPDATE_TRUST"] = trust,
            ["TSUBASA_SELF_UPDATE_INSTALL_DIR"] = h.Layout.InstallDirectory,
            ["TSUBASA_SELF_UPDATE_STATE_DIR"] = h.Layout.StateDirectory,
            ["TSUBASA_SELF_UPDATE_BINARY"] = "tsubasa-sharp",
            ["TSUBASA_SELF_UPDATE_CHANNEL"] = "beta",
            ["TSUBASA_SELF_UPDATE_PLATFORM"] = "linux",
            ["TSUBASA_SELF_UPDATE_RID"] = "linux-arm64",
            ["TSUBASA_SELF_UPDATE_ASSET_KIND"] = "cli",
            ["TSUBASA_SELF_UPDATE_PAYLOAD_ENTRY"] = "bin/tsubasa-sharp",
            ["TSUBASA_SELF_UPDATE_TRIAL_DURATION"] = "90s",
            ["TSUBASA_SELF_UPDATE_INSTALLED_VERSION"] = "1.0.0",
        };
        Func<string, string?> read = name => env.TryGetValue(name, out string? value) ? value : null;
        Assert.True(SelfUpdateOptionsBuilder.HasEnvironmentConfiguration(read));
        Assert.False(SelfUpdateOptionsBuilder.HasEnvironmentConfiguration(EmptyEnvironment));

        SelfUpdateHostConfig fromEnv = SelfUpdateOptionsBuilder.Resolve(new SelfUpdateCliInputs(), read);
        Assert.True(fromEnv.HasFeed);
        Assert.Equal(h.FeedUri.AbsoluteUri, fromEnv.FeedUrl);
        Assert.Equal("beta", fromEnv.Channel);
        Assert.Equal(UpdatePlatform.Linux, fromEnv.Platform);
        Assert.Equal("linux-arm64", fromEnv.RuntimeIdentifier);
        Assert.Equal(UpdateAssetKind.Cli, fromEnv.AssetKind);
        Assert.Equal("bin/tsubasa-sharp", fromEnv.PayloadEntryPath);
        Assert.Equal(TimeSpan.FromSeconds(90), fromEnv.TrialDuration);
        Assert.Equal("1.0.0", fromEnv.InstalledVersion);
        Assert.Equal(h.Layout.InstallDirectory, fromEnv.Layout.InstallDirectory);
        Assert.Equal(h.Layout.StateDirectory, fromEnv.Layout.StateDirectory);
        Assert.Equal("tsubasa-sharp", fromEnv.Layout.BinaryFileName);
        Assert.False(fromEnv.AllowInsecureLoopbackForTests);
        Assert.True(fromEnv.TrustStore!.TryGetKey(h.Key.KeyId, out _));

        SelfUpdateHostConfig overridden = SelfUpdateOptionsBuilder.Resolve(new SelfUpdateCliInputs
        {
            Channel = "stable",
            TrialDuration = "45s",
            RuntimeIdentifier = "linux-x64",
        }, read);
        Assert.Equal("stable", overridden.Channel);
        Assert.Equal(TimeSpan.FromSeconds(45), overridden.TrialDuration);
        Assert.Equal("linux-x64", overridden.RuntimeIdentifier);

        SelfUpdateOptions options = overridden.ToOptions(h.Clock.Read);
        Assert.Equal(overridden.TrustStore, options.TrustStore);
        Assert.Equal("1.0.0", options.InstalledVersion);
        Assert.Equal(TimeSpan.FromSeconds(45), options.TrialDuration);
        Assert.Null(options.FeedFetch);
        Assert.NotNull(options.TrustStore);
    }

    [Fact]
    public void Builder_NeverFallsBackToDemoTrustAndRequiresFeed()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrustJson(h);
        CommandLineException noTrust = Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(new SelfUpdateCliInputs
        {
            FeedUrl = h.FeedUri.AbsoluteUri,
            InstallDirectory = h.Layout.InstallDirectory,
            StateDirectory = h.Layout.StateDirectory,
            BinaryFileName = "tsubasa-sharp",
            InstalledVersion = "1.0.0",
        }, EmptyEnvironment));
        Assert.Contains("trust", noTrust.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("no built-in demo key", noTrust.Message, StringComparison.OrdinalIgnoreCase);

        CommandLineException noFeed = Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(new SelfUpdateCliInputs
        {
            TrustPath = trust,
            InstallDirectory = h.Layout.InstallDirectory,
            StateDirectory = h.Layout.StateDirectory,
            BinaryFileName = "tsubasa-sharp",
            InstalledVersion = "1.0.0",
        }, EmptyEnvironment));
        Assert.Contains("feed", noFeed.Message, StringComparison.OrdinalIgnoreCase);

        CommandLineException keyIdWithoutTrust = Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(new SelfUpdateCliInputs
        {
            FeedUrl = h.FeedUri.AbsoluteUri,
            KeyId = h.Key.KeyId,
            InstallDirectory = h.Layout.InstallDirectory,
            StateDirectory = h.Layout.StateDirectory,
            BinaryFileName = "tsubasa-sharp",
            InstalledVersion = "1.0.0",
        }, EmptyEnvironment));
        Assert.Contains("--key-id requires --trust", keyIdWithoutTrust.Message, StringComparison.Ordinal);

        // The core's demo key is never consulted: a feed signed with the default store must still fail
        // before any trust configuration is accepted by the builder.
        Assert.False(UpdateTrustStore.Default.TryGetKey(h.Key.KeyId, out _));
    }

    [Fact]
    public void Builder_ValidatesFeedUrlAndTrialDuration()
    {
        Assert.Equal("https://updates.example.test/feed.json",
            SelfUpdateOptionsBuilder.ValidateFeedUrl("https://updates.example.test/feed.json", false));
        CommandLineException http = Assert.Throws<CommandLineException>(() =>
            SelfUpdateOptionsBuilder.ValidateFeedUrl("http://updates.example.test/feed.json", false));
        Assert.Contains("HTTPS", http.Message, StringComparison.Ordinal);
        CommandLineException httpLoopback = Assert.Throws<CommandLineException>(() =>
            SelfUpdateOptionsBuilder.ValidateFeedUrl("http://127.0.0.1:8080/feed.json", false));
        Assert.Contains("HTTPS", httpLoopback.Message, StringComparison.Ordinal);
        Assert.Equal("http://127.0.0.1:8080/feed.json",
            SelfUpdateOptionsBuilder.ValidateFeedUrl("http://127.0.0.1:8080/feed.json", true));
        CommandLineException userInfo = Assert.Throws<CommandLineException>(() =>
            SelfUpdateOptionsBuilder.ValidateFeedUrl("https://user:pass@updates.example.test/feed.json", false));
        Assert.DoesNotContain("user:pass", userInfo.Message, StringComparison.Ordinal);

        Assert.Equal(TimeSpan.FromSeconds(60), SelfUpdateOptionsBuilder.ParseTrialDuration("60"));
        Assert.Equal(TimeSpan.FromSeconds(60), SelfUpdateOptionsBuilder.ParseTrialDuration("60s"));
        Assert.Equal(TimeSpan.FromMinutes(2), SelfUpdateOptionsBuilder.ParseTrialDuration("2m"));
        Assert.Equal(TimeSpan.FromSeconds(1), SelfUpdateOptionsBuilder.ParseTrialDuration("1000ms"));
        Assert.Equal(TimeSpan.FromHours(1), SelfUpdateOptionsBuilder.ParseTrialDuration("1h"));
        Assert.Equal(TimeSpan.FromSeconds(500), SelfUpdateOptionsBuilder.ParseTrialDuration("500"));
        foreach (string bad in new[] { "0s", "500ms", "500ms", "0", "61m", "2h", "-1s", "1.5m", "abc", "1 d" })
            Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.ParseTrialDuration(bad));
    }

    [Fact]
    public void Builder_RejectsUnsafeOrUnknownInputs()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrustJson(h);
        SelfUpdateHostConfig baseline = SelfUpdateOptionsBuilder.Resolve(Inputs(), EmptyEnvironment);
        Assert.Equal("stable", baseline.Channel);
        Assert.Equal(TimeSpan.FromSeconds(60), baseline.TrialDuration);
        Assert.Equal("tsubasa-sharp", baseline.PayloadEntryPath);
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { BinaryFileName = "../evil" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { Platform = "android" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { Platform = "solaris" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { AssetKind = "apk" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { AssetKind = "installer" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { Channel = "Bad Channel" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { RuntimeIdentifier = "linux x64" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { PayloadEntryPath = "../tsubasa-sharp" }, EmptyEnvironment));
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { InstalledVersion = "not-semver" }, EmptyEnvironment));
        Assert.Equal(TimeSpan.FromMinutes(10), SelfUpdateOptionsBuilder.Resolve(Inputs() with { TrialDuration = "10m" }, EmptyEnvironment).TrialDuration);
        Assert.Throws<CommandLineException>(() => SelfUpdateOptionsBuilder.Resolve(Inputs() with { TrialDuration = "61m" }, EmptyEnvironment));

        SelfUpdateCliInputs Inputs() => new()
        {
            FeedUrl = h.FeedUri.AbsoluteUri,
            TrustPath = trust,
            InstallDirectory = h.Layout.InstallDirectory,
            StateDirectory = h.Layout.StateDirectory,
            BinaryFileName = "tsubasa-sharp",
            Platform = "linux",
            RuntimeIdentifier = "linux-x64",
            InstalledVersion = "1.0.0",
        };

        var builder = new SelfUpdateCliInputBuilder();
        Assert.Throws<CommandLineException>(() => builder.Set("unknown", "x"));
        Assert.Throws<CommandLineException>(() => builder.Set("allow-insecure-loopback", "yes"));
        builder.Set("allow-insecure-loopback", null);
        Assert.Throws<CommandLineException>(() => builder.Set("allow-insecure-loopback", null));
        Assert.True(builder.ToInputs().AllowInsecureLoopbackForTests);
        Assert.True(SelfUpdateOptionsBuilder.IsKnownOption("trial-duration"));
        Assert.False(SelfUpdateOptionsBuilder.IsKnownOption("bogus"));
    }

    [Fact]
    public void Builder_LayoutOnlyResolutionRejectsFeedOptionsAndUsesDefaults()
    {
        string[] feedInputs = ["FeedUrl", "TrustPath", "KeyId", "Channel", "Platform", "RuntimeIdentifier", "AssetKind", "PayloadEntryPath", "TrialDuration"];
        using var h = new SelfUpdateHarness();
        string trust = WriteTrustJson(h);
        foreach (string name in feedInputs)
        {
            SelfUpdateCliInputs inputs = name switch
            {
                "FeedUrl" => new SelfUpdateCliInputs { FeedUrl = h.FeedUri.AbsoluteUri },
                "TrustPath" => new SelfUpdateCliInputs { TrustPath = trust },
                "KeyId" => new SelfUpdateCliInputs { KeyId = "k" },
                "Channel" => new SelfUpdateCliInputs { Channel = "beta" },
                "Platform" => new SelfUpdateCliInputs { Platform = "linux" },
                "RuntimeIdentifier" => new SelfUpdateCliInputs { RuntimeIdentifier = "linux-x64" },
                "AssetKind" => new SelfUpdateCliInputs { AssetKind = "cli" },
                "PayloadEntryPath" => new SelfUpdateCliInputs { PayloadEntryPath = "tsubasa-sharp" },
                _ => new SelfUpdateCliInputs { TrialDuration = "60s" },
            };
            CommandLineException error = Assert.Throws<CommandLineException>(() =>
                SelfUpdateOptionsBuilder.ResolveLayout(inputs with { InstalledVersion = "1.0.0" }, EmptyEnvironment));
            Assert.Contains("valid only with check and trigger", error.Message, StringComparison.Ordinal);
        }

        SelfUpdateHostConfig layout = SelfUpdateOptionsBuilder.ResolveLayout(new SelfUpdateCliInputs
        {
            InstallDirectory = h.Layout.InstallDirectory,
            StateDirectory = h.Layout.StateDirectory,
            BinaryFileName = "tsubasa-sharp",
        }, EmptyEnvironment, "2.3.4");
        Assert.False(layout.HasFeed);
        Assert.Null(layout.FeedUrl);
        Assert.Null(layout.TrustStore);
        Assert.Equal("2.3.4", layout.InstalledVersion);
        Assert.Equal(TimeSpan.FromSeconds(60), layout.TrialDuration);
        Assert.False(layout.AllowInsecureLoopbackForTests);
        Assert.Throws<InvalidOperationException>(() => layout.ToOptions(h.Clock.Read));
    }

    [Fact]
    public void ServeParse_AcceptsSelfUpdateOptionsAndRejectsUnknownOnes()
    {
        string configPath = Path.Combine(Path.GetTempPath(), "tsubasa-serve-config.json");
        string trustPath = Path.Combine(Path.GetTempPath(), "tsubasa-trust.json");
        ServeOptions parsed = ServeCommand.Parse([
            "--config", configPath,
            "--self-update-feed", "https://updates.example.test/feed.json",
            "--self-update-trust", trustPath,
            "--self-update-channel", "beta",
            "--self-update-rid=linux-x64",
            "--self-update-platform", "linux",
            "--self-update-binary", "tsubasa-sharp",
            "--self-update-state-dir", "/var/lib/tsubasa/state",
            "--self-update-allow-insecure-loopback",
            "--self-update-trial-duration", "45s",
            "--self-update-installed-version", "1.0.0",
        ]);
        Assert.NotNull(parsed.SelfUpdate);
        Assert.Equal("https://updates.example.test/feed.json", parsed.SelfUpdate!.FeedUrl);
        Assert.Equal(trustPath, parsed.SelfUpdate.TrustPath);
        Assert.Equal("beta", parsed.SelfUpdate.Channel);
        Assert.Equal("linux-x64", parsed.SelfUpdate.RuntimeIdentifier);
        Assert.Equal("linux", parsed.SelfUpdate.Platform);
        Assert.Equal("tsubasa-sharp", parsed.SelfUpdate.BinaryFileName);
        Assert.Equal("/var/lib/tsubasa/state", parsed.SelfUpdate.StateDirectory);
        Assert.True(parsed.SelfUpdate.AllowInsecureLoopbackForTests);
        Assert.Equal("45s", parsed.SelfUpdate.TrialDuration);
        Assert.Equal("1.0.0", parsed.SelfUpdate.InstalledVersion);

        Assert.Null(ServeCommand.Parse(["--config", configPath]).SelfUpdate);
        CommandLineException unknown = Assert.Throws<CommandLineException>(() =>
            ServeCommand.Parse(["--config", configPath, "--self-update-bogus", "1"]));
        Assert.Equal("unknown option for serve", unknown.Message);
        Assert.Throws<CommandLineException>(() =>
            ServeCommand.Parse(["--config", configPath, "--self-update-allow-insecure-loopback=1"]));
        Assert.Throws<CommandLineException>(() =>
            ServeCommand.Parse(["--config", configPath, "--self-update-feed", "https://a.test/f", "--self-update-feed", "https://b.test/f"]));
        Assert.Throws<CommandLineException>(() =>
            ServeCommand.Parse(["--config", configPath, "--self-update-rid"]));
    }
}
