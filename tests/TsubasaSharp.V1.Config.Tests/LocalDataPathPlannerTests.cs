using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Config.Tests;

public sealed class LocalDataPathPlannerTests
{
    [Fact]
    public void Windows_defaults_use_the_per_user_local_app_data_directory()
    {
        var plan = LocalDataPathPlanner.Plan(ConfigPlatform.Windows, @"C:\Users\example");

        Assert.Equal(ConfigPlatform.Windows, plan.Platform);
        Assert.Equal(@"C:\Users\example\AppData\Local\TsubasaSharp\config.json", plan.ConfigFile);
        Assert.Equal(@"C:\Users\example\AppData\Local\TsubasaSharp\snapshots", plan.SnapshotDirectory);
        Assert.Equal(@"C:\Users\example\AppData\Local\TsubasaSharp\rulesets", plan.RuleSetDirectory);
        Assert.Equal(@"C:\Users\example\AppData\Local\TsubasaSharp\cache", plan.CacheDirectory);
        Assert.Equal(@"C:\Users\example\AppData\Local\TsubasaSharp\logs", plan.LogDirectory);
        Assert.All(new[] { plan.ConfigFile, plan.SnapshotDirectory, plan.RuleSetDirectory, plan.CacheDirectory, plan.LogDirectory },
            value => Assert.DoesNotContain("/", value, StringComparison.Ordinal));
        Assert.DoesNotContain(@"\Public\", plan.ConfigFile, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"\ProgramData\", plan.ConfigFile, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Windows_normalizes_case_drive_slashes_and_trailing_separators()
    {
        var plan = LocalDataPathPlanner.Plan(ConfigPlatform.Windows, "d:/Work/Profile///");

        Assert.Equal(@"D:\Work\Profile\AppData\Local\TsubasaSharp\config.json", plan.ConfigFile);
        Assert.Equal(@"D:\Work\Profile\AppData\Local\TsubasaSharp\snapshots", plan.SnapshotDirectory);
    }

    [Fact]
    public void Windows_local_app_data_override_replaces_the_home_based_default()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Windows,
            HomeDirectory = @"C:\Users\example",
            LocalAppDataDirectory = @"D:\AppData\Local\",
        };
        var plan = LocalDataPathPlanner.Plan(env);

        Assert.Equal(@"D:\AppData\Local\TsubasaSharp\config.json", plan.ConfigFile);
        Assert.Equal(@"D:\AppData\Local\TsubasaSharp\snapshots", plan.SnapshotDirectory);
        Assert.Equal(@"D:\AppData\Local\TsubasaSharp\rulesets", plan.RuleSetDirectory);
        Assert.Equal(@"D:\AppData\Local\TsubasaSharp\cache", plan.CacheDirectory);
        Assert.Equal(@"D:\AppData\Local\TsubasaSharp\logs", plan.LogDirectory);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Windows_empty_local_app_data_override_uses_the_home_fallback(string? value)
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Windows,
            HomeDirectory = @"C:\Users\example",
            LocalAppDataDirectory = value,
        };
        Assert.Equal(
            @"C:\Users\example\AppData\Local\TsubasaSharp\config.json",
            LocalDataPathPlanner.Plan(env).ConfigFile);
    }

    [Fact]
    public void Windows_accepts_a_drive_root_and_unc_home_without_doubling_separators()
    {
        var driveRoot = LocalDataPathPlanner.Plan(ConfigPlatform.Windows, @"C:\");
        Assert.Equal(@"C:\AppData\Local\TsubasaSharp\config.json", driveRoot.ConfigFile);
        Assert.Equal(@"C:\AppData\Local\TsubasaSharp\snapshots", driveRoot.SnapshotDirectory);

        var unc = LocalDataPathPlanner.Plan(ConfigPlatform.Windows, @"\\fileserver\profiles\ada\");
        Assert.Equal(@"\\fileserver\profiles\ada\AppData\Local\TsubasaSharp\config.json", unc.ConfigFile);
        Assert.Equal(@"\\fileserver\profiles\ada\AppData\Local\TsubasaSharp\logs", unc.LogDirectory);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Users\\example")]
    [InlineData(@"C:Users\example")]
    [InlineData(@"\Users\example")]
    [InlineData("relative/path")]
    [InlineData(@"C:\Users\..\example")]
    [InlineData(@"C:\Users\.\example")]
    [InlineData("C:\\Users\\example\n")]
    [InlineData(@"\\?\C:\Users\example")]
    [InlineData(@"\\.\pipe\tsubasa")]
    [InlineData(@"\\server")]
    public void Windows_rejects_relative_traversal_control_and_device_home_paths(string home)
    {
        var exception = Assert.Throws<ArgumentException>(() => LocalDataPathPlanner.Plan(ConfigPlatform.Windows, home));
        Assert.Equal("HomeDirectory", exception.ParamName);
        Assert.DoesNotContain(home.Length == 0 ? "\0" : home, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Windows_rejects_invalid_local_app_data_without_echoing_the_value()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Windows,
            HomeDirectory = @"C:\Users\example",
            LocalAppDataDirectory = @"relative\..\escape",
        };
        var exception = Assert.Throws<ArgumentException>(() => LocalDataPathPlanner.Plan(env));
        Assert.Equal("LocalAppDataDirectory", exception.ParamName);
        Assert.DoesNotContain("escape", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Windows_ignores_xdg_overrides()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Windows,
            HomeDirectory = @"C:\Users\example",
            XdgConfigHome = "/ignored/config",
            XdgDataHome = "relative-data",
            XdgCacheHome = "/cannot/use/../cache",
            XdgStateHome = "",
        };
        Assert.Equal(@"C:\Users\example\AppData\Local\TsubasaSharp\config.json", LocalDataPathPlanner.Plan(env).ConfigFile);
    }

    [Fact]
    public void MacOS_defaults_use_application_support_caches_and_logs_under_home()
    {
        var plan = LocalDataPathPlanner.Plan(ConfigPlatform.MacOS, "/Users/example");

        Assert.Equal(ConfigPlatform.MacOS, plan.Platform);
        Assert.Equal("/Users/example/Library/Application Support/TsubasaSharp/config.json", plan.ConfigFile);
        Assert.Equal("/Users/example/Library/Application Support/TsubasaSharp/snapshots", plan.SnapshotDirectory);
        Assert.Equal("/Users/example/Library/Application Support/TsubasaSharp/rulesets", plan.RuleSetDirectory);
        Assert.Equal("/Users/example/Library/Caches/TsubasaSharp", plan.CacheDirectory);
        Assert.Equal("/Users/example/Library/Logs/TsubasaSharp", plan.LogDirectory);
        Assert.All(new[] { plan.ConfigFile, plan.SnapshotDirectory, plan.RuleSetDirectory, plan.CacheDirectory, plan.LogDirectory },
            value => Assert.DoesNotContain("\\", value, StringComparison.Ordinal));
    }

    [Fact]
    public void MacOS_normalizes_repeated_and_trailing_unix_separators_and_ignores_unrelated_overrides()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.MacOS,
            HomeDirectory = "/Users/example///",
            LocalAppDataDirectory = "not-a-windows-path",
            XdgConfigHome = "/xdg/ignored",
        };
        var plan = LocalDataPathPlanner.Plan(env);

        Assert.Equal("/Users/example/Library/Application Support/TsubasaSharp/config.json", plan.ConfigFile);
        Assert.Equal("/Users/example/Library/Caches/TsubasaSharp", plan.CacheDirectory);
    }

    [Theory]
    [InlineData("Users/example")]
    [InlineData("/Users/../example")]
    [InlineData("/Users/./example")]
    [InlineData("C:\\Users\\example")]
    [InlineData("/Users/example\n")]
    [InlineData("")]
    public void MacOS_rejects_relative_traversal_control_and_foreign_absolute_home_paths(string home)
    {
        var exception = Assert.Throws<ArgumentException>(() => LocalDataPathPlanner.Plan(ConfigPlatform.MacOS, home));
        Assert.Equal("HomeDirectory", exception.ParamName);
    }

    [Fact]
    public void Linux_defaults_follow_xdg_user_directories()
    {
        var plan = LocalDataPathPlanner.Plan(ConfigPlatform.Linux, "/home/example");

        Assert.Equal(ConfigPlatform.Linux, plan.Platform);
        Assert.Equal("/home/example/.config/TsubasaSharp/config.json", plan.ConfigFile);
        Assert.Equal("/home/example/.local/share/TsubasaSharp/snapshots", plan.SnapshotDirectory);
        Assert.Equal("/home/example/.local/share/TsubasaSharp/rulesets", plan.RuleSetDirectory);
        Assert.Equal("/home/example/.cache/TsubasaSharp", plan.CacheDirectory);
        Assert.Equal("/home/example/.local/state/TsubasaSharp/logs", plan.LogDirectory);
        Assert.All(new[] { plan.ConfigFile, plan.SnapshotDirectory, plan.RuleSetDirectory, plan.CacheDirectory, plan.LogDirectory },
            value => Assert.DoesNotContain("\\", value, StringComparison.Ordinal));
        Assert.DoesNotContain("/usr/", plan.ConfigFile, StringComparison.Ordinal);
        Assert.DoesNotContain("/tmp/", plan.ConfigFile, StringComparison.Ordinal);
    }

    [Fact]
    public void Linux_xdg_overrides_are_used_with_the_application_directory_appended()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Linux,
            HomeDirectory = "/home/example",
            XdgConfigHome = "/xdg/config/",
            XdgDataHome = "/xdg/data",
            XdgCacheHome = "/xdg/cache/",
            XdgStateHome = "/xdg/state",
        };
        var plan = LocalDataPathPlanner.Plan(env);

        Assert.Equal("/xdg/config/TsubasaSharp/config.json", plan.ConfigFile);
        Assert.Equal("/xdg/data/TsubasaSharp/snapshots", plan.SnapshotDirectory);
        Assert.Equal("/xdg/data/TsubasaSharp/rulesets", plan.RuleSetDirectory);
        Assert.Equal("/xdg/cache/TsubasaSharp", plan.CacheDirectory);
        Assert.Equal("/xdg/state/TsubasaSharp/logs", plan.LogDirectory);
    }

    [Fact]
    public void Linux_relative_or_unsafe_xdg_overrides_are_ignored_per_variable()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Linux,
            HomeDirectory = "/home/example",
            XdgConfigHome = "relative/config",
            XdgDataHome = "/home/example/data/../escape",
            XdgCacheHome = "",
            XdgStateHome = "/home/example/state\n",
        };
        var plan = LocalDataPathPlanner.Plan(env);

        Assert.Equal("/home/example/.config/TsubasaSharp/config.json", plan.ConfigFile);
        Assert.Equal("/home/example/.local/share/TsubasaSharp/snapshots", plan.SnapshotDirectory);
        Assert.Equal("/home/example/.local/share/TsubasaSharp/rulesets", plan.RuleSetDirectory);
        Assert.Equal("/home/example/.cache/TsubasaSharp", plan.CacheDirectory);
        Assert.Equal("/home/example/.local/state/TsubasaSharp/logs", plan.LogDirectory);
    }

    [Fact]
    public void Linux_xdg_roots_at_slash_do_not_create_double_slashes()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Linux,
            HomeDirectory = "/home/example",
            XdgConfigHome = "/",
            XdgDataHome = "/",
            XdgCacheHome = "/",
            XdgStateHome = "/",
        };
        var plan = LocalDataPathPlanner.Plan(env);

        Assert.Equal("/TsubasaSharp/config.json", plan.ConfigFile);
        Assert.Equal("/TsubasaSharp/snapshots", plan.SnapshotDirectory);
        Assert.Equal("/TsubasaSharp/rulesets", plan.RuleSetDirectory);
        Assert.Equal("/TsubasaSharp", plan.CacheDirectory);
        Assert.Equal("/TsubasaSharp/logs", plan.LogDirectory);
    }

    [Fact]
    public void Linux_ignores_windows_overrides_and_still_requires_an_absolute_home()
    {
        var env = new LocalDataPathEnvironment
        {
            Platform = ConfigPlatform.Linux,
            HomeDirectory = "/home/example",
            LocalAppDataDirectory = "relative\\ignored",
        };
        Assert.Equal("/home/example/.config/TsubasaSharp/config.json", LocalDataPathPlanner.Plan(env).ConfigFile);

        var invalid = env with { HomeDirectory = "home/example" };
        Assert.Throws<ArgumentException>(() => LocalDataPathPlanner.Plan(invalid));
    }

    [Fact]
    public void Invalid_environment_arguments_fail_explicitly()
    {
        Assert.Throws<ArgumentNullException>(() => LocalDataPathPlanner.Plan((LocalDataPathEnvironment)null!));
        Assert.Throws<ArgumentException>(() => LocalDataPathPlanner.Plan(ConfigPlatform.Windows, null!));

        var invalid = new LocalDataPathEnvironment { Platform = (ConfigPlatform)999, HomeDirectory = "/home/example" };
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() => LocalDataPathPlanner.Plan(invalid));
        Assert.Equal("Platform", exception.ParamName);
    }

    [Fact]
    public void Planning_is_a_repeatable_pure_calculation_with_public_name_constants()
    {
        var first = LocalDataPathPlanner.Plan(ConfigPlatform.Linux, "/home/example");
        var second = LocalDataPathPlanner.Plan(ConfigPlatform.Linux, "/home/example");

        Assert.Equal(first, second);
        Assert.Equal("TsubasaSharp", LocalDataPathPlanner.DirectoryName);
        Assert.Equal("config.json", LocalDataPathPlanner.ConfigFileName);
        Assert.Contains($"/{LocalDataPathPlanner.DirectoryName}/", first.ConfigFile, StringComparison.Ordinal);
        Assert.EndsWith(LocalDataPathPlanner.ConfigFileName, first.ConfigFile, StringComparison.Ordinal);
    }
}
