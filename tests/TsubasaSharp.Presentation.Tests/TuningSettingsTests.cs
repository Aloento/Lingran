using TsubasaSharp.Client.Core;
using System.Reflection;
using TsubasaSharp.Presentation.Localization;
using TsubasaSharp.Presentation.Settings;
using Xunit;

namespace TsubasaSharp.Presentation.Tests;

public sealed class TuningSettingsTests
{
    private static TuningOptions Custom() => new()
    {
        FecMinRepairs = 2, FecResidualTarget = 0.02, FecFlushMs = 30, ReorderHoldMs = 45, ReorderDepth = 512,
        KeepaliveMs = 16000, ConnectTimeoutMs = 17000, SessionIdleTimeoutMs = 130000, RestRetentionSeconds = 900,
        RestOnCarrierLoss = false, MaxRetainedSessions = 10, PathMtuCalibrationEnabled = false, PathMtuDiscoveryEnabled = false,
        SizingPolicy = "split", MaxWireDatagram = 1400, PathMtuWindowLow = 1200, PathMtuWindowHigh = 1300,
        ConnectionWindowBytes = 12345678, StreamWindowBytes = 8765432,
        MaxRateBitsPerSecond = 100_000_000, TailRepairEnabled = false,
    };

    [Fact]
    public void Catalog_CoversEveryTuningPropertyOnce_WithDefaultsMatchingTuningOptions()
    {
        var defaults = new TuningOptions();
        var loc = new LocalizationService();
        loc.SetLanguage(LocalizationService.English);
        string[] properties = typeof(TuningOptions).GetProperties()
            .Where(p => p.Name != nameof(TuningOptions.MaxStreamWindowBytes)).Select(p => p.Name).OrderBy(n => n).ToArray();
        string[] catalog = SettingsCatalog.Tuning.Select(d => d.PropertyName).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray();
        Assert.Equal(properties, catalog, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(catalog.Length, catalog.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(SettingsCatalog.Tuning, descriptor =>
        {
            Assert.Equal(SettingsCatalog.TuningScopes, descriptor.Scopes);
            PropertyInfo property = typeof(TuningOptions).GetProperty(descriptor.PropertyName, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase)!;
            Assert.NotNull(property);
            object? modelDefault = property.GetValue(defaults);
            if (modelDefault is null) Assert.Null(descriptor.DefaultValue);
            else Assert.Equal(SettingsCatalog.FormatValue(modelDefault), SettingsCatalog.FormatValue(descriptor.DefaultValue!));
            Assert.NotEqual(descriptor.LabelKey, descriptor.HintKey);
            Assert.NotEqual(descriptor.LabelKey, loc[descriptor.LabelKey]);
            Assert.NotEqual(descriptor.HintKey, loc[descriptor.HintKey]);
        });
        SettingDescriptor wire = SettingsCatalog.Find("tuning.maxWireDatagram")!;
        Assert.Equal("Settings.Tuning.MaxWireDatagram.Label", wire.LabelKey);
        Assert.Equal(128, wire.Minimum); Assert.Equal(65507, wire.Maximum); Assert.Equal("--wire-mtu", wire.CliFlag);
        SettingDescriptor low = SettingsCatalog.Find("tuning.pathMtuWindowLow")!;
        Assert.Null(low.DefaultValue); Assert.Equal(SettingValueKind.OptionalInteger, low.Kind);
        SettingDescriptor maxRate = SettingsCatalog.Find("tuning.maxRateBitsPerSecond")!;
        Assert.Null(maxRate.DefaultValue); Assert.Equal(SettingValueKind.OptionalLong, maxRate.Kind);
        Assert.Equal(1L, maxRate.Minimum); Assert.Equal(TuningOptions.MaxRateLimitBitsPerSecond, maxRate.Maximum);
        Assert.Equal("--max-rate RATE", maxRate.CliFlag); Assert.Equal("bits per second", maxRate.Unit);
        SettingDescriptor tailRepair = SettingsCatalog.Find("tuning.tailRepairEnabled")!;
        Assert.Null(tailRepair.DefaultValue); Assert.Equal(SettingValueKind.OptionalBoolean, tailRepair.Kind);
        Assert.Equal("--tail-repair on|off", tailRepair.CliFlag);
        Assert.Equal(new[] { "auto", "padup", "split" }, SettingsCatalog.Find("tuning.sizingPolicy")!.Choices);
        defaults.Validate();
        Custom().Validate();
    }

    [Fact]
    public void Editor_LoadsNullAsDefaults_WithoutSignallingChanged_AndBuildsEqualDefaults()
    {
        var loc = new LocalizationService();
        using var editor = new TuningEditorViewModel(loc);
        int changes = 0; editor.Changed += (_, _) => changes++;
        editor["PathMtuWindowLow"].Text = "1200";
        Assert.False(editor.TryBuild(out _, out _));
        Assert.True(editor.HasError);
        changes = 0;
        editor.Load(null); changes++;
        Assert.Equal(1, changes);
        Assert.False(editor.HasError);
        Assert.Equal(string.Empty, editor["PathMtuWindowLow"].Text);
        Assert.Equal("auto", editor["SizingPolicy"].SelectedChoice);
        Assert.True(editor.TryBuild(out TuningOptions? tuning, out string? error));
        Assert.Null(error); Assert.Equal(new TuningOptions(), tuning);
    }

    [Fact]
    public void Editor_RoundTripsEveryField_AndSignalsOneChangePerEdit()
    {
        var loc = new LocalizationService();
        using var editor = new TuningEditorViewModel(loc);
        int changes = 0; editor.Changed += (_, _) => changes++;
        TuningOptions custom = Custom();
        editor.Load(custom);
        Assert.Equal(0, changes);
        Assert.Equal("split", editor["SizingPolicy"].SelectedChoice);
        Assert.False(editor["RestOnCarrierLoss"].BoolValue);
        Assert.Equal("1200", editor["PathMtuWindowLow"].Text);
        Assert.Equal("100000000", editor["MaxRateBitsPerSecond"].Text);
        Assert.Equal("false", editor["TailRepairEnabled"].Text);
        Assert.True(editor["TailRepairEnabled"].IsText); Assert.True(editor["TailRepairEnabled"].IsOptionalBoolean);
        Assert.True(editor.TryBuild(out TuningOptions? tuning, out string? error));
        Assert.Null(error); Assert.Equal(custom, tuning);
        editor["KeepaliveMs"].Text = "20000";
        Assert.Equal(1, changes);
        Assert.True(editor.TryBuild(out tuning, out _));
        Assert.Equal(20000, tuning!.KeepaliveMs);
        Assert.Equal(custom.FecMinRepairs, tuning.FecMinRepairs);
    }

    [Theory]
    [InlineData("MaxWireDatagram", "12", "maxWireDatagram")]
    [InlineData("KeepaliveMs", "oops", "enter an integer")]
    [InlineData("FecResidualTarget", "0", "fecTarget")]
    [InlineData("ConnectionWindowBytes", "1.5", "enter an integer number of bytes")]
    [InlineData("MaxRateBitsPerSecond", "1.5", "enter an integer number of bits per second")]
    [InlineData("TailRepairEnabled", "maybe", "enter on or off")]
    public void Editor_InvalidValue_FlagsItsFieldAndReturnsNoOptions(string property, string text, string messagePrefix)
    {
        var loc = new LocalizationService();
        loc.SetLanguage(LocalizationService.English);
        using var editor = new TuningEditorViewModel(loc);
        editor[property].Text = text;
        Assert.False(editor.TryBuild(out TuningOptions? tuning, out string? error));
        Assert.Null(tuning); Assert.True(editor.HasError); Assert.NotNull(error);
        Assert.True(editor[property].HasError);
        Assert.Contains(messagePrefix, editor[property].ErrorText!);
        Assert.Equal(editor.ErrorText, editor[property].ErrorText);
    }

    [Fact]
    public void Editor_OptionalLongAndBoolean_RoundTripAliasesBlankAndValidateBounds()
    {
        var loc = new LocalizationService();
        loc.SetLanguage(LocalizationService.English);
        using var editor = new TuningEditorViewModel(loc);
        editor["MaxRateBitsPerSecond"].Text = "125000000";
        editor["TailRepairEnabled"].Text = "On";
        Assert.True(editor.TryBuild(out TuningOptions? tuning, out string? error), error);
        Assert.Equal(125_000_000L, tuning!.MaxRateBitsPerSecond); Assert.True(tuning.TailRepairEnabled);
        editor["TailRepairEnabled"].Text = " false ";
        editor["MaxRateBitsPerSecond"].Text = " ";
        Assert.True(editor.TryBuild(out tuning, out _));
        Assert.Null(tuning!.MaxRateBitsPerSecond); Assert.False(tuning.TailRepairEnabled);
        editor["TailRepairEnabled"].Text = "";
        Assert.True(editor.TryBuild(out tuning, out _));
        Assert.Null(tuning!.MaxRateBitsPerSecond); Assert.Null(tuning.TailRepairEnabled);
        editor["MaxRateBitsPerSecond"].Text = "0";
        Assert.False(editor.TryBuild(out _, out error));
        Assert.Contains("MaxRateBitsPerSecond", error); Assert.True(editor["MaxRateBitsPerSecond"].HasError);
        editor["MaxRateBitsPerSecond"].Text = (TuningOptions.MaxRateLimitBitsPerSecond + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
        Assert.False(editor.TryBuild(out _, out error));
        Assert.True(editor["MaxRateBitsPerSecond"].HasError);
        editor["MaxRateBitsPerSecond"].Text = "100";
        editor["TailRepairEnabled"].Text = "1";
        Assert.False(editor.TryBuild(out _, out error)); Assert.True(editor["TailRepairEnabled"].HasError);
        Assert.Equal(editor.ErrorText, editor["TailRepairEnabled"].ErrorText);
    }

    [Fact]
    public void Editor_OptionalWindow_RequiresBothBounds_ThenAcceptsBoth()
    {
        var loc = new LocalizationService();
        using var editor = new TuningEditorViewModel(loc);
        editor["PathMtuWindowHigh"].Text = "1300";
        Assert.False(editor.TryBuild(out _, out _));
        Assert.True(editor["PathMtuWindowLow"].HasError);
        editor["PathMtuWindowLow"].Text = "1200";
        Assert.True(editor.TryBuild(out TuningOptions? tuning, out _));
        Assert.Equal(1200, tuning!.PathMtuWindowLow); Assert.Equal(1300, tuning.PathMtuWindowHigh);
        editor["PathMtuWindowHigh"].Text = " ";
        Assert.False(editor.TryBuild(out _, out _));
        Assert.True(editor["PathMtuWindowLow"].HasError);
    }

    [Fact]
    public async Task ServerViewModel_LoadsEditsAndSavesFirewallAndTuning_AndRejectsInvalidTuning()
    {
        var service = new FakeServerWorkspace();
        var loc = new LocalizationService();
        loc.SetLanguage(LocalizationService.English);
        using var vm = new ServerViewModel(service, loc);
        TuningOptions custom = Custom();
        service.Configs["advanced.json"] = FakeServerWorkspace.MakeDraft() with { Firewall = false, Tuning = custom };
        Assert.True(vm.Open("advanced.json"));
        Assert.False(vm.Firewall); Assert.False(vm.IsDirty);
        Assert.Equal("1400", vm.TuningEditor["MaxWireDatagram"].Text);
        vm.Firewall = true;
        vm.TuningEditor["KeepaliveMs"].Text = "20000";
        Assert.True(vm.IsDirty);
        Assert.True(await vm.SaveAsync("advanced.json"));
        Assert.True(service.LastSaved!.Firewall);
        Assert.Equal(custom with { KeepaliveMs = 20000 }, service.LastSaved.Tuning);
        vm.TuningEditor["MaxWireDatagram"].Text = "12";
        Assert.False(await vm.SaveAsync("advanced.json"));
        Assert.True(vm.HasErrorFeedback);
        Assert.Contains("maxWireDatagram", vm.FeedbackText);
        Assert.True(vm.TuningEditor["MaxWireDatagram"].HasError);
        Assert.Equal(20000, service.LastSaved.Tuning!.KeepaliveMs);
        Assert.True(vm.IsDirty);
    }

    [Fact]
    public async Task Profile_UntouchedLegacyTuningStaysNull_EditingAFieldPersistsExplicitOptions()
    {
        using var f = new ProfilesFixture();
        await f.Catalog.SaveAsync("legacy", TestData.Profile(name: "Legacy"));
        await f.Vm.LoadAsync();
        f.Vm.BeginEditSelected();
        Assert.Equal("15000", f.Vm.TuningEditor["KeepaliveMs"].Text);
        f.Vm.EditorName = "Renamed";
        await f.Vm.SaveEditorAsync();
        Assert.Null((await f.Catalog.ReadAsync("legacy")).Tuning);
        f.Vm.BeginEditSelected();
        f.Vm.TuningEditor["KeepaliveMs"].Text = "15001";
        Assert.True(f.Vm.EditorUsesAdvancedOptions);
        await f.Vm.SaveEditorAsync();
        ClientProfile saved = await f.Catalog.ReadAsync("legacy");
        Assert.Equal(new TuningOptions { KeepaliveMs = 15001 }, saved.Tuning);
    }

    [Fact]
    public async Task Profile_ExplicitCustomTuning_RoundTripsAndInvalidFieldBlocksSave()
    {
        using var f = new ProfilesFixture();
        TuningOptions custom = Custom();
        await f.Catalog.SaveAsync("advanced", TestData.Profile(name: "Advanced") with { Tuning = custom });
        await f.Vm.LoadAsync();
        f.Vm.BeginEditSelected();
        Assert.True(f.Vm.EditorUsesAdvancedOptions);
        Assert.Equal("split", f.Vm.TuningEditor["SizingPolicy"].SelectedChoice);
        f.Vm.TuningEditor["KeepaliveMs"].Text = "20000";
        await f.Vm.SaveEditorAsync();
        Assert.Equal(custom with { KeepaliveMs = 20000 }, (await f.Catalog.ReadAsync("advanced")).Tuning);
        f.Vm.BeginEditSelected();
        f.Vm.TuningEditor["PathMtuWindowHigh"].Text = "1500";
        await f.Vm.SaveEditorAsync();
        Assert.True(f.Vm.IsEditorOpen);
        Assert.True(f.Vm.TuningEditor.HasError);
        Assert.True(f.Vm.TuningEditor["PathMtuWindowHigh"].HasError);
        Assert.Equal(20000, (await f.Catalog.ReadAsync("advanced")).Tuning!.KeepaliveMs);
    }

    private sealed class ProfilesFixture : IDisposable
    {
        public ProfilesFixture()
        {
            Dir = new TempDirectory();
            Catalog = new ClientProfileCatalog(Path.Combine(Dir.Path, "profiles"));
            Loc = new LocalizationService();
            Loc.SetLanguage(LocalizationService.English);
            Vm = new ProfilesViewModel(new HookedProfileCatalog(new ProfileCatalogService(Catalog)), Loc);
        }
        public TempDirectory Dir { get; }
        public ClientProfileCatalog Catalog { get; }
        public LocalizationService Loc { get; }
        public ProfilesViewModel Vm { get; }
        public void Dispose() { Vm.Dispose(); Dir.Dispose(); }
    }
}
