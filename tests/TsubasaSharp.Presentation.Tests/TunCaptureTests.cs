using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Presentation.Localization;
using Xunit;

namespace TsubasaSharp.Presentation.Tests;

public sealed class CapturePreferencesTests : IDisposable
{
    private readonly TempDirectory _dir = new();
    public void Dispose() => _dir.Dispose();

    private FileCapturePreferencesStore Store => new(Path.Combine(_dir.Path, "capture.json"));

    [Fact]
    public void MissingFile_DefaultsToTunAndL3Defaults()
    {
        CapturePreferences loaded = Store.Load();
        Assert.Equal(ClientCaptureMode.Tun, loaded.Mode);
        Assert.Equal(1380, loaded.Mtu);
        Assert.Equal(1, loaded.Paths);
        Assert.Equal(TunOptionValidation.DefaultInterfaceNameFor(CapturePreferences.CurrentPlatform), loaded.InterfaceName);
        Assert.Equal(string.Empty, loaded.WintunDllPath);
    }

    [Fact]
    public void Save_RoundTripsThroughFreshStoreInstance()
    {
        var saved = new CapturePreferences
        {
            Mode = ClientCaptureMode.SystemProxy,
            Mtu = 1380,
            Paths = 4,
            InterfaceName = " tsubasa7 ",
            WintunDllPath = "  C:/Apps/wintun.dll  ",
        };
        Store.Save(saved);

        CapturePreferences loaded = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "capture.json")).Load();
        Assert.Equal(ClientCaptureMode.SystemProxy, loaded.Mode);
        Assert.Equal(1380, loaded.Mtu);
        Assert.Equal(4, loaded.Paths);
        Assert.Equal("tsubasa7", loaded.InterfaceName);
        Assert.Equal("C:/Apps/wintun.dll", loaded.WintunDllPath);

        string json = File.ReadAllText(Store.FilePath);
        Assert.Contains("\"version\":1", json);
        Assert.DoesNotContain("\"createWintunAdapter\"", json, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"interfaceName\":\"tsubasa7\"", json);
        Assert.Contains("\"wintunDllPath\":\"C:/Apps/wintun.dll\"", json);
        Assert.Contains("\"paths\":4", json);
        Assert.DoesNotContain("dns", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("rules", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ipv6", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LegacyAdapterSwitch_IsIgnored_AndNeverSerialized()
    {
        CapturePreferences? legacySwitch = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\",\"createWintunAdapter\":false}");
        Assert.NotNull(legacySwitch);
        Assert.Equal(ClientCaptureMode.Tun, legacySwitch!.Mode);
        Assert.Equal(1380, legacySwitch.Mtu);
        string serialized = CapturePreferencesJson.Serialize(legacySwitch);
        Assert.DoesNotContain("createWintunAdapter", serialized, StringComparison.OrdinalIgnoreCase);

        CapturePreferences? plain = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\"}");
        Assert.NotNull(plain);
        Assert.Equal(1380, plain!.Mtu);
        Assert.Equal(1, plain.Paths);
        Assert.Equal(ClientCaptureMode.Tun, CapturePreferences.DefaultForPlatform(OSPlatform.OSX).NormalizeForPlatform(OSPlatform.Windows).Mode);
    }

    [Fact]
    public void Paths_MissingDefaultsToOne_AndOutOfRangeOrWrongTypesFailClosed()
    {
        CapturePreferences? missing = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\"}");
        Assert.NotNull(missing);
        Assert.Equal(1, missing!.Paths);
        Assert.Contains("\"paths\":1", CapturePreferencesJson.Serialize(missing));

        CapturePreferences? low = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\",\"paths\":1}");
        CapturePreferences? high = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\",\"paths\":16}");
        Assert.Equal(1, low!.Paths);
        Assert.Equal(16, high!.Paths);

        foreach (int paths in new[] { 0, 17, -1, 65536 })
        {
            Assert.Null(CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\",\"paths\":" + paths + "}"));
            Assert.Throws<ArgumentException>(() => new CapturePreferences { Paths = paths }.Normalize());
        }
        foreach (string json in new[] { "{\"version\":1,\"mode\":\"tun\",\"paths\":\"4\"}", "{\"version\":1,\"mode\":\"tun\",\"paths\":1.5}", "{\"version\":1,\"mode\":\"tun\",\"paths\":null}" })
            Assert.Null(CapturePreferencesJson.TryDeserialize(json));
    }

    [Fact]
    public void LegacyDefaultMtu_MigratesToRawIpDefault_AndOutOfRangeValuesFailClosed()
    {
        CapturePreferences? legacy = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\",\"mtu\":1400}");
        Assert.NotNull(legacy);
        Assert.Equal(1380, legacy!.Mtu);

        foreach (int mtu in new[] { 1279, 1381, 65535 })
        {
            Assert.Null(CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\",\"mtu\":" + mtu + "}"));
            Assert.Throws<ArgumentException>(() => new CapturePreferences { Mtu = mtu }.Normalize());
        }
    }

    [Theory]
    [InlineData(ClientCaptureMode.None, "none")]
    [InlineData(ClientCaptureMode.SystemProxy, "systemProxy")]
    [InlineData(ClientCaptureMode.Tun, "tun")]
    public void ModeTokens_RoundTrip(ClientCaptureMode mode, string token)
    {
        Store.Save(new CapturePreferences { Mode = mode });
        string json = File.ReadAllText(Store.FilePath);
        Assert.Contains("\"mode\":\"" + token + "\"", json);
        Assert.Equal(mode, Store.Load().Mode);
    }

    [Fact]
    public void CorruptOrOversizedOrUnknownVersion_FallsBackToTunDefault()
    {
        File.WriteAllText(Store.FilePath, "{ not json");
        Assert.Equal(ClientCaptureMode.Tun, Store.Load().Mode);

        File.WriteAllText(Store.FilePath, "{\"version\":1,\"mode\":\"observe\"}");
        Assert.Equal(ClientCaptureMode.Tun, Store.Load().Mode);

        File.WriteAllText(Store.FilePath, "{\"version\":2,\"mode\":\"none\"}");
        Assert.Equal(ClientCaptureMode.Tun, Store.Load().Mode);

        File.WriteAllText(Store.FilePath, new string('x', FileCapturePreferencesStore.MaximumBytes + 1));
        Assert.Equal(ClientCaptureMode.Tun, Store.Load().Mode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("{\"mode\":\"tun\"}")]
    [InlineData("{\"version\":2,\"mode\":\"tun\"}")]
    [InlineData("{\"version\":\"1\",\"mode\":\"tun\"}")]
    [InlineData("{\"version\":1,\"mode\":\"observe\"}")]
    [InlineData("{\"version\":1,\"mode\":3}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"mtu\":\"1400\"}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"mtu\":1279}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"mtu\":1381}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"mtu\":1400.5}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"mtu\":575}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"mtu\":65536}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"interfaceName\":42}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"interfaceName\":\"bad name\"}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"interfaceName\":\"a234567890123456\"}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"wintunDllPath\":[]}")]
    [InlineData("{\"version\":1,\"mode\":\"tun\",\"wintunDllPath\":\"bad\\u0000path\"}")]
    public void TryDeserialize_MalformedOrInvalidKnownValues_ReturnsNull(string json)
    {
        Assert.Null(CapturePreferencesJson.TryDeserialize(json));
    }

    [Fact]
    public void TryDeserialize_AcceptsMtuBounds_AndTrimsSurvivingOptions()
    {
        CapturePreferences? low = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"tun\",\"mtu\":1280,\"interfaceName\":\" tsubasa0 \",\"wintunDllPath\":\"  \"}");
        Assert.NotNull(low);
        Assert.Equal(1280, low!.Mtu);
        Assert.Equal("tsubasa0", low.InterfaceName);
        Assert.Equal(string.Empty, low.WintunDllPath);

        CapturePreferences? high = CapturePreferencesJson.TryDeserialize("{\"version\":1,\"mode\":\"none\",\"mtu\":1380}");
        Assert.NotNull(high);
        Assert.Equal(ClientCaptureMode.None, high!.Mode);
        Assert.Equal(1380, high.Mtu);
    }

    [Fact]
    public void Normalize_ValidatesMtuInterfaceAndWintunPath()
    {
        Assert.Equal(1280, new CapturePreferences { Mtu = 1280 }.Normalize().Mtu);
        Assert.Equal(1380, new CapturePreferences { Mtu = 1380 }.Normalize().Mtu);
        ArgumentException low = Assert.Throws<ArgumentException>(() => new CapturePreferences { Mtu = 1279 }.Normalize());
        Assert.Contains("MTU", low.Message);
        Assert.Throws<ArgumentException>(() => new CapturePreferences { Mtu = 1381 }.Normalize());

        Assert.Equal("tsubasa0", new CapturePreferences { InterfaceName = "  tsubasa0  " }.Normalize().InterfaceName);
        Assert.Equal("eth0.100", new CapturePreferences { InterfaceName = "eth0.100" }.Normalize().InterfaceName);
        Assert.Equal("utun3", new CapturePreferences { InterfaceName = "utun3" }.Normalize().InterfaceName);
        Assert.Equal("a_b-c", new CapturePreferences { InterfaceName = "a_b-c" }.Normalize().InterfaceName);
        foreach (string invalid in new[] { "", "   ", "-leading", "_leading", ".leading", "has space", "a234567890123456", "tün" })
            Assert.Throws<ArgumentException>(() => new CapturePreferences { InterfaceName = invalid }.Normalize());
        Assert.Throws<ArgumentException>(() => new CapturePreferences { InterfaceName = null! }.Normalize());

        Assert.Equal("C:/wintun.dll", new CapturePreferences { WintunDllPath = "  C:/wintun.dll  " }.Normalize().WintunDllPath);
        Assert.Equal(string.Empty, new CapturePreferences { WintunDllPath = "   " }.Normalize().WintunDllPath);
        ArgumentException nul = Assert.Throws<ArgumentException>(() => new CapturePreferences { WintunDllPath = "bad\0path" }.Normalize());
        Assert.Contains("NUL", nul.Message);
    }

    [Fact]
    public void Normalize_RejectsUndefinedModeEnum()
    {
        Assert.Throws<ArgumentException>(() => new CapturePreferences { Mode = (ClientCaptureMode)99 }.Normalize());
    }

    [Fact]
    public void DefaultInterfaceName_IsPlatformAware()
    {
        Assert.Equal("tsubasa0", TunOptionValidation.DefaultInterfaceNameFor(OSPlatform.Windows));
        Assert.Equal("tsubasa0", TunOptionValidation.DefaultInterfaceNameFor(OSPlatform.Linux));
        Assert.Equal("utun", TunOptionValidation.DefaultInterfaceNameFor(OSPlatform.OSX));
        Assert.Equal("utun", CapturePreferences.DefaultForPlatform(OSPlatform.OSX).InterfaceName);
        Assert.Equal("tsubasa0", CapturePreferences.DefaultForPlatform(OSPlatform.Windows).InterfaceName);
        Assert.Equal(ClientCaptureMode.Tun, CapturePreferences.DefaultForPlatform(OSPlatform.OSX).Mode);
        Assert.Equal(ClientCaptureMode.SystemProxy, CapturePreferences.DefaultForPlatform(OSPlatform.Create("Other")).Mode);
    }

    [Fact]
    public void NormalizeForPlatform_MigratesMacDefaultInterfaceName_AndRejectsBadUnitNames()
    {
        Assert.Equal("utun", new CapturePreferences { InterfaceName = "tsubasa0" }.NormalizeForPlatform(OSPlatform.OSX).InterfaceName);
        Assert.Equal("utun3", new CapturePreferences { InterfaceName = "utun3" }.NormalizeForPlatform(OSPlatform.OSX).InterfaceName);
        Assert.Equal("auto", new CapturePreferences { InterfaceName = "auto" }.NormalizeForPlatform(OSPlatform.OSX).InterfaceName);
        Assert.Throws<ArgumentException>(() => new CapturePreferences { InterfaceName = "tsubasa7" }.NormalizeForPlatform(OSPlatform.OSX));
        Assert.Throws<ArgumentException>(() => new CapturePreferences { InterfaceName = "utun01" }.NormalizeForPlatform(OSPlatform.OSX));
        Assert.Throws<ArgumentException>(() => new CapturePreferences { InterfaceName = "utun65535" }.NormalizeForPlatform(OSPlatform.OSX));
    }

    [Fact]
    public void ParseMtu_TrimsAndValidatesWholeNumbers()
    {
        Assert.Equal(1380, TunOptionValidation.ParseMtu(" 1380 "));
        Assert.Equal(1280, TunOptionValidation.ParseMtu("1280"));
        Assert.Equal(1350, TunOptionValidation.ParseMtu("1350"));
        foreach (string invalid in new[] { "", "abc", "1279", "1381", "1400", "-1400", "1400.0", "+1400" })
            Assert.Throws<ArgumentException>(() => TunOptionValidation.ParseMtu(invalid));
    }

    [Fact]
    public void ParsePaths_TrimsAndValidatesWholeNumbersInRange()
    {
        Assert.Equal(1, TunOptionValidation.ParsePaths(" 1 "));
        Assert.Equal(16, TunOptionValidation.ParsePaths("16"));
        Assert.Equal(4, TunOptionValidation.ParsePaths("4"));
        foreach (string invalid in new[] { "", "abc", "0", "17", "-1", "4.0", "+4" })
            Assert.Throws<ArgumentException>(() => TunOptionValidation.ParsePaths(invalid));
    }
}

public sealed class CaptureModeSessionServiceTests : IDisposable
{
    private readonly TempDirectory _dir = new();
    public void Dispose() => _dir.Dispose();

    private sealed class ProxyControl : ISystemProxySessionControl
    {
        public bool IsSystemProxySupported { get; set; } = true;
        public List<bool> Calls { get; } = new();
        public Task<ClientCaptureControlResult> SetSystemProxyEnabledAsync(bool enabled, CancellationToken ct = default)
        {
            Calls.Add(enabled);
            return Task.FromResult(new ClientCaptureControlResult(true, ClientCaptureState.Inactive, null, SystemProxyCaptureFailure.None));
        }
    }

    private sealed class Elevation : ICaptureElevationService
    {
        public bool IsElevated { get; set; }
        public Func<Task<ElevationRequestResult>>? OnRequest;
        public int Requests;
        public Task<ElevationRequestResult> RequestElevationAsync(CancellationToken ct = default)
        {
            Requests++;
            return OnRequest?.Invoke() ?? Task.FromResult(ElevationRequestResult.Failed("elevation denied by test"));
        }
    }

    private (CaptureModeSessionService Service, FakeSession Proxy, FakeSession Tun, ProxyControl Control, Elevation Elevation, FileCapturePreferencesStore Store) Create(
        bool tunElevated = false)
    {
        var store = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "capture.json"));
        var proxy = new FakeSession();
        var tun = new FakeSession();
        var control = new ProxyControl();
        var elevation = new Elevation { IsElevated = tunElevated };
        var service = new CaptureModeSessionService(proxy, control, tun, store, elevation);
        return (service, proxy, tun, control, elevation, store);
    }

    private static ClientSessionSnapshot TunRunning(long revision) =>
        FakeSession.MakeSnapshot(revision, ClientConnectionState.Connected, ClientProfile.Basic, null, null, null, 1, 3, 40, 60, DateTimeOffset.UtcNow) with
        {
            Lifecycle = ClientLifecycleState.Running,
            CaptureMode = ClientCaptureMode.Tun,
            CaptureState = ClientCaptureState.Active,
            CaptureRoles = SystemProxyEndpointRole.All,
            Health = ClientSessionHealth.Healthy,
            HealthEvidenceAt = DateTimeOffset.UtcNow,
        };

    [Fact]
    public void FreshInstall_DefaultsToTun_AndIdleSnapshotIsNotProtected()
    {
        var (service, proxy, tun, control, elevation, _) = Create();
        Assert.Equal(ClientCaptureMode.Tun, service.Preferences.Mode);
        Assert.Equal(ClientCaptureMode.Tun, service.Snapshot.CaptureMode);
        Assert.Equal(ClientConnectionState.Disconnected, service.Snapshot.State);
        Assert.False(service.Snapshot.IsProtected);
        Assert.False(service.IsElevated);
        Assert.Empty(control.Calls);
        Assert.False(proxy.Snapshot.IsProtected);
    }

    [Fact]
    public async Task Start_UsesTunBackend_AndElevationNoticeComesFromService()
    {
        var (service, proxy, tun, control, elevation, _) = Create();
        tun.OnStart = (_, _) => Task.FromResult(TunRunning(5));
        ClientSessionSnapshot snapshot = await service.StartAsync(ClientProfile.Basic);
        Assert.Equal(1, tun.StartCalls);
        Assert.Equal(0, proxy.StartCalls);
        Assert.Empty(control.Calls);
        Assert.Equal(ClientCaptureMode.Tun, snapshot.CaptureMode);
        Assert.True(snapshot.IsProtected);
        Assert.True(elevation.IsElevated == service.IsElevated);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Dashboard_TunRuntimeOverrides_ReachSelectedBackend_AndPasswordIsClearedAfterStart()
    {
        var (service, proxy, tun, _, _, _) = Create(tunElevated: true);
        var profiles = new FakeActiveProfile();
        profiles.Set(ClientProfile.Basic);
        tun.OnStart = (_, _) =>
        {
            ClientSessionSnapshot snapshot = TunRunning(7);
            tun.SetSnapshot(snapshot);
            return Task.FromResult(snapshot);
        };
        using var dashboard = new DashboardViewModel(service, LocalizationService.Shared, profiles);
        Assert.True(dashboard.ShowTunOverrides);
        dashboard.TunIpv6 = "require";
        dashboard.TunCongestionControl = "off";
        dashboard.TunViaHost = "relay.example";
        dashboard.TunViaPort = "15443";
        dashboard.TunViaPassword = "via-secret-fixture";

        await dashboard.StartAsync();

        TunRunOverrides? started = tun.LastStartOverrides;
        Assert.NotNull(started);
        Assert.Equal(TunIpv6Preference.Require, started!.Ipv6);
        Assert.False(started.CongestionControl);
        Assert.Equal("relay.example", started.ViaHost);
        Assert.Equal(15443, started.ViaPort);
        Assert.Equal("via-secret-fixture", started.ViaPassword);
        Assert.Equal(1, tun.StartCalls);
        Assert.Equal(0, proxy.StartCalls);
        Assert.Equal(string.Empty, dashboard.TunViaPassword);
        Assert.Equal(TunIpv6Preference.Require, tun.LastStartOverrides!.Ipv6);
        Assert.False(dashboard.HasActionError);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task SetCaptureMode_PersistsAcrossRestart_AndArmsCoordinatorProxy()
    {
        var (service, _, _, control, _, store) = Create();
        ClientCaptureControlResult result = await service.SetCaptureModeAsync(ClientCaptureMode.SystemProxy);
        Assert.True(result.Succeeded);
        Assert.Equal(new[] { true }, control.Calls);
        Assert.Equal(ClientCaptureMode.SystemProxy, service.Preferences.Mode);
        Assert.Equal(ClientCaptureMode.SystemProxy, service.Snapshot.CaptureMode);

        // A new service instance simulates an application restart: the selection must survive.
        var restarted = new CaptureModeSessionService(new FakeSession(), new ProxyControl(), new FakeSession(), store, new Elevation());
        Assert.Equal(ClientCaptureMode.SystemProxy, restarted.Preferences.Mode);
        Assert.Equal(ClientCaptureMode.SystemProxy, restarted.Snapshot.CaptureMode);
        await service.DisposeAsync();
        await restarted.DisposeAsync();
    }

    [Fact]
    public async Task SetCaptureMode_None_PersistsAndDisarmsProxy()
    {
        var (service, _, _, control, _, store) = Create();
        await service.SetCaptureModeAsync(ClientCaptureMode.SystemProxy);
        ClientCaptureControlResult result = await service.SetCaptureModeAsync(ClientCaptureMode.None);
        Assert.True(result.Succeeded);
        Assert.Equal(new[] { true, false }, control.Calls);
        Assert.Equal(ClientCaptureMode.None, store.Load().Mode);
        Assert.Equal(ClientCaptureMode.None, service.Snapshot.CaptureMode);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task SetCaptureMode_WhileLive_IsRejectedWithoutChangingPreference()
    {
        var (service, _, tun, control, _, store) = Create();
        tun.OnStart = (_, _) =>
        {
            ClientSessionSnapshot snapshot = TunRunning(9);
            tun.SetSnapshot(snapshot);
            return Task.FromResult(snapshot);
        };
        await service.StartAsync(ClientProfile.Basic);
        ClientCaptureControlResult result = await service.SetCaptureModeAsync(ClientCaptureMode.SystemProxy);
        Assert.False(result.Succeeded);
        Assert.Contains("Stop the current connection", result.ErrorMessage);
        Assert.Empty(control.Calls);
        Assert.Equal(ClientCaptureMode.Tun, store.Load().Mode);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task UpdateCapturePreferences_PersistsL3TunOptions_AndIsRejectedWhileLive()
    {
        var (service, _, tun, _, _, store) = Create();
        CapturePreferences next = service.Preferences with
        {
            Mtu = 1380,
            InterfaceName = "tsubasa7",
            WintunDllPath = " C:/Apps/wintun.dll ",
        };
        ClientCaptureControlResult saved = await service.UpdateCapturePreferencesAsync(next);
        Assert.True(saved.Succeeded);
        CapturePreferences loaded = store.Load();
        Assert.Equal(1380, loaded.Mtu);
        Assert.Equal("tsubasa7", loaded.InterfaceName);
        Assert.Equal("C:/Apps/wintun.dll", loaded.WintunDllPath);

        tun.OnStart = (_, _) =>
        {
            ClientSessionSnapshot snapshot = TunRunning(2);
            tun.SetSnapshot(snapshot);
            return Task.FromResult(snapshot);
        };
        await service.StartAsync(ClientProfile.Basic);
        ClientCaptureControlResult rejected = await service.UpdateCapturePreferencesAsync(service.Preferences with { Mtu = 1300 });
        Assert.False(rejected.Succeeded);
        Assert.Contains("Stop the current connection", rejected.ErrorMessage);
        Assert.Equal(1380, store.Load().Mtu);
        Assert.Equal(1380, service.Preferences.Mtu);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task UpdateCapturePreferences_RejectsInvalidOptions_WithoutChangingStore()
    {
        var (service, _, _, _, _, store) = Create();
        Assert.True((await service.UpdateCapturePreferencesAsync(service.Preferences with { Mtu = 1380 })).Succeeded);

        ClientCaptureControlResult invalidMtu = await service.UpdateCapturePreferencesAsync(service.Preferences with { Mtu = 100 });
        Assert.False(invalidMtu.Succeeded);
        Assert.Contains("MTU", invalidMtu.ErrorMessage);
        Assert.Equal(1380, store.Load().Mtu);
        Assert.Equal(1380, service.Preferences.Mtu);

        ClientCaptureControlResult invalidName = await service.UpdateCapturePreferencesAsync(service.Preferences with { InterfaceName = "bad name" });
        Assert.False(invalidName.Succeeded);
        Assert.Contains("Interface name", invalidName.ErrorMessage);
        Assert.Equal(TunOptionValidation.DefaultInterfaceNameFor(CapturePreferences.CurrentPlatform), store.Load().InterfaceName);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task CapturePreferences_FreshDesktopsDefaultToReadyRawIpTun()
    {
        var store = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "capture.json"));
        var control = new ProxyControl();
        var linux = new CaptureModeSessionService(new FakeSession(), control, new FakeSession(), store, new Elevation(), platform: OSPlatform.Linux);
        Assert.Equal(ClientCaptureMode.Tun, linux.Preferences.Mode);
        Assert.Equal(1380, linux.Preferences.Mtu);
        Assert.DoesNotContain("createWintunAdapter", CapturePreferencesJson.Serialize(linux.Preferences), StringComparison.OrdinalIgnoreCase);
        await linux.DisposeAsync();

        var macStore = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "mac-capture.json"));
        var mac = new CaptureModeSessionService(new FakeSession(), control, new FakeSession(), macStore, new Elevation(), platform: OSPlatform.OSX);
        Assert.Equal(ClientCaptureMode.Tun, mac.Preferences.Mode);
        Assert.Equal(1380, mac.Preferences.Mtu);
        Assert.Equal("utun", mac.Preferences.InterfaceName);
        await mac.DisposeAsync();
    }

    [Fact]
    public async Task SetCaptureMode_WithoutProxySupport_ReportsUnsupported()
    {
        var (service, _, _, control, _, store) = Create();
        control.IsSystemProxySupported = false;
        ClientCaptureControlResult result = await service.SetCaptureModeAsync(ClientCaptureMode.SystemProxy);
        Assert.False(result.Succeeded);
        Assert.Equal(SystemProxyCaptureFailure.Unsupported, result.Failure);
        Assert.Equal(ClientCaptureMode.Tun, store.Load().Mode);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task RequestElevation_FailureIsMapped()
    {
        var (service, _, _, _, elevation, _) = Create();
        ElevationRequestResult result = await service.RequestElevationAsync();
        Assert.False(result.Succeeded);
        Assert.Contains("denied", result.ErrorMessage);
        Assert.Equal(1, elevation.Requests);
        elevation.OnRequest = () => Task.FromResult(ElevationRequestResult.Success);
        Assert.True((await service.RequestElevationAsync()).Succeeded);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task RequestElevation_InvokesHandoffCallbackOnlyAfterAnElevatedChildSignalled()
    {
        var store = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "capture.json"));
        var elevation = new Elevation();
        int handoffs = 0;
        var service = new CaptureModeSessionService(new FakeSession(), new ProxyControl(), new FakeSession(), store, elevation,
            onElevationHandoffCompleted: () => handoffs++);

        Assert.False((await service.RequestElevationAsync()).Succeeded);
        Assert.Equal(0, handoffs);

        elevation.OnRequest = () => Task.FromResult(ElevationRequestResult.Success);
        Assert.True((await service.RequestElevationAsync()).Succeeded);
        Assert.Equal(1, handoffs);

        elevation.IsElevated = true;
        Assert.True((await service.RequestElevationAsync()).Succeeded);
        Assert.Equal(1, handoffs);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task RequestElevation_ConcurrentControllersShareOnePromptAndOneHandoff()
    {
        var store = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "capture.json"));
        var elevation = new Elevation();
        int handoffs = 0;
        var service = new CaptureModeSessionService(new FakeSession(), new ProxyControl(), new FakeSession(), store, elevation,
            onElevationHandoffCompleted: () => handoffs++);
        var prompt = new TaskCompletionSource<ElevationRequestResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        elevation.OnRequest = () => prompt.Task;

        Task<ElevationRequestResult> first = service.RequestElevationAsync();
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        ElevationRequestResult cancelledWait = await service.RequestElevationAsync(cancelled.Token);
        Task<ElevationRequestResult> second = service.RequestElevationAsync();

        Assert.Equal(1, elevation.Requests);
        Assert.False(cancelledWait.Succeeded);
        Assert.False(first.IsCompleted);
        Assert.False(second.IsCompleted);
        Assert.Equal(0, handoffs);
        prompt.SetResult(ElevationRequestResult.Success);
        Assert.True((await first).Succeeded);
        Assert.True((await second).Succeeded);
        Assert.Equal(1, handoffs);

        // Once the shared call settles, a later request is a new prompt.
        elevation.OnRequest = () => Task.FromResult(ElevationRequestResult.Success);
        Assert.True((await service.RequestElevationAsync()).Succeeded);
        Assert.Equal(2, elevation.Requests);
        Assert.Equal(2, handoffs);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Settings_ShowsTunDefault_AndSavesL3Options()
    {
        var (service, _, _, control, elevation, store) = Create();
        using var settings = new SettingsViewModel(LocalizationService.Shared, new InMemoryPreferences(), null, service, AppInfo.Unknown);
        Assert.True(settings.HasCaptureControl);
        Assert.True(settings.IsCaptureTun);
        Assert.True(settings.IsCaptureTunSelected);
        Assert.False(settings.IsCaptureSystemProxy);
        Assert.True(settings.NeedsElevation);
        Assert.True(settings.SelectTunCommand.CanExecute(null));

        Assert.True(await settings.SelectCaptureModeAsync(ClientCaptureMode.SystemProxy));
        Assert.True(settings.IsCaptureSystemProxy);
        Assert.False(settings.IsCaptureTun);
        Assert.Equal(ClientCaptureMode.SystemProxy, store.Load().Mode);
        Assert.Equal(new[] { true }, control.Calls);

        Assert.True(await settings.SelectCaptureModeAsync(ClientCaptureMode.Tun));
        Assert.True(settings.IsCaptureTun);
        Assert.Equal(new[] { true, false }, control.Calls);

        settings.MtuText = " 1380 ";
        settings.PathsText = " 4 ";
        settings.InterfaceName = " tsubasa7 ";
        settings.WintunDllPath = " C:/Apps/wintun.dll ";
        Assert.True(await settings.SaveCaptureOptionsAsync());
        Assert.True(settings.CaptureSaved);
        Assert.False(settings.HasCaptureError);
        CapturePreferences saved = store.Load();
        Assert.Equal(1380, saved.Mtu);
        Assert.Equal(4, saved.Paths);
        Assert.Equal("tsubasa7", saved.InterfaceName);
        Assert.Equal("C:/Apps/wintun.dll", saved.WintunDllPath);
        Assert.Equal("1380", settings.MtuText);
        Assert.Equal("4", settings.PathsText);
        Assert.Equal("tsubasa7", settings.InterfaceName);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Settings_SurfacesElevationFailure()
    {
        var (service, _, _, _, elevation, _) = Create();
        var loc = new LocalizationService();
        using var settings = new SettingsViewModel(loc, new InMemoryPreferences(), null, service, AppInfo.Unknown);
        Assert.True(settings.NeedsElevation);
        Assert.True(settings.ElevationCommand.CanExecute(null));
        Assert.False(await settings.RequestElevationAsync());
        Assert.True(settings.HasElevationError);
        Assert.Contains("denied", settings.ElevationErrorText);

        // A failed elevation result may have no platform detail. It must show the localized
        // failure title, never the "Restart as administrator" button caption as the error.
        elevation.OnRequest = () => Task.FromResult(ElevationRequestResult.Failed(string.Empty));
        Assert.False(await settings.RequestElevationAsync());
        Assert.True(settings.HasElevationError);
        Assert.Equal(loc[LocKeys.SettingsCaptureElevationErrorTitle], settings.ElevationErrorText);
        Assert.NotEqual(loc[LocKeys.SettingsCaptureElevationButton], settings.ElevationErrorText);

        elevation.IsElevated = true;
        elevation.OnRequest = () => Task.FromResult(ElevationRequestResult.Success);
        Assert.True(await settings.RequestElevationAsync());
        Assert.False(settings.HasElevationError);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Settings_IsElevatedTun_ShowsNoElevationNotice()
    {
        var (service, _, _, _, _, _) = Create(tunElevated: true);
        using var settings = new SettingsViewModel(LocalizationService.Shared, new InMemoryPreferences(), null, service, AppInfo.Unknown);
        Assert.True(settings.IsElevated);
        Assert.False(settings.NeedsElevation);
        Assert.False(settings.ElevationCommand.CanExecute(null));
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Settings_TunStatus_ShowsRawIpOutcomeBackendAndCounters()
    {
        var store = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "capture.json"));
        var tun = new FakeSession();
        var service = new CaptureModeSessionService(new FakeSession(), new ProxyControl(), tun, store, new Elevation { IsElevated = true });
        var loc = new LocalizationService();
        using var settings = new SettingsViewModel(loc, new InMemoryPreferences(), null, service, AppInfo.Unknown);
        Assert.False(settings.HasTunStatus);
        Assert.Equal(string.Empty, settings.TunStatusText);
        Assert.Equal(string.Empty, settings.TunStatusDetailText);
        Assert.False(settings.HasTunStatusDetail);
        Assert.Equal(string.Empty, settings.TunPacketCountersText);

        tun.TunStatus = new TunSessionStatus("tsubasa0", true, "auto", TunIpv6Status.Active, 1380, "raw-ip-udp", "udp", true, "203.0.113.1:443", true)
        {
            PacketsUp = 12,
            PacketsDown = 34,
            Ipv6BlockedPackets = 5,
            DroppedPackets = 1,
        };
        tun.RaiseChanged();
        Assert.True(settings.HasTunStatus);
        Assert.Equal(string.Format(loc[LocKeys.SettingsCaptureTunStatus], "tsubasa0", loc[LocKeys.SettingsCaptureTunIpv6Active], 1380), settings.TunStatusText);
        Assert.True(settings.HasTunStatusDetail);
        Assert.Contains("raw-ip-udp", settings.TunStatusDetailText);
        Assert.Contains("udp", settings.TunStatusDetailText);
        Assert.Contains(loc[LocKeys.SettingsCaptureTunPostQuantum], settings.TunStatusDetailText);
        Assert.Contains("203.0.113.1:443", settings.TunStatusDetailText);
        Assert.Equal(string.Format(loc[LocKeys.SettingsCaptureTunCounters], 12, 34, 5, 1), settings.TunPacketCountersText);

        tun.TunStatus = new TunSessionStatus("tsubasa0", false, "auto", TunIpv6Status.Blocked, 1280, "", "", false, "", false);
        tun.RaiseChanged();
        Assert.Equal(string.Format(loc[LocKeys.SettingsCaptureTunStatus], "tsubasa0", loc[LocKeys.SettingsCaptureTunIpv6Blocked], 1280), settings.TunStatusText);
        Assert.False(settings.HasTunStatusDetail);
        Assert.Equal(string.Empty, settings.TunStatusDetailText);
        Assert.Equal(string.Format(loc[LocKeys.SettingsCaptureTunCounters], 0, 0, 0, 0), settings.TunPacketCountersText);

        tun.TunStatus = new TunSessionStatus("tsubasa0", false, "off", TunIpv6Status.Disabled, 1380, "raw-ip-udp", "udp", true, "203.0.113.1:443", true);
        tun.RaiseChanged();
        Assert.Equal(string.Format(loc[LocKeys.SettingsCaptureTunStatus], "tsubasa0", loc[LocKeys.SettingsCaptureTunIpv6Disabled], 1380), settings.TunStatusText);

        tun.TunStatus = null;
        tun.RaiseChanged();
        Assert.False(settings.HasTunStatus);
        Assert.Equal(string.Empty, settings.TunStatusDetailText);
        Assert.False(settings.HasTunStatusDetail);
        Assert.Equal(string.Empty, settings.TunPacketCountersText);
        await service.DisposeAsync();
    }

    [Fact]
    public void Settings_L3OptionsAreCollapsedByDefault_AndToggleKeepsMode()
    {
        var (service, _, _, control, _, _) = Create();
        var loc = new LocalizationService();
        using var settings = new SettingsViewModel(loc, new InMemoryPreferences(), null, service, AppInfo.Unknown);
        Assert.True(settings.IsCaptureTun);
        Assert.False(settings.IsCaptureAdvancedOpen);
        Assert.Equal(loc[LocKeys.SettingsCaptureAdvancedShow], settings.CaptureAdvancedToggleLabel);

        settings.ToggleCaptureAdvanced();
        Assert.True(settings.IsCaptureAdvancedOpen);
        Assert.Equal(loc[LocKeys.SettingsCaptureAdvancedHide], settings.CaptureAdvancedToggleLabel);
        Assert.True(settings.IsCaptureTun);
        Assert.Empty(control.Calls);

        settings.ToggleCaptureAdvanced();
        Assert.False(settings.IsCaptureAdvancedOpen);
        Assert.Equal(loc[LocKeys.SettingsCaptureAdvancedShow], settings.CaptureAdvancedToggleLabel);
    }

    [Fact]
    public async Task Settings_LoadsSavesAndReloadsL3OptionsAcrossRestart()
    {
        var store = new FileCapturePreferencesStore(Path.Combine(_dir.Path, "capture.json"));
        store.Save(new CapturePreferences { Mtu = 1380, InterfaceName = "tsubasa7", WintunDllPath = " C:/Apps/wintun.dll " });
        var service = new CaptureModeSessionService(new FakeSession(), new ProxyControl(), new FakeSession(), store, new Elevation { IsElevated = true });
        using (var settings = new SettingsViewModel(new LocalizationService(), new InMemoryPreferences(), null, service, AppInfo.Unknown))
        {
            Assert.Equal("1380", settings.MtuText);
            Assert.Equal("tsubasa7", settings.InterfaceName);
            Assert.Equal("C:/Apps/wintun.dll", settings.WintunDllPath);
            settings.MtuText = " 1300 ";
            settings.PathsText = " 6 ";
            settings.InterfaceName = " tsubasa9 ";
            settings.WintunDllPath = "  ";
            Assert.True(await settings.SaveCaptureOptionsAsync());
            Assert.True(settings.CaptureSaved);
            Assert.False(settings.HasCaptureError);
            Assert.Equal("1300", settings.MtuText);
            Assert.Equal("6", settings.PathsText);
            Assert.Equal("tsubasa9", settings.InterfaceName);
            Assert.Equal(string.Empty, settings.WintunDllPath);
        }
        await service.DisposeAsync();

        var restarted = new CaptureModeSessionService(new FakeSession(), new ProxyControl(), new FakeSession(), store, new Elevation());
        using var reloaded = new SettingsViewModel(new LocalizationService(), new InMemoryPreferences(), null, restarted, AppInfo.Unknown);
        Assert.Equal("1300", reloaded.MtuText);
        Assert.Equal("6", reloaded.PathsText);
        Assert.Equal("tsubasa9", reloaded.InterfaceName);
        Assert.Equal(string.Empty, reloaded.WintunDllPath);
        await restarted.DisposeAsync();
    }

    [Fact]
    public async Task Settings_RejectsInvalidL3OptionsWithoutPersisting()
    {
        var (service, _, _, _, _, store) = Create();
        var loc = new LocalizationService();
        using var settings = new SettingsViewModel(loc, new InMemoryPreferences(), null, service, AppInfo.Unknown);
        settings.MtuText = "1279";
        Assert.False(await settings.SaveCaptureOptionsAsync());
        Assert.False(settings.CaptureSaved);
        Assert.True(settings.HasCaptureError);
        Assert.Contains("MTU", settings.CaptureErrorText);
        Assert.Equal(1380, store.Load().Mtu);

        settings.MtuText = "1380";
        settings.PathsText = "17";
        Assert.False(await settings.SaveCaptureOptionsAsync());
        Assert.True(settings.HasCaptureError);
        Assert.Contains("UDP paths", settings.CaptureErrorText);
        Assert.Equal(1, store.Load().Paths);

        settings.PathsText = "1";
        settings.InterfaceName = "bad name";
        Assert.False(await settings.SaveCaptureOptionsAsync());
        Assert.True(settings.HasCaptureError);
        Assert.Contains("Interface name", settings.CaptureErrorText);
        Assert.Equal(TunOptionValidation.DefaultInterfaceNameFor(CapturePreferences.CurrentPlatform), store.Load().InterfaceName);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Dashboard_OffersElevation_WhenTunSelectedAndNotElevated()
    {
        var (service, _, _, _, elevation, _) = Create();
        using var dashboard = new DashboardViewModel(service, LocalizationService.Shared, new FakeActiveProfile());
        Assert.True(dashboard.NeedsElevation);
        Assert.True(dashboard.RequestElevationCommand.CanExecute(null));
        Assert.False(dashboard.HasElevationError);

        await dashboard.RequestElevationAsync();
        Assert.True(dashboard.HasElevationError);
        Assert.Contains("denied", dashboard.ElevationErrorText);

        elevation.OnRequest = () => Task.FromResult(ElevationRequestResult.Success);
        await dashboard.RequestElevationAsync();
        Assert.False(dashboard.HasElevationError);
        Assert.Equal(string.Empty, dashboard.ElevationErrorText);

        elevation.IsElevated = true;
        Assert.False(dashboard.NeedsElevation);
        Assert.False(dashboard.RequestElevationCommand.CanExecute(null));
        await service.DisposeAsync();
    }

    [Fact]
    public async Task IdleSnapshotAfterModeSwitch_AdvancesServiceOwnedRevision()
    {
        var (service, _, tun, _, _, _) = Create();
        tun.OnStart = (_, _) =>
        {
            ClientSessionSnapshot snapshot = TunRunning(41);
            tun.SetSnapshot(snapshot);
            return Task.FromResult(snapshot);
        };
        await service.StartAsync(ClientProfile.Basic);
        tun.SetSnapshot(FakeSession.MakeSnapshot(50, ClientConnectionState.Disconnected));
        long beforeSwitch = service.Snapshot.Revision;
        ClientCaptureControlResult result = await service.SetCaptureModeAsync(ClientCaptureMode.SystemProxy);
        Assert.True(result.Succeeded);
        Assert.Equal(ClientCaptureMode.SystemProxy, service.Snapshot.CaptureMode);
        // Revisions belong to this service, not to either backend's independent stream.
        Assert.True(service.Snapshot.Revision > beforeSwitch);
        await service.DisposeAsync();
    }
}

internal sealed class ScriptedEngineProcess : IClientEngineProcess
{
    private readonly Channel<string> _output = Channel.CreateUnbounded<string>();
    private readonly Channel<string> _error = Channel.CreateUnbounded<string>();
    private readonly TaskCompletionSource<int> _exit = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public bool HasExited => _exit.Task.IsCompleted;
    public int? ExitCode => _exit.Task.IsCompletedSuccessfully ? _exit.Task.Result : null;
    public int StopCalls;
    public TimeSpan LastGrace;
    public Func<ScriptedEngineProcess, TimeSpan, Task>? OnStop;
    public Func<ValueTask>? OnDisposeAsync;

    public void Emit(string line) => _output.Writer.TryWrite(line);
    public void EmitError(string line) => _error.Writer.TryWrite(line);

    public void Exit(int code)
    {
        _output.Writer.TryComplete();
        _error.Writer.TryComplete();
        _exit.TrySetResult(code);
    }

    public async IAsyncEnumerable<string> ReadStandardOutputLinesAsync([EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (true)
        {
            string? line;
            try
            {
                if (!await _output.Reader.WaitToReadAsync(cancellationToken)) break;
                if (!_output.Reader.TryRead(out line)) continue;
            }
            catch (OperationCanceledException) { break; }
            yield return line;
        }
    }

    public async IAsyncEnumerable<string> ReadStandardErrorLinesAsync([EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (true)
        {
            string? line;
            try
            {
                if (!await _error.Reader.WaitToReadAsync(cancellationToken)) break;
                if (!_error.Reader.TryRead(out line)) continue;
            }
            catch (OperationCanceledException) { break; }
            yield return line;
        }
    }

    public Task<int> WaitForExitAsync(CancellationToken cancellationToken = default) => _exit.Task.WaitAsync(cancellationToken);

    public Task StopAsync(TimeSpan gracePeriod, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref StopCalls);
        LastGrace = gracePeriod;
        if (OnStop is not null) return OnStop(this, gracePeriod);
        Exit(0);
        return Task.CompletedTask;
    }

    public ValueTask DisposeAsync() => OnDisposeAsync?.Invoke() ?? ValueTask.CompletedTask;
}

internal sealed class RecordingEngineHost : IClientEngineHost
{
    public readonly List<ClientEngineStartInfo> Starts = new();
    public ScriptedEngineProcess? Process;
    public ClientEngineStartInfo? LastStart => Starts.Count == 0 ? null : Starts[^1];
    public Action<ScriptedEngineProcess>? OnProcessCreated;

    public Task<IClientEngineProcess> StartAsync(ClientEngineStartInfo startInfo, CancellationToken cancellationToken = default)
    {
        lock (Starts)
        {
            Starts.Add(startInfo);
            Process = new ScriptedEngineProcess();
            OnProcessCreated?.Invoke(Process);
            return Task.FromResult<IClientEngineProcess>(Process);
        }
    }
}

public sealed class DesktopTunSessionServiceTests : IDisposable
{
    private readonly TempDirectory _dir = new();
    public void Dispose() => _dir.Dispose();

    private static readonly string[] RemovedNormalTunArguments =
    [
        "--ipv6", "--rules", "--rule-manifest", "--dns", "--dns-protocol", "--doh-url",
        "--dot-host", "--dot-port", "--dns-bootstrap", "--dns-server-name", "--relay-ip", "--journal",
        "--linux-dns-backend", "--system-dns",
    ];

    private string FakeCliPath
    {
        get
        {
            string path = Path.Combine(_dir.Path, OperatingSystem.IsWindows() ? "tsubasa-sharp.exe" : "tsubasa-sharp");
            File.WriteAllText(path, "stub");
            return path;
        }
    }

    private static ClientCliExecutable TestCli => new() { FileName = "/bin/tsubasa-sharp", LeadingArguments = Array.Empty<string>(), ResolvedPath = "/bin/tsubasa-sharp" };

    private (DesktopTunSessionService Service, RecordingEngineHost Host) Create(
        Func<bool>? isElevated = null,
        CapturePreferences? preferences = null,
        TimeSpan? readyTimeout = null)
    {
        var host = new RecordingEngineHost();
        CapturePreferences prefs = preferences ?? CapturePreferences.Default;
        var options = new DesktopTunSessionOptions
        {
            SessionOptions = new ClientSessionOptions
            {
                CliPath = FakeCliPath,
                PasswordProvider = _ => "test-secret-password",
            },
            EngineHost = host,
            IsElevated = isElevated ?? (() => true),
            PreferencesProvider = () => prefs,
            ReadyTimeout = readyTimeout ?? TimeSpan.FromSeconds(5),
            HealthTimeout = TimeSpan.FromSeconds(30),
            StopGrace = TimeSpan.FromSeconds(1),
            TempDirectoryRoot = Path.Combine(_dir.Path, "tun-temp"),
        };
        return (new DesktopTunSessionService(options), host);
    }

    private static readonly ClientProfile Profile = ClientProfile.Basic with { Name = "tun-test" };

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(10);
        while (DateTime.UtcNow < deadline)
        {
            if (condition()) return;
            await Task.Delay(15);
        }
        Assert.True(condition(), "Timed out waiting for: " + what);
    }

    private const string ReadyEvent = "{\"v\":1,\"event\":\"ready\",\"command\":\"tun\",\"interface\":\"tsubasa0\",\"ipv6\":true,\"ipv6Mode\":\"auto\",\"ipv6Status\":\"active\",\"mtu\":1380,\"l3\":true,\"backend\":\"raw-ip-udp\",\"transport\":\"udp\",\"postQuantum\":true,\"server\":\"203.0.113.1:443\"}";

    private static async Task EmitReadyAsync(RecordingEngineHost host)
    {
        await WaitUntilAsync(() => host.Process is not null, "engine process launch");
        host.Process!.Emit(ReadyEvent);
    }

    [Fact]
    public void BuildArguments_PlainTun_IsLayer3AndForwardsOnlyInterfaceOptions()
    {
        var cli = TestCli;
        IReadOnlyList<string> full = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json",
            new CapturePreferences { Mtu = 1380, InterfaceName = "tsubasa7", WintunDllPath = "C:/Apps/wintun.dll" }, OSPlatform.Windows);
        Assert.Equal(new[] { "tun", "--profile", "/tmp/profile.json", "--control", "--stop-on-stdin-eof", "--interface", "tsubasa7", "--wintun-dll", "C:/Apps/wintun.dll" }, full);
        Assert.DoesNotContain("--mtu", full);
        Assert.DoesNotContain("--create-adapter", full);
        IReadOnlyList<string> customMtu = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { Mtu = 1300 }, OSPlatform.Windows);
        Assert.Equal(new[] { "tun", "--profile", "/tmp/profile.json", "--control", "--stop-on-stdin-eof", "--mtu", "1300" }, customMtu);
        foreach (string removed in RemovedNormalTunArguments) Assert.DoesNotContain(removed, full);

        string[] minimal = { "tun", "--profile", "/tmp/profile.json", "--control", "--stop-on-stdin-eof" };
        IReadOnlyList<string> windowsMinimal = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences(), OSPlatform.Windows);
        Assert.Equal(minimal, windowsMinimal);

        IReadOnlyList<string> linux = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { WintunDllPath = "C:/wintun.dll" }, OSPlatform.Linux);
        Assert.Equal(minimal, linux);
        Assert.DoesNotContain("--create-adapter", linux);

        IReadOnlyList<string> defaults = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", CapturePreferences.Default, CapturePreferences.CurrentPlatform);
        Assert.Equal(minimal, defaults);
        Assert.DoesNotContain("--create-adapter", defaults);
        foreach (string removed in RemovedNormalTunArguments) Assert.DoesNotContain(removed, defaults);
    }

    [Fact]
    public void BuildArguments_ForwardsOnlyNonDefaultUdpPaths()
    {
        var cli = TestCli;
        IReadOnlyList<string> defaultPaths = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", CapturePreferences.Default, OSPlatform.Linux);
        Assert.DoesNotContain("--paths", defaultPaths);
        IReadOnlyList<string> paths = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { Paths = 4 }, OSPlatform.Linux);
        Assert.Equal(new[] { "tun", "--profile", "/tmp/profile.json", "--control", "--stop-on-stdin-eof", "--paths", "4" }, paths);
        IReadOnlyList<string> maxPaths = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { Paths = 16 }, OSPlatform.Windows);
        Assert.Equal("16", maxPaths[maxPaths.ToList().IndexOf("--paths") + 1]);
        Assert.DoesNotContain("--transport", paths);
        Assert.Throws<ArgumentException>(() => DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { Paths = 0 }, OSPlatform.Linux));
        Assert.Throws<ArgumentException>(() => DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { Paths = 17 }, OSPlatform.Linux));
    }

    [Fact]
    public void BuildArguments_IncludesLeadingArguments_AndNeverDisablesIpv6()
    {
        var cli = new ClientCliExecutable { FileName = "/bin/tsubasa-sharp", LeadingArguments = new[] { "--runtime", "net10.0" }, ResolvedPath = "/bin/tsubasa-sharp" };
        IReadOnlyList<string> args = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", CapturePreferences.DefaultForPlatform(OSPlatform.Linux), OSPlatform.Linux);
        Assert.Equal(new[] { "--runtime", "net10.0", "tun", "--profile", "/tmp/profile.json", "--control", "--stop-on-stdin-eof" }, args);
        Assert.DoesNotContain("--ipv6", args);
        Assert.DoesNotContain("off", args);
    }

    [Fact]
    public void BuildArguments_MacOS_MigratesLegacyDefault_AndRejectsNonUtunNames()
    {
        var cli = TestCli;
        IReadOnlyList<string> migrated = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { InterfaceName = "tsubasa0" }, OSPlatform.OSX);
        Assert.DoesNotContain("--interface", migrated);

        IReadOnlyList<string> named = DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { InterfaceName = "utun3" }, OSPlatform.OSX);
        Assert.Equal("utun3", named[named.ToList().IndexOf("--interface") + 1]);

        Assert.Throws<ArgumentException>(() => DesktopTunSessionService.BuildArguments(cli, "/tmp/profile.json", new CapturePreferences { InterfaceName = "tsubasa7" }, OSPlatform.OSX));
    }

    [Fact]
    public void BuildArguments_RejectsInvalidPreferences()
    {
        Assert.Throws<ArgumentException>(() => DesktopTunSessionService.BuildArguments(TestCli, "/tmp/profile.json", new CapturePreferences { Mtu = 1279 }, OSPlatform.Linux));
        Assert.Throws<ArgumentException>(() => DesktopTunSessionService.BuildArguments(TestCli, "/tmp/profile.json", new CapturePreferences { Mtu = 1381 }, OSPlatform.Linux));
        Assert.Throws<ArgumentException>(() => DesktopTunSessionService.BuildArguments(TestCli, "/tmp/profile.json", new CapturePreferences { InterfaceName = "bad name" }, OSPlatform.Linux));
    }

    [Fact]
    public void BuildArguments_RuntimeOverrides_ForwardOnlyExplicitValues_AndNeverTheViaPassword()
    {
        var overrides = new TunRunOverrides
        {
            Ipv6 = TunIpv6Preference.Require,
            CongestionControl = true,
            ViaHost = "::1",
            ViaPort = 15443,
            ViaPassword = "via-secret-fixture",
        };

        IReadOnlyList<string> args = DesktopTunSessionService.BuildArguments(TestCli, "/tmp/profile.json", CapturePreferences.Default, OSPlatform.Linux, overrides);

        Assert.Equal("require", args[args.ToList().IndexOf("--ipv6") + 1]);
        Assert.Equal("on", args[args.ToList().IndexOf("--cc") + 1]);
        Assert.Equal("[::1]:15443", args[args.ToList().IndexOf("--via") + 1]);
        Assert.DoesNotContain(args, arg => arg.Contains("via-secret-fixture", StringComparison.Ordinal));
        Assert.DoesNotContain("via-secret-fixture", overrides.ToString(), StringComparison.Ordinal);

        IReadOnlyList<string> defaults = DesktopTunSessionService.BuildArguments(TestCli, "/tmp/profile.json", CapturePreferences.Default, OSPlatform.Linux, TunRunOverrides.Default);
        Assert.DoesNotContain("--ipv6", defaults);
        Assert.DoesNotContain("--cc", defaults);
        Assert.DoesNotContain("--via", defaults);

        var off = new TunRunOverrides { Ipv6 = TunIpv6Preference.Off, CongestionControl = false, ViaHost = "relay.example", ViaPort = 443 };
        IReadOnlyList<string> offArgs = DesktopTunSessionService.BuildArguments(TestCli, "/tmp/profile.json", CapturePreferences.Default, OSPlatform.Linux, off);
        Assert.Equal("off", offArgs[offArgs.ToList().IndexOf("--ipv6") + 1]);
        Assert.Equal("off", offArgs[offArgs.ToList().IndexOf("--cc") + 1]);
        Assert.Equal("relay.example:443", offArgs[offArgs.ToList().IndexOf("--via") + 1]);
        Assert.Contains("--via", args);
    }

    [Theory]
    [InlineData("host-only")]
    [InlineData("port-only")]
    [InlineData("password-only")]
    [InlineData("port-zero")]
    [InlineData("bracket-host")]
    public void BuildArguments_InvalidViaOverride_ThrowsBeforeLaunching(string kind)
    {
        TunRunOverrides overrides = kind switch
        {
            "host-only" => new TunRunOverrides { ViaHost = "relay.example" },
            "port-only" => new TunRunOverrides { ViaPort = 443 },
            "password-only" => new TunRunOverrides { ViaPassword = "secret" },
            "port-zero" => new TunRunOverrides { ViaHost = "relay.example", ViaPort = 0 },
            _ => new TunRunOverrides { ViaHost = "[::1]", ViaPort = 443 },
        };
        Assert.Throws<ArgumentException>(() => DesktopTunSessionService.BuildArguments(TestCli, "/tmp/profile.json", CapturePreferences.Default, OSPlatform.Linux, overrides));
    }

    [Fact]
    public async Task Start_NotElevated_FailsInformatively_WithoutLaunchingProcess()
    {
        var (service, host) = Create(isElevated: () => false);
        ClientSessionSnapshot snapshot = await service.StartAsync(Profile);
        Assert.Equal(ClientConnectionState.Error, snapshot.State);
        Assert.Equal(ClientLifecycleState.Error, snapshot.Lifecycle);
        Assert.Equal(ClientCaptureState.Failed, snapshot.CaptureState);
        Assert.Equal(ClientCaptureMode.Tun, snapshot.CaptureMode);
        Assert.Equal(TunElevationMessages.Required, snapshot.ErrorMessage);
        Assert.False(snapshot.IsProtected);
        Assert.Empty(host.Starts);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Start_LaunchesTunControlHelper_WithPasswordOnlyInEnvironment_AndBecomesProtected()
    {
        var (service, host) = Create();
        ClientSessionSnapshot initial = await service.StartAsync(Profile);
        Assert.Equal(ClientConnectionState.Connecting, initial.State);
        Assert.Equal(ClientCaptureState.Applying, initial.CaptureState);
        Assert.False(initial.IsProtected);
        await EmitReadyAsync(host);
        await WaitUntilAsync(() => service.Snapshot.CaptureState == ClientCaptureState.Active, "ready event mapping");
        ClientSessionSnapshot running = service.Snapshot;
        Assert.Equal(ClientConnectionState.Connected, running.State);
        Assert.Equal(ClientLifecycleState.Running, running.Lifecycle);
        Assert.Equal(ClientCaptureMode.Tun, running.CaptureMode);
        Assert.Equal(SystemProxyEndpointRole.All, running.CaptureRoles);
        Assert.Equal(ClientSessionHealth.Healthy, running.Health);
        Assert.True(running.IsProtected);

        TunSessionStatus? status = service.TunStatus;
        Assert.NotNull(status);
        Assert.Equal("tsubasa0", status!.InterfaceName);
        Assert.True(status.Ipv6Active);
        Assert.Equal(TunIpv6Status.Active, status.Ipv6Status);
        Assert.Equal("auto", status.Ipv6Mode);
        Assert.Equal(1380, status.Mtu);
        Assert.Equal("raw-ip-udp", status.Backend);
        Assert.Equal("udp", status.Transport);
        Assert.True(status.PostQuantum);
        Assert.Equal("203.0.113.1:443", status.Server);
        Assert.True(status.IsLayer3);

        ClientEngineStartInfo start = host.LastStart!;
        Assert.Equal(Path.GetFullPath(FakeCliPath), Path.GetFullPath(start.FileName));
        Assert.Equal("tun", start.Arguments[0]);
        Assert.Equal("--profile", start.Arguments[1]);
        Assert.Equal(start.ProfilePath, start.Arguments[2]);
        Assert.Contains("--control", start.Arguments);
        Assert.Contains("--stop-on-stdin-eof", start.Arguments);
        Assert.DoesNotContain("--create-adapter", start.Arguments);
        foreach (string removed in RemovedNormalTunArguments) Assert.DoesNotContain(removed, start.Arguments);
        string passwordVariable = start.PasswordEnvironmentVariable;
        Assert.False(string.IsNullOrWhiteSpace(passwordVariable));
        Assert.Equal("test-secret-password", start.PasswordValue);
        Assert.DoesNotContain(start.Arguments, a => a.Contains("test-secret-password", StringComparison.Ordinal));
        Assert.True(File.Exists(start.ProfilePath));
        Assert.StartsWith(Path.Combine(_dir.Path, "tun-temp"), start.ProfilePath);

        host.Process!.Emit("{\"v\":1,\"event\":\"stats\",\"timestampMs\":1,\"activeConnections\":0,\"totalConnections\":0,\"bytesUp\":1024,\"bytesDown\":2048,\"packetsUp\":40,\"packetsDown\":80,\"ipv6BlockedPackets\":3,\"droppedPackets\":2}");
        await WaitUntilAsync(() => service.Snapshot.Lifecycle == ClientLifecycleState.Running && service.Snapshot.BytesDown == 2048 && service.TunStatus?.PacketsDown == 80, "stats mapping");
        ClientSessionSnapshot stats = service.Snapshot;
        Assert.Equal(0, stats.ActiveConnections);
        Assert.Equal(0, stats.TotalConnections);
        Assert.Equal(1024, stats.BytesUp);
        Assert.Equal(2048, stats.BytesDown);
        Assert.True(stats.IsProtected);
        Assert.Equal(40, service.TunStatus!.PacketsUp);
        Assert.Equal(80, service.TunStatus.PacketsDown);
        Assert.Equal(3, service.TunStatus.Ipv6BlockedPackets);
        Assert.Equal(2, service.TunStatus.DroppedPackets);

        ClientSessionSnapshot stopped = await service.StopAsync();
        Assert.Equal(ClientConnectionState.Disconnected, stopped.State);
        Assert.Equal(ClientLifecycleState.Stopped, stopped.Lifecycle);
        Assert.Equal(ClientCaptureState.Inactive, stopped.CaptureState);
        Assert.Equal(ClientCaptureMode.Tun, stopped.CaptureMode);
        Assert.False(stopped.IsProtected);
        Assert.Null(service.TunStatus);
        Assert.True(host.Process.StopCalls >= 1);
        Assert.Equal(TimeSpan.FromSeconds(1), host.Process.LastGrace);
        await WaitUntilAsync(() => !Directory.Exists(Path.GetDirectoryName(start.ProfilePath)), "temporary profile cleanup");
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Start_WithRuntimeOverrides_SendsFlagsInArgumentsAndViaPasswordOnlyInChildEnvironment()
    {
        var (service, host) = Create();
        try
        {
            var overrides = new TunRunOverrides
            {
                Ipv6 = TunIpv6Preference.Require,
                CongestionControl = false,
                ViaHost = "relay.example",
                ViaPort = 15443,
                ViaPassword = "via-secret-fixture",
            };

            ClientSessionSnapshot starting = await service.StartAsync(Profile, overrides);
            Assert.Equal(ClientConnectionState.Connecting, starting.State);
            Assert.NotNull(host.LastStart);
            ClientEngineStartInfo start = host.LastStart!;

            Assert.Equal("require", start.Arguments[start.Arguments.ToList().IndexOf("--ipv6") + 1]);
            Assert.Equal("off", start.Arguments[start.Arguments.ToList().IndexOf("--cc") + 1]);
            Assert.Equal("relay.example:15443", start.Arguments[start.Arguments.ToList().IndexOf("--via") + 1]);
            Assert.DoesNotContain(start.Arguments, arg => arg.Contains("via-secret-fixture", StringComparison.Ordinal));
            Assert.DoesNotContain("via-secret-fixture", start.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("test-secret-password", start.ToString(), StringComparison.Ordinal);
            Assert.NotNull(start.EnvironmentVariables);
            Assert.Equal("via-secret-fixture", start.EnvironmentVariables!["TSUBASA_VIA_PASSWORD"]);
            Assert.Equal("test-secret-password", start.PasswordValue);
            Assert.DoesNotContain("via-secret-fixture", File.ReadAllText(start.ProfilePath), StringComparison.Ordinal);
        }
        finally
        {
            await service.DisposeAsync();
        }
    }

    [Fact]
    public async Task Start_WithInvalidViaOverride_RejectsWithoutLaunchingProcess()
    {
        var (service, host) = Create();
        try
        {
            await Assert.ThrowsAsync<ArgumentException>(() => service.StartAsync(Profile, new TunRunOverrides { ViaHost = "relay.example" }));
            Assert.Empty(host.Starts);
        }
        finally
        {
            await service.DisposeAsync();
        }
    }

    [Fact]
    public async Task Start_ReportsBlockedIpv6FromGatewayProbeFailure()
    {
        var (service, host) = Create();
        await service.StartAsync(Profile);
        await WaitUntilAsync(() => host.Process is not null, "engine process launch");
        host.Process!.Emit("{\"v\":1,\"event\":\"ready\",\"command\":\"tun\",\"interface\":\"tsubasa0\",\"ipv6\":false,\"ipv6Mode\":\"auto\",\"ipv6Status\":\"blocked\",\"mtu\":1280,\"l3\":true,\"backend\":\"raw-ip-udp\",\"transport\":\"udp\",\"postQuantum\":true,\"server\":\"203.0.113.1:443\"}");
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Connected, "ready event mapping");

        TunSessionStatus? status = service.TunStatus;
        Assert.NotNull(status);
        Assert.False(status!.Ipv6Active);
        Assert.Equal(TunIpv6Status.Blocked, status.Ipv6Status);
        Assert.Equal("auto", status.Ipv6Mode);
        Assert.Equal(1280, status.Mtu);
        Assert.True(status.IsLayer3);
        Assert.True(service.Snapshot.IsProtected);
        Assert.Contains(service.Logs, entry => entry.Message.Contains("blocked locally to prevent leaks", StringComparison.Ordinal));
        Assert.DoesNotContain(service.Logs, entry => entry.Message.Contains("negotiat", StringComparison.OrdinalIgnoreCase));

        await service.StopAsync();
        Assert.Null(service.TunStatus);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Start_ReportsDisabledIpv6()
    {
        var (service, host) = Create();
        await service.StartAsync(Profile);
        await WaitUntilAsync(() => host.Process is not null, "engine process launch");
        host.Process!.Emit("{\"v\":1,\"event\":\"ready\",\"command\":\"tun\",\"interface\":\"tsubasa0\",\"ipv6\":false,\"ipv6Mode\":\"off\",\"ipv6Status\":\"disabled\",\"mtu\":1380,\"l3\":true}");
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Connected, "disabled ready mapping");
        Assert.Equal(TunIpv6Status.Disabled, service.TunStatus!.Ipv6Status);
        Assert.False(service.TunStatus.Ipv6Active);
        Assert.Equal("off", service.TunStatus.Ipv6Mode);
        await service.StopAsync();
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Start_ContradictoryActiveIpv6Status_FallsBackToBlocked()
    {
        var (service, host) = Create();
        await service.StartAsync(Profile);
        await WaitUntilAsync(() => host.Process is not null, "engine process launch");
        host.Process!.Emit("{\"v\":1,\"event\":\"ready\",\"command\":\"tun\",\"interface\":\"tsubasa0\",\"ipv6\":false,\"ipv6Mode\":\"auto\",\"ipv6Status\":\"active\",\"mtu\":1380}");
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Connected && service.TunStatus is not null, "contradictory ready mapping");
        Assert.False(service.TunStatus!.Ipv6Active);
        Assert.Equal(TunIpv6Status.Blocked, service.TunStatus.Ipv6Status);
        await service.StopAsync();
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Start_ReadyWithoutRawIpFields_UsesSafeDefaults()
    {
        var (service, host) = Create(preferences: new CapturePreferences());
        await service.StartAsync(Profile);
        await WaitUntilAsync(() => host.Process is not null, "engine process launch");
        host.Process!.Emit("{\"v\":1,\"event\":\"ready\",\"command\":\"tun\",\"server\":\"127.0.0.1:443\"}");
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Connected, "ready event mapping");

        TunSessionStatus? status = service.TunStatus;
        Assert.NotNull(status);
        Assert.Equal(TunOptionValidation.DefaultInterfaceNameFor(CapturePreferences.CurrentPlatform), status!.InterfaceName);
        Assert.False(status.Ipv6Active);
        Assert.Equal(TunIpv6Status.Blocked, status.Ipv6Status);
        Assert.Equal("auto", status.Ipv6Mode);
        Assert.Equal(1380, status.Mtu);
        Assert.Equal(string.Empty, status.Backend);
        Assert.Equal(string.Empty, status.Transport);
        Assert.False(status.PostQuantum);
        Assert.False(status.IsLayer3);
        Assert.Equal(0, status.PacketsUp);
        await service.StopAsync();
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Start_ForwardsSavedL3TunOptionsToHelper()
    {
        var prefs = new CapturePreferences
        {
            Mtu = 1300,
            InterfaceName = "tsubasa7",
            WintunDllPath = "C:/Apps/wintun.dll",
        };
        var (service, host) = Create(preferences: prefs);
        await service.StartAsync(Profile);
        await EmitReadyAsync(host);
        ClientEngineStartInfo start = host.LastStart!;
        Assert.Equal("1300", start.Arguments[start.Arguments.ToList().IndexOf("--mtu") + 1]);
        Assert.Equal("tsubasa7", start.Arguments[start.Arguments.ToList().IndexOf("--interface") + 1]);
        Assert.DoesNotContain("--create-adapter", start.Arguments);
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal("C:/Apps/wintun.dll", start.Arguments[start.Arguments.ToList().IndexOf("--wintun-dll") + 1]);
        }
        else
        {
            // The saved Windows-only wintun.dll path is never passed to the CLI on other hosts.
            Assert.DoesNotContain("--wintun-dll", start.Arguments);
        }
        foreach (string removed in RemovedNormalTunArguments) Assert.DoesNotContain(removed, start.Arguments);
        Assert.DoesNotContain(start.Arguments, a => a.Contains("test-secret-password", StringComparison.Ordinal));
        await service.StopAsync();
        await service.DisposeAsync();
    }

    [Fact]
    public async Task UnexpectedExit_ReportsExitCodeAndLastDiagnostic_AndCleansUp()
    {
        var (service, host) = Create();
        await service.StartAsync(Profile);
        await EmitReadyAsync(host);
        await WaitUntilAsync(() => service.Snapshot.IsProtected, "ready state");
        string profilePath = host.LastStart!.ProfilePath;
        host.Process!.EmitError("tun: device disappeared (password test-secret-password)");
        host.Process.Exit(7);
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Error, "unexpected exit mapping");
        ClientSessionSnapshot failed = service.Snapshot;
        Assert.Contains("exited unexpectedly", failed.ErrorMessage);
        Assert.Contains("7", failed.ErrorMessage);
        Assert.Contains("device disappeared", failed.ErrorMessage);
        Assert.DoesNotContain("test-secret-password", failed.ErrorMessage);
        Assert.Equal(ClientCaptureMode.Tun, failed.CaptureMode);
        Assert.False(failed.IsProtected);
        Assert.Null(service.TunStatus);
        await WaitUntilAsync(() => !Directory.Exists(Path.GetDirectoryName(profilePath)), "temporary profile cleanup");
        await service.DisposeAsync();
    }

    [Fact]
    public async Task UnexpectedExit_SurfacesWintunDiagnosticFromCli()
    {
        var (service, host) = Create();
        await service.StartAsync(Profile);
        await EmitReadyAsync(host);
        await WaitUntilAsync(() => service.Snapshot.IsProtected, "ready state");
        host.Process!.EmitError("tsubasa-sharp: E_TUN_RUN_FAILED: DeviceOpenFailed: The TUN device could not be opened. Could not find 'wintun.dll' next to the application at 'C:\\app\\'.");
        host.Process.Exit(1);
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Error, "unexpected exit mapping");
        ClientSessionSnapshot failed = service.Snapshot;
        Assert.Contains("The TUN device could not be opened.", failed.ErrorMessage);
        Assert.Contains("DeviceOpenFailed", failed.ErrorMessage);
        Assert.Contains("Could not find 'wintun.dll'", failed.ErrorMessage);
        Assert.Equal(ClientCaptureState.Failed, failed.CaptureState);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Stop_DuringUnexpectedExitCleanup_DoesNotReplaceTerminalErrorWithStopping()
    {
        var (service, host) = Create();
        var releaseCleanup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await service.StartAsync(Profile);
        await EmitReadyAsync(host);
        await WaitUntilAsync(() => service.Snapshot.IsProtected, "ready state");
        ScriptedEngineProcess process = host.Process!;
        process.OnDisposeAsync = () => new ValueTask(releaseCleanup.Task);
        process.Exit(7);
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Error, "unexpected exit mapping");

        // The exit monitor has published Error but is still cleaning up, so StopAsync can still
        // observe this run. Its optimistic Stopping state must not erase the terminal outcome.
        Task<ClientSessionSnapshot> stopping = service.StopAsync();
        await WaitUntilAsync(() => process.StopCalls >= 1, "stop request while exit cleanup is held");
        Assert.Equal(ClientConnectionState.Error, service.Snapshot.State);
        releaseCleanup.TrySetResult();
        ClientSessionSnapshot result = await stopping.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(ClientConnectionState.Error, result.State);
        Assert.Equal(ClientLifecycleState.Error, result.Lifecycle);
        Assert.Equal(ClientCaptureState.Failed, result.CaptureState);
        Assert.Contains("exited unexpectedly", result.ErrorMessage);
        Assert.DoesNotContain(service.Logs, entry => entry.Message.Contains("Stopping TUN engine", StringComparison.Ordinal));
        await service.DisposeAsync();
    }

    [Fact]
    public async Task Stop_WithNonzeroHelperExit_ReportsUnconfirmedRestoration_WithoutClaimingStopped()
    {
        var (service, host) = Create();
        await service.StartAsync(Profile);
        await EmitReadyAsync(host);
        await WaitUntilAsync(() => service.Snapshot.IsProtected, "ready state");
        ScriptedEngineProcess process = host.Process!;
        process.OnStop = (helper, _) =>
        {
            helper.EmitError("tun: restore failed (test-secret-password)");
            helper.Exit(5);
            return Task.CompletedTask;
        };

        ClientSessionSnapshot stopped = await service.StopAsync();

        Assert.Equal(ClientConnectionState.Error, stopped.State);
        Assert.Equal(ClientLifecycleState.Error, stopped.Lifecycle);
        Assert.Equal(ClientCaptureState.Failed, stopped.CaptureState);
        Assert.Equal(ClientCaptureMode.Tun, stopped.CaptureMode);
        Assert.False(stopped.IsProtected);
        Assert.Contains("exit code 5", stopped.ErrorMessage);
        Assert.Contains("may not have been restored", stopped.ErrorMessage);
        Assert.Contains("restore failed", stopped.ErrorMessage);
        Assert.DoesNotContain("test-secret-password", stopped.ErrorMessage);
        Assert.DoesNotContain(service.Logs, entry => entry.Message.Contains("OS routes and DNS are restored", StringComparison.Ordinal));
        Assert.Null(service.TunStatus);

        // A later Stop must not erase the unconfirmed restoration once the exit monitor has reaped the helper.
        ClientSessionSnapshot repeated = await service.StopAsync();
        Assert.Equal(ClientConnectionState.Error, repeated.State);
        Assert.Contains("may not have been restored", repeated.ErrorMessage);
        await service.DisposeAsync();
    }

    [Fact]
    public async Task ReadyTimeout_FailsSessionAndStopsHelper()
    {
        var (service, host) = Create(readyTimeout: TimeSpan.FromMilliseconds(150));
        await service.StartAsync(Profile);
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Error, "ready timeout");
        ClientSessionSnapshot failed = service.Snapshot;
        Assert.Contains("Timed out", failed.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(ClientCaptureState.Failed, failed.CaptureState);
        await WaitUntilAsync(() => host.Process is not null && host.Process.StopCalls >= 1, "helper termination after timeout");
        await service.DisposeAsync();
    }

    [Fact]
    public async Task ReadyTimeout_RetryIsRefusedUntilPreviousHelperExitsAndCleansUp()
    {
        var (service, host) = Create(readyTimeout: TimeSpan.FromMilliseconds(150));
        bool isFirstProcess = true;
        host.OnProcessCreated = process =>
        {
            if (!isFirstProcess) return;
            isFirstProcess = false;
            process.OnStop = (helper, _) =>
            {
                // Ignore the timeout's first stop signal; a later Stop still terminates the helper.
                if (helper.StopCalls >= 2) helper.Exit(0);
                return Task.CompletedTask;
            };
        };

        ClientSessionSnapshot connecting = await service.StartAsync(Profile);
        Assert.Equal(ClientConnectionState.Connecting, connecting.State);
        ScriptedEngineProcess old = host.Process!;
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Error, "ready timeout");
        Assert.Contains("Timed out", service.Snapshot.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        await WaitUntilAsync(() => old.StopCalls >= 1, "timeout stop attempt");
        Assert.False(old.HasExited);
        string? oldDirectory = Path.GetDirectoryName(host.Starts[0].ProfilePath);

        // The error state alone must not allow a replacement that overwrites the still-running helper.
        ClientSessionSnapshot refused = await service.StartAsync(Profile);
        Assert.Equal(ClientConnectionState.Error, refused.State);
        Assert.Contains("Timed out", refused.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Single(host.Starts);
        Assert.Same(old, host.Process);
        Assert.False(old.HasExited);

        ClientSessionSnapshot stopped = await service.StopAsync();
        Assert.True(old.HasExited);
        Assert.True(old.StopCalls >= 2);
        Assert.Equal(ClientConnectionState.Disconnected, stopped.State);
        await WaitUntilAsync(() => oldDirectory is null || !Directory.Exists(oldDirectory), "old helper cleanup");
        Assert.Single(host.Starts);

        // Once the old helper has exited and been cleaned up, a retry is accepted.
        ClientSessionSnapshot restarted = await service.StartAsync(Profile);
        Assert.Equal(2, host.Starts.Count);
        Assert.NotSame(old, host.Process);
        Assert.Equal(ClientConnectionState.Connecting, restarted.State);
        Assert.False(Directory.Exists(oldDirectory!));
        Assert.True(File.Exists(host.Starts[1].ProfilePath));

        await service.DisposeAsync();
        Assert.True(host.Process!.HasExited);
        await WaitUntilAsync(() => !Directory.Exists(Path.GetDirectoryName(host.Starts[1].ProfilePath)), "replacement helper cleanup");
    }

    [Fact]
    public async Task ReadyTimeout_DisposeAccountsForSlowHelperBeforeCompleting()
    {
        var (service, host) = Create(readyTimeout: TimeSpan.FromMilliseconds(150));
        var termination = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool isFirstProcess = true;
        host.OnProcessCreated = process =>
        {
            if (!isFirstProcess) return;
            isFirstProcess = false;
            process.OnStop = async (helper, _) =>
            {
                await termination.Task;
                helper.Exit(0);
            };
        };

        await service.StartAsync(Profile);
        ScriptedEngineProcess old = host.Process!;
        await WaitUntilAsync(() => service.Snapshot.State == ClientConnectionState.Error, "ready timeout");
        await WaitUntilAsync(() => old.StopCalls >= 1, "timeout stop attempt");
        Assert.False(old.HasExited);
        string? oldDirectory = Path.GetDirectoryName(host.Starts[0].ProfilePath);

        ClientSessionSnapshot refused = await service.StartAsync(Profile);
        Assert.Single(host.Starts);
        Assert.Same(old, host.Process);
        Assert.Contains("Timed out", refused.ErrorMessage, StringComparison.OrdinalIgnoreCase);

        Task disposing = service.DisposeAsync().AsTask();
        await Task.Delay(100);
        Assert.False(disposing.IsCompleted);
        Assert.Single(host.Starts);

        termination.TrySetResult(true);
        await disposing.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(old.HasExited);
        Assert.True(old.StopCalls >= 2);
        await WaitUntilAsync(() => oldDirectory is null || !Directory.Exists(oldDirectory), "old helper cleanup after dispose");
        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.StartAsync(Profile));
        Assert.Single(host.Starts);
    }
}
