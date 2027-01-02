using System.Security.Cryptography;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Fonts.Inter;
using Avalonia.Headless;
using Avalonia.Media.Imaging;
using Avalonia.Skia;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

/// <summary>Entry point used by Avalonia.Headless to build a real Skia-backed headless application.</summary>
internal static class HeadlessEntryPoint
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>()
        .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
        .UseSkia()
        .WithInterFont();
}

/// <summary>Renders the real shell off-screen so layout and Fluent resources are exercised without a display server.</summary>
public sealed class HeadlessRenderingTests
{
    private const string CarrierEditorSample = """
        {
          "version": 1,
          "nodes": [],
          "quicStream": {
            "profile": "streamCore",
            "tcpFallback": false,
            "fastTcpRaw": {
              "coverBaseUri": "https://cover.example.com",
              "localAddress": "127.0.0.1",
              "serverAddress": "127.0.0.1",
              "serverPort": 9443,
              "linuxTunInterface": "tun0",
              "admissionKeyEnv": "LINGRAN_EXAMPLE_ADMISSION_ENV",
              "bootstrapPath": "/bootstrap",
              "protocolProfile": "lossyWan"
            }
          }
        }
        """;
    private const string LegacyCarrierSample = """
        {
          "version": 1,
          "nodes": [],
          "quicStream": {
            "profile": "http3Exit",
            "lookProfile": "u2Look"
          }
        }
        """;

    [Fact]
    public async Task Shell_renders_all_pages_and_theme_variants_with_the_real_skia_renderer()
    {
        // Avalonia 12.2.2's HeadlessUnitTestSession.Dispose can block after Skia frames; the session is
        // intentionally kept for the test process lifetime (its dispatcher thread exits with the test host).
        HeadlessUnitTestSession session = HeadlessUnitTestSession.StartNew(typeof(HeadlessEntryPoint));
        string? output = Environment.GetEnvironmentVariable("LINGRAN_UI_RENDER_OUTPUT");

        string light = await CaptureAsync(session, "dashboard-light", AppThemePreference.Light, AppSection.Dashboard, output);
        string dark = await CaptureAsync(session, "dashboard-dark", AppThemePreference.Dark, AppSection.Dashboard, output);
        string contrast = await CaptureAsync(session, "dashboard-contrast", AppThemePreference.HighContrast, AppSection.Dashboard, output);
        Assert.NotEqual(light, dark);
        Assert.NotEqual(light, contrast);
        Assert.NotEqual(dark, contrast);

        string contractLight = await CaptureAsync(session, "contract-light", AppThemePreference.Light, AppSection.Dashboard, output,
            bringIntoViewAutomationId: "contract.card");
        string contractDark = await CaptureAsync(session, "contract-dark", AppThemePreference.Dark, AppSection.Dashboard, output,
            bringIntoViewAutomationId: "contract.card");
        string contractContrast = await CaptureAsync(session, "contract-contrast", AppThemePreference.HighContrast, AppSection.Dashboard, output,
            bringIntoViewAutomationId: "contract.card");
        Assert.NotEqual(contractLight, contractDark);
        Assert.NotEqual(contractLight, contractContrast);
        Assert.NotEqual(contractDark, contractContrast);
        await CaptureAsync(session, "network-contract-light", AppThemePreference.Light, AppSection.Network, output,
            bringIntoViewAutomationId: "contract.card");
        await CaptureAsync(session, "tools-contract-light", AppThemePreference.Light, AppSection.Tools, output,
            bringIntoViewAutomationId: "contract.card");

        string? insightsLight = null;
        foreach ((string name, AppSection section) in new (string, AppSection)[]
                 {
                     ("network-light", AppSection.Network),
                     ("settings-light", AppSection.Settings),
                     ("tools-light", AppSection.Tools),
                     ("nodes-light", AppSection.Nodes),
                     ("policy-light", AppSection.Policy),
                     ("insights-light", AppSection.Insights),
                 })
        {
            string hash = await CaptureAsync(session, name, AppThemePreference.Light, section, output);
            if (section == AppSection.Insights)
                insightsLight = hash;
        }

        string dashboardTraffic = await CaptureAsync(session, "dashboard-traffic-light", AppThemePreference.Light,
            AppSection.Dashboard, output, bringIntoViewAutomationId: "dashboard.traffic",
            snapshot: TrafficTestFixtures.ConnectedTrafficSnapshot());
        string dashboardZeroTraffic = await CaptureAsync(session, "dashboard-zero-traffic-light", AppThemePreference.Light,
            AppSection.Dashboard, output, bringIntoViewAutomationId: "dashboard.traffic",
            snapshot: TrafficTestFixtures.ConnectedZeroTrafficSnapshot());
        string insightsTraffic = await CaptureAsync(session, "insights-traffic-light", AppThemePreference.Light,
            AppSection.Insights, output, snapshot: TrafficTestFixtures.ConnectedTrafficSnapshot());
        Assert.NotEqual(light, dashboardTraffic);
        Assert.NotEqual(dashboardTraffic, dashboardZeroTraffic);
        Assert.NotNull(insightsLight);
        Assert.NotEqual(insightsLight, insightsTraffic);

        await CaptureAsync(session, "settings-contrast", AppThemePreference.HighContrast, AppSection.Settings, output);
        await CaptureAsync(
            session,
            "settings-legacy-repair-light",
            AppThemePreference.Light,
            AppSection.Settings,
            output,
            viewModel => viewModel.Settings.EditorText = LegacyCarrierSample,
            "settings.carrier.repairLegacy.notice");
        await CaptureAsync(
            session,
            "settings-carrier-light",
            AppThemePreference.Light,
            AppSection.Settings,
            output,
            viewModel => viewModel.Settings.EditorText = CarrierEditorSample,
            "settings.carrier.editor");
        await CaptureAsync(
            session,
            "settings-carrier-raw-light",
            AppThemePreference.Light,
            AppSection.Settings,
            output,
            viewModel => viewModel.Settings.EditorText = CarrierEditorSample,
            "settings.carrier.raw.admissionKeyEnv");
        await CaptureAsync(
            session,
            "settings-carrier-raw-bottom-light",
            AppThemePreference.Light,
            AppSection.Settings,
            output,
            viewModel => viewModel.Settings.EditorText = CarrierEditorSample,
            "settings.carrier.raw.enableTcpTimestamps");
        await CaptureAsync(
            session,
            "settings-options-light",
            AppThemePreference.Light,
            AppSection.Settings,
            output,
            viewModel => viewModel.Settings.EditorText = CarrierEditorSample,
            "settings.options.ruleSetStore");
        GC.KeepAlive(session);
    }

    private static async Task<string> CaptureAsync(
        HeadlessUnitTestSession session,
        string name,
        AppThemePreference preference,
        AppSection section,
        string? output,
        Action<MainWindowViewModel>? configure = null,
        string? bringIntoViewAutomationId = null,
        DesktopRuntimeSnapshot? snapshot = null)
    {
        return await session.Dispatch(async () =>
        {
            ShellHarness harness = snapshot is null
                ? DesktopFixtures.CreateShell()
                : TrafficTestFixtures.CreateShellWithRuntime(new TrafficRuntimeService(snapshot));
            MainWindowViewModel viewModel = harness.ViewModel;
            viewModel.SelectedItem = viewModel.NavigationItems.Single(item => item.Section == section);
            viewModel.Appearance.SetPreference(preference);
            App.ApplyAppearance(preference);
            MainWindow window = new() { DataContext = viewModel, Width = 1360, Height = 880 };
            window.Show();
            await viewModel.InitializeAsync();
            configure?.Invoke(viewModel);
            await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.ApplicationIdle);
            if (bringIntoViewAutomationId is not null)
            {
                Control target = window.GetVisualDescendants().OfType<Control>().Single(control =>
                    AutomationProperties.GetAutomationId(control) == bringIntoViewAutomationId);
                target.BringIntoView();
                await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.ApplicationIdle);
            }

            WriteableBitmap? frame = window.CaptureRenderedFrame();
            Assert.NotNull(frame);
            Assert.True(frame.PixelSize.Width >= 1300 && frame.PixelSize.Height >= 840,
                "Unexpected headless frame size: " + frame.PixelSize);
            using MemoryStream png = new();
            frame.Save(png, PngBitmapEncoderOptions.Default);
            if (!string.IsNullOrEmpty(output))
            {
                Directory.CreateDirectory(output);
                File.WriteAllBytes(Path.Combine(output, name + ".png"), png.ToArray());
            }
            window.Close();
            await viewModel.Runtime.DisposeAsync();
            return Convert.ToHexString(SHA256.HashData(png.ToArray()));
        }, CancellationToken.None);
    }
}
