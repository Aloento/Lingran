using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Lingran.Config;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;

namespace Lingran.Desktop.Tests;

public sealed class LocalizedDiagnosticsTests
{
    private sealed class FixedValidationService(ClientConfigValidation result) : IClientConfigValidationService
    {
        public ClientConfigValidation Validate(string json) => result;
    }

    [Fact]
    public void Every_public_configuration_error_code_has_a_bilingual_translation()
    {
        string[] codes = typeof(ConfigErrorCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral && field.FieldType == typeof(string))
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToArray();

        Assert.Equal(69, codes.Length);
        Assert.Equal(codes.Length, ConfigDiagnosticTextCatalog.Texts.Count);
        foreach (string code in codes)
        {
            Assert.True(AppLocalizerCatalog.Texts.TryGetValue(code, out LocalizedText? text), code);
            Assert.NotNull(text);
            Assert.False(string.IsNullOrWhiteSpace(text!.English), code);
            Assert.False(string.IsNullOrWhiteSpace(text.Chinese), code);
            Assert.NotEqual(text.English, text.Chinese);
            Assert.True(ConfigDiagnosticTextCatalog.Texts.ContainsKey(code), code);
        }
    }

    [Fact]
    public void Chinese_diagnostic_rows_are_localized_and_keep_the_fixed_core_detail()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        SettingsPageViewModel settings = shell.ViewModel.Settings;
        settings.EditorText = DesktopFixtures.InvalidJsonWithSecretEcho;
        settings.ValidateCommand.Execute(null);

        Assert.Equal(SettingsValidationState.Invalid, settings.State);
        SettingsDiagnosticRow english = settings.DiagnosticRows.Single(row => row.Code == "config.invalid_json");
        Assert.Equal("The JSON document is malformed.", english.Message);
        Assert.False(english.HasCoreDetail);
        Assert.Null(english.CoreDetail);

        shell.ViewModel.ToggleLanguageCommand.Execute(null);
        Assert.Equal(AppLanguage.Chinese, shell.Text.Language);
        SettingsDiagnosticRow chinese = settings.DiagnosticRows.Single(row => row.Code == "config.invalid_json");
        Assert.Equal("JSON 文档格式错误。", chinese.Message);
        Assert.True(chinese.HasCoreDetail);
        Assert.Equal(shell.Text.Format("settings.diagnostics.coreDetail", english.Message), chinese.CoreDetail);

        string rendered = string.Join("\n", settings.DiagnosticRows.Select(row =>
            row.Code + " " + row.Path + " " + row.Message + " " + row.CoreDetail));
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, rendered);

        shell.ViewModel.ToggleLanguageCommand.Execute(null);
        SettingsDiagnosticRow englishAgain = settings.DiagnosticRows.Single(row => row.Code == "config.invalid_json");
        Assert.Equal(english.Message, englishAgain.Message);
        Assert.Null(englishAgain.CoreDetail);
    }

    [Fact]
    public void Unknown_diagnostic_codes_fall_back_to_the_original_detail_without_a_duplicate_field()
    {
        const string code = "vendor.future_code";
        const string detail = "Fixed detail supplied by a future validator.";
        ClientConfigValidation invalid = ClientConfigValidation.Invalid(
            new[] { new ConfigDiagnostic(code, "$.future", detail) });
        AppLocalizer text = new(AppLanguage.Chinese);
        WorkspaceState workspace = new();
        SettingsPageViewModel viewModel = new(
            text, new FixedValidationService(invalid), new LocalConfigFileSource(), workspace);
        viewModel.EditorText = "{}";

        viewModel.ValidateCommand.Execute(null);

        SettingsDiagnosticRow row = viewModel.DiagnosticRows.Single();
        Assert.Equal(code, row.Code);
        Assert.Equal("$.future", row.Path);
        Assert.Equal(detail, row.Message);
        Assert.False(row.HasCoreDetail);
        Assert.Null(row.CoreDetail);
        Assert.False(workspace.HasValidatedConfiguration);
    }

    [Fact]
    public void Shell_exposes_localized_navigation_and_picker_names()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        Assert.Equal("Workspace navigation", shell.ViewModel.NavigationListName);
        Assert.Equal("JSON configuration files", shell.ViewModel.Settings.FileFilterName);

        shell.ViewModel.ToggleLanguageCommand.Execute(null);

        Assert.Equal("工作区导航", shell.ViewModel.NavigationListName);
        Assert.Equal("JSON 配置文件", shell.ViewModel.Settings.FileFilterName);
    }

    [Fact]
    public void Copy_describes_not_measured_values_and_config_diagnostic_limits_honestly()
    {
        foreach (AppLanguage language in Enum.GetValues<AppLanguage>())
        {
            AppLocalizer text = new(language);
            Assert.Contains(language == AppLanguage.English ? "TCP payload" : "TCP 载荷", text["dashboard.metrics.note"]);
            Assert.Contains(language == AppLanguage.English ? "3 seconds" : "3 秒", text["dashboard.metrics.note"]);
            Assert.DoesNotContain(language == AppLanguage.English ? "not measured" : "未测量", text["dashboard.metrics.note"]);
            string boundary = text["tools.runtime.boundary"];
            Assert.Contains(language == AppLanguage.English ? "No network probe" : "不会执行网络探测", boundary);
            Assert.Contains(language == AppLanguage.English ? "OS enforcement" : "系统强制", boundary);
            Assert.Contains(language == AppLanguage.English ? "not passes" : "不视为通过", boundary);
            string toolsCopy = string.Join(" ", text["page.tools.description"], text["tools.catalog.note"], text["tools.legend.body"], boundary);
            if (language == AppLanguage.English)
            {
                Assert.Contains("Unavailable", toolsCopy);
                Assert.Contains("indeterminate", toolsCopy);
            }
            else
            {
                Assert.Contains("不可用", toolsCopy);
                Assert.Contains("无法判定", toolsCopy);
            }
            Assert.DoesNotContain(text["tools.stats.engine"], new[] { "does not run diagnostics" });
            Assert.Contains(language == AppLanguage.English ? "no network probes" : "不发送网络探测", text["tools.stats.engine"]);
        }
    }
}

public sealed class AccessibilityResourceTests
{
    private static readonly XNamespace Xaml = "http://schemas.microsoft.com/winfx/2006/xaml";
    private static readonly string[] Themes = ["Light", "Dark", "HighContrast"];

    private static readonly string[] SurfaceBrushes =
    [
        "FluentCanvasBrush", "FluentSidebarBrush", "FluentLayerBrush", "FluentLayerAltBrush", "FluentSubtleBrush",
        "FluentSurfaceHoverBrush", "FluentSurfacePressedBrush", "FluentSidebarHoverBrush", "FluentSidebarSelectedBrush",
        "FluentSidebarSelectedHoverBrush", "FluentBrandSubtleBrush", "FluentBrandSubtleHoverBrush",
        "FluentWarningBackgroundBrush", "FluentErrorBackgroundBrush", "FluentSuccessBackgroundBrush",
    ];

    [Fact]
    public void App_uses_follow_system_theme_with_light_and_dark_Fluent_palettes()
    {
        XDocument app = LoadUi("App.axaml");
        Assert.Equal("Default", (string?)app.Root!.Attribute("RequestedThemeVariant"));
        Assert.NotNull(app.Descendants().SingleOrDefault(element => element.Name.LocalName == "FluentTheme"));

        XElement lightAccent = app.Descendants().Single(element =>
            element.Name.LocalName == "ColorPaletteResources" && (string?)element.Attribute(Xaml + "Key") == "Light");
        XElement darkAccent = app.Descendants().Single(element =>
            element.Name.LocalName == "ColorPaletteResources" && (string?)element.Attribute(Xaml + "Key") == "Dark");
        Assert.Equal("#0F6CBD", (string?)lightAccent.Attribute("Accent"));
        Assert.Equal("#479EF5", (string?)darkAccent.Attribute("Accent"));
        Assert.Contains(app.Descendants(), element => element.Name.LocalName == "ResourceInclude"
            && ((string?)element.Attribute("Source"))?.EndsWith("Styles/FluentResources.axaml", StringComparison.Ordinal) == true);

        XDocument palette = LoadPalette();
        Assert.Equal(new[] { "Light", "Dark", "HighContrast" }, ThemeKeys(palette));
        Assert.Equal(PaletteKeys(palette, "Light"), PaletteKeys(palette, "Dark"));
        Assert.Equal(PaletteKeys(palette, "Light"), PaletteKeys(palette, "HighContrast"));

        var expected = new Dictionary<string, Dictionary<string, string>>
        {
            ["Light"] = new()
            {
                ["FluentCanvasBrush"] = "#F3F3F3",
                ["FluentSidebarBrush"] = "#F7F7F7",
                ["FluentLayerBrush"] = "#FFFFFF",
                ["FluentSubtleBrush"] = "#FAFAFA",
                ["FluentBrandBrush"] = "#0F6CBD",
                ["FluentTextPrimaryBrush"] = "#1B1B1B",
                ["FluentTextSecondaryBrush"] = "#424242",
                ["FluentTextTertiaryBrush"] = "#5C5C5C",
            },
            ["Dark"] = new()
            {
                ["FluentCanvasBrush"] = "#1C1C1C",
                ["FluentSidebarBrush"] = "#202020",
                ["FluentLayerBrush"] = "#272727",
                ["FluentSubtleBrush"] = "#2D2D2D",
                ["FluentBrandBrush"] = "#479EF5",
                ["FluentTextPrimaryBrush"] = "#FFFFFF",
                ["FluentTextSecondaryBrush"] = "#D6D6D6",
                ["FluentTextTertiaryBrush"] = "#ACACAC",
            },
            ["HighContrast"] = new()
            {
                ["FluentCanvasBrush"] = "#000000",
                ["FluentSidebarBrush"] = "#000000",
                ["FluentLayerBrush"] = "#000000",
                ["FluentSubtleBrush"] = "#000000",
                ["FluentBrandBrush"] = "#FFFF00",
                ["FluentTextPrimaryBrush"] = "#FFFFFF",
                ["FluentTextSecondaryBrush"] = "#FFFFFF",
                ["FluentTextTertiaryBrush"] = "#E6E6E6",
            },
        };
        foreach (string theme in Themes)
        {
            foreach ((string key, string color) in expected[theme])
            {
                Assert.Equal(color, PaletteColor(palette, theme, key));
            }

            AssertContrastAtLeast(PaletteColor(palette, theme, "FluentTextOnBrandBrush"),
                PaletteColor(palette, theme, "FluentBrandFillBrush"), 4.5, theme + " primary button");
        }

        Assert.True(RelativeLuminance(PaletteColor(palette, "Light", "FluentCanvasBrush")) > 0.85);
        Assert.True(RelativeLuminance(PaletteColor(palette, "Light", "FluentLayerBrush")) > 0.95);
        Assert.True(RelativeLuminance(PaletteColor(palette, "Dark", "FluentCanvasBrush")) < 0.05);
        Assert.True(RelativeLuminance(PaletteColor(palette, "Dark", "FluentLayerBrush")) < 0.05);
        Assert.True(RelativeLuminance(PaletteColor(palette, "HighContrast", "FluentCanvasBrush")) < 0.05);
        Assert.True(RelativeLuminance(PaletteColor(palette, "HighContrast", "FluentLayerBrush")) < 0.05);
    }

    [Fact]
    public void Shared_text_colors_pass_WCAG_AA_on_every_declared_surface_in_both_themes()
    {
        XDocument styles = LoadUi("Styles/AppStyles.axaml");
        XDocument palette = LoadPalette();

        foreach (string theme in Themes)
        {
            string tertiary = PaletteColor(palette, theme, "FluentTextTertiaryBrush");
            foreach (string selector in new[] { "TextBlock.eyebrow", "TextBlock.muted", "TextBlock.caption", "TextBlock.small" })
            {
                Assert.Equal(tertiary, ResolveColor(palette, theme, SetterValue(Style(styles, selector), "Foreground")));
            }

            foreach (string foregroundKey in new[]
                     {
                         "FluentTextPrimaryBrush", "FluentTextSecondaryBrush", "FluentTextTertiaryBrush",
                     })
            {
                string foreground = PaletteColor(palette, theme, foregroundKey);
                foreach (string surface in SurfaceBrushes)
                {
                    AssertContrastAtLeast(foreground, PaletteColor(palette, theme, surface), 4.5,
                        theme + " " + foregroundKey + " on " + surface);
                }
            }
        }
    }

    [Fact]
    public void High_contrast_uses_black_surfaces_yellow_brand_and_7_to_1_text_and_focus_contrast()
    {
        XDocument palette = LoadPalette();
        foreach (string foregroundKey in new[]
                 {
                     "FluentTextPrimaryBrush", "FluentTextSecondaryBrush", "FluentTextTertiaryBrush",
                 })
        {
            string foreground = PaletteColor(palette, "HighContrast", foregroundKey);
            foreach (string surface in SurfaceBrushes)
            {
                AssertContrastAtLeast(foreground, PaletteColor(palette, "HighContrast", surface), 7.0,
                    "HighContrast " + foregroundKey + " on " + surface);
            }
        }

        foreach (string surface in SurfaceBrushes)
        {
            AssertContrastAtLeast(PaletteColor(palette, "HighContrast", "FluentFocusBrush"),
                PaletteColor(palette, "HighContrast", surface), 7.0, "HighContrast focus on " + surface);
        }

        foreach ((string foreground, string background, string label) in new[]
                 {
                     ("FluentBrandTextBrush", "FluentBrandSubtleBrush", "brand badge"),
                     ("FluentWarningForegroundBrush", "FluentWarningBackgroundBrush", "warning"),
                     ("FluentErrorForegroundBrush", "FluentErrorBackgroundBrush", "error"),
                     ("FluentSuccessForegroundBrush", "FluentSuccessBackgroundBrush", "success"),
                 })
        {
            AssertContrastAtLeast(PaletteColor(palette, "HighContrast", foreground),
                PaletteColor(palette, "HighContrast", background), 7.0, "HighContrast " + label);
        }

        foreach (string fill in new[] { "FluentBrandFillBrush", "FluentBrandFillHoverBrush", "FluentBrandFillPressedBrush" })
        {
            AssertContrastAtLeast(PaletteColor(palette, "HighContrast", "FluentTextOnBrandBrush"),
                PaletteColor(palette, "HighContrast", fill), 7.0, "HighContrast label on " + fill);
        }

        Assert.Equal("#FFFF00", PaletteColor(palette, "HighContrast", "FluentBrandBrush"));
    }

    [Fact]
    public void Hero_and_sidebar_copy_passes_WCAG_AA_in_both_themes()
    {
        XDocument styles = LoadUi("Styles/AppStyles.axaml");
        XDocument palette = LoadPalette();
        XDocument main = LoadUi("MainWindow.axaml");
        XDocument dashboard = LoadUi("Views/DashboardView.axaml");

        XElement sidebarBorder = ElementWithClass(main, "Border", "sidebar");
        Assert.Equal("{Binding NavWidth}", (string?)sidebarBorder.Attribute("Width"));
        XElement heroBorder = ElementWithClass(dashboard, "Border", "hero");
        Assert.Equal("{DynamicResource FluentHeroBackgroundBrush}",
            SetterValue(Style(styles, "Border.hero"), "Background"));
        Assert.Null(heroBorder.Attribute("Background"));

        XElement stateBlock = dashboard.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding ConnectionState}");
        Assert.Contains("heroTitle", Classes(stateBlock));
        XElement detailBlock = dashboard.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding ConnectionDetail}");
        Assert.Contains("body", Classes(detailBlock));

        foreach (string theme in Themes)
        {
            string eyebrow = ResolveColor(palette, theme, SetterValue(Style(styles, "TextBlock.eyebrowBrand"), "Foreground"));
            string plainEyebrow = ResolveColor(palette, theme, SetterValue(Style(styles, "TextBlock.eyebrow"), "Foreground"));
            string title = ResolveColor(palette, theme, SetterValue(Style(styles, "TextBlock.heroTitle"), "Foreground"));
            string detail = ResolveColor(palette, theme, SetterValue(Style(styles, "TextBlock.body"), "Foreground"));
            string[] stops = PaletteGradientStops(palette, theme, "FluentHeroBackgroundBrush");
            string[] expectedStops = theme switch
            {
                "Light" => ["#FFFFFF", "#EAF3FC"],
                "Dark" => ["#26313C", "#1D242B"],
                _ => ["#000000", "#000000"],
            };
            Assert.Equal(expectedStops, stops);

            foreach (string stop in stops)
            {
                AssertContrastAtLeast(eyebrow, stop, 4.5, theme + " brand eyebrow on hero");
                AssertContrastAtLeast(plainEyebrow, stop, 4.5, theme + " eyebrow on hero");
                AssertContrastAtLeast(title, stop, 4.5, theme + " hero title");
                AssertContrastAtLeast(detail, stop, 4.5, theme + " hero detail");
            }

            string sidebar = ResolveColor(palette, theme, SetterValue(Style(styles, "Border.sidebar"), "Background"));
            Assert.Equal(PaletteColor(palette, theme, "FluentSidebarBrush"), sidebar);
            foreach (string foreground in new[] { eyebrow, title, detail, plainEyebrow })
            {
                AssertContrastAtLeast(foreground, sidebar, 4.5, theme + " sidebar copy");
            }

            AssertContrastAtLeast(eyebrow, PaletteColor(palette, theme, "FluentCanvasBrush"), 4.5,
                theme + " page brand eyebrow on canvas");
        }
    }

    [Fact]
    public void Status_badges_and_notices_use_AA_foregrounds_in_both_themes()
    {
        XDocument palette = LoadPalette();
        (string Foreground, string Background, string Label)[] roles =
        [
            ("FluentBrandTextBrush", "FluentBrandSubtleBrush", "Brand badge"),
            ("FluentWarningForegroundBrush", "FluentWarningBackgroundBrush", "Warning badge"),
            ("FluentErrorForegroundBrush", "FluentErrorBackgroundBrush", "Error notice"),
            ("FluentSuccessForegroundBrush", "FluentSuccessBackgroundBrush", "Success notice"),
        ];

        foreach (string theme in Themes)
        {
            foreach ((string foreground, string background, string label) in roles)
            {
                AssertContrastAtLeast(PaletteColor(palette, theme, foreground),
                    PaletteColor(palette, theme, background), 4.5, theme + " " + label);
            }

            foreach (string fill in new[] { "FluentBrandFillBrush", "FluentBrandFillHoverBrush", "FluentBrandFillPressedBrush" })
            {
                AssertContrastAtLeast(PaletteColor(palette, theme, "FluentTextOnBrandBrush"),
                    PaletteColor(palette, theme, fill), 4.5, theme + " label on " + fill);
            }

            AssertContrastAtLeast(PaletteColor(palette, theme, "FluentFocusBrush"),
                PaletteColor(palette, theme, "FluentSidebarBrush"), 3.0, theme + " focus against sidebar");
        }
    }

    [Fact]
    public void Navigation_rows_have_AA_text_over_every_state_in_both_themes_and_a_visible_focus_border()
    {
        XDocument styles = LoadUi("Styles/AppStyles.axaml");
        XDocument main = LoadUi("MainWindow.axaml");
        XDocument palette = LoadPalette();

        foreach (string theme in Themes)
        {
            string[] stateBackgrounds =
            [
                PaletteColor(palette, theme, "FluentSidebarBrush"),
                ResolveColor(palette, theme, SetterValue(Style(styles,
                    "ListBox.nav ListBoxItem:pointerover /template/ Border#NavRoot"), "Background")),
                ResolveColor(palette, theme, SetterValue(Style(styles,
                    "ListBox.nav ListBoxItem:selected /template/ Border#NavRoot"), "Background")),
                ResolveColor(palette, theme, SetterValue(Style(styles,
                    "ListBox.nav ListBoxItem:selected:pointerover /template/ Border#NavRoot"), "Background")),
            ];
            Assert.Equal(new[]
            {
                PaletteColor(palette, theme, "FluentSidebarBrush"),
                PaletteColor(palette, theme, "FluentSidebarHoverBrush"),
                PaletteColor(palette, theme, "FluentSidebarSelectedBrush"),
                PaletteColor(palette, theme, "FluentSidebarSelectedHoverBrush"),
            }, stateBackgrounds);

            string[] neutralText =
            [
                ResolveColor(palette, theme, SetterValue(Style(styles, "TextBlock.navTitle"), "Foreground")),
                ResolveColor(palette, theme, SetterValue(Style(styles, "TextBlock.navSubtitle"), "Foreground")),
                ResolveColor(palette, theme, SetterValue(Style(styles, "TextBlock.navIndex"), "Foreground")),
            ];
            foreach (string background in stateBackgrounds.Take(2))
            {
                foreach (string foreground in neutralText)
                {
                    AssertContrastAtLeast(foreground, background, 4.5, theme + " neutral navigation text");
                }
            }

            string selectedText = PaletteColor(palette, theme, "FluentBrandTextBrush");
            foreach (string selector in new[]
                     {
                         "ListBox.nav ListBoxItem:selected TextBlock.navTitle",
                         "ListBox.nav ListBoxItem:selected TextBlock.navSubtitle",
                         "ListBox.nav ListBoxItem:selected TextBlock.navIndex",
                     })
            {
                Assert.Equal(selectedText, ResolveColor(palette, theme, SetterValue(Style(styles, selector), "Foreground")));
            }

            foreach (string background in stateBackgrounds.Skip(2))
            {
                AssertContrastAtLeast(selectedText, background, 4.5, theme + " selected navigation text");
            }

            string focus = ResolveColor(palette, theme, SetterValue(Style(styles,
                "ListBox.nav ListBoxItem:focus-visible /template/ Border#NavRoot"), "BorderBrush"));
            Assert.Equal(PaletteColor(palette, theme, "FluentFocusBrush"), focus);
            foreach (string background in stateBackgrounds)
            {
                AssertContrastAtLeast(focus, background, 3.0, theme + " navigation focus border");
            }
        }

        XElement root = styles.Descendants().Single(element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("Name") == "NavRoot");
        Assert.Null(root.Attribute("BorderThickness"));
        XElement rootDefaults = Style(styles, "ListBox.nav ListBoxItem /template/ Border#NavRoot");
        Assert.Equal("2", SetterValue(rootDefaults, "BorderThickness"));
        Assert.Equal("Transparent", SetterValue(rootDefaults, "BorderBrush"));
        Assert.Equal("0", SetterValue(Style(styles, "ListBox.nav ListBoxItem /template/ Border#NavIndicator"), "Opacity"));
        Assert.Equal("1", SetterValue(Style(styles, "ListBox.nav ListBoxItem:selected /template/ Border#NavIndicator"), "Opacity"));
        XElement overlay = Style(styles, "ListBox.nav ListBoxItem:selected /template/ ContentPresenter#PART_ContentPresenter");
        Assert.Equal("Transparent", SetterValue(overlay, "Background"));
        Assert.Equal("1", SetterValue(overlay, "Opacity"));

        XElement template = main.Descendants().Single(element =>
            element.Name.LocalName == "DataTemplate"
            && (string?)element.Attribute(Xaml + "DataType") == "vm:NavigationItemViewModel"
            && element.Descendants().Any(child => Classes(child).Contains("navTitle")));
        foreach (string binding in new[] { "Index", "Title", "Description" })
        {
            Assert.Contains(template.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");
        }
    }

    [Fact]
    public void Snapshot_rows_have_AA_text_over_every_state_in_both_themes_and_a_visible_focus_border()
    {
        XDocument styles = LoadUi("Styles/AppStyles.axaml");
        XDocument palette = LoadPalette();

        foreach (string theme in Themes)
        {
            string[] stateBackgrounds =
            [
                PaletteColor(palette, theme, "FluentLayerBrush"),
                ResolveColor(palette, theme, SetterValue(Style(styles,
                    "ListBox.snapshots ListBoxItem:pointerover /template/ Border#RowRoot"), "Background")),
                ResolveColor(palette, theme, SetterValue(Style(styles,
                    "ListBox.snapshots ListBoxItem:selected /template/ Border#RowRoot"), "Background")),
                ResolveColor(palette, theme, SetterValue(Style(styles,
                    "ListBox.snapshots ListBoxItem:selected:pointerover /template/ Border#RowRoot"), "Background")),
            ];
            Assert.Equal(new[]
            {
                PaletteColor(palette, theme, "FluentLayerBrush"),
                PaletteColor(palette, theme, "FluentSurfaceHoverBrush"),
                PaletteColor(palette, theme, "FluentBrandSubtleBrush"),
                PaletteColor(palette, theme, "FluentBrandSubtleHoverBrush"),
            }, stateBackgrounds);

            foreach (string selector in new[] { "TextBlock.h3", "TextBlock.caption", "TextBlock.small" })
            {
                string foreground = ResolveColor(palette, theme, SetterValue(Style(styles, selector), "Foreground"));
                foreach (string background in stateBackgrounds)
                {
                    AssertContrastAtLeast(foreground, background, 4.5, theme + " snapshot " + selector);
                }
            }

            string focus = ResolveColor(palette, theme, SetterValue(Style(styles,
                "ListBox.snapshots ListBoxItem:focus-visible /template/ Border#RowRoot"), "BorderBrush"));
            Assert.Equal(PaletteColor(palette, theme, "FluentFocusBrush"), focus);
            foreach (string background in stateBackgrounds)
            {
                AssertContrastAtLeast(focus, background, 3.0, theme + " snapshot focus border");
            }
        }

        XElement root = styles.Descendants().Single(element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("Name") == "RowRoot");
        Assert.Null(root.Attribute("BorderThickness"));
        XElement rootDefaults = Style(styles, "ListBox.snapshots ListBoxItem /template/ Border#RowRoot");
        Assert.Equal("2", SetterValue(rootDefaults, "BorderThickness"));
        Assert.Equal("Transparent", SetterValue(rootDefaults, "BorderBrush"));
        XElement overlay = Style(styles, "ListBox.snapshots ListBoxItem:selected /template/ ContentPresenter#PART_ContentPresenter");
        Assert.Equal("Transparent", SetterValue(overlay, "Background"));
    }

    [Fact]
    public void Palette_resources_are_dynamic_and_declared_for_both_themes()
    {
        XDocument palette = LoadPalette();
        string[] files =
        [
            "Styles/AppStyles.axaml", "App.axaml", "MainWindow.axaml",
            "Views/DashboardView.axaml", "Views/NetworkView.axaml", "Views/NodesView.axaml",
            "Views/PolicyView.axaml", "Views/InsightsView.axaml", "Views/ToolsView.axaml",
            "Views/SettingsView.axaml", "Views/CarrierContractView.axaml",
        ];

        foreach (string file in files)
        {
            XDocument document = LoadUi(file);
            foreach (XAttribute attribute in document.Descendants().Attributes())
            {
                foreach (Match match in Regex.Matches(attribute.Value, @"\{(StaticResource|DynamicResource) (Fluent\w+)\}"))
                {
                    string kind = match.Groups[1].Value;
                    string key = match.Groups[2].Value;
                    Assert.True(kind == "DynamicResource", file + " uses static palette resource " + key);
                    foreach (string theme in Themes)
                    {
                        Assert.True(PaletteContains(palette, theme, key), file + " references undeclared " + key + " in " + theme);
                    }
                }
            }
        }
    }

    [Fact]
    public void Localized_copy_and_ui_markup_do_not_expose_retired_exit_profiles()
    {
        string[] retired = ["http3Exit", "http3-exit", "u2Look", "lookProfile", "HTTP/3"];
        foreach ((string key, LocalizedText text) in AppLocalizerCatalog.Texts)
        {
            foreach (string value in new[] { text.English, text.Chinese })
            {
                foreach (string token in retired)
                {
                    Assert.False(value.Contains(token, StringComparison.OrdinalIgnoreCase), key + " still mentions " + token);
                }
            }
        }

        string uiRoot = Path.Combine(AppContext.BaseDirectory, "UiSource");
        string[] markup = Directory.EnumerateFiles(uiRoot, "*.axaml", SearchOption.AllDirectories).ToArray();
        Assert.NotEmpty(markup);
        foreach (string file in markup)
        {
            string content = File.ReadAllText(file);
            foreach (string token in retired)
            {
                Assert.False(content.Contains(token, StringComparison.OrdinalIgnoreCase),
                    Path.GetRelativePath(uiRoot, file) + " still mentions " + token);
            }
        }
    }

    [Fact]
    public void Navigation_snapshot_and_editor_controls_expose_names_help_and_label_associations()
    {
        XDocument main = LoadUi("MainWindow.axaml");
        XElement navigation = ControlByAutomationId(main, "navigation.list");
        Assert.Equal("ListBox", navigation.Name.LocalName);
        Assert.Equal("{Binding NavigationListName}", (string?)navigation.Attribute("AutomationProperties.Name"));
        Assert.Equal("ListBox", ControlByAutomationId(main, "navigation.rail").Name.LocalName);

        Assert.Equal("{Binding NavToggleText}", (string?)ControlByAutomationId(main, "shell.nav.toggle")
            .Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding LanguageToggleHint}", (string?)ControlByAutomationId(main, "shell.language")
            .Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding AppearanceLabel}", (string?)ControlByAutomationId(main, "shell.appearance")
            .Attribute("AutomationProperties.Name"));
        Assert.NotNull(ControlByAutomationId(main, "shell.topbar"));
        Assert.NotNull(ControlByAutomationId(main, "shell.connection"));
        Assert.NotNull(ControlByAutomationId(main, "shell.hostBanner"));

        XDocument nodes = LoadUi("Views/NodesView.axaml");
        XElement snapshots = ControlByAutomationId(nodes, "nodes.snapshots.list");
        Assert.Equal("ListBox", snapshots.Name.LocalName);
        Assert.Equal("{Binding ListTitle}", (string?)snapshots.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding SnapshotsNote}", (string?)snapshots.Attribute("AutomationProperties.HelpText"));

        XElement importEditor = ControlByAutomationId(nodes, "nodes.import.editor");
        Assert.Equal("TextBox", importEditor.Name.LocalName);
        Assert.Equal("{Binding ImportInputLabel}", (string?)importEditor.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding ImportNote}", (string?)importEditor.Attribute("AutomationProperties.HelpText"));
        Assert.Equal("{Binding #ImportInputLabel}", (string?)importEditor.Attribute("AutomationProperties.LabeledBy"));
        Assert.True(HasXName(nodes, "ImportInputLabel"));

        XDocument settings = LoadUi("Views/SettingsView.axaml");
        XElement editor = ControlByAutomationId(settings, "settings.editor");
        Assert.Equal("TextBox", editor.Name.LocalName);
        Assert.Equal("{Binding EditorLabel}", (string?)editor.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding EditorHelp}", (string?)editor.Attribute("AutomationProperties.HelpText"));
        Assert.Equal("{Binding #EditorLabel}", (string?)editor.Attribute("AutomationProperties.LabeledBy"));
        Assert.True(HasXName(settings, "EditorLabel"));
    }

    [Fact]
    public void Results_errors_and_loading_states_are_polite_live_regions()
    {
        XDocument settings = LoadUi("Views/SettingsView.axaml");
        foreach (string binding in new[] { "ResultTitle", "ResultBody", "DiagnosticsEmpty", "FileNoticeText", "FileErrorText",
            "ImportNoticeText", "ImportErrorText", "ImportPreviewTitle" })
        {
            AssertLiveRegion(settings, binding);
        }

        XElement[] details = settings.Descendants().Where(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding CoreDetail}").ToArray();
        Assert.NotEmpty(details);
        foreach (XElement detail in details)
        {
            Assert.Equal("{Binding HasCoreDetail}", (string?)detail.Attribute("IsVisible"));
            Assert.Contains("small", (string?)detail.Attribute("Classes") ?? string.Empty);
        }

        XDocument nodes = LoadUi("Views/NodesView.axaml");
        foreach (string binding in new[]
                 {
                     "LoadingText", "LoadErrorText", "EmptyText", "ImportNoticeText",
                     "PreviewSuccessText", "PreviewErrorText", "PreviewCredentialsNote",
                 })
        {
            AssertLiveRegion(nodes, binding);
        }
    }

    [Fact]
    public void Appearance_segments_push_native_selection_changes_back_to_the_view_model()
    {
        XDocument main = LoadUi("MainWindow.axaml");
        XElement appearance = ControlByAutomationId(main, "shell.appearance");
        string?[] bindings = appearance.Descendants()
            .Where(element => element.Name.LocalName == "RadioButton")
            .Select(element => (string?)element.Attribute("IsChecked"))
            .ToArray();
        Assert.Equal(4, bindings.Length);
        Assert.Contains("{Binding IsSystemTheme, Mode=TwoWay}", bindings);
        Assert.Contains("{Binding IsLightTheme, Mode=TwoWay}", bindings);
        Assert.Contains("{Binding IsDarkTheme, Mode=TwoWay}", bindings);
        Assert.Contains("{Binding IsHighContrastTheme, Mode=TwoWay}", bindings);
    }

    [Fact]
    public void Settings_file_picker_uses_a_localized_json_filter()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "UiSource", "Services", "AvaloniaConfigImportPlatform.cs");
        Assert.True(File.Exists(path), "The UI code-behind source was not copied for static inspection.");
        string code = File.ReadAllText(path);
        Assert.Contains("FileTypeFilter = new[]", code);
        Assert.Contains("new FilePickerFileType(filterName)", code);
        Assert.Contains("Patterns = new[] { \"*.json\" }", code);
        Assert.Contains("MimeTypes = new[] { \"application/json\" }", code);
        Assert.Contains("AllowMultiple = false", code);
        Assert.Contains("topLevel.StorageProvider.OpenFilePickerAsync", code);
        Assert.Contains("clipboard.TryGetTextAsync()", code);
    }

    private static XDocument LoadUi(string relativePath)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "UiSource", relativePath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(path), "The UI source was not copied for static inspection: " + path);
        return XDocument.Load(path);
    }

    private static XDocument LoadPalette() => LoadUi("Styles/FluentResources.axaml");

    private static XElement Style(XDocument document, string selector) =>
        document.Descendants().Single(element =>
            element.Name.LocalName == "Style" && (string?)element.Attribute("Selector") == selector);

    private static string SetterValue(XElement style, string property) =>
        style.Elements()
            .Where(element => element.Name.LocalName == "Setter" && (string?)element.Attribute("Property") == property)
            .Select(element => (string?)element.Attribute("Value"))
            .Single(value => value is not null)!;

    private static XElement ElementWithClass(XDocument document, string name, string cssClass) =>
        document.Descendants().Single(element =>
            element.Name.LocalName == name && Classes(element).Contains(cssClass));

    private static string[] Classes(XElement element) =>
        ((string?)element.Attribute("Classes") ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);

    private static string[] ThemeKeys(XDocument palette) =>
        palette.Descendants()
            .Where(element => element.Name.LocalName == "ResourceDictionary" && element.Attribute(Xaml + "Key") is not null)
            .Select(element => DisplayThemeKey((string)element.Attribute(Xaml + "Key")!))
            .ToArray();

    private static string ThemeKey(string theme) =>
        theme == "HighContrast" ? "{x:Static local:App.HighContrastVariant}" : theme;

    private static string DisplayThemeKey(string key) =>
        key == "{x:Static local:App.HighContrastVariant}" ? "HighContrast" : key;

    private static XElement Theme(XDocument palette, string theme) =>
        palette.Descendants().Single(element =>
            element.Name.LocalName == "ResourceDictionary" && (string?)element.Attribute(Xaml + "Key") == ThemeKey(theme));

    private static string[] PaletteKeys(XDocument palette, string theme) =>
        Theme(palette, theme).Elements()
            .Select(element => (string?)element.Attribute(Xaml + "Key"))
            .OfType<string>()
            .Order(StringComparer.Ordinal)
            .ToArray();

    private static bool PaletteContains(XDocument palette, string theme, string key) =>
        Theme(palette, theme).Elements().Any(element => (string?)element.Attribute(Xaml + "Key") == key);

    private static string PaletteColor(XDocument palette, string theme, string resourceKey)
    {
        XElement brush = Theme(palette, theme).Elements().Single(element =>
            element.Name.LocalName == "SolidColorBrush" && (string?)element.Attribute(Xaml + "Key") == resourceKey);
        string color = (string?)brush.Attribute("Color") ?? throw new InvalidOperationException("Palette brush has no color: " + resourceKey);
        Assert.Matches("^#[0-9A-F]{6}$", color);
        return color;
    }

    private static string[] PaletteGradientStops(XDocument palette, string theme, string resourceKey)
    {
        XElement gradient = Theme(palette, theme).Elements().Single(element =>
            element.Name.LocalName == "LinearGradientBrush" && (string?)element.Attribute(Xaml + "Key") == resourceKey);
        string[] stops = gradient.Descendants()
            .Where(element => element.Name.LocalName == "GradientStop")
            .Select(element => (string?)element.Attribute("Color") ?? throw new InvalidOperationException("Gradient stop without color."))
            .ToArray();
        Assert.NotEmpty(stops);
        return stops;
    }

    private static string ResolveColor(XDocument palette, string theme, string value)
    {
        foreach (string prefix in new[] { "{StaticResource ", "{DynamicResource " })
        {
            if (value.StartsWith(prefix, StringComparison.Ordinal) && value.EndsWith('}'))
            {
                return PaletteColor(palette, theme, value[prefix.Length..^1]);
            }
        }

        Assert.Matches("^#[0-9A-F]{6}$", value);
        return value;
    }

    private static XElement ControlByAutomationId(XDocument document, string automationId) =>
        document.Descendants().Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == automationId);

    private static bool HasXName(XDocument document, string name) =>
        document.Descendants().Any(element => (string?)element.Attribute(Xaml + "Name") == name);

    private static void AssertLiveRegion(XDocument document, string binding)
    {
        XElement[] blocks = document.Descendants()
            .Where(element => element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}")
            .ToArray();
        Assert.NotEmpty(blocks);
        Assert.All(blocks, block => Assert.Equal("Polite", (string?)block.Attribute("AutomationProperties.LiveSetting")));
    }

    private static void AssertContrastAtLeast(string foreground, string background, double minimum, string context)
    {
        double ratio = Contrast(foreground, background);
        Assert.True(ratio >= minimum,
            $"{context}: {foreground} on {background} is {ratio:F2}:1, expected at least {minimum:F1}:1.");
    }

    private static double Contrast(string foreground, string background)
    {
        double first = RelativeLuminance(foreground);
        double second = RelativeLuminance(background);
        return (Math.Max(first, second) + 0.05) / (Math.Min(first, second) + 0.05);
    }

    private static double RelativeLuminance(string color)
    {
        if (color.Length != 7 || color[0] != '#')
        {
            throw new InvalidOperationException("Expected a #RRGGBB color: " + color);
        }

        int red = Convert.ToInt32(color.Substring(1, 2), 16);
        int green = Convert.ToInt32(color.Substring(3, 2), 16);
        int blue = Convert.ToInt32(color.Substring(5, 2), 16);
        return 0.2126 * LinearChannel(red) + 0.7152 * LinearChannel(green) + 0.0722 * LinearChannel(blue);
    }

    private static double LinearChannel(int value)
    {
        double channel = value / 255.0;
        return channel <= 0.04045 ? channel / 12.92 : Math.Pow((channel + 0.055) / 1.055, 2.4);
    }
}
