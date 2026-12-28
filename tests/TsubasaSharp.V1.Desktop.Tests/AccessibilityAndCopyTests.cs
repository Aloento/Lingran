using System.Reflection;
using System.Xml.Linq;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Desktop.Core.Localization;
using TsubasaSharp.V1.Desktop.Core.Services;
using TsubasaSharp.V1.Desktop.Core.State;
using TsubasaSharp.V1.Desktop.Core.ViewModels;

namespace TsubasaSharp.V1.Desktop.Tests;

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

        Assert.Equal(63, codes.Length);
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
        Assert.Equal("Module navigation", shell.ViewModel.NavigationListName);
        Assert.Equal("JSON configuration files", shell.ViewModel.Settings.FileFilterName);

        shell.ViewModel.ToggleLanguageCommand.Execute(null);

        Assert.Equal("模块导航", shell.ViewModel.NavigationListName);
        Assert.Equal("JSON 配置文件", shell.ViewModel.Settings.FileFilterName);
    }

    [Fact]
    public void Copy_describes_not_measured_values_and_catalog_probeless_checks_honestly()
    {
        foreach (AppLanguage language in Enum.GetValues<AppLanguage>())
        {
            AppLocalizer text = new(language);
            Assert.Contains(text["common.notMeasured"], text["dashboard.metrics.note"]);
            string toolsCopy = string.Join(" ", text["page.tools.description"], text["tools.catalog.note"], text["tools.legend.body"]);
            Assert.DoesNotContain("Unavailable", toolsCopy);
            Assert.DoesNotContain("Indeterminate", toolsCopy);
            Assert.DoesNotContain("不可用", toolsCopy);
            Assert.DoesNotContain("不确定", toolsCopy);
            bool saysNeverRuns = text["tools.stats.engine"].Contains("never", StringComparison.Ordinal)
                || text["tools.stats.engine"].Contains("从不", StringComparison.Ordinal);
            Assert.True(saysNeverRuns);
        }
    }
}

public sealed class AccessibilityResourceTests
{
    private static readonly XNamespace Xaml = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static readonly string[] LightSurfaces =
    [
        "#FFFFFF", "#F7F9FC", "#F8FAFD", "#EEF2F8", "#F3F7FB", "#FFF8E8", "#FDF1F1",
        "#ECF8F2", "#E8EFF8", "#FFF1CE", "#E4F5ED", "#F0F5FB", "#E3F1EC", "#D7ECE4",
    ];

    [Fact]
    public void Shared_small_text_colors_pass_WCAG_AA_on_every_declared_light_surface()
    {
        XDocument styles = LoadUi("Styles/AppStyles.axaml");
        foreach (string selector in new[] { "TextBlock.eyebrow", "TextBlock.caption", "TextBlock.small" })
        {
            string foreground = SetterValue(Style(styles, selector), "Foreground");
            Assert.Equal("#526176", foreground);
            foreach (string surface in LightSurfaces)
            {
                AssertContrastAtLeast(foreground, surface, 4.5, selector);
            }
        }
    }

    [Fact]
    public void Dark_eyebrow_meets_WCAG_AA_over_the_sidebar_and_both_hero_gradient_stops()
    {
        XDocument styles = LoadUi("Styles/AppStyles.axaml");
        string foreground = SetterValue(Style(styles, "TextBlock.eyebrowDark"), "Foreground");
        Assert.Equal("#C4DDF0", foreground);

        XDocument dashboard = LoadUi("Views/DashboardView.axaml");
        string[] stops = dashboard.Descendants()
            .Where(element => element.Name.LocalName == "GradientStop")
            .Select(element => (string?)element.Attribute("Color") ?? throw new InvalidOperationException("Gradient stop without a color."))
            .ToArray();
        Assert.Equal(new[] { "#132B48", "#1D4D5B" }, stops);

        XDocument main = LoadUi("MainWindow.axaml");
        XElement sidebarGrid = main.Descendants().Single(element =>
            element.Name.LocalName == "Grid" && (string?)element.Attribute("ColumnDefinitions") == "312,*");
        XElement sidebar = sidebarGrid.Elements().First();
        Assert.Equal("#0E1B30", (string?)sidebar.Attribute("Background"));

        foreach (string surface in stops.Append("#0E1B30"))
        {
            AssertContrastAtLeast(foreground, surface, 4.5, "TextBlock.eyebrowDark");
        }
    }

    [Fact]
    public void Navigation_rows_have_AA_text_over_every_state_and_a_visible_focus_border()
    {
        XDocument document = LoadUi("MainWindow.axaml");
        string[] stateBackgrounds =
        [
            "#0E1B30",
            SetterValue(Style(document, "ListBoxItem:pointerover /template/ Border#NavRoot"), "Background"),
            SetterValue(Style(document, "ListBoxItem:selected /template/ Border#NavRoot"), "Background"),
            SetterValue(Style(document, "ListBoxItem:selected:pointerover /template/ Border#NavRoot"), "Background"),
        ];
        XElement rowTemplate = document.Descendants().Single(element =>
            element.Name.LocalName == "DataTemplate"
            && (string?)element.Attribute(Xaml + "DataType") == "vm:NavigationItemViewModel");
        foreach (string binding in new[] { "Index", "Title", "Description" })
        {
            XElement block = rowTemplate.Descendants().Single(element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");
            string foreground = (string?)block.Attribute("Foreground")
                ?? throw new InvalidOperationException("Navigation " + binding + " has no explicit foreground.");
            foreach (string background in stateBackgrounds)
            {
                AssertContrastAtLeast(foreground, background, 4.5, "Navigation " + binding);
            }
        }

        string focus = SetterValue(Style(document, "ListBoxItem:focus-visible /template/ Border#NavRoot"), "BorderBrush");
        Assert.Equal("#8CE3D4", focus);
        foreach (string background in stateBackgrounds)
        {
            AssertContrastAtLeast(focus, background, 3.0, "Navigation focus border");
        }

        XElement root = document.Descendants().Single(element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("Name") == "NavRoot");
        Assert.Equal("2", (string?)root.Attribute("BorderThickness"));
        Assert.Equal("Transparent", (string?)root.Attribute("BorderBrush"));
        Assert.Equal("10,8", (string?)root.Attribute("Padding"));
    }

    [Fact]
    public void Snapshot_rows_have_AA_text_over_every_state_and_a_visible_focus_border()
    {
        XDocument document = LoadUi("Views/NodesView.axaml");
        XDocument styles = LoadUi("Styles/AppStyles.axaml");
        string[] stateBackgrounds =
        [
            "#FFFFFF",
            SetterValue(Style(document, "ListBoxItem:pointerover /template/ Border#RowRoot"), "Background"),
            SetterValue(Style(document, "ListBoxItem:selected /template/ Border#RowRoot"), "Background"),
            SetterValue(Style(document, "ListBoxItem:selected:pointerover /template/ Border#RowRoot"), "Background"),
        ];
        foreach (string selector in new[] { "TextBlock.h3", "TextBlock.caption", "TextBlock.small" })
        {
            string foreground = SetterValue(Style(styles, selector), "Foreground");
            foreach (string background in stateBackgrounds)
            {
                AssertContrastAtLeast(foreground, background, 4.5, selector);
            }
        }

        string focus = SetterValue(Style(document, "ListBoxItem:focus-visible /template/ Border#RowRoot"), "BorderBrush");
        Assert.Equal("#075E57", focus);
        foreach (string background in stateBackgrounds)
        {
            AssertContrastAtLeast(focus, background, 3.0, "Snapshot focus border");
        }

        XElement root = document.Descendants().Single(element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("Name") == "RowRoot");
        Assert.Equal("2", (string?)root.Attribute("BorderThickness"));
        Assert.Equal("Transparent", (string?)root.Attribute("BorderBrush"));
        Assert.Equal("4,2", (string?)root.Attribute("Padding"));
    }

    [Fact]
    public void Navigation_snapshot_and_editor_controls_expose_names_help_and_label_associations()
    {
        XDocument main = LoadUi("MainWindow.axaml");
        XElement navigation = ControlByAutomationId(main, "navigation.list");
        Assert.Equal("ListBox", navigation.Name.LocalName);
        Assert.Equal("{Binding NavigationListName}", (string?)navigation.Attribute("AutomationProperties.Name"));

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
        foreach (string binding in new[] { "ResultTitle", "ResultBody", "DiagnosticsEmpty", "FileNoticeText", "FileErrorText" })
        {
            AssertLiveRegion(settings, binding);
        }

        XElement detail = settings.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding CoreDetail}");
        Assert.Equal("{Binding HasCoreDetail}", (string?)detail.Attribute("IsVisible"));
        Assert.Contains("small", (string?)detail.Attribute("Classes") ?? string.Empty);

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
    public void Settings_file_picker_uses_a_localized_json_filter()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "UiSource", "Views", "SettingsView.axaml.cs");
        Assert.True(File.Exists(path), "The UI code-behind source was not copied for static inspection.");
        string code = File.ReadAllText(path);
        Assert.Contains("FileTypeFilter = new[]", code);
        Assert.Contains("new FilePickerFileType(viewModel.FileFilterName)", code);
        Assert.Contains("Patterns = new[] { \"*.json\" }", code);
        Assert.Contains("MimeTypes = new[] { \"application/json\" }", code);
        Assert.Contains("AllowMultiple = false", code);
    }

    private static XDocument LoadUi(string relativePath)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "UiSource", relativePath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(path), "The UI source was not copied for static inspection: " + path);
        return XDocument.Load(path);
    }

    private static XElement Style(XDocument document, string selector) =>
        document.Descendants().Single(element =>
            element.Name.LocalName == "Style" && (string?)element.Attribute("Selector") == selector);

    private static string SetterValue(XElement style, string property) =>
        style.Elements()
            .Where(element => element.Name.LocalName == "Setter" && (string?)element.Attribute("Property") == property)
            .Select(element => (string?)element.Attribute("Value"))
            .Single(value => value is not null)!;

    private static XElement ControlByAutomationId(XDocument document, string automationId) =>
        document.Descendants().Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == automationId);

    private static bool HasXName(XDocument document, string name) =>
        document.Descendants().Any(element => (string?)element.Attribute(Xaml + "Name") == name);

    private static void AssertLiveRegion(XDocument document, string binding)
    {
        XElement block = document.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");
        Assert.Equal("Polite", (string?)block.Attribute("AutomationProperties.LiveSetting"));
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
