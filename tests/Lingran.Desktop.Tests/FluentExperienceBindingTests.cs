using System.Xml.Linq;

namespace Lingran.Desktop.Tests;

/// <summary>Static XAML assertions for the Fluent command bar, progress feedback, runtime options and diagnostics surfaces.</summary>
public sealed class FluentExperienceBindingTests
{
    private static readonly XNamespace Xaml = "http://schemas.microsoft.com/winfx/2006/xaml";

    [Fact]
    public void Shell_exposes_command_bar_shortcuts_progress_and_state_coloured_status()
    {
        XDocument main = LoadUi("MainWindow.axaml");
        XElement[] keyBindings = main.Descendants().Where(element => element.Name.LocalName == "KeyBinding").ToArray();
        Assert.Equal(10, keyBindings.Length);
        (string Gesture, string Command, string? Parameter)[] expected =
        [
            ("Ctrl+D1", "{Binding NavigateCommand}", "Dashboard"),
            ("Ctrl+D2", "{Binding NavigateCommand}", "Network"),
            ("Ctrl+D3", "{Binding NavigateCommand}", "Nodes"),
            ("Ctrl+D4", "{Binding NavigateCommand}", "Policy"),
            ("Ctrl+D5", "{Binding NavigateCommand}", "Insights"),
            ("Ctrl+D6", "{Binding NavigateCommand}", "Tools"),
            ("Ctrl+D7", "{Binding NavigateCommand}", "Settings"),
            ("Ctrl+B", "{Binding ToggleSidebarCommand}", null),
            ("F5", "{Binding RefreshRuntimeCommand}", null),
            ("Ctrl+Enter", "{Binding Runtime.ConnectCommand}", null),
        ];
        foreach ((string gesture, string command, string? parameter) in expected)
        {
            XElement binding = keyBindings.Single(element => (string?)element.Attribute("Gesture") == gesture);
            Assert.Equal(command, (string?)binding.Attribute("Command"));
            Assert.Equal(parameter, (string?)binding.Attribute("CommandParameter"));
        }

        XElement bar = ControlByAutomationId(main, "shell.commandBar");
        Assert.Equal("Border", bar.Name.LocalName);
        Assert.Equal("{Binding RuntimeCommandsLabel}", (string?)bar.Attribute("AutomationProperties.Name"));

        XElement connect = ControlByAutomationId(main, "shell.connect");
        Assert.Equal("Button", connect.Name.LocalName);
        Assert.Equal("{Binding Runtime.ConnectCommand}", (string?)connect.Attribute("Command"));
        Assert.Equal("{Binding Runtime.CanConnect}", (string?)connect.Attribute("IsVisible"));
        Assert.Equal("{Binding Runtime.ConnectText}", (string?)connect.Attribute("AutomationProperties.Name"));

        XElement disconnect = ControlByAutomationId(main, "shell.disconnect");
        Assert.Equal("{Binding Runtime.DisconnectCommand}", (string?)disconnect.Attribute("Command"));
        Assert.Equal("{Binding Runtime.CanDisconnect}", (string?)disconnect.Attribute("IsVisible"));

        XElement cancel = ControlByAutomationId(main, "shell.cancel");
        Assert.Equal("{Binding Runtime.CancelCommand}", (string?)cancel.Attribute("Command"));
        Assert.Equal("{Binding Runtime.CanCancel}", (string?)cancel.Attribute("IsVisible"));

        XElement progress = bar.Descendants().Single(element => element.Name.LocalName == "ProgressBar");
        Assert.Equal("True", (string?)progress.Attribute("IsIndeterminate"));
        Assert.Equal("{Binding ShowBusyAnimation}", (string?)progress.Attribute("IsVisible"));
        Assert.Equal("{Binding Runtime.StateText}", (string?)progress.Attribute("AutomationProperties.Name"));

        XElement refresh = ControlByAutomationId(main, "shell.refresh");
        Assert.Equal("Button", refresh.Name.LocalName);
        Assert.Equal("{Binding RefreshRuntimeCommand}", (string?)refresh.Attribute("Command"));
        Assert.Equal("{Binding RefreshText}", (string?)refresh.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding RefreshTooltip}", (string?)refresh.Attribute("AutomationProperties.HelpText"));
        Assert.Equal("{Binding RefreshTooltip}", (string?)refresh.Attribute("ToolTip.Tip"));
        Assert.Equal("F5", (string?)refresh.Attribute("AutomationProperties.AcceleratorKey"));
        Assert.Null(refresh.Attribute("IsVisible"));
        Assert.Equal("{Binding ConnectTooltip}", (string?)connect.Attribute("ToolTip.Tip"));
        Assert.Equal("{Binding DisconnectTooltip}", (string?)disconnect.Attribute("ToolTip.Tip"));
        Assert.Equal("{Binding CancelTooltip}", (string?)cancel.Attribute("ToolTip.Tip"));
        Assert.Equal("Ctrl+Enter", (string?)connect.Attribute("AutomationProperties.AcceleratorKey"));
        Assert.True(bar.Descendants().Count(element => element.Name.LocalName == "Border"
            && ((string?)element.Attribute("Classes") ?? string.Empty).Split(' ').Contains("commandDivider")) >= 2);

        XElement hint = main.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding ShortcutsHint}");
        Assert.Equal("{Binding ShowShortcutsHint}", (string?)hint.Attribute("IsVisible"));

        XElement reducedNote = main.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding ReducedMotionNote}");
        Assert.Equal("{Binding ShowBusyStatic}", (string?)reducedNote.Attribute("IsVisible"));
        Assert.Equal("Polite", (string?)reducedNote.Attribute("AutomationProperties.LiveSetting"));

        (string Binding, string Brush)[] statusIndicators =
        [
            ("IsRuntimeBusy", "FluentWarningAccentBrush"),
            ("IsRuntimeConnected", "FluentSuccessAccentBrush"),
            ("IsRuntimeFailed", "FluentErrorAccentBrush"),
            ("IsRuntimeIdle", "FluentTextTertiaryBrush"),
        ];
        XElement pill = ControlByAutomationId(main, "shell.connection");
        Assert.Equal("{Binding ConnectionStatusAccessibleText}", (string?)pill.Attribute("AutomationProperties.Name"));
        XElement stateText = pill.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding ConnectionStateText}");
        Assert.Equal("Polite", (string?)stateText.Attribute("AutomationProperties.LiveSetting"));
        foreach ((string binding, string brush) in statusIndicators)
        {
            XElement ellipse = pill.Descendants().Single(element =>
                element.Name.LocalName == "Ellipse" && (string?)element.Attribute("IsVisible") == "{Binding " + binding + "}");
            Assert.Equal("{DynamicResource " + brush + "}", (string?)ellipse.Attribute("Fill"));
        }

        XElement logo = main.Descendants().Single(element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("AutomationProperties.Name") == "{Binding AppName}");
        XElement logoText = logo.Descendants().Single(element => element.Name.LocalName == "TextBlock");
        Assert.Equal("L", (string?)logoText.Attribute("Text"));
    }

    [Fact]
    public void Busy_pages_show_indeterminate_progress_and_settings_exposes_validated_runtime_options()
    {
        XDocument dashboard = LoadUi("Views/DashboardView.axaml");
        XElement dashboardProgress = AssertProgress(dashboard, "{Binding ShowConnectionProgress}");
        AssertStaticBusyNote(dashboard, "MotionPausedText");

        XDocument network = LoadUi("Views/NetworkView.axaml");
        AssertProgress(network, "{Binding ShowRuntimeProgress}");
        AssertStaticBusyNote(network, "MotionPausedText");

        XDocument settings = LoadUi("Views/SettingsView.axaml");
        AssertProgress(settings, "{Binding ShowRuntimeProgress}");
        AssertStaticBusyNote(settings, "MotionPausedText");

        XElement motionSwitch = ControlByAutomationId(settings, "settings.reduceMotion");
        Assert.Equal("ToggleSwitch", motionSwitch.Name.LocalName);
        Assert.Equal("{Binding ReduceMotion, Mode=TwoWay}", (string?)motionSwitch.Attribute("IsChecked"));
        Assert.Equal("{Binding ReduceMotionOnText}", (string?)motionSwitch.Attribute("OnContent"));
        Assert.Equal("{Binding ReduceMotionOffText}", (string?)motionSwitch.Attribute("OffContent"));
        Assert.Equal("{Binding ReduceMotionLabel}", (string?)motionSwitch.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding ReduceMotionHelp}", (string?)motionSwitch.Attribute("AutomationProperties.HelpText"));
        Assert.Contains("motion", ((string?)motionSwitch.Attribute("Classes") ?? string.Empty).Split(' '));

        foreach (string binding in new[]
                 {
                     "AccessibilityTitle", "AccessibilityNote", "ReduceMotionLabel", "ReduceMotionHelp",
                 })
        {
            AssertTextBinding(settings, binding);
        }

        (string AutomationId, string Label, string Property, string NameBinding, string HelpBinding)[] fields =
        [
            ("settings.options.trustRoot", "TrustRootLabel", "TrustRootPath", "TrustRootLabel", "TrustRootHelp"),
            ("settings.options.dnsTrustRoot", "DnsTrustRootLabel", "DnsTrustRootPath", "DnsTrustRootLabel", "DnsTrustRootHelp"),
            ("settings.options.secretFileRoot", "SecretFileRootLabel", "SecretFileRoot", "SecretFileRootLabel", "SecretFileRootHelp"),
            ("settings.options.ruleSetStore", "RuleSetStoreLabel", "RuleSetStorePath", "RuleSetStoreLabel", "RuleSetStoreHelp"),
        ];
        foreach ((string automationId, string labelName, string property, string nameBinding, string helpBinding) in fields)
        {
            XElement box = ControlByAutomationId(settings, automationId);
            Assert.Equal("TextBox", box.Name.LocalName);
            Assert.Equal("{Binding " + property + ", Mode=TwoWay}", (string?)box.Attribute("Text"));
            Assert.Equal("{Binding " + nameBinding + "}", (string?)box.Attribute("AutomationProperties.Name"));
            Assert.Equal("{Binding " + helpBinding + "}", (string?)box.Attribute("AutomationProperties.HelpText"));
            Assert.Equal("{Binding #" + labelName + "}", (string?)box.Attribute("AutomationProperties.LabeledBy"));
            Assert.Contains("field", ((string?)box.Attribute("Classes") ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries));

            XElement label = settings.Descendants().Single(element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute(Xaml + "Name") == labelName);
            Assert.Equal("{Binding " + nameBinding + "}", (string?)label.Attribute("Text"));
        }

        XElement optionsError = settings.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding OptionsErrorText}");
        Assert.Equal("Polite", (string?)optionsError.Attribute("AutomationProperties.LiveSetting"));

        foreach (string binding in new[] { "OptionsTitle", "OptionsNote", "OptionsBoundary", "OptionsEnvironmentNote" })
        {
            AssertTextBinding(settings, binding);
        }

        AssertTextBinding(LoadUi("MainWindow.axaml"), "ShortcutsHint");
        AssertTextBinding(LoadUi("Views/ToolsView.axaml"), "SnapshotTitle");
    }

    [Fact]
    public void Tools_view_binds_runtime_snapshot_log_diagnostics_and_capabilities()
    {
        XDocument tools = LoadUi("Views/ToolsView.axaml");
        XElement logs = ControlByAutomationId(tools, "tools.log.rows");
        Assert.Equal("ItemsControl", logs.Name.LocalName);
        Assert.Equal("{Binding RuntimeLogRows}", (string?)logs.Attribute("ItemsSource"));
        Assert.Equal("{Binding RuntimeLogTitle}", (string?)logs.Attribute("AutomationProperties.Name"));

        XElement diagnostics = ControlByAutomationId(tools, "tools.snapshotDiagnostics.rows");
        Assert.Equal("{Binding RuntimeDiagnosticRows}", (string?)diagnostics.Attribute("ItemsSource"));
        Assert.Equal("{Binding RuntimeDiagnosticsTitle}", (string?)diagnostics.Attribute("AutomationProperties.Name"));

        XElement capabilities = ControlByAutomationId(tools, "tools.capabilities.list");
        Assert.Equal("{Binding CapabilityRows}", (string?)capabilities.Attribute("ItemsSource"));
        Assert.Equal("{Binding CapabilitiesTitle}", (string?)capabilities.Attribute("AutomationProperties.Name"));

        foreach (string binding in new[]
                 {
                     "SnapshotRevisionText", "SnapshotStateText", "SnapshotStateChangedText", "SnapshotCapturedText",
                     "SnapshotSourceText", "RuntimeLogTitle", "RuntimeLogNote", "RuntimeLogCountText", "RuntimeLogEmpty",
                     "RuntimeDiagnosticsTitle", "RuntimeDiagnosticsNote", "RuntimeDiagnosticsEmpty",
                     "CapabilitiesTitle", "CapabilitiesNote", "CapabilitiesSummaryText", "NotAttachedText",
                 })
        {
            Assert.Contains(tools.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");
        }

        AssertTemplateBindings(tools, "vm:RuntimeLogRowViewModel",
            ["TimeText", "LevelText", "Code", "Message", "IsInformation", "IsWarning", "IsError"]);
        AssertTemplateBindings(tools, "vm:RuntimeDiagnosticRowViewModel",
            ["Code", "PathText", "SeverityText", "Message", "IsInformation", "IsWarning", "IsError"]);
        AssertTemplateBindings(tools, "vm:RuntimeFeatureRowViewModel",
            ["Name", "Id", "Detail", "AvailabilityText", "IsAvailable", "IsUnavailable"]);

        foreach (string binding in new[] { "HasRuntime", "HasRuntimeLogs", "HasNoRuntimeLogs", "HasNoSnapshotDiagnostics", "HasSnapshotDiagnostics", "ShowNotAttached" })
        {
            Assert.Contains(tools.Descendants(), element => (string?)element.Attribute("IsVisible") == "{Binding " + binding + "}");
        }
    }

    [Fact]
    public void Carrier_editor_and_runtime_status_bindings_stay_accessible_and_opt_in()
    {
        XDocument settings = LoadUi("Views/SettingsView.axaml");
        XElement editor = ControlByAutomationId(settings, "settings.carrier.editor");
        Assert.Equal("Border", editor.Name.LocalName);
        Assert.Equal("{Binding HasCarrierEditor}", (string?)editor.Attribute("IsVisible"));
        Assert.Contains(settings.Descendants(), element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("IsVisible") == "{Binding ShowCarrierEditorUnavailable}"
            && element.Descendants().Any(child => (string?)child.Attribute("Text") == "{Binding CarrierEditorUnavailableText}"));
        foreach (string binding in new[]
                 {
                     "CarrierTitle", "CarrierNote", "CarrierBoundary", "CarrierBasicsTitle", "CarrierFallbackTitle",
                     "CarrierRawTitle", "CarrierAdmissionNote",
                 })
        {
            Assert.Contains(editor.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");
        }

        (string AutomationId, string Options, string Selected, string? Enabled)[] combos =
        [
            ("settings.carrier.CarrierProfileLabel", "CarrierProfileOptions", "SelectedCarrierProfile", null),
            ("settings.carrier.CarrierTlsBackendLabel", "CarrierTlsBackendOptions", "SelectedCarrierTlsBackend", "IsCarrierTlsBackendEnabled"),
            ("settings.carrier.CarrierTcpFallbackLabel", "CarrierTcpFallbackOptions", "SelectedCarrierTcpFallback", "IsCarrierTcpFallbackEnabled"),
            ("settings.carrier.CarrierFastTcpModeLabel", "CarrierFastTcpModeOptions", "SelectedCarrierFastTcpMode", "IsCarrierFastTcpModeEnabled"),
            ("settings.carrier.CarrierRawProtocolLabel", "CarrierRawProtocolOptions", "SelectedCarrierRawProtocol", null),
        ];
        foreach ((string automationId, string options, string selected, string? enabled) in combos)
        {
            XElement combo = ControlByAutomationId(settings, automationId);
            Assert.Equal("ComboBox", combo.Name.LocalName);
            string label = automationId.Split('.')[^1];
            string help = label[..^"Label".Length] + "Help";
            Assert.Equal("{Binding " + options + "}", (string?)combo.Attribute("ItemsSource"));
            Assert.Equal("{Binding " + selected + ", Mode=TwoWay}", (string?)combo.Attribute("SelectedItem"));
            Assert.Equal("{Binding " + label + "}", (string?)combo.Attribute("AutomationProperties.Name"));
            Assert.Equal("{Binding " + help + "}", (string?)combo.Attribute("AutomationProperties.HelpText"));
            Assert.Equal("{Binding #" + label + "}", (string?)combo.Attribute("AutomationProperties.LabeledBy"));
            if (enabled is not null)
            {
                Assert.Equal("{Binding " + enabled + "}", (string?)combo.Attribute("IsEnabled"));
            }
            Assert.Contains(editor.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute(Xaml + "Name") == label
                && (string?)element.Attribute("Text") == "{Binding " + label + "}");
            Assert.Contains(editor.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + help + "}");
        }
        XElement[] optionTemplates = settings.Descendants()
            .Where(element => element.Name.LocalName == "DataTemplate" && (string?)element.Attribute(Xaml + "DataType") == "pres:CarrierOption")
            .ToArray();
        Assert.Equal(combos.Length, optionTemplates.Length);
        Assert.All(optionTemplates, template =>
            Assert.Contains(template.Descendants(), element => element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding Label}"));

        (string AutomationId, string Binding, string Label, string? Enabled)[] fields =
        [
            ("settings.carrier.window", "CarrierWindowText", "CarrierWindowLabel", "IsCarrierWindowEnabled"),
            ("settings.carrier.raw.cover", "CarrierCoverBaseUri", "CarrierCoverBaseUriLabel", null),
            ("settings.carrier.raw.admissionKeyEnv", "CarrierAdmissionKeyEnv", "CarrierAdmissionLabel", null),
            ("settings.carrier.raw.localAddress", "CarrierLocalAddress", "CarrierLocalAddressLabel", null),
            ("settings.carrier.raw.serverAddress", "CarrierServerAddress", "CarrierServerAddressLabel", null),
            ("settings.carrier.raw.serverPort", "CarrierServerPort", "CarrierServerPortLabel", null),
            ("settings.carrier.raw.bootstrapPath", "CarrierBootstrapPath", "CarrierBootstrapPathLabel", null),
            ("settings.carrier.raw.linuxTunInterface", "CarrierLinuxTunInterface", "CarrierLinuxTunLabel", null),
            ("settings.carrier.raw.winDivertDllPath", "CarrierWinDivertDllPath", "CarrierWinDivertDllLabel", null),
            ("settings.carrier.raw.winDivertFilter", "CarrierWinDivertFilter", "CarrierWinDivertFilterLabel", null),
            ("settings.carrier.raw.mtuBytes", "CarrierMtuBytes", "CarrierMtuLabel", null),
            ("settings.carrier.raw.winDivertQueueCapacity", "CarrierQueueCapacity", "CarrierQueueLabel", null),
            ("settings.carrier.raw.receiveBatchSize", "CarrierReceiveBatchSize", "CarrierBatchLabel", null),
            ("settings.carrier.raw.pollMilliseconds", "CarrierPollMilliseconds", "CarrierPollLabel", null),
        ];
        foreach ((string automationId, string binding, string label, string? enabled) in fields)
        {
            XElement box = ControlByAutomationId(settings, automationId);
            Assert.Equal("TextBox", box.Name.LocalName);
            string help = label[..^"Label".Length] + "Help";
            Assert.Equal("{Binding " + binding + ", Mode=TwoWay}", (string?)box.Attribute("Text"));
            Assert.Equal("{Binding " + label + "}", (string?)box.Attribute("AutomationProperties.Name"));
            Assert.Equal("{Binding " + help + "}", (string?)box.Attribute("AutomationProperties.HelpText"));
            Assert.Equal("{Binding #" + label + "}", (string?)box.Attribute("AutomationProperties.LabeledBy"));
            Assert.Contains("field", ((string?)box.Attribute("Classes") ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries));
            if (enabled is not null)
            {
                Assert.Equal("{Binding " + enabled + "}", (string?)box.Attribute("IsEnabled"));
            }
            Assert.Contains(editor.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute(Xaml + "Name") == label
                && (string?)element.Attribute("Text") == "{Binding " + label + "}");
            Assert.Contains(editor.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + help + "}");
        }

        (string AutomationId, string Binding, string Label, string Help)[] toggles =
        [
            ("settings.carrier.rawEnable", "IsFastTcpRawConfigured", "CarrierRawEnableLabel", "CarrierRawEnableHelp"),
            ("settings.carrier.raw.validateOfficialWinDivertSupply", "CarrierValidateSupply", "CarrierValidateSupplyLabel", "CarrierValidateSupplyHelp"),
            ("settings.carrier.raw.enableTcpTimestamps", "CarrierEnableTcpTimestamps", "CarrierTimestampsLabel", "CarrierTimestampsHelp"),
        ];
        foreach ((string automationId, string binding, string label, string help) in toggles)
        {
            XElement toggle = ControlByAutomationId(settings, automationId);
            Assert.Equal("ToggleSwitch", toggle.Name.LocalName);
            Assert.Equal("{Binding " + binding + ", Mode=TwoWay}", (string?)toggle.Attribute("IsChecked"));
            Assert.Equal("{Binding CarrierRawOnText}", (string?)toggle.Attribute("OnContent"));
            Assert.Equal("{Binding CarrierRawOffText}", (string?)toggle.Attribute("OffContent"));
            Assert.Equal("{Binding " + label + "}", (string?)toggle.Attribute("AutomationProperties.Name"));
            Assert.Equal("{Binding " + help + "}", (string?)toggle.Attribute("AutomationProperties.HelpText"));
            Assert.Equal("{Binding #" + label + "}", (string?)toggle.Attribute("AutomationProperties.LabeledBy"));
            Assert.Contains(editor.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute(Xaml + "Name") == label
                && (string?)element.Attribute("Text") == "{Binding " + label + "}");
        }

        XElement rawSection = ControlByAutomationId(settings, "settings.carrier.raw.localAddress")
            .Ancestors().First(element => element.Name.LocalName == "StackPanel" && (string?)element.Attribute("IsVisible") == "{Binding IsFastTcpRawConfigured}");
        foreach ((string automationId, _, _, _) in fields.Skip(1))
        {
            Assert.Contains(rawSection.Descendants(), element => (string?)element.Attribute("AutomationProperties.AutomationId") == automationId);
        }
        Assert.Contains(rawSection.Descendants(), element =>
            element.Name.LocalName == "Button" && (string?)element.Attribute("Command") == "{Binding RemoveFastTcpRawCommand}"
            && element.Descendants().Any(child => (string?)child.Attribute("Text") == "{Binding CarrierRemoveRawText}"));

        XElement hint = editor.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding CarrierValidationHint}");
        Assert.Equal("Polite", (string?)hint.Attribute("AutomationProperties.LiveSetting"));
        Assert.Equal("{Binding HasCarrierValidationHint}", (string?)hint.Parent!.Attribute("IsVisible"));
        Assert.Contains("noticeWarn", ((string?)hint.Parent!.Attribute("Classes") ?? string.Empty).Split(' '));

        Assert.DoesNotContain(settings.Descendants(), element =>
        {
            string attributes = string.Join(" ", element.Attributes().Select(attribute => attribute.Value));
            return new[] { "CarrierLookProfile", "lookProfile", "u2Look", "http3Exit", "HTTP/3" }
                .Any(token => attributes.Contains(token, StringComparison.Ordinal));
        });
        XElement repairNotice = ControlByAutomationId(settings, "settings.carrier.repairLegacy.notice");
        Assert.Equal("Border", repairNotice.Name.LocalName);
        Assert.Equal("{Binding ShowCarrierLegacyRepair}", (string?)repairNotice.Attribute("IsVisible"));
        Assert.Contains("noticeWarn", ((string?)repairNotice.Attribute("Classes") ?? string.Empty).Split(' '));
        XElement repairButton = ControlByAutomationId(settings, "settings.carrier.repairLegacy");
        Assert.Equal("Button", repairButton.Name.LocalName);
        Assert.Equal("{Binding RepairCarrierLegacyCommand}", (string?)repairButton.Attribute("Command"));
        Assert.Equal("{Binding CarrierLegacyRepairText}", (string?)repairButton.Attribute("AutomationProperties.Name"));
        Assert.Equal("{Binding CarrierLegacyRepairHelp}", (string?)repairButton.Attribute("AutomationProperties.HelpText"));
        Assert.Contains(repairButton.Descendants(), element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding CarrierLegacyRepairText}");
        Assert.Contains(settings.Descendants(), element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding CarrierLegacyRepairHelp}");

        Assert.DoesNotContain(editor.Descendants(), element => element.Name.LocalName == "PasswordBox");
        string[] admissionBindings = editor.Descendants()
            .Where(element => element.Name.LocalName == "TextBox")
            .Select(element => (string?)element.Attribute("Text") ?? string.Empty)
            .Where(text => text.Contains("AdmissionKey", StringComparison.Ordinal))
            .ToArray();
        Assert.Equal(["{Binding CarrierAdmissionKeyEnv, Mode=TwoWay}"], admissionBindings);

        foreach (string binding in new[]
                 {
                     "RuntimeCarrierPlanText", "RuntimeCarrierLabel", "RuntimeCarrierActiveLabel", "RuntimeCarrierActiveText",
                     "RuntimeCarrierFallbackLabel", "RuntimeCarrierFallbackText",
                 })
        {
            Assert.Contains(settings.Descendants(), element =>
                element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");
        }
        Assert.Contains(settings.Descendants(), element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("IsVisible") == "{Binding HasRuntimeCarrierPlan}"
            && element.Descendants().Any(child => (string?)child.Attribute("Text") == "{Binding RuntimeCarrierPlanText}"));

        XDocument dashboard = LoadUi("Views/DashboardView.axaml");
        foreach (string binding in new[] { "ConfiguredCarrierLabel", "ConfiguredCarrierText", "FallbackStateLabel", "FallbackStateText", "ValidatedCarrierText" })
        {
            AssertTextBinding(dashboard, binding);
        }
        Assert.Contains(dashboard.Descendants(), element =>
            element.Name.LocalName == "Border" && (string?)element.Attribute("IsVisible") == "{Binding HasConfiguredCarrierText}"
            && element.Descendants().Any(child => (string?)child.Attribute("Text") == "{Binding ConfiguredCarrierText}")
            && element.Descendants().Any(child => (string?)child.Attribute("Text") == "{Binding FallbackStateText}"));
        XDocument network = LoadUi("Views/NetworkView.axaml");
        foreach (string binding in new[] { "FallbackLabel", "FallbackStateText", "RuntimeCarrierPlanText", "RuntimeCarrierLabel" })
        {
            AssertTextBinding(network, binding);
        }
        Assert.Contains(network.Descendants(), element =>
            element.Name.LocalName == "StackPanel" && (string?)element.Attribute("IsVisible") == "{Binding HasRuntimeCarrierPlan}"
            && element.Descendants().Any(child => (string?)child.Attribute("Text") == "{Binding RuntimeCarrierPlanText}"));
        XDocument tools = LoadUi("Views/ToolsView.axaml");
        foreach (string binding in new[] { "SnapshotCarrierPlanText", "SnapshotCarrierLabel", "SnapshotActiveCarrierText", "SnapshotActiveCarrierLabel", "SnapshotFallbackStateText", "SnapshotFallbackLabel" })
        {
            AssertTextBinding(tools, binding);
        }
    }

    [Fact]
    public void Carrier_contract_view_exposes_ordered_stages_traffic_and_unknown_global_tun_on_three_pages()
    {
        foreach (string page in new[] { "Views/DashboardView.axaml", "Views/NetworkView.axaml", "Views/ToolsView.axaml" })
        {
            XDocument document = LoadUi(page);
            XElement instance = Assert.Single(document.Descendants(), element => element.Name.LocalName == "CarrierContractView");
            Assert.Equal("{Binding CarrierContract}", (string?)instance.Attribute("DataContext"));
        }

        XDocument contract = LoadUi("Views/CarrierContractView.axaml");
        Assert.Equal("pres:CarrierContractViewModel", (string?)contract.Root!.Attribute(Xaml + "DataType"));
        foreach (string automationId in new[] { "contract.card", "contract.order", "contract.stages", "contract.tun", "contract.tun.status" })
        {
            Assert.NotNull(ControlByAutomationId(contract, automationId));
        }
        foreach (string binding in new[] { "Eyebrow", "Title", "Note", "OrderLabel", "OrderValue", "StagesTitle" })
        {
            AssertTextBinding(contract, binding);
        }
        XElement stages = ControlByAutomationId(contract, "contract.stages");
        Assert.Equal("{Binding Stages}", (string?)stages.Attribute("ItemsSource"));
        Assert.Equal("{Binding StagesTitle}", (string?)stages.Attribute("AutomationProperties.Name"));
        AssertTemplateBindings(contract, "pres:CarrierStageItem",
            ["Name", "Index", "Identifier", "TrafficLabel", "TrafficSummary", "Status", "IsActive", "IsConfigured", "IsSkipped", "IsNeutral"]);
        XElement stageTemplate = contract.Descendants().Single(element =>
            element.Name.LocalName == "DataTemplate" && (string?)element.Attribute(Xaml + "DataType") == "pres:CarrierStageItem");
        Assert.Contains(stageTemplate.Descendants(), element =>
            (string?)element.Attribute("AutomationProperties.AutomationId") == "{Binding AutomationId}");
        Assert.Contains(stageTemplate.Descendants(), element =>
            (string?)element.Attribute("Classes.activeStage") == "{Binding IsActive}");
        foreach (string binding in new[] { "Title", "Status", "TargetLabel", "TargetText", "Detail", "SourceLabel", "SourceText" })
        {
            AssertTextBinding(contract, "GlobalTun." + binding);
        }
        XElement tunStatus = ControlByAutomationId(contract, "contract.tun.status");
        Assert.Equal("{Binding GlobalTun.Status}", (string?)tunStatus.Attribute("Text"));
        Assert.Equal("Polite", (string?)tunStatus.Attribute("AutomationProperties.LiveSetting"));

        foreach (string file in new[] { "Views/CarrierContractView.axaml", "Views/DashboardView.axaml", "Views/NetworkView.axaml", "Views/ToolsView.axaml", "Views/SettingsView.axaml" })
        {
            XDocument document = LoadUi(file);
            string attributes = string.Join(" ", document.Descendants().SelectMany(element => element.Attributes()).Select(attribute => attribute.Value));
            foreach (string retired in new[] { "http3Exit", "http3-exit", "u2Look", "lookProfile", "HTTP/3" })
            {
                Assert.DoesNotContain(retired, attributes, StringComparison.OrdinalIgnoreCase);
            }
        }
    }


    private static XElement AssertProgress(XDocument document, string visibilityBinding)
    {
        XElement progress = document.Descendants().Single(element => element.Name.LocalName == "ProgressBar");
        Assert.Equal("True", (string?)progress.Attribute("IsIndeterminate"));
        Assert.Equal(visibilityBinding, (string?)progress.Attribute("IsVisible"));
        Assert.NotNull(progress.Attribute("AutomationProperties.Name"));
        return progress;
    }

    private static void AssertStaticBusyNote(XDocument document, string binding)
    {
        XElement note = document.Descendants().Single(element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");
        Assert.Equal("{Binding ShowStaticBusyNote}", (string?)note.Attribute("IsVisible"));
        Assert.Equal("Polite", (string?)note.Attribute("AutomationProperties.LiveSetting"));
    }

    private static void AssertTemplateBindings(XDocument document, string dataType, string[] expected)
    {
        XElement template = document.Descendants().Single(element =>
            element.Name.LocalName == "DataTemplate" && (string?)element.Attribute(Xaml + "DataType") == dataType);
        string[] bindings = template.Descendants()
            .Attributes()
            .Where(attribute => attribute.Name.LocalName is "Text" or "IsVisible" or "ItemsSource")
            .Select(attribute => (string?)attribute.Value)
            .Where(value => value is not null && value.StartsWith("{Binding ", StringComparison.Ordinal) && value.EndsWith('}'))
            .Select(value => value!["{Binding ".Length..^1])
            .ToArray();
        foreach (string property in expected)
        {
            Assert.Contains(property, bindings);
        }
    }

    private static XElement ControlByAutomationId(XDocument document, string automationId) =>
        document.Descendants().Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == automationId);

    private static void AssertTextBinding(XDocument document, string binding) =>
        Assert.Contains(document.Descendants(), element =>
            element.Name.LocalName == "TextBlock" && (string?)element.Attribute("Text") == "{Binding " + binding + "}");

    private static XDocument LoadUi(string relativePath)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "UiSource", relativePath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(path), "The UI source was not copied for static inspection: " + path);
        return XDocument.Load(path);
    }
}
