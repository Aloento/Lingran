using System.Text.Json;
using TsubasaSharp.Presentation.Settings;

namespace TsubasaSharp.Cli;

/// <summary>Discovers transport tuning metadata and persisted client capabilities without changing any setting.</summary>
internal static class SettingsCommand
{
    public static int Run(ReadOnlySpan<string> args, TextWriter stdout, TextWriter stderr)
    {
        if (args.Length == 0 || args[0] != "describe")
            throw new CommandLineException(args.Length == 0 ? "settings requires a subcommand (describe)." : $"unknown settings subcommand '{args[0]}'");
        bool json = false;
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] == "--json" && !json) { json = true; continue; }
            if (args[i] == "--json") throw new CommandLineException("--json may be specified only once");
            throw new CommandLineException($"settings describe: unknown argument '{args[i]}'");
        }
        if (json) stdout.WriteLine(WriteJson());
        else WriteText(stdout);
        return 0;
    }

    public static void WriteHelp(TextWriter writer)
    {
        writer.WriteLine("Usage: tsubasa-sharp settings describe [--json]");
        writer.WriteLine("");
        writer.WriteLine("Describes the transport tuning fields shared by profile.json and server.json and the client capabilities understood by this build.");
        writer.WriteLine("The command is read-only and always exits 0; unknown flags or subcommands are usage errors (exit 2).");
        writer.WriteLine("Text mode lists each descriptor and its constraints. --json emits the tsubasa-sharp.settings-catalog v1 object with:");
        writer.WriteLine("  settings[]: name, property, kind (integer|long|floatingPoint|boolean|enumeration|optionalInteger|optionalLong|optionalBoolean|stringList), defaultValue, minimum, maximum,");
        writer.WriteLine("              minimumExclusive, maximumExclusive, choices, cliFlag, unit, scopes, storage, serverLiveFlag, labelKey, hintKey.");
        writer.WriteLine("  capabilities[]: name, supported, persisted, storage, hintKey.");
        writer.WriteLine("Bounds are inclusive unless minimumExclusive/maximumExclusive is true. A null minimum or maximum means unbounded.");
        writer.WriteLine("An optionalInteger accepts blank (null) or an integer in range; optionalLong accepts blank or a 64-bit integer; optionalBoolean accepts blank (null) or true/false. cliFlag lists the equivalent tun/proxy option when one exists;");
        writer.WriteLine("settings present only in profile/server JSON have cliFlag=null. serverLiveFlag describes a serve command override or control field.");
        writer.WriteLine("scopes contains clientProfileTuning, serverTuning, serverConfig and/or clientProfileL3. default/minimum/maximum preserve JSON types.");
    }

    private static string WriteJson() => CliJson.Write(writer =>
    {
        writer.WriteStartObject();
        writer.WriteString("schema", SettingsCatalog.Schema);
        writer.WriteNumber("v", SettingsCatalog.Version);
        writer.WriteBoolean("ok", true);
        writer.WritePropertyName("settings");
        writer.WriteStartArray();
        foreach (SettingDescriptor descriptor in SettingsCatalog.Settings)
        {
            writer.WriteStartObject();
            writer.WriteString("name", descriptor.Name);
            writer.WriteString("property", descriptor.PropertyName);
            writer.WriteString("kind", FormatKind(descriptor.Kind));
            WriteValue(writer, "defaultValue", descriptor.DefaultValue);
            WriteValue(writer, "minimum", descriptor.Minimum);
            WriteValue(writer, "maximum", descriptor.Maximum);
            writer.WriteBoolean("minimumExclusive", descriptor.MinimumExclusive);
            writer.WriteBoolean("maximumExclusive", descriptor.MaximumExclusive);
            writer.WritePropertyName("choices");
            writer.WriteStartArray();
            foreach (string choice in descriptor.Choices) writer.WriteStringValue(choice);
            writer.WriteEndArray();
            WriteNullableString(writer, "cliFlag", descriptor.CliFlag);
            writer.WriteString("unit", descriptor.Unit);
            writer.WritePropertyName("scopes");
            writer.WriteStartArray();
            if (descriptor.Scopes.HasFlag(SettingScope.ClientProfileTuning)) writer.WriteStringValue("clientProfileTuning");
            if (descriptor.Scopes.HasFlag(SettingScope.ServerTuning)) writer.WriteStringValue("serverTuning");
            if (descriptor.Scopes.HasFlag(SettingScope.ServerConfig)) writer.WriteStringValue("serverConfig");
            if (descriptor.Scopes.HasFlag(SettingScope.ClientProfileL3)) writer.WriteStringValue("clientProfileL3");
            writer.WriteEndArray();
            WriteNullableString(writer, "storage", descriptor.Storage);
            WriteNullableString(writer, "serverLiveFlag", descriptor.ServerLiveFlag);
            writer.WriteString("labelKey", descriptor.LabelKey);
            writer.WriteString("hintKey", descriptor.HintKey);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WritePropertyName("capabilities");
        writer.WriteStartArray();
        foreach (CapabilityDescriptor capability in SettingsCatalog.Capabilities)
        {
            writer.WriteStartObject();
            writer.WriteString("name", capability.Name);
            writer.WriteBoolean("supported", capability.Supported);
            writer.WriteBoolean("persisted", capability.Persisted);
            WriteNullableString(writer, "storage", capability.Storage);
            writer.WriteString("hintKey", capability.HintKey);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
    });

    private static void WriteText(TextWriter writer)
    {
        foreach (SettingDescriptor descriptor in SettingsCatalog.Settings)
        {
            writer.WriteLine($"{descriptor.Name} ({descriptor.PropertyName}, {FormatKind(descriptor.Kind)})");
            writer.WriteLine($"  {SettingsCatalog.DescribeConstraints(descriptor)}");
            writer.WriteLine($"  scopes: {FormatScopes(descriptor.Scopes)}; storage: {descriptor.Storage ?? "unavailable"}");
            if (descriptor.ServerLiveFlag is not null) writer.WriteLine($"  server live override: {descriptor.ServerLiveFlag}");
            writer.WriteLine($"  label: {descriptor.LabelKey}; hint: {descriptor.HintKey}");
        }
        writer.WriteLine("Capabilities:");
        foreach (CapabilityDescriptor capability in SettingsCatalog.Capabilities)
            writer.WriteLine($"  {capability.Name}: supported={(capability.Supported ? "yes" : "no")}, persisted={(capability.Persisted ? "yes" : "no")}, storage={capability.Storage ?? "none"}, hint={capability.HintKey}");
    }

    private static string FormatScopes(SettingScope scopes)
    {
        var names = new List<string>();
        if (scopes.HasFlag(SettingScope.ClientProfileTuning)) names.Add("client-profile-tuning");
        if (scopes.HasFlag(SettingScope.ServerTuning)) names.Add("server-tuning");
        if (scopes.HasFlag(SettingScope.ServerConfig)) names.Add("server-config");
        if (scopes.HasFlag(SettingScope.ClientProfileL3)) names.Add("client-profile-l3");
        return string.Join(",", names);
    }

    private static string FormatKind(SettingValueKind kind) => kind switch
    {
        SettingValueKind.Integer => "integer",
        SettingValueKind.Long => "long",
        SettingValueKind.FloatingPoint => "floatingPoint",
        SettingValueKind.Boolean => "boolean",
        SettingValueKind.Enumeration => "enumeration",
        SettingValueKind.OptionalInteger => "optionalInteger",
        SettingValueKind.OptionalLong => "optionalLong",
        SettingValueKind.OptionalBoolean => "optionalBoolean",
        SettingValueKind.StringList => "stringList",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private static void WriteNullableString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name);
        else writer.WriteString(name, value);
    }

    private static void WriteValue(Utf8JsonWriter writer, string name, object? value)
    {
        writer.WritePropertyName(name);
        switch (value)
        {
            case null: writer.WriteNullValue(); break;
            case bool flag: writer.WriteBooleanValue(flag); break;
            case int number: writer.WriteNumberValue(number); break;
            case long number: writer.WriteNumberValue(number); break;
            case double number: writer.WriteNumberValue(number); break;
            case string text: writer.WriteStringValue(text); break;
            default: throw new InvalidOperationException($"Unsupported catalog value type {value.GetType().Name} for '{name}'.");
        }
    }
}
