using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using TsubasaSharp.Update;

namespace TsubasaSharp.SelfUpdate;

/// <summary>Small strict read-only view over a JSON object: no duplicate keys, no unknown keys, typed accessors.</summary>
internal sealed class JsonObjectView
{
    private readonly Dictionary<string, JsonElement> _properties;
    private readonly string _context;

    private JsonObjectView(string context, Dictionary<string, JsonElement> properties)
    {
        _context = context;
        _properties = properties;
    }

    public static JsonObjectView Read(JsonElement element, string context, string[] allowed)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new FormatException(context + " must be a JSON object.");
        var properties = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!properties.TryAdd(property.Name, property.Value))
                throw new FormatException(context + " contains duplicate property '" + property.Name + "'.");
            if (Array.IndexOf(allowed, property.Name) < 0)
                throw new FormatException(context + " contains unknown property '" + property.Name + "'.");
        }
        return new JsonObjectView(context, properties);
    }

    public bool Has(string name) => _properties.ContainsKey(name);

    public JsonElement? Optional(string name)
    {
        if (!_properties.TryGetValue(name, out JsonElement value) || value.ValueKind == JsonValueKind.Null) return null;
        return value;
    }

    public string GetString(string name)
    {
        JsonElement value = Required(name);
        if (value.ValueKind != JsonValueKind.String) throw new FormatException(_context + "." + name + " must be a string.");
        return value.GetString()!;
    }

    public string? GetOptionalString(string name)
    {
        if (!_properties.TryGetValue(name, out JsonElement value) || value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.String) throw new FormatException(_context + "." + name + " must be a string or null.");
        return value.GetString();
    }

    public long GetInt64(string name)
    {
        JsonElement value = Required(name);
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long number))
            throw new FormatException(_context + "." + name + " must be an integer.");
        return number;
    }

    public DateTimeOffset GetDateTimeOffset(string name)
    {
        JsonElement value = Required(name);
        if (value.ValueKind != JsonValueKind.String || !value.TryGetDateTimeOffset(out DateTimeOffset timestamp))
            throw new FormatException(_context + "." + name + " must be an ISO-8601 timestamp.");
        return timestamp;
    }

    public JsonElement GetObject(string name)
    {
        JsonElement value = Required(name);
        if (value.ValueKind != JsonValueKind.Object) throw new FormatException(_context + "." + name + " must be an object.");
        return value;
    }

    public JsonElement Required(string name)
    {
        if (!_properties.TryGetValue(name, out JsonElement value) || value.ValueKind == JsonValueKind.Null)
            throw new FormatException(_context + " is missing required property '" + name + "'.");
        return value;
    }
}

internal static class SelfUpdateJson
{
    private static readonly string[] StateProperties =
    [
        "schema", "schemaVersion", "generation", "installedVersion", "installedReleaseId", "installedArtifactSha256",
        "installedBinarySha256", "previousVersion", "previousReleaseId", "previousArtifactSha256", "previousBinarySha256",
        "trial", "lastConfirmation", "updatedAt",
    ];

    private static readonly string[] TrialProperties =
    [
        "generation", "token", "startedAt", "deadline", "targetVersion", "targetReleaseId", "targetArtifactSha256",
        "targetBinarySha256", "stateBefore",
    ];

    private static readonly string[] ConfirmationProperties = ["generation", "token", "confirmedAt", "targetVersion"];

    private static readonly string[] JournalProperties =
    [
        "schema", "schemaVersion", "kind", "transactionId", "createdAt", "previousBinarySha256", "stateBefore", "stateAfter",
    ];

    public static byte[] SerializeState(SelfUpdateState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            WriteState(writer, state, writeTrial: true);
        }
        return buffer.ToArray();
    }

    public static byte[] SerializeJournal(SelfUpdateJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", SelfUpdateJournal.Schema);
            writer.WriteNumber("schemaVersion", SelfUpdateJournal.SchemaVersion);
            writer.WriteString("kind", journal.Kind);
            writer.WriteString("transactionId", journal.TransactionId);
            writer.WriteString("createdAt", journal.CreatedAt);
            writer.WriteString("previousBinarySha256", journal.PreviousBinarySha256);
            writer.WritePropertyName("stateBefore");
            WriteState(writer, journal.StateBefore, writeTrial: true);
            writer.WritePropertyName("stateAfter");
            WriteState(writer, journal.StateAfter, writeTrial: true);
            writer.WriteEndObject();
        }
        return buffer.ToArray();
    }

    private static void WriteOptionalString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is not null) writer.WriteString(name, value);
    }

    private static void WriteState(Utf8JsonWriter writer, SelfUpdateState state, bool writeTrial)
    {
        if (!writeTrial && state.Trial is not null)
            throw new InvalidOperationException("A trial snapshot cannot itself contain a trial.");
        writer.WriteStartObject();
        writer.WriteString("schema", SelfUpdateState.Schema);
        writer.WriteNumber("schemaVersion", SelfUpdateState.SchemaVersion);
        writer.WriteNumber("generation", state.Generation);
        writer.WriteString("installedVersion", state.InstalledVersion);
        WriteOptionalString(writer, "installedReleaseId", state.InstalledReleaseId);
        WriteOptionalString(writer, "installedArtifactSha256", state.InstalledArtifactSha256);
        WriteOptionalString(writer, "installedBinarySha256", state.InstalledBinarySha256);
        WriteOptionalString(writer, "previousVersion", state.PreviousVersion);
        WriteOptionalString(writer, "previousReleaseId", state.PreviousReleaseId);
        WriteOptionalString(writer, "previousArtifactSha256", state.PreviousArtifactSha256);
        WriteOptionalString(writer, "previousBinarySha256", state.PreviousBinarySha256);
        if (writeTrial && state.Trial is { } trial)
        {
            writer.WritePropertyName("trial");
            WriteTrial(writer, trial);
        }
        if (state.LastConfirmation is { } confirmation)
        {
            writer.WritePropertyName("lastConfirmation");
            writer.WriteStartObject();
            writer.WriteNumber("generation", confirmation.Generation);
            writer.WriteString("token", confirmation.Token);
            writer.WriteString("confirmedAt", confirmation.ConfirmedAt);
            writer.WriteString("targetVersion", confirmation.TargetVersion);
            writer.WriteEndObject();
        }
        writer.WriteString("updatedAt", state.UpdatedAt);
        writer.WriteEndObject();
    }

    private static void WriteTrial(Utf8JsonWriter writer, SelfUpdateTrialState trial)
    {
        writer.WriteStartObject();
        writer.WriteNumber("generation", trial.Generation);
        writer.WriteString("token", trial.Token);
        writer.WriteString("startedAt", trial.StartedAt);
        writer.WriteString("deadline", trial.Deadline);
        writer.WriteString("targetVersion", trial.TargetVersion);
        writer.WriteString("targetReleaseId", trial.TargetReleaseId);
        writer.WriteString("targetArtifactSha256", trial.TargetArtifactSha256);
        writer.WriteString("targetBinarySha256", trial.TargetBinarySha256);
        writer.WritePropertyName("stateBefore");
        WriteState(writer, trial.StateBefore, writeTrial: false);
        writer.WriteEndObject();
    }

    private static JsonDocument ParseDocument(ReadOnlySpan<byte> utf8, string context)
    {
        try
        {
            return JsonDocument.Parse(utf8.ToArray());
        }
        catch (JsonException ex)
        {
            throw new FormatException(context + " is not valid JSON.", ex);
        }
    }

    public static bool IsValidToken(string? value)
    {
        if (value is null || value.Length != 43) return false;
        foreach (char c in value)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_')) return false;
        }
        return true;
    }

    public static SelfUpdateState ParseState(ReadOnlySpan<byte> utf8)
    {
        using JsonDocument document = ParseDocument(utf8, "self-update state");
        return ParseStateElement(document.RootElement, "self-update state");
    }

    private static SelfUpdateState ParseStateElement(JsonElement element, string context)
    {
        JsonObjectView view = JsonObjectView.Read(element, context, StateProperties);
        if (view.GetString("schema") != SelfUpdateState.Schema) throw new FormatException(context + " has an unsupported schema.");
        if (view.GetInt64("schemaVersion") != SelfUpdateState.SchemaVersion) throw new FormatException(context + " has an unsupported schema version.");

        long generation = view.GetInt64("generation");
        if (generation < 0) throw new FormatException(context + ".generation must not be negative.");
        string installedVersion = view.GetString("installedVersion");
        if (!UpdateSemanticVersion.TryParse(installedVersion, out _)) throw new FormatException(context + ".installedVersion is not a semantic version.");
        string? installedReleaseId = view.GetOptionalString("installedReleaseId");
        string? installedArtifactSha256 = view.GetOptionalString("installedArtifactSha256");
        string? installedBinarySha256 = view.GetOptionalString("installedBinarySha256");
        ValidateOptionalHash(installedArtifactSha256, context + ".installedArtifactSha256");
        ValidateOptionalHash(installedBinarySha256, context + ".installedBinarySha256");
        if (installedReleaseId is not null && !SelfUpdateLayout.IsSafePlainFileName(installedReleaseId))
            throw new FormatException(context + ".installedReleaseId is not a safe name.");
        if ((installedReleaseId is null) != (installedArtifactSha256 is null))
            throw new FormatException(context + " must record both installedReleaseId and installedArtifactSha256, or neither.");

        string? previousVersion = view.GetOptionalString("previousVersion");
        string? previousReleaseId = view.GetOptionalString("previousReleaseId");
        string? previousArtifactSha256 = view.GetOptionalString("previousArtifactSha256");
        string? previousBinarySha256 = view.GetOptionalString("previousBinarySha256");
        if (previousVersion is null)
        {
            if (previousReleaseId is not null || previousArtifactSha256 is not null || previousBinarySha256 is not null)
                throw new FormatException(context + " has previous fields without previousVersion.");
        }
        else
        {
            if (!UpdateSemanticVersion.TryParse(previousVersion, out _)) throw new FormatException(context + ".previousVersion is not a semantic version.");
            if (previousBinarySha256 is null)
                throw new FormatException(context + " is missing the previous binary hash required by previousVersion.");
            if ((previousReleaseId is null) != (previousArtifactSha256 is null))
                throw new FormatException(context + " must record both previousReleaseId and previousArtifactSha256, or neither.");
            if (previousReleaseId is not null && !SelfUpdateLayout.IsSafePlainFileName(previousReleaseId)) throw new FormatException(context + ".previousReleaseId is not a safe name.");
            ValidateOptionalHash(previousArtifactSha256, context + ".previousArtifactSha256");
            ValidateHash(previousBinarySha256, context + ".previousBinarySha256");
        }

        SelfUpdateTrialState? trial = null;
        if (view.Has("trial") && view.Optional("trial") is { } trialElement)
            trial = ParseTrial(trialElement, context + ".trial", generation, installedVersion, installedReleaseId, installedArtifactSha256, installedBinarySha256, previousVersion, previousReleaseId, previousArtifactSha256, previousBinarySha256);

        SelfUpdateConfirmation? confirmation = null;
        if (view.Optional("lastConfirmation") is { } confirmationElement)
        {
            JsonObjectView confirmationView = JsonObjectView.Read(confirmationElement, context + ".lastConfirmation", ConfirmationProperties);
            long confirmedGeneration = confirmationView.GetInt64("generation");
            if (confirmedGeneration < 0) throw new FormatException(context + ".lastConfirmation.generation must not be negative.");
            string token = confirmationView.GetString("token");
            if (!IsValidToken(token)) throw new FormatException(context + ".lastConfirmation.token is invalid.");
            string targetVersion = confirmationView.GetString("targetVersion");
            if (!UpdateSemanticVersion.TryParse(targetVersion, out _)) throw new FormatException(context + ".lastConfirmation.targetVersion is not a semantic version.");
            confirmation = new SelfUpdateConfirmation
            {
                Generation = confirmedGeneration,
                Token = token,
                ConfirmedAt = confirmationView.GetDateTimeOffset("confirmedAt"),
                TargetVersion = targetVersion,
            };
        }

        return new SelfUpdateState
        {
            Generation = generation,
            InstalledVersion = installedVersion,
            InstalledReleaseId = installedReleaseId,
            InstalledArtifactSha256 = installedArtifactSha256,
            InstalledBinarySha256 = installedBinarySha256,
            PreviousVersion = previousVersion,
            PreviousReleaseId = previousReleaseId,
            PreviousArtifactSha256 = previousArtifactSha256,
            PreviousBinarySha256 = previousBinarySha256,
            Trial = trial,
            LastConfirmation = confirmation,
            UpdatedAt = view.GetDateTimeOffset("updatedAt"),
        };
    }

    private static SelfUpdateTrialState ParseTrial(
        JsonElement element, string context, long stateGeneration, string installedVersion, string? installedReleaseId,
        string? installedArtifactSha256, string? installedBinarySha256, string? previousVersion, string? previousReleaseId,
        string? previousArtifactSha256, string? previousBinarySha256)
    {
        JsonObjectView view = JsonObjectView.Read(element, context, TrialProperties);
        long generation = view.GetInt64("generation");
        if (generation < 0) throw new FormatException(context + ".generation must not be negative.");
        string token = view.GetString("token");
        if (!IsValidToken(token)) throw new FormatException(context + ".token is invalid.");
        DateTimeOffset startedAt = view.GetDateTimeOffset("startedAt");
        DateTimeOffset deadline = view.GetDateTimeOffset("deadline");
        if (deadline <= startedAt) throw new FormatException(context + ".deadline must be after startedAt.");
        string targetVersion = view.GetString("targetVersion");
        if (!UpdateSemanticVersion.TryParse(targetVersion, out _)) throw new FormatException(context + ".targetVersion is not a semantic version.");
        string targetReleaseId = view.GetString("targetReleaseId");
        if (!SelfUpdateLayout.IsSafePlainFileName(targetReleaseId)) throw new FormatException(context + ".targetReleaseId is not a safe name.");
        string targetArtifactSha256 = view.GetString("targetArtifactSha256");
        ValidateHash(targetArtifactSha256, context + ".targetArtifactSha256");
        string targetBinarySha256 = view.GetString("targetBinarySha256");
        ValidateHash(targetBinarySha256, context + ".targetBinarySha256");
        SelfUpdateState stateBefore;
        try
        {
            stateBefore = ParseStateElement(view.GetObject("stateBefore"), context + ".stateBefore");
        }
        catch (FormatException ex)
        {
            throw new FormatException(context + ".stateBefore is invalid: " + ex.Message, ex);
        }

        if (stateBefore.Trial is not null) throw new FormatException(context + ".stateBefore cannot contain a trial.");
        if (generation != stateGeneration) throw new FormatException(context + ".generation does not match the state generation.");
        if (stateBefore.Generation >= generation) throw new FormatException(context + ".stateBefore.generation must be older than the trial generation.");
        if (previousVersion != stateBefore.InstalledVersion || previousReleaseId != stateBefore.InstalledReleaseId ||
            previousArtifactSha256 != stateBefore.InstalledArtifactSha256 || previousBinarySha256 != stateBefore.InstalledBinarySha256)
            throw new FormatException(context + " does not match the previous release recorded in the state.");
        if (stateBefore.InstalledBinarySha256 is null) throw new FormatException(context + ".stateBefore must record the installed binary hash.");
        if (installedVersion == stateBefore.InstalledVersion) throw new FormatException(context + " must target a different version than the one before the trial.");
        _ = installedReleaseId;
        _ = installedArtifactSha256;
        return new SelfUpdateTrialState
        {
            Generation = generation,
            Token = token,
            StartedAt = startedAt,
            Deadline = deadline,
            TargetVersion = targetVersion,
            TargetReleaseId = targetReleaseId,
            TargetArtifactSha256 = targetArtifactSha256,
            TargetBinarySha256 = targetBinarySha256,
            StateBefore = stateBefore,
        };
    }

    private static void ValidateHash(string value, string name)
    {
        if (!SelfUpdateLayout.IsLowerHexSha256(value)) throw new FormatException(name + " must be 64 lowercase hexadecimal characters.");
    }

    private static void ValidateOptionalHash(string? value, string name)
    {
        if (value is not null) ValidateHash(value, name);
    }

    public static SelfUpdateJournal ParseJournal(ReadOnlySpan<byte> utf8)
    {
        using JsonDocument document = ParseDocument(utf8, "self-update journal");
        JsonObjectView view = JsonObjectView.Read(document.RootElement, "self-update journal", JournalProperties);
        if (view.GetString("schema") != SelfUpdateJournal.Schema) throw new FormatException("self-update journal has an unsupported schema.");
        if (view.GetInt64("schemaVersion") != SelfUpdateJournal.SchemaVersion) throw new FormatException("self-update journal has an unsupported schema version.");
        string kind = view.GetString("kind");
        if (kind is not (SelfUpdateJournalKinds.Activate or SelfUpdateJournalKinds.Rollback)) throw new FormatException("self-update journal has an unknown kind.");
        string transactionId = view.GetString("transactionId");
        if (transactionId.Length != 32 || !IsLowerHex(transactionId)) throw new FormatException("self-update journal.transactionId is invalid.");
        string previousBinarySha256 = view.GetString("previousBinarySha256");
        ValidateHash(previousBinarySha256, "self-update journal.previousBinarySha256");

        SelfUpdateState stateBefore;
        SelfUpdateState stateAfter;
        try
        {
            stateBefore = ParseStateElement(view.GetObject("stateBefore"), "self-update journal.stateBefore");
            stateAfter = ParseStateElement(view.GetObject("stateAfter"), "self-update journal.stateAfter");
        }
        catch (FormatException ex)
        {
            throw new FormatException("self-update journal contains an invalid state snapshot: " + ex.Message, ex);
        }

        if (kind == SelfUpdateJournalKinds.Activate)
        {
            SelfUpdateTrialState trial = stateAfter.Trial ?? throw new FormatException("An activation journal must contain a trial in stateAfter.");
            if (stateBefore.InstalledBinarySha256 != previousBinarySha256)
                throw new FormatException("The activation journal does not match the previous binary hash.");
            if (stateBefore.Trial is not null) throw new FormatException("The activation journal stateBefore cannot contain a trial.");
            if (stateAfter.Generation != stateBefore.Generation + 1 || trial.Generation != stateAfter.Generation || trial.StateBefore != stateBefore)
                throw new FormatException("The activation journal snapshots are inconsistent.");
            if (stateAfter.PreviousVersion != stateBefore.InstalledVersion || stateAfter.PreviousReleaseId != stateBefore.InstalledReleaseId ||
                stateAfter.PreviousArtifactSha256 != stateBefore.InstalledArtifactSha256 || stateAfter.PreviousBinarySha256 != previousBinarySha256)
                throw new FormatException("The activation journal previous release is inconsistent.");
        }
        else
        {
            if (stateAfter.Trial is not null) throw new FormatException("A rollback journal stateAfter cannot contain a trial.");
            if (stateAfter.InstalledBinarySha256 != previousBinarySha256)
                throw new FormatException("The rollback journal does not match the restored binary hash.");
            if (stateBefore.Trial is null && stateBefore.PreviousVersion is null)
                throw new FormatException("A rollback journal requires an active trial or a previous release.");
            if (stateAfter.Generation <= stateBefore.Generation)
                throw new FormatException("A rollback journal must advance the generation.");
            if (stateAfter.PreviousVersion is not null) throw new FormatException("A rollback result cannot keep a previous release pointer.");
        }

        return new SelfUpdateJournal
        {
            Kind = kind,
            TransactionId = transactionId,
            CreatedAt = view.GetDateTimeOffset("createdAt"),
            PreviousBinarySha256 = previousBinarySha256,
            StateBefore = stateBefore,
            StateAfter = stateAfter,
        };
    }

    private static bool IsLowerHex(string value)
    {
        foreach (char c in value)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f'))) return false;
        }
        return true;
    }
}
