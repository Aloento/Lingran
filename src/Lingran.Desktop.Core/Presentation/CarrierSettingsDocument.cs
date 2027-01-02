using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lingran.Config;

namespace Lingran.Desktop.Core.Presentation;

/// <summary>Effective FastTCP raw mode derived from fastTcpRaw and fastTcpFallback.</summary>
public enum FastTcpMode
{
    NotConfigured,
    ThreeTier,
    KillSwitch,
    /// <summary>fastTcpRaw under tlsTcp, or explicit fastTcpFallback: true without exactly one node; validation rejects it.</summary>
    Invalid,
}

/// <summary>Why the structured carrier editor cannot be shown for the current editor text.</summary>
public enum CarrierDocumentError
{
    None,
    Empty,
    InvalidJson,
    NotObject,
    /// <summary>The document still contains the removed tcpFallback field; the structured editor refuses it.</summary>
    RemovedField,
    InvalidShape,
}

/// <summary>Non-secret editable projection of the quicStream section of an arbitrary client JSON document.</summary>
public sealed record CarrierDocumentState(
    QuicStreamProfile Profile,
    QuicStreamTlsBackend TlsBackend,
    int TlsTcpFlowWindowBytes,
    int NodeCount,
    bool FastTcpRawConfigured,
    bool? FastTcpFallback,
    bool HasFastTcpFallbackField,
    string CoverBaseUri,
    string LocalAddress,
    string ServerAddress,
    string ServerPort,
    string LinuxTunInterface,
    string WinDivertDllPath,
    string WinDivertFilter,
    bool ValidateOfficialWinDivertSupply,
    string WinDivertQueueCapacity,
    string ReceiveBatchSize,
    string PollMilliseconds,
    string AdmissionKeyEnv,
    string BootstrapPath,
    string MtuBytes,
    bool EnableTcpTimestamps,
    FastTcpRawProtocolProfile ProtocolProfile)
{
    /// <summary>Current schema only: streamCore uses the three-tier chain unless the kill switch is set; tlsTcp never carries FastTCP raw fields.</summary>
    public FastTcpMode FastTcpMode
    {
        get
        {
            if (Profile != QuicStreamProfile.StreamCore)
            {
                return FastTcpRawConfigured ? FastTcpMode.Invalid : FastTcpMode.NotConfigured;
            }

            if (!FastTcpRawConfigured)
            {
                return FastTcpMode.NotConfigured;
            }

            if (FastTcpFallback == false)
            {
                return FastTcpMode.KillSwitch;
            }

            // fastTcpFallback: true promises the raw middle tier, which requires exactly one node.
            return FastTcpFallback == true && NodeCount != 1 ? FastTcpMode.Invalid : FastTcpMode.ThreeTier;
        }
    }
}

/// <summary>Reads and edits quicStream inside the existing JSON document without touching unrelated sections.</summary>
public static class CarrierSettingsDocument
{
    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    /// <summary>Parses the editor text into a carrier document projection. Only JSON syntax and field shapes are checked here; ConfigValidator remains authoritative.</summary>
    public static bool TryRead(string? text, out CarrierDocumentState? state, out CarrierDocumentError error)
    {
        state = null;
        error = CarrierDocumentError.None;
        if (string.IsNullOrWhiteSpace(text))
        {
            error = CarrierDocumentError.Empty;
            return false;
        }

        JsonNode? parsed;
        try
        {
            parsed = JsonNode.Parse(text);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            error = CarrierDocumentError.InvalidJson;
            return false;
        }

        if (parsed is not JsonObject root)
        {
            error = CarrierDocumentError.NotObject;
            return false;
        }

        JsonObject quic;
        if (root.TryGetPropertyValue("quicStream", out JsonNode? quicNode))
        {
            if (quicNode is not JsonObject existing)
            {
                error = CarrierDocumentError.InvalidShape;
                return false;
            }

            quic = existing;
        }
        else
        {
            quic = new JsonObject();
        }

        if (quic.ContainsKey("tcpFallback"))
        {
            // The field was removed from the v1 schema; the structured editor never reads or edits it.
            error = CarrierDocumentError.RemovedField;
            return false;
        }

        int nodeCount = root.TryGetPropertyValue("nodes", out JsonNode? nodesNode) && nodesNode is JsonArray nodes
            ? nodes.Count
            : 0;
        if (!TryReadQuic(quic, nodeCount, out state))
        {
            error = CarrierDocumentError.InvalidShape;
            return false;
        }

        return true;
    }

    /// <summary>Applies an edit to the quicStream object and serializes the whole document back to indented JSON.</summary>
    public static bool TryEdit(string? text, Action<JsonObject> edit, out string updated)
    {
        ArgumentNullException.ThrowIfNull(edit);
        updated = text ?? string.Empty;
        try
        {
            if (JsonNode.Parse(updated) is not JsonObject root)
            {
                return false;
            }

            JsonObject quic;
            if (root.TryGetPropertyValue("quicStream", out JsonNode? node))
            {
                if (node is not JsonObject existing)
                {
                    return false;
                }

                quic = existing;
            }
            else
            {
                quic = new JsonObject();
                root["quicStream"] = quic;
            }

            edit(quic);
            updated = root.ToJsonString(WriteOptions);
            return true;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private static bool TryReadQuic(JsonObject quic, int nodeCount, out CarrierDocumentState? state)
    {
        state = null;
        QuicStreamProfile profile = QuicStreamProfile.StreamCore;
        if (!TryString(quic, "profile", allowNull: false, out string? profileText))
            return false;
        if (profileText is not null)
        {
            profile = profileText switch
            {
                "streamCore" => QuicStreamProfile.StreamCore,
                "tlsTcp" => QuicStreamProfile.TlsTcp,
                _ => (QuicStreamProfile)(-1),
            };
            if (!Enum.IsDefined(profile))
                return false;
        }

        QuicStreamTlsBackend tlsBackend = QuicStreamTlsBackend.Auto;
        if (!TryString(quic, "tlsBackend", allowNull: false, out string? backendText))
            return false;
        if (backendText is not null)
        {
            tlsBackend = backendText switch
            {
                "auto" => QuicStreamTlsBackend.Auto,
                "platform" => QuicStreamTlsBackend.Platform,
                "portable" => QuicStreamTlsBackend.Portable,
                _ => (QuicStreamTlsBackend)(-1),
            };
            if (!Enum.IsDefined(tlsBackend))
                return false;
        }

        if (!TryInt(quic, "tlsTcpFlowWindowBytes", out int? windowBytes))
            return false;
        if (!TryBool(quic, "fastTcpFallback", out bool? fastTcpFallback))
            return false;

        JsonObject? raw = null;
        if (quic.TryGetPropertyValue("fastTcpRaw", out JsonNode? rawNode))
        {
            if (rawNode is not JsonObject rawObject)
                return false;
            raw = rawObject;
        }

        string coverBaseUri = string.Empty;
        string localAddress = string.Empty;
        string serverAddress = string.Empty;
        string serverPort = string.Empty;
        string linuxTun = string.Empty;
        string winDir = string.Empty;
        string winFilter = string.Empty;
        bool validateSupply = true;
        string queueCapacity = "1024";
        string receiveBatchSize = "32";
        string pollMilliseconds = "50";
        string admissionKeyEnv = string.Empty;
        string bootstrapPath = ClientFastTcpRawConfig.DefaultBootstrapPath;
        string mtuBytes = "1500";
        bool timestamps = false;
        FastTcpRawProtocolProfile protocolProfile = FastTcpRawProtocolProfile.Default;

        if (raw is not null)
        {
            if (!TryString(raw, "coverBaseUri", allowNull: false, out string? cover))
                return false;
            if (!TryString(raw, "localAddress", allowNull: false, out string? local))
                return false;
            if (!TryString(raw, "serverAddress", allowNull: false, out string? server))
                return false;
            if (!TryInt(raw, "serverPort", out int? port))
                return false;
            if (!TryString(raw, "linuxTunInterface", allowNull: true, out string? linux))
                return false;
            if (!TryString(raw, "winDivertDllPath", allowNull: true, out string? winDirValue))
                return false;
            if (!TryString(raw, "winDivertFilter", allowNull: true, out string? winFilterValue))
                return false;
            if (!TryBool(raw, "validateOfficialWinDivertSupply", out bool? validateSupplyValue))
                return false;
            if (!TryInt(raw, "winDivertQueueCapacity", out int? queueValue))
                return false;
            if (!TryInt(raw, "receiveBatchSize", out int? batchValue))
                return false;
            if (!TryInt(raw, "pollMilliseconds", out int? pollValue))
                return false;
            if (!TryString(raw, "admissionKeyEnv", allowNull: false, out string? admission))
                return false;
            if (!TryString(raw, "bootstrapPath", allowNull: false, out string? bootstrap))
                return false;
            if (!TryInt(raw, "mtuBytes", out int? mtuValue))
                return false;
            if (!TryBool(raw, "enableTcpTimestamps", out bool? timestampsValue))
                return false;
            if (!TryString(raw, "protocolProfile", allowNull: false, out string? protocolText))
                return false;
            if (protocolText is not null)
            {
                protocolProfile = protocolText switch
                {
                    "default" => FastTcpRawProtocolProfile.Default,
                    "lossyWan" => FastTcpRawProtocolProfile.LossyWan,
                    _ => (FastTcpRawProtocolProfile)(-1),
                };
                if (!Enum.IsDefined(protocolProfile))
                    return false;
            }

            coverBaseUri = cover ?? string.Empty;
            localAddress = local ?? string.Empty;
            serverAddress = server ?? string.Empty;
            serverPort = Format(port);
            linuxTun = linux ?? string.Empty;
            winDir = winDirValue ?? string.Empty;
            winFilter = winFilterValue ?? string.Empty;
            validateSupply = validateSupplyValue ?? true;
            queueCapacity = queueValue?.ToString(CultureInfo.InvariantCulture) ?? "1024";
            receiveBatchSize = batchValue?.ToString(CultureInfo.InvariantCulture) ?? "32";
            pollMilliseconds = pollValue?.ToString(CultureInfo.InvariantCulture) ?? "50";
            admissionKeyEnv = admission ?? string.Empty;
            bootstrapPath = bootstrap ?? string.Empty;
            mtuBytes = mtuValue?.ToString(CultureInfo.InvariantCulture) ?? "1500";
            timestamps = timestampsValue ?? false;
        }

        state = new CarrierDocumentState(
            profile,
            tlsBackend,
            windowBytes ?? ConfigDefaults.TlsTcpFlowWindowBytes,
            nodeCount,
            raw is not null,
            fastTcpFallback,
            fastTcpFallback.HasValue,
            coverBaseUri,
            localAddress,
            serverAddress,
            serverPort,
            linuxTun,
            winDir,
            winFilter,
            validateSupply,
            queueCapacity,
            receiveBatchSize,
            pollMilliseconds,
            admissionKeyEnv,
            bootstrapPath,
            mtuBytes,
            timestamps,
            protocolProfile);
        return true;
    }

    private static string Format(int? value) =>
        value?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;

    private static bool TryString(JsonObject obj, string name, bool allowNull, out string? value)
    {
        value = null;
        if (!obj.TryGetPropertyValue(name, out JsonNode? node))
            return true;
        if (node is null)
            return allowNull;
        if (node is JsonValue jsonValue
            && jsonValue.GetValueKind() == JsonValueKind.String
            && jsonValue.TryGetValue(out string? text))
        {
            value = text;
            return true;
        }

        return false;
    }

    private static bool TryBool(JsonObject obj, string name, out bool? value)
    {
        value = null;
        if (!obj.TryGetPropertyValue(name, out JsonNode? node))
            return true;
        if (node is JsonValue jsonValue
            && jsonValue.GetValueKind() is JsonValueKind.True or JsonValueKind.False
            && jsonValue.TryGetValue(out bool flag))
        {
            value = flag;
            return true;
        }

        return false;
    }

    private static bool TryInt(JsonObject obj, string name, out int? value)
    {
        value = null;
        if (!obj.TryGetPropertyValue(name, out JsonNode? node))
            return true;
        if (node is JsonValue jsonValue
            && jsonValue.GetValueKind() == JsonValueKind.Number
            && jsonValue.TryGetValue(out int number))
        {
            value = number;
            return true;
        }

        return false;
    }
}
