using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>Serializes management models with the exact upstream field names and ordering.</summary>
internal static class ManagementJson
{
    /// <summary>RFC 3339 with second precision in UTC, the format the tun control endpoints use.</summary>
    public static string Timestamp(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    /// <summary>GET /v1/users: compact JSON array, empty array when there are no clients.</summary>
    public static string Users(IReadOnlyList<UserStat>? users)
    {
        return JsonOutput.Write(writer =>
        {
            writer.WriteStartArray();
            if (users is not null)
            {
                foreach (UserStat user in users)
                {
                    writer.WriteStartObject();
                    writer.WriteString("name", user.Name);
                    writer.WriteNumber("sessions", user.Sessions);
                    writer.WriteNumber("flows", user.Flows);
                    writer.WriteNumber("bytes_from_client", user.BytesFromClient);
                    writer.WriteNumber("bytes_to_client", user.BytesToClient);
                    writer.WriteString("since", Timestamp(user.Since));
                    writer.WriteEndObject();
                }
            }
            writer.WriteEndArray();
        }, indented: false);
    }

    /// <summary>GET /v1/flows: compact JSON array, empty array when there are no flows.</summary>
    public static string Flows(IReadOnlyList<FlowStat>? flows)
    {
        return JsonOutput.Write(writer =>
        {
            writer.WriteStartArray();
            if (flows is not null)
            {
                foreach (FlowStat flow in flows)
                {
                    writer.WriteStartObject();
                    writer.WriteString("user", flow.User);
                    writer.WriteString("kind", flow.Kind);
                    writer.WriteString("to", flow.To);
                    writer.WriteNumber("bytes_from_client", flow.BytesFromClient);
                    writer.WriteNumber("bytes_to_client", flow.BytesToClient);
                    writer.WriteString("opened", Timestamp(flow.Opened));
                    writer.WriteEndObject();
                }
            }
            writer.WriteEndArray();
        }, indented: false);
    }

    /// <summary>POST /v1/reload: compact JSON object with sorted name lists and removed-client counters.</summary>
    public static string Reload(ClientReloadResult result)
    {
        return JsonOutput.Write(writer =>
        {
            writer.WriteStartObject();
            WriteNames(writer, "added", result.Added);
            WriteNames(writer, "changed", result.Changed);
            WriteNames(writer, "removed", result.Removed);
            writer.WriteNumber("sessions_closed", result.SessionsClosed);
            writer.WriteStartArray("final");
            if (result.Final is not null)
            {
                foreach (FinalUserStat entry in result.Final)
                {
                    writer.WriteStartObject();
                    writer.WriteString("name", entry.Name);
                    writer.WriteNumber("bytes_from_client", entry.BytesFromClient);
                    writer.WriteNumber("bytes_to_client", entry.BytesToClient);
                    writer.WriteEndObject();
                }
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }, indented: false);
    }

    /// <summary>Yamabiko status: indented JSON with the core fields first and optional product extensions after them.</summary>
    public static string Status(YamabikoStatus status, bool hasMoved = false, JsonNode? moved = null)
    {
        return JsonOutput.Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("active", status.Active);
            writer.WriteString("version", status.Version);
            writer.WriteStartArray("exits");
            if (status.Exits is not null)
            {
                foreach (string exit in status.Exits) writer.WriteStringValue(exit);
            }
            writer.WriteEndArray();
            writer.WritePropertyName("stats");
            TelemetryExposition.WriteSnapshot(writer, status.Stats ?? TelemetrySnapshot.Empty, status.Hops);
            if (status.Extensions is not null)
            {
                foreach (KeyValuePair<string, JsonNode?> pair in status.Extensions)
                {
                    if (IsCoreField(pair.Key)) continue;
                    writer.WritePropertyName(pair.Key);
                    if (pair.Value is null) writer.WriteNullValue();
                    else pair.Value.WriteTo(writer);
                }
            }
            if (hasMoved)
            {
                writer.WritePropertyName("moved");
                if (moved is null) writer.WriteNullValue();
                else moved.WriteTo(writer);
            }
            writer.WriteEndObject();
        }, indented: true);
    }

    /// <summary>Writes an extension value (already a JSON tree) with the writer's indentation.</summary>
    public static void WriteNode(Utf8JsonWriter writer, JsonNode? node)
    {
        if (node is null) writer.WriteNullValue();
        else node.WriteTo(writer);
    }

    private static void WriteNames(Utf8JsonWriter writer, string name, IReadOnlyList<string>? values)
    {
        writer.WriteStartArray(name);
        if (values is not null)
        {
            foreach (string value in values) writer.WriteStringValue(value);
        }
        writer.WriteEndArray();
    }

    private static bool IsCoreField(string name) =>
        name is "active" or "version" or "exits" or "stats" or "moved";
}
