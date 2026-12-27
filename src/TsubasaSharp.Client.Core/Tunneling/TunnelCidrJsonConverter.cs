using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.Client.Core.Tunneling;

/// <summary>Serializes a normalized CIDR prefix as a single string in profile arrays.</summary>
internal sealed class TunnelCidrJsonConverter : JsonConverter<TunnelCidr>
{
    public override TunnelCidr Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
            throw new JsonException("Each route must be an IPv4 or IPv6 CIDR string such as 10.0.0.0/8 or ::/0.");
        string? text = reader.GetString();
        if (!TunnelCidr.TryParse(text, out TunnelCidr value))
            throw new JsonException($"'{text}' is not a valid IPv4 or IPv6 CIDR prefix.");
        return value;
    }

    public override void Write(Utf8JsonWriter writer, TunnelCidr value, JsonSerializerOptions options)
    {
        if (value.Address is null)
            throw new JsonException("A default TunnelCidr cannot be written as a route; use TunnelCidr.Parse.");
        writer.WriteStringValue(value.ToString());
    }
}
