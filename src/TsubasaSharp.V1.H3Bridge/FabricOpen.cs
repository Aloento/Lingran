using System.Text.Json;

namespace TsubasaSharp.V1.H3Bridge;

/// <summary>The validated v1 OPEN frame that introduces a fabric lane.</summary>
/// <remarks>
/// OPEN carries only identifiers and the lane datagram limit. Authentication, including any bearer
/// credential, is performed by the edge outside this protocol and is never included here.
/// </remarks>
public sealed record FabricOpen
{
    private FabricOpen()
    {
    }

    /// <summary>The opaque lane identifier (exactly 32 lowercase hexadecimal characters).</summary>
    public string LaneId { get; private init; } = string.Empty;

    /// <summary>The authenticated subject identifier supplied by the edge.</summary>
    public string Subject { get; private init; } = string.Empty;

    /// <summary>The authenticated token record identifier supplied by the edge.</summary>
    public string TokenId { get; private init; } = string.Empty;

    /// <summary>The largest DATA payload, in bytes, that either side may send on this lane.</summary>
    public int MaxDatagramPayload { get; private init; }

    /// <summary>Parses and strictly validates a v1 OPEN JSON payload.</summary>
    /// <param name="payload">The OPEN frame payload without the 8-byte frame header.</param>
    /// <returns>The validated OPEN description.</returns>
    /// <exception cref="FabricProtocolException">The payload is not a valid v1 OPEN frame.</exception>
    public static FabricOpen Parse(ReadOnlyMemory<byte> payload)
    {
        if (!TryParse(payload, out FabricOpen? open, out string error))
        {
            throw new FabricProtocolException(error);
        }

        return open!;
    }

    /// <summary>Attempts to parse and strictly validate a v1 OPEN JSON payload.</summary>
    /// <param name="payload">The OPEN frame payload without the 8-byte frame header.</param>
    /// <param name="open">The validated value on success; otherwise null.</param>
    /// <returns>True only when the payload is exactly a valid v1 OPEN document.</returns>
    public static bool TryParse(ReadOnlyMemory<byte> payload, out FabricOpen? open)
    {
        return TryParse(payload, out open, out _);
    }

    internal static bool TryParse(ReadOnlyMemory<byte> payload, out FabricOpen? open, out string error)
    {
        if (payload.Length is 0 or > FabricProtocol.MaxOpenPayloadSize)
        {
            return Fail("The OPEN payload length is out of range.", out open, out error);
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(payload, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });
        }
        catch (JsonException)
        {
            return Fail("The OPEN payload is not valid JSON.", out open, out error);
        }

        using (document)
        {
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Fail("The OPEN payload must be a JSON object.", out open, out error);
            }

            int? version = null;
            int? maxDatagramPayload = null;
            string? laneId = null;
            string? subject = null;
            string? tokenId = null;

            foreach (JsonProperty property in root.EnumerateObject())
            {
                switch (property.Name)
                {
                    case "version":
                        if (version is not null)
                        {
                            return Fail("The OPEN payload contains a duplicate field.", out open, out error);
                        }

                        if (property.Value.ValueKind != JsonValueKind.Number || !property.Value.TryGetInt32(out int parsedVersion))
                        {
                            return Fail("The OPEN version must be an integer.", out open, out error);
                        }

                        version = parsedVersion;
                        break;
                    case "laneId":
                        if (laneId is not null || !TryGetString(property.Value, out laneId))
                        {
                            return Fail("The OPEN laneId must be a single string.", out open, out error);
                        }

                        break;
                    case "subject":
                        if (subject is not null || !TryGetString(property.Value, out subject))
                        {
                            return Fail("The OPEN subject must be a single string.", out open, out error);
                        }

                        break;
                    case "tokenId":
                        if (tokenId is not null || !TryGetString(property.Value, out tokenId))
                        {
                            return Fail("The OPEN tokenId must be a single string.", out open, out error);
                        }

                        break;
                    case "maxDatagramPayload":
                        if (maxDatagramPayload is not null || property.Value.ValueKind != JsonValueKind.Number
                            || !property.Value.TryGetInt32(out int parsedMax))
                        {
                            return Fail("The OPEN maxDatagramPayload must be a single integer.", out open, out error);
                        }

                        maxDatagramPayload = parsedMax;
                        break;
                    default:
                        return Fail("The OPEN payload contains an unknown field.", out open, out error);
                }
            }

            if (version is null || laneId is null || subject is null || tokenId is null || maxDatagramPayload is null)
            {
                return Fail("The OPEN payload is missing required fields.", out open, out error);
            }

            if (version != 1)
            {
                return Fail("The OPEN version is not supported.", out open, out error);
            }

            if (!IsValidLaneId(laneId))
            {
                return Fail("The OPEN laneId is invalid.", out open, out error);
            }

            if (!IsValidIdentity(subject) || !IsValidIdentity(tokenId))
            {
                return Fail("The OPEN subject or tokenId is invalid.", out open, out error);
            }

            if (maxDatagramPayload is < 1 or > FabricProtocol.MaxDatagramPayloadSize)
            {
                return Fail("The OPEN maxDatagramPayload is out of range.", out open, out error);
            }

            open = new FabricOpen
            {
                LaneId = laneId,
                Subject = subject,
                TokenId = tokenId,
                MaxDatagramPayload = maxDatagramPayload.Value,
            };
            error = string.Empty;
            return true;
        }
    }

    private static bool TryGetString(JsonElement element, out string? value)
    {
        if (element.ValueKind == JsonValueKind.String)
        {
            value = element.GetString();
            return value is not null;
        }

        value = null;
        return false;
    }

    private static bool IsValidLaneId(string value)
    {
        if (value.Length != FabricProtocol.LaneIdLength)
        {
            return false;
        }

        foreach (char character in value)
        {
            if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsValidIdentity(string value)
    {
        if (value.Length is < 1 or > FabricProtocol.MaxIdentityLength)
        {
            return false;
        }

        foreach (char character in value)
        {
            if (character is < (char)0x21 or > (char)0x7e)
            {
                return false;
            }
        }

        return true;
    }

    private static bool Fail(string message, out FabricOpen? open, out string error)
    {
        open = null;
        error = message;
        return false;
    }
}
