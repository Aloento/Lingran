using System.Text;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>A protocol-neutral management response: status, content type, headers and body bytes.</summary>
public sealed class ManagementResponse
{
    /// <summary>HTTP status code.</summary>
    public int StatusCode { get; init; } = 200;

    /// <summary>Value of the <c>Content-Type</c> header, or null to omit it.</summary>
    public string? ContentType { get; init; }

    /// <summary>Additional response headers; the default comparer is case-insensitive.</summary>
    public Dictionary<string, string> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Response body bytes.</summary>
    public byte[] Body { get; init; } = [];

    /// <summary>Work the transport runs after the response has been flushed (a quit request uses this).</summary>
    public Action? AfterSend { get; init; }

    /// <summary>Builds a text response with an explicit content type (UTF-8 text by default).</summary>
    public static ManagementResponse Text(int statusCode, string text, string contentType = "text/plain; charset=utf-8") =>
        new() { StatusCode = statusCode, ContentType = contentType, Body = Encoding.UTF8.GetBytes(text ?? "") };

    /// <summary>Builds a JSON response; <paramref name="charset"/> selects the yamabiko content type with <c>; charset=utf-8</c>.</summary>
    public static ManagementResponse Json(int statusCode, string json, bool charset = false) =>
        Text(statusCode, json, charset ? "application/json; charset=utf-8" : "application/json");

    /// <summary>Builds a response from raw body bytes.</summary>
    public static ManagementResponse Bytes(int statusCode, byte[] body, string contentType) =>
        new() { StatusCode = statusCode, ContentType = contentType, Body = body ?? [] };

    /// <summary>Builds an empty response.</summary>
    public static ManagementResponse Empty(int statusCode) => new() { StatusCode = statusCode };

    /// <summary>Returns a copy with one header replaced or added.</summary>
    public ManagementResponse WithHeader(string name, string value)
    {
        var headers = new Dictionary<string, string>(Headers, StringComparer.OrdinalIgnoreCase) { [name] = value };
        return new ManagementResponse
        {
            StatusCode = StatusCode,
            ContentType = ContentType,
            Headers = headers,
            Body = Body,
            AfterSend = AfterSend,
        };
    }

    /// <summary>Returns a copy carrying an <c>Allow</c> header naming the accepted methods.</summary>
    public ManagementResponse WithAllow(params string[] methods) => WithHeader("Allow", string.Join(", ", methods));
}
