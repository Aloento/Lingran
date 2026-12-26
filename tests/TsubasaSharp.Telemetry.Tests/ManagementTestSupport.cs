using System.Text;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

internal static class ManagementTestSupport
{
    public static readonly DateTimeOffset T0 = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    public static async Task<ManagementResponse> Send(
        ManagementRouter router,
        string method,
        string path,
        IReadOnlyDictionary<string, string>? query = null,
        IReadOnlyDictionary<string, string>? headers = null,
        byte[]? body = null,
        CancellationToken cancellationToken = default) =>
        await router.HandleAsync(ManagementRequest.Local(method, path, query, headers, body), cancellationToken);

    public static string Text(ManagementResponse response) => Encoding.UTF8.GetString(response.Body);

    public static Dictionary<string, string> Query(params (string Key, string Value)[] pairs)
    {
        var query = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach ((string key, string value) in pairs) query[key] = value;
        return query;
    }

    public static Dictionary<string, string> Headers(params (string Key, string Value)[] pairs)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in pairs) headers[key] = value;
        return headers;
    }

    public static void AssertJsonEqual(string expected, ManagementResponse response)
    {
        using var expectedDocument = System.Text.Json.JsonDocument.Parse(expected);
        using var actualDocument = System.Text.Json.JsonDocument.Parse(Text(response));
        Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(
            System.Text.Json.Nodes.JsonNode.Parse(Text(response)),
            System.Text.Json.Nodes.JsonNode.Parse(expected)));
    }
}
