using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>
/// A protocol-neutral management request as the router consumes it: the method, the decoded
/// path and query, lower-level headers, the raw body and who called. The socket host fills
/// these in; in-process callers can build one with <see cref="Local"/>. Nothing here is
/// logged.
/// </summary>
public sealed class ManagementRequest
{
    private static readonly IReadOnlyDictionary<string, string> EmptyMap = new Dictionary<string, string>();

    /// <summary>HTTP method, for example <c>GET</c> or <c>POST</c>.</summary>
    public string Method { get; init; } = "GET";

    /// <summary>Decoded absolute path without the query string.</summary>
    public string Path { get; init; } = "/";

    /// <summary>Decoded query parameters; the first value wins for repeated names.</summary>
    public IReadOnlyDictionary<string, string> Query { get; init; } = EmptyMap;

    /// <summary>Request headers; lookup is case-insensitive regardless of the dictionary's comparer.</summary>
    public IReadOnlyDictionary<string, string> Headers { get; init; } = EmptyMap;

    /// <summary>The raw request body.</summary>
    public byte[] Body { get; init; } = [];

    /// <summary>The peer address, or null for an in-process caller. A non-loopback non-socket peer is refused by the router.</summary>
    public IPAddress? RemoteAddress { get; init; }

    /// <summary>Whether the request arrived over a Unix domain socket; such callers pass the loopback-peer guard.</summary>
    public bool ViaUnixSocket { get; init; }

    /// <summary>Looks up one header value, ignoring case.</summary>
    public string? Header(string name)
    {
        if (Headers.TryGetValue(name, out string? value)) return value;
        foreach (KeyValuePair<string, string> pair in Headers)
        {
            if (string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase)) return pair.Value;
        }
        return null;
    }

    /// <summary>Returns the first value of a query parameter, or the empty string when absent.</summary>
    public string QueryValue(string name) => Query.TryGetValue(name, out string? value) ? value ?? "" : "";

    /// <summary>Decodes the body as UTF-8 text without throwing on invalid sequences.</summary>
    public string BodyText() => Encoding.UTF8.GetString(Body ?? []);

    /// <summary>
    /// Builds a request as an in-process local caller would send it: a loopback peer and a
    /// <c>localhost</c> Host header, which pass the control-plane guard.
    /// </summary>
    public static ManagementRequest Local(
        string method,
        string path,
        IReadOnlyDictionary<string, string>? query = null,
        IReadOnlyDictionary<string, string>? headers = null,
        byte[]? body = null)
    {
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (headers is not null)
        {
            foreach (KeyValuePair<string, string> pair in headers) merged[pair.Key] = pair.Value;
        }
        merged.TryAdd("Host", "localhost");
        return new ManagementRequest
        {
            Method = method,
            Path = path,
            Query = query ?? EmptyMap,
            Headers = merged,
            Body = body ?? [],
            RemoteAddress = IPAddress.Loopback,
        };
    }

    /// <summary>True when the caller asked for the JSON health view via <c>?format=json</c> or <c>Accept: application/json</c>.</summary>
    internal bool WantsJson()
    {
        if (string.Equals(QueryValue("format"), "json", StringComparison.OrdinalIgnoreCase)) return true;
        string? accept = Header("Accept");
        return accept is not null && accept.Contains("application/json", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>The product state the management router projects; every member is an optional hook.</summary>
public sealed class ManagementState
{
    /// <summary>Latest measured quality; null means all zeroes.</summary>
    public Func<TelemetrySnapshot?>? Snapshot { get; set; }

    /// <summary>Per-hop measurements; null or empty omits hop series.</summary>
    public Func<IReadOnlyList<HopStatus>?>? Hops { get; set; }

    /// <summary>Liveness and readiness view; null means healthy and ready.</summary>
    public Func<HealthReport?>? Health { get; set; }

    /// <summary>Clients for <c>GET /v1/users</c>; null makes that endpoint 404.</summary>
    public Func<IReadOnlyList<UserStat>?>? Users { get; set; }

    /// <summary>Open connections for <c>GET /v1/flows</c>; null makes that endpoint 404.</summary>
    public Func<IReadOnlyList<FlowStat>?>? Flows { get; set; }

    /// <summary>Reloads clients for <c>POST /v1/reload</c>; null answers 400 like a server started without a peers file.</summary>
    public Func<CancellationToken, Task<ClientReloadResult>>? ReloadAsync { get; set; }

    /// <summary>Full yamabiko status document; non-null switches <c>/</c> and <c>/status</c> to the yamabiko status shape.</summary>
    public Func<YamabikoStatus?>? Status { get; set; }

    /// <summary>Switches the exit (or, with a lane, that lane) for <c>POST /switch</c>.</summary>
    public Func<string, string?, CancellationToken, Task<SwitchOutcome>>? SwitchAsync { get; set; }

    /// <summary>The product's flow list (already shaped as flowView JSON) for yamabiko <c>GET /flows</c>; null makes that endpoint 404.</summary>
    public Func<JsonNode?>? YamabikoFlows { get; set; }

    /// <summary>Closes the named client's connections for <c>POST /flows/cut</c>, returning how many were closed.</summary>
    public Func<string, CancellationToken, Task<int>>? CutFlowsAsync { get; set; }

    /// <summary>Reads the config text for yamabiko <c>GET /config</c>; null makes <c>/config</c> 404.</summary>
    public Func<CancellationToken, Task<string?>>? ReadConfigAsync { get; set; }

    /// <summary>Validates and persists config text for yamabiko <c>POST /config</c>; throw <see cref="ManagementHookException"/> to reject.</summary>
    public Func<string, CancellationToken, Task<ConfigSaveOutcome>>? WriteConfigAsync { get; set; }

    /// <summary>Stops the process for <c>POST /quit</c>; called at most once, after the response is flushed. Null answers 501.</summary>
    public Func<Task>? QuitAsync { get; set; }

    /// <summary>The bounded redacted log ring for <c>GET /v1/logs</c>; null makes that endpoint 404.</summary>
    public ManagementLogRing? Logs { get; set; }

    /// <summary>Identity and lifetime for <c>GET /v1/about</c>; null, or a null result, makes that endpoint 404.</summary>
    public Func<AboutInfo?>? About { get; set; }

    /// <summary>Current setting metadata for <c>GET /v1/settings</c>; null makes that endpoint 404.</summary>
    public Func<IReadOnlyList<SettingInfo>?>? Settings { get; set; }

    /// <summary>Validates and applies a requested settings map for <c>POST /v1/settings</c>; null makes POST 404.</summary>
    public Func<IReadOnlyDictionary<string, JsonNode?>, CancellationToken, Task<SettingsUpdateOutcome>>? ApplySettingsAsync { get; set; }
}

/// <summary>Limits the router and host enforce on management requests.</summary>
public sealed class ManagementOptions
{
    /// <summary>Largest accepted request body in bytes; default 1 MiB.</summary>
    public int MaxBodyBytes { get; init; } = 1 << 20;

    /// <summary>Longest hook error message written to a response, in characters; default 512.</summary>
    public int MaxErrorMessageLength { get; init; } = 512;
}
