using System.Text.Json.Nodes;

namespace TsubasaSharp.Telemetry.Management;

/// <summary>One client's accounting as served by <c>GET /v1/users</c>.</summary>
public sealed record UserStat
{
    /// <summary>The client name; the empty string is upstream's shared-key client.</summary>
    public string Name { get; init; } = "";

    /// <summary>Sessions open now.</summary>
    public int Sessions { get; init; }

    /// <summary>Connections tracked now.</summary>
    public int Flows { get; init; }

    /// <summary>Bytes that came from this client over the client's lifetime.</summary>
    public ulong BytesFromClient { get; init; }

    /// <summary>Bytes that went to this client over the client's lifetime.</summary>
    public ulong BytesToClient { get; init; }

    /// <summary>When the client was first seen or re-keyed; rendered as RFC 3339 in UTC.</summary>
    public DateTimeOffset Since { get; init; }
}

/// <summary>One open connection as served by <c>GET /v1/flows</c>.</summary>
public sealed record FlowStat
{
    /// <summary>The owning client's name.</summary>
    public string User { get; init; } = "";

    /// <summary><c>tcp</c> or <c>udp</c>.</summary>
    public string Kind { get; init; } = "tcp";

    /// <summary>The destination as shown to the user (host:port).</summary>
    public string To { get; init; } = "";

    /// <summary>Bytes from the client on this connection.</summary>
    public ulong BytesFromClient { get; init; }

    /// <summary>Bytes to the client on this connection.</summary>
    public ulong BytesToClient { get; init; }

    /// <summary>When the connection opened; rendered as RFC 3339 in UTC.</summary>
    public DateTimeOffset Opened { get; init; }
}

/// <summary>A removed client's final counters, as listed by a successful reload.</summary>
public sealed record FinalUserStat
{
    /// <summary>The removed client's name.</summary>
    public string Name { get; init; } = "";

    /// <summary>Bytes received from the client before it was removed.</summary>
    public ulong BytesFromClient { get; init; }

    /// <summary>Bytes sent to the client before it was removed.</summary>
    public ulong BytesToClient { get; init; }
}

/// <summary>What a client reload reports: sorted name lists, how many sessions it closed, and the counters of removed clients.</summary>
public sealed record ClientReloadResult
{
    /// <summary>Names added by the reload, sorted.</summary>
    public IReadOnlyList<string> Added { get; init; } = [];

    /// <summary>Names whose identity changed, sorted; their sessions were closed and their counters kept.</summary>
    public IReadOnlyList<string> Changed { get; init; } = [];

    /// <summary>Names removed, sorted.</summary>
    public IReadOnlyList<string> Removed { get; init; } = [];

    /// <summary>Sessions closed because their client changed or was removed.</summary>
    public int SessionsClosed { get; init; }

    /// <summary>The counters of removed clients, sorted by name.</summary>
    public IReadOnlyList<FinalUserStat> Final { get; init; } = [];
}

/// <summary>
/// Status document of the yamabiko-style control plane. The four core fields are fixed;
/// <see cref="Extensions"/> carries product-specific top-level fields (for example <c>waiting</c>,
/// <c>paths</c>, <c>apps</c>, <c>finishing</c>, <c>lanes</c> or <c>score</c>) without the router
/// having to know their shape. Extension keys that would shadow the core fields are ignored.
/// </summary>
public sealed record YamabikoStatus
{
    /// <summary>The exit in use.</summary>
    public string Active { get; init; } = "";

    /// <summary>The running version.</summary>
    public string Version { get; init; } = "";

    /// <summary>The exits this run can move between, in display order.</summary>
    public IReadOnlyList<string> Exits { get; init; } = [];

    /// <summary>Measured path quality.</summary>
    public TelemetrySnapshot Stats { get; init; } = TelemetrySnapshot.Empty;

    /// <summary>Per-hop measurements, included in <c>stats.hops</c> when non-empty.</summary>
    public IReadOnlyList<HopStatus>? Hops { get; init; }

    /// <summary>Additional top-level product fields; see the type remarks.</summary>
    public JsonObject? Extensions { get; init; }
}

/// <summary>Resolution of a yamabiko <c>POST /switch</c> request.</summary>
public enum SwitchKind
{
    /// <summary>The exit was switched; the response is the new status plus <c>moved</c>.</summary>
    Switched,

    /// <summary>The choice was recorded for a restart; the response is 202 with a note.</summary>
    Pending,

    /// <summary>The named exit does not exist (400).</summary>
    UnknownExit,

    /// <summary>The switch failed (502).</summary>
    Failed,
}

/// <summary>The outcome a switch hook returns; the router maps each kind onto the upstream status code and body shape.</summary>
public sealed record SwitchOutcome
{
    /// <summary>How the request resolved.</summary>
    public SwitchKind Kind { get; init; }

    /// <summary>For <see cref="SwitchKind.Pending"/> the note, for failures the message; empty means the default text.</summary>
    public string Message { get; init; } = "";

    /// <summary>For <see cref="SwitchKind.Switched"/> the value of the response's <c>moved</c> field, as product JSON.</summary>
    public JsonNode? Moved { get; init; }

    /// <summary>A successful switch.</summary>
    public static SwitchOutcome Switched(JsonNode? moved = null) => new() { Kind = SwitchKind.Switched, Moved = moved };

    /// <summary>A choice recorded for the next start.</summary>
    public static SwitchOutcome Pending(string note) => new() { Kind = SwitchKind.Pending, Message = note };

    /// <summary>The named exit is unknown.</summary>
    public static SwitchOutcome UnknownExit(string message = "") => new() { Kind = SwitchKind.UnknownExit, Message = message };

    /// <summary>The switch failed.</summary>
    public static SwitchOutcome Failed(string message) => new() { Kind = SwitchKind.Failed, Message = message };
}

/// <summary>Text a successful configuration save wants shown to the operator.</summary>
public sealed record ConfigSaveOutcome
{
    /// <summary>The confirmation note, for example the upstream "saved N bytes to PATH — ..." line.</summary>
    public string Message { get; init; } = "";

    /// <summary>Wraps a note.</summary>
    public ConfigSaveOutcome(string message)
    {
        Message = message;
    }
}

/// <summary>Product identity and process lifetime for <c>GET /v1/about</c>.</summary>
public sealed record AboutInfo
{
    /// <summary>Stable program identifier.</summary>
    public string Program { get; init; } = "tsubasa-sharp";

    /// <summary>Product version.</summary>
    public string Version { get; init; } = "";

    /// <summary>Source build identifier for this binary.</summary>
    public string Build { get; init; } = "";

    /// <summary>Wire/control protocol family served by this process.</summary>
    public string Protocol { get; init; } = "latest-server";

    /// <summary>UTC instant at which this server process began serving.</summary>
    public DateTimeOffset StartedAt { get; init; }

    /// <summary>Monotonic uptime in milliseconds at the time the snapshot was taken.</summary>
    public long UptimeMs { get; init; }
}

/// <summary>Metadata for one <c>GET /v1/settings</c> catalog entry.</summary>
public sealed record SettingInfo
{
    /// <summary>Stable setting name accepted by <c>POST /v1/settings</c>.</summary>
    public required string Name { get; init; }

    /// <summary>Current value as JSON.</summary>
    public JsonNode? Value { get; init; }

    /// <summary>Value restored when POST sends null; null means the setting has no reset default.</summary>
    public JsonNode? Default { get; init; }

    /// <summary>Human-readable description of the setting and its bounds.</summary>
    public string Meaning { get; init; } = "";

    /// <summary>Where the effective value comes from, for example <c>config</c> or <c>command-line</c>.</summary>
    public string Source { get; init; } = "config";

    /// <summary><c>live</c> when POST can apply it without a restart, otherwise <c>restart</c>.</summary>
    public string Reload { get; init; } = "restart";
}

/// <summary>A structured rejection from the settings apply hook.</summary>
public sealed record SettingsFailure
{
    /// <summary>HTTP status code for the rejection.</summary>
    public int StatusCode { get; init; } = 400;

    /// <summary>Machine-readable reason, such as <c>restart_required</c> or <c>invalid_value</c>.</summary>
    public string Code { get; init; } = "invalid_value";

    /// <summary>Human-readable, already-safe description.</summary>
    public string Message { get; init; } = "";

    /// <summary>The single offending setting, when the request named one.</summary>
    public string? Field { get; init; }

    /// <summary>All offending settings when a request would need a restart.</summary>
    public IReadOnlyList<string> Fields { get; init; } = [];

    /// <summary>True when the rejection is a request for a process restart rather than a malformed value.</summary>
    public bool RestartRequired { get; init; }
}

/// <summary>The result of applying a validated <c>POST /v1/settings</c> map.</summary>
public sealed record SettingsUpdateOutcome
{
    /// <summary>Live-reloadable settings whose value changed, sorted by name.</summary>
    public IReadOnlyList<string> Applied { get; init; } = [];

    /// <summary>Live sessions closed by the apply step, if any.</summary>
    public int SessionsClosed { get; init; }

    /// <summary>The new catalog to return on success; null lets the router read the state hook again.</summary>
    public IReadOnlyList<SettingInfo>? Settings { get; init; }

    /// <summary>A structured rejection; no setting was changed when non-null.</summary>
    public SettingsFailure? Failure { get; init; }

    /// <summary>A failed apply with nothing changed.</summary>
    public static SettingsUpdateOutcome Failed(SettingsFailure failure) => new() { Failure = failure ?? throw new ArgumentNullException(nameof(failure)) };

    /// <summary>A successful apply.</summary>
    public static SettingsUpdateOutcome Succeeded(IReadOnlyList<string> applied, int sessionsClosed, IReadOnlyList<SettingInfo> settings) =>
        new() { Applied = applied, SessionsClosed = sessionsClosed, Settings = settings };
}

/// <summary>
/// Thrown by a product hook to fail a request with its own client-facing status and message.
/// The message must already be safe to show: it is written to the response (single line, length
/// capped) and never logged together with request credentials or bodies.
/// </summary>
public sealed class ManagementHookException : Exception
{
    /// <summary>Creates a hook failure.</summary>
    public ManagementHookException(int statusCode, string message)
        : base(message)
    {
        StatusCode = statusCode;
    }

    /// <summary>The HTTP status the router should answer with.</summary>
    public int StatusCode { get; }
}
