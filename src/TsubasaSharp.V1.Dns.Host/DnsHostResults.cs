using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using TsubasaSharp.V1.Config;

namespace TsubasaSharp.V1.Dns.Host;

/// <summary>Lifecycle state reported for a DNS host.</summary>
public enum DnsHostState
{
    Created,
    Starting,
    Running,
    Stopping,
    Faulted,
    Stopped,
}

/// <summary>Stable error codes returned by host construction and startup.</summary>
public static class DnsHostErrorCodes
{
    public const string InvalidOptions = "invalid_options";
    public const string InvalidDnsConfig = "invalid_dns_config";
    public const string SystemModeUnsupported = "system_mode_unsupported";
    public const string BootstrapRequired = "bootstrap_required";
    public const string InvalidRouting = "invalid_routing";
    public const string FakeIpOptionsRequired = "fakeip_options_required";
    public const string FakeIpOptionsNotAllowed = "fakeip_options_not_allowed";
    public const string InvalidFakeIpOptions = "invalid_fakeip_options";
    public const string FakeIpRulesRequired = "fakeip_rules_required";
    public const string InvalidFakeIpRules = "invalid_fakeip_rules";
    public const string UnsupportedFakeIpPrefixes = "unsupported_fakeip_prefixes";
    public const string BindFailed = "bind_failed";
    public const string AlreadyStarted = "already_started";
    public const string NotStartable = "not_startable";
    public const string ListenerFaulted = "listener_faulted";
    public const string StartCancelled = "start_cancelled";
}

/// <summary>A stable, non-sensitive host error code with a human-readable explanation.</summary>
public sealed record DnsHostError(string Code, string Message);

/// <summary>Result of constructing a host. Construction never binds a socket.</summary>
public sealed record DnsHostCreateResult(DnsHost? Host, DnsHostError? Error)
{
    /// <summary>True when a host was created.</summary>
    public bool Succeeded => Host is not null;
}

/// <summary>Result of starting a host. Actual bound endpoints are present only on success.</summary>
public sealed record DnsHostStartResult(
    [property: JsonConverter(typeof(DnsHostEndPointJsonConverter))] IPEndPoint? UdpEndPoint,
    [property: JsonConverter(typeof(DnsHostEndPointJsonConverter))] IPEndPoint? TcpEndPoint,
    DnsHostError? Error)
{
    /// <summary>True when the listeners started and the host is ready.</summary>
    public bool Succeeded => Error is null;
}

/// <summary>Safe status projection for one pool. Raw upstream messages and endpoints are deliberately absent.</summary>
public sealed record DnsHostPoolStatus(
    string PoolId,
    int UpstreamCount,
    int ActiveUpstreamCount,
    IReadOnlyList<DnsUpstreamKind> UpstreamKinds,
    bool IsLocal,
    DnsPoolState State,
    long TotalRequests,
    long UpstreamQueries,
    long Succeeded,
    long Failed,
    long Timeouts,
    long CacheHits,
    long CacheMisses,
    long RejectedOverloaded,
    long RejectedCircuitOpen,
    int ActiveQueries,
    int ConsecutiveFailures,
    DnsUpstreamFailure? LastFailureKind,
    DateTimeOffset? LastFailureAt,
    DateTimeOffset? CircuitOpenUntil,
    int CacheEntries,
    long CacheBytes,
    int BootstrapCacheEntries);

/// <summary>Safe status projection for the session-bound Fake-IP subsystem. The session id is not exposed.</summary>
public sealed record DnsHostFakeIpStatus(
    string Ipv4Prefix,
    string? Ipv6Prefix,
    int RuleCount,
    int LeaseCount,
    TimeSpan LeaseTtl,
    int MaxLeases,
    int MaxLeasesPerSession);

/// <summary>Writes bound host endpoints as their familiar IP:port text form in JSON status snapshots.</summary>
public sealed class DnsHostEndPointJsonConverter : JsonConverter<IPEndPoint>
{
    /// <inheritdoc />
    public override IPEndPoint Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        string? text = reader.GetString();
        if (string.IsNullOrEmpty(text) || !IPEndPoint.TryParse(text, out IPEndPoint? endpoint))
        {
            throw new JsonException("Expected a textual IP endpoint such as 127.0.0.1:5353 or [::1]:5353.");
        }

        return endpoint;
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, IPEndPoint value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(value);
        writer.WriteStringValue(value.ToString());
    }
}

/// <summary>Safe status snapshot of a DNS host and all of its isolated pools.</summary>
public sealed record DnsHostStatus(
    DnsHostState State,
    [property: JsonConverter(typeof(DnsHostEndPointJsonConverter))] IPEndPoint? UdpEndPoint,
    [property: JsonConverter(typeof(DnsHostEndPointJsonConverter))] IPEndPoint? TcpEndPoint,
    string DefaultPoolId,
    DnsHostUpstreamStrategy UpstreamStrategy,
    bool Ipv6Enabled,
    int RouteCount,
    int BlockCount,
    IReadOnlyList<DnsHostPoolStatus> Pools,
    DnsHostFakeIpStatus? FakeIp,
    DnsHostError? LastError);
