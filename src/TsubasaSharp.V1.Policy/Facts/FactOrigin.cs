namespace TsubasaSharp.V1.Policy;

/// <summary>Origin category of a flow fact. Values are descriptive only; precedence is explicit in the APIs.</summary>
public enum FactSource
{
    Unknown = 0,
    ExplicitRequest = 1,
    ResolvedL3 = 2,
    DnsHistory = 3,
    Sniffed = 4,
    PacketHeader = 5,
    SystemApi = 6,
    Configuration = 7,
    Synthetic = 8,
}

/// <summary>Fixed default priority tiers used by <see cref="FactOrigin"/> and domain evidence.</summary>
public static class PolicyFactPriorities
{
    public const int ExplicitRequest = 300;
    public const int ResolvedL3 = 200;
    public const int DnsHistory = 100;
    public const int Sniffed = 100;
    public const int PacketHeader = 100;
    public const int SystemApi = 100;
    public const int Configuration = 100;
    public const int Synthetic = 100;

    public static int For(FactSource source) => source switch
    {
        FactSource.ExplicitRequest => ExplicitRequest,
        FactSource.ResolvedL3 => ResolvedL3,
        FactSource.DnsHistory => DnsHistory,
        FactSource.Sniffed => Sniffed,
        FactSource.PacketHeader => PacketHeader,
        FactSource.SystemApi => SystemApi,
        FactSource.Configuration => Configuration,
        FactSource.Synthetic => Synthetic,
        _ => 0,
    };
}

/// <summary>Provenance attached to one fact: where it came from, its priority and optional detail.</summary>
public readonly record struct FactOrigin(FactSource Source, int Priority, string? Detail = null)
{
    public static FactOrigin For(FactSource source, string? detail = null) =>
        new(source, PolicyFactPriorities.For(source), detail);

    public static FactOrigin Packet(string? detail = null) => For(FactSource.PacketHeader, detail);
    public static FactOrigin System(string? detail = null) => For(FactSource.SystemApi, detail);
    public static FactOrigin Synthetic(string? detail = null) => For(FactSource.Synthetic, detail);
}

/// <summary>A fact value that is either known or missing. Missing facts never match a positive leaf condition.</summary>
public readonly record struct FlowFact<T>
{
    public FlowFact(T value, FactOrigin origin)
    {
        if (value is null)
        {
            throw new ArgumentNullException(nameof(value));
        }

        Value = value;
        Origin = origin;
        HasValue = true;
    }

    public bool HasValue { get; }
    public T Value { get; }
    public FactOrigin Origin { get; }

    public static FlowFact<T> Missing => default;

    public bool TryGet(out T value)
    {
        if (HasValue)
        {
            value = Value;
            return true;
        }

        value = default!;
        return false;
    }
}
