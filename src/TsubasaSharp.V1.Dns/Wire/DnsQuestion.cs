namespace TsubasaSharp.V1.Dns;

/// <summary>A DNS question entry.</summary>
public sealed class DnsQuestion
{
    public DnsQuestion(DnsName name, DnsRecordType type, DnsClass @class = DnsClass.IN)
    {
        ArgumentNullException.ThrowIfNull(name);
        Name = name;
        Type = type;
        Class = @class;
    }

    public DnsName Name { get; }

    public DnsRecordType Type { get; }

    public DnsClass Class { get; }

    /// <summary>Case-insensitive comparison of name, type and class.</summary>
    public bool Matches(DnsQuestion other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return Type == other.Type && Class == other.Class && Name.Equals(other.Name);
    }

    public DnsQuestion WithName(DnsName name) => new(name, Type, Class);

    public override string ToString() => $"{Name} {Type} {Class}";
}
