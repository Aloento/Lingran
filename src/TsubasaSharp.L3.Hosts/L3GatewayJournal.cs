using System.Text.Json;

namespace TsubasaSharp.L3.Hosts;

internal sealed class L3GatewayJournal
{
    public int Version { get; set; } = 1;
    public string TunName { get; set; } = string.Empty;
    public string EgressInterface { get; set; } = string.Empty;
    public string NftTableName { get; set; } = string.Empty;
    public int RouteTable { get; set; }
    public int RulePriority { get; set; }
    public List<L3SysctlJournalEntry> Sysctls { get; set; } = [];
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public static L3GatewayJournal Create(L3LinuxGatewayOptions options) => new()
    {
        TunName = options.TunName,
        EgressInterface = options.EgressInterface,
        NftTableName = options.NftTableName,
        RouteTable = options.RouteTable,
        RulePriority = options.RulePriority,
    };

    public bool Matches(L3LinuxGatewayOptions options) =>
        Version == 1
        && string.Equals(TunName, options.TunName, StringComparison.Ordinal)
        && string.Equals(EgressInterface, options.EgressInterface, StringComparison.Ordinal)
        && string.Equals(NftTableName, options.NftTableName, StringComparison.Ordinal)
        && RouteTable == options.RouteTable
        && RulePriority == options.RulePriority
        && Sysctls is not null;

    public static L3GatewayJournal Deserialize(string json)
    {
        L3GatewayJournal? journal;
        try { journal = JsonSerializer.Deserialize<L3GatewayJournal>(json); }
        catch (JsonException ex) { throw new L3GatewayException("The gateway journal is corrupt: " + ex.Message, ex); }
        if (journal is null || journal.Sysctls is null) throw new L3GatewayException("The gateway journal is corrupt or empty.");
        foreach (L3SysctlJournalEntry entry in journal.Sysctls)
        {
            if (entry is null || string.IsNullOrEmpty(entry.Key)) throw new L3GatewayException("The gateway journal contains an invalid sysctl entry.");
            try { _ = L3ProcSysctl.PathFor(entry.Key); }
            catch (ArgumentException ex) { throw new L3GatewayException("The gateway journal contains an invalid sysctl key: " + ex.Message, ex); }
        }
        return journal;
    }
}

internal sealed class L3SysctlJournalEntry
{
    public string Key { get; set; } = string.Empty;
    public string Original { get; set; } = string.Empty;
    public string Applied { get; set; } = string.Empty;
}

/// <summary>Failure of gateway preparation, application, verification, recovery or rollback.</summary>
public sealed class L3GatewayException : Exception
{
    public L3GatewayException(string message) : base(message) { }
    public L3GatewayException(string message, Exception innerException) : base(message, innerException) { }
}