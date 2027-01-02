using System.Text.Json;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class SessionStatsDiagnosticTests
{
    [Fact]
    public void SessionStatsDiagnosticIsOptInOnly()
    {
        var stats = new StreamCoreSessionStats
        {
            ReportsBuilt = 7,
            RepairQueueDropped = 2,
            HarqRedundantRepairs = 3,
            HarqRepairPacketsSent = 11,
            ExtraRepairRowsSent = 5,
            DecodeFailures = 1,
            BlocksRecoveredWithFec = 4,
        };

        Assert.Null(StreamCoreDuplexSession.FormatDiagnosticSessionStats(stats, enabled: false));
        string? line = StreamCoreDuplexSession.FormatDiagnosticSessionStats(stats, enabled: true);
        Assert.NotNull(line);
        const string prefix = "STREAMCORE_SESSION_STATS ";
        Assert.StartsWith(prefix, line);
        using JsonDocument document = JsonDocument.Parse(line![prefix.Length..]);
        Assert.Equal(7, document.RootElement.GetProperty("ReportsBuilt").GetInt64());
        Assert.Equal(2, document.RootElement.GetProperty("RepairQueueDropped").GetInt64());
        Assert.Equal(3, document.RootElement.GetProperty("HarqRedundantRepairs").GetInt64());
        Assert.Equal(11, document.RootElement.GetProperty("HarqRepairPacketsSent").GetInt64());
        Assert.Equal(5, document.RootElement.GetProperty("ExtraRepairRowsSent").GetInt64());
        Assert.Equal(1, document.RootElement.GetProperty("DecodeFailures").GetInt64());
        Assert.Equal(4, document.RootElement.GetProperty("BlocksRecoveredWithFec").GetInt64());
    }
}
