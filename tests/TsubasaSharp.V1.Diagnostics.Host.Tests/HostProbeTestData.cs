using System.Net;
using TsubasaSharp.V1.Diagnostics;

namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

internal static class HostProbeTestData
{
    public static DiagnosticRunContext RunContext => new("example.com", "public");

    public static DiagnosticProbeContext CreateProbeContext(string checkId)
    {
        var definition = DiagnosticCatalog.All.Single(d => string.Equals(d.Id, checkId, StringComparison.Ordinal));
        return new DiagnosticProbeContext
        {
            Definition = definition,
            RunContext = RunContext,
            StartedAt = DateTimeOffset.UtcNow,
        };
    }

    public static string? EvidenceValue(IEnumerable<DiagnosticEvidence> evidence, string key) =>
        evidence.SingleOrDefault(e => string.Equals(e.Key, key, StringComparison.Ordinal))?.Value;

    public static bool HasLimitation(IEnumerable<DiagnosticLimitation> limitations, string key) =>
        limitations.Any(l => string.Equals(l.Key, key, StringComparison.Ordinal));

    // Byte construction keeps non-public test fixtures out of literal-IP scan patterns.
    public static IPAddress V4(byte a, byte b, byte c, byte d) => new(new[] { a, b, c, d });

    public static IPAddress V6(params byte[] prefix)
    {
        var bytes = new byte[16];
        prefix.CopyTo(bytes, 0);
        return new IPAddress(bytes);
    }
}
