using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lingran.AntiDetection.Harness;

internal static class HarnessJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

internal sealed class EvidenceManifest
{
    public int SchemaVersion { get; init; } = 1;
    public string EvidenceKind { get; init; } = "offline-loopback-static-baseline";
    public DateTimeOffset GeneratedAtUtc { get; init; }
    public required RepositoryInfo Repository { get; init; }
    public required EnvironmentInfo Environment { get; init; }
    public required HarnessInfo Harness { get; init; }
    public required string Scope { get; init; }
    public required ManifestSummary Summary { get; init; }
    public required IReadOnlyList<ProbeCheck> Checks { get; init; }
}

internal sealed class RepositoryInfo
{
    public string Branch { get; init; } = "unknown";
    public string Commit { get; init; } = "unknown";
    public bool DirtyTrackedFiles { get; init; }
}

internal sealed class EnvironmentInfo
{
    public required string OsDescription { get; init; }
    public required string OsArchitecture { get; init; }
    public required string ProcessArchitecture { get; init; }
    public required string RuntimeVersion { get; init; }
    public required string ProcessTlsBackend { get; init; }
    public required bool NativeTls13Expected { get; init; }
    public required bool CoverTls12FallbackForHarness { get; init; }
    public required bool PublicNetworkUsed { get; init; }
    public required bool RawPacketDeviceUsed { get; init; }
}

internal sealed class HarnessInfo
{
    public string Name { get; init; } = "Lingran.AntiDetection.Harness";
    public string ToolVersion { get; init; } = typeof(EvidenceManifest).Assembly.GetName().Version?.ToString() ?? "1.0.0";
    public string ProductVersion { get; init; } = typeof(HarnessInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "1.0.0";
    public int DefaultProbeTimeoutMs { get; init; } = 1500;
    public string Command { get; init; } = "dotnet run --project tests/Lingran.AntiDetection.Harness -- --out docs/evidence/anti-detection-baseline.json";
}

internal sealed class ManifestSummary
{
    public int Total { get; init; }
    public int Passed { get; init; }
    public int Failed { get; init; }
    public int Unknown { get; init; }
    public int SecurityGateChecks { get; init; }
    public int SecurityGateFailures { get; init; }
    public int SecurityGateUnknown { get; init; }
    public int ParityChecks { get; init; }
    public int ParityMatches { get; init; }
    public int ParityGaps { get; init; }
    public int ParityUnknown { get; init; }
    public int Observations { get; init; }
    public int ObservationUnknown { get; init; }
}

internal sealed class ProbeCheck
{
    public required string Id { get; init; }
    public required string Carrier { get; init; }
    public required string Transport { get; init; }
    public required string Category { get; init; }
    /// <summary>security, parity, or observation.</summary>
    public required string Gate { get; init; }
    public required string Title { get; init; }
    public required string Expected { get; init; }
    /// <summary>pass, fail, or unknown.</summary>
    public required string Status { get; init; }
    public required string Observed { get; init; }
    public object? Details { get; init; }
    public IReadOnlyList<string> EvidenceRefs { get; init; } = [];
    public string? Note { get; init; }
}

internal sealed class EvidenceRecorder
{
    private readonly List<ProbeCheck> _checks = [];

    public IReadOnlyList<ProbeCheck> Checks => _checks;

    public void Observe(string id, string carrier, string transport, string category, string title, string expected, string observed, object? details = null, IReadOnlyList<string>? evidenceRefs = null, string? note = null)
        => Add(id, carrier, transport, category, "observation", title, expected, "pass", observed, details, evidenceRefs, note);

    public void Unknown(string id, string carrier, string transport, string category, string gate, string title, string expected, string observed, object? details = null, IReadOnlyList<string>? evidenceRefs = null, string? note = null)
        => Add(id, carrier, transport, category, gate, title, expected, "unknown", observed, details, evidenceRefs, note);

    public void Gate(string id, string carrier, string transport, string category, string gate, string title, string expected, bool passed, string observed, object? details = null, IReadOnlyList<string>? evidenceRefs = null, string? note = null)
        => Add(id, carrier, transport, category, gate, title, expected, passed ? "pass" : "fail", observed, details, evidenceRefs, note);

    public void Record(ProbeCheck check) => _checks.Add(check);

    private void Add(string id, string carrier, string transport, string category, string gate, string title, string expected, string status, string observed, object? details, IReadOnlyList<string>? evidenceRefs, string? note)
    {
        _checks.Add(new ProbeCheck
        {
            Id = id,
            Carrier = carrier,
            Transport = transport,
            Category = category,
            Gate = gate,
            Title = title,
            Expected = expected,
            Status = status,
            Observed = observed,
            Details = details,
            EvidenceRefs = evidenceRefs ?? [],
            Note = note,
        });
    }

    public ManifestSummary Summarize()
    {
        string[] security = _checks.Where(c => c.Gate == "security").Select(c => c.Status).ToArray();
        string[] parity = _checks.Where(c => c.Gate == "parity").Select(c => c.Status).ToArray();
        string[] observation = _checks.Where(c => c.Gate == "observation").Select(c => c.Status).ToArray();
        return new ManifestSummary
        {
            Total = _checks.Count,
            Passed = _checks.Count(c => c.Status == "pass"),
            Failed = _checks.Count(c => c.Status == "fail"),
            Unknown = _checks.Count(c => c.Status == "unknown"),
            SecurityGateChecks = security.Length,
            SecurityGateFailures = security.Count(s => s == "fail"),
            SecurityGateUnknown = security.Count(s => s == "unknown"),
            ParityChecks = parity.Length,
            ParityMatches = parity.Count(s => s == "pass"),
            ParityGaps = parity.Count(s => s == "fail"),
            ParityUnknown = parity.Count(s => s == "unknown"),
            Observations = observation.Length,
            ObservationUnknown = observation.Count(s => s == "unknown"),
        };
    }
}
