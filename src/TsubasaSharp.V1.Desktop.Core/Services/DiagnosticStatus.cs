using TsubasaSharp.V1.Diagnostics;

namespace TsubasaSharp.V1.Desktop.Core.Services;

/// <summary>A catalog definition plus whether any host probe is registered. No probe is executed.</summary>
public sealed record DiagnosticCheckStatus(
    string Id,
    DiagnosticCheckGroup Group,
    string TitleKey,
    string ClaimKey,
    string RemediationKey,
    bool HasProbe);

/// <summary>An overview of the diagnostic catalog and probe registration only.</summary>
public sealed record DiagnosticStatusSnapshot(
    IReadOnlyList<DiagnosticCheckStatus> Checks,
    int DefinitionCount,
    int ProbeCount);

/// <summary>Port for inspecting diagnostic definitions without running the engine.</summary>
public interface IDiagnosticStatusService
{
    /// <summary>Returns definitions and probe presence only; never performs diagnostics.</summary>
    DiagnosticStatusSnapshot GetStatus();
}

/// <summary>Projects the default v1 diagnostic registry without any host probes.</summary>
public sealed class DiagnosticStatusService : IDiagnosticStatusService
{
    private readonly DiagnosticRegistry _registry;

    /// <summary>Creates an inspection-only service over an existing registry.</summary>
    public DiagnosticStatusService(DiagnosticRegistry registry)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
    }

    /// <inheritdoc />
    public DiagnosticStatusSnapshot GetStatus()
    {
        IReadOnlyList<DiagnosticCheckDefinition> definitions = _registry.Definitions;
        DiagnosticCheckStatus[] checks = new DiagnosticCheckStatus[definitions.Count];
        int probeCount = 0;
        for (int index = 0; index < definitions.Count; index++)
        {
            DiagnosticCheckDefinition definition = definitions[index];
            bool hasProbe = _registry.GetProbe(definition.Id) is not null;
            if (hasProbe)
            {
                probeCount++;
            }

            checks[index] = new DiagnosticCheckStatus(
                definition.Id,
                definition.Group,
                definition.TitleKey,
                definition.ClaimKey,
                definition.RemediationKey,
                hasProbe);
        }

        return new DiagnosticStatusSnapshot(checks, definitions.Count, probeCount);
    }
}

