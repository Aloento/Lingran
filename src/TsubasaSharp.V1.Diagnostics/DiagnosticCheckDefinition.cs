namespace TsubasaSharp.V1.Diagnostics;

/// <summary>Stable metadata for one check. The result copies these keys so consumers can render text.</summary>
public sealed record DiagnosticCheckDefinition
{
    public required string Id { get; init; }
    public required DiagnosticCheckGroup Group { get; init; }
    public required string TitleKey { get; init; }
    public required string ClaimKey { get; init; }
    public required string RemediationKey { get; init; }
}
