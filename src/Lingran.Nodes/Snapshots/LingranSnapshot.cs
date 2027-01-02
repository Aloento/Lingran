namespace Lingran.Nodes;

/// <summary>
/// One immutable local snapshot containing a complete validated manifest and at most one opaque policy binding.
/// Snapshots never contain access tokens, credential documents, authorization headers, or policy bodies.
/// </summary>
public sealed class LingranSnapshot
{
    internal LingranSnapshot(
        int sequence,
        int? previousSequence,
        DateTimeOffset createdAtUtc,
        LingranNodeManifest manifest,
        LingranPolicyBinding? policyBinding,
        string? note,
        int? rollbackTarget)
    {
        if (sequence < 1) throw new LingranFormatException("invalid_sequence", "$.sequence");
        int? expectedPrevious = sequence == 1 ? null : sequence - 1;
        if (previousSequence != expectedPrevious)
        {
            throw new LingranFormatException("invalid_previous_sequence", "$.previousSequence");
        }

        if (rollbackTarget is { } target && (target < 1 || target >= sequence))
        {
            throw new LingranFormatException("invalid_rollback_target", "$.rollbackTarget");
        }

        Sequence = sequence;
        PreviousSequence = previousSequence;
        CreatedAtUtc = createdAtUtc.ToUniversalTime();
        Manifest = manifest ?? throw new ArgumentNullException(nameof(manifest));
        PolicyBinding = policyBinding;
        Note = note is null
            ? null
            : LingranValidation.NormalizeOptionalShortText(note, LingranLimits.MaxNoteLength, "$.note");
        RollbackTarget = rollbackTarget;
        ChecksumSha256 = LingranSnapshotCodec.ComputeChecksum(
            sequence, previousSequence, CreatedAtUtc, manifest, policyBinding, Note, rollbackTarget);
    }

    /// <summary>Monotonic local version, starting at 1.</summary>
    public int Sequence { get; }

    /// <summary>The immediately preceding sequence, or <see langword="null"/> for the first snapshot.</summary>
    public int? PreviousSequence { get; }

    /// <summary>UTC time at which this snapshot was proposed.</summary>
    public DateTimeOffset CreatedAtUtc { get; }

    /// <summary>Complete validated node manifest. Credential identifiers are references only and carry no tokens.</summary>
    public LingranNodeManifest Manifest { get; }

    /// <summary>Optional opaque binding to the compiled policy with which this manifest is intended to be used.</summary>
    public LingranPolicyBinding? PolicyBinding { get; }

    /// <summary>Optional local user note. Never place secrets or subscription/ share URLs in this value: it is persisted.</summary>
    public string? Note { get; }

    /// <summary>When this snapshot restores an older version, the sequence copied from; otherwise <see langword="null"/>.</summary>
    public int? RollbackTarget { get; }

    /// <summary>Lower-case SHA-256 over the canonical snapshot body (everything except this field).</summary>
    public string ChecksumSha256 { get; }

    /// <inheritdoc />
    public override string ToString() =>
        $"LingranSnapshot {{ Sequence = {Sequence}, NodeCount = {Manifest.Count}, HasPolicyBinding = {PolicyBinding is not null} }}";
}
