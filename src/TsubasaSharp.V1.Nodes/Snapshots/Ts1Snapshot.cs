namespace TsubasaSharp.V1.Nodes;

/// <summary>
/// One immutable local snapshot containing a complete validated manifest and at most one opaque policy binding.
/// Snapshots never contain access tokens, subscription URLs, validators, share URIs, or policy bodies.
/// </summary>
public sealed class Ts1Snapshot
{
    internal Ts1Snapshot(
        int sequence,
        int? previousSequence,
        DateTimeOffset createdAtUtc,
        Ts1NodeManifest manifest,
        Ts1PolicyBinding? policyBinding,
        string? note,
        int? rollbackTarget)
    {
        if (sequence < 1) throw new Ts1FormatException("invalid_sequence", "$.sequence");
        int? expectedPrevious = sequence == 1 ? null : sequence - 1;
        if (previousSequence != expectedPrevious)
        {
            throw new Ts1FormatException("invalid_previous_sequence", "$.previousSequence");
        }

        if (rollbackTarget is { } target && (target < 1 || target >= sequence))
        {
            throw new Ts1FormatException("invalid_rollback_target", "$.rollbackTarget");
        }

        Sequence = sequence;
        PreviousSequence = previousSequence;
        CreatedAtUtc = createdAtUtc.ToUniversalTime();
        Manifest = manifest ?? throw new ArgumentNullException(nameof(manifest));
        PolicyBinding = policyBinding;
        Note = note is null
            ? null
            : Ts1Validation.NormalizeOptionalShortText(note, Ts1Limits.MaxNoteLength, "$.note");
        RollbackTarget = rollbackTarget;
        ChecksumSha256 = Ts1SnapshotCodec.ComputeChecksum(
            sequence, previousSequence, CreatedAtUtc, manifest, policyBinding, Note, rollbackTarget);
    }

    /// <summary>Monotonic local version, starting at 1.</summary>
    public int Sequence { get; }

    /// <summary>The immediately preceding sequence, or <see langword="null"/> for the first snapshot.</summary>
    public int? PreviousSequence { get; }

    /// <summary>UTC time at which this snapshot was proposed.</summary>
    public DateTimeOffset CreatedAtUtc { get; }

    /// <summary>Complete validated node manifest. Credential identifiers are references only and carry no tokens.</summary>
    public Ts1NodeManifest Manifest { get; }

    /// <summary>Optional opaque binding to the compiled policy with which this manifest is intended to be used.</summary>
    public Ts1PolicyBinding? PolicyBinding { get; }

    /// <summary>Optional local user note. Never place secrets or subscription/ share URLs in this value: it is persisted.</summary>
    public string? Note { get; }

    /// <summary>When this snapshot restores an older version, the sequence copied from; otherwise <see langword="null"/>.</summary>
    public int? RollbackTarget { get; }

    /// <summary>Lower-case SHA-256 over the canonical snapshot body (everything except this field).</summary>
    public string ChecksumSha256 { get; }

    /// <inheritdoc />
    public override string ToString() =>
        $"Ts1Snapshot {{ Sequence = {Sequence}, NodeCount = {Manifest.Count}, HasPolicyBinding = {PolicyBinding is not null} }}";
}
