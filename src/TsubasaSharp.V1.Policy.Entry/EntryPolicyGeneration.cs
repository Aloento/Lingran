namespace TsubasaSharp.V1.Policy.Entry;

/// <summary>One immutable compiled policy generation bound to an explicit generation identifier and snapshot hash.</summary>
public sealed class EntryPolicyGeneration
{
    /// <summary>Creates an immutable generation binding. The generation number must be positive and the id nonblank.</summary>
    public EntryPolicyGeneration(long generation, string generationId, CompiledPolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (generation < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(generation), "A generation number must be positive.");
        }

        ValidateGenerationId(generationId);
        Generation = generation;
        GenerationId = generationId;
        Snapshot = snapshot;
    }

    /// <summary>Monotonic, provider-assigned sequence number of this generation.</summary>
    public long Generation { get; }

    /// <summary>Explicit identifier chosen by the publisher (or generated deterministically by the provider).</summary>
    public string GenerationId { get; }

    /// <summary>The immutable compiled snapshot. It never changes after construction.</summary>
    public CompiledPolicySnapshot Snapshot { get; }

    /// <summary>The snapshot fingerprint (SHA-256), useful for binding an external manifest to this generation.</summary>
    public string Fingerprint => Snapshot.Fingerprint;

    internal static void ValidateGenerationId(string generationId)
    {
        ArgumentNullException.ThrowIfNull(generationId);
        if (string.IsNullOrWhiteSpace(generationId))
        {
            throw new ArgumentException("A generation identifier must not be blank.", nameof(generationId));
        }

        if (generationId.Length > 128)
        {
            throw new ArgumentException("A generation identifier cannot exceed 128 characters.", nameof(generationId));
        }

        if (generationId.Any(static c => char.IsControl(c)))
        {
            throw new ArgumentException("A generation identifier cannot contain control characters.", nameof(generationId));
        }
    }
}