using System.Collections.Immutable;
using System.Globalization;

namespace TsubasaSharp.V1.Policy.Entry;

/// <summary>Read-only access to the currently active, immutable policy generation.</summary>
public interface IEntryPolicySnapshotProvider
{
    /// <summary>Returns the active generation, or null when no snapshot has ever been loaded. Never throws.</summary>
    EntryPolicyGeneration? Current { get; }
}

/// <summary>Outcome of one publish attempt. On failure <see cref="ActiveGeneration"/> is the last-good generation, if any.</summary>
public sealed record EntryPolicyPublishResult
{
    public required bool Succeeded { get; init; }

    /// <summary>True only for a failed attempt that left a previously active last-good generation in place.</summary>
    public required bool KeptLastGood { get; init; }

    /// <summary>The active generation after the attempt: the new one on success, the retained one on failure, or null.</summary>
    public EntryPolicyGeneration? ActiveGeneration { get; init; }

    public ImmutableArray<PolicyDiagnostic> Diagnostics { get; init; } = [];

    public long? GenerationNumber => ActiveGeneration?.Generation;
    public string? GenerationId => ActiveGeneration?.GenerationId;
    public string? Fingerprint => ActiveGeneration?.Fingerprint;
}

/// <summary>
/// Serializes publish attempts and atomically swaps one bundled generation object. Readers observe either the old or the
/// new generation, never a mix of snapshot and generation id. A failed compile (or rejected snapshot constructor) leaves
/// the previously active generation untouched. The provider owns its own <see cref="PolicyHandler"/> and does not
/// expose a separate snapshot/generation pair.
/// </summary>
public sealed class EntryPolicySnapshotProvider : IEntryPolicySnapshotProvider
{
    private readonly object _publishGate = new();
    private readonly PolicyHandler _handler = new();
    private EntryPolicyGeneration? _current;

    /// <summary>Lock-free read of the one immutable active generation bundle.</summary>
    public EntryPolicyGeneration? Current => Volatile.Read(ref _current);

    /// <summary>
    /// Compiles a document through the real Policy compiler and publishes its snapshot only when compilation succeeds.
    /// When <paramref name="generationId"/> is null a deterministic id <c>generation-&lt;n&gt;:&lt;fingerprint prefix&gt;</c> is used.
    /// A null or invalid document is a failed attempt that leaves the last-good generation active.
    /// </summary>
    public EntryPolicyPublishResult Publish(PolicyDocument? document, PolicyCompileOptions? options = null, string? generationId = null)
    {
        if (generationId is not null)
        {
            EntryPolicyGeneration.ValidateGenerationId(generationId);
        }

        lock (_publishGate)
        {
            return Complete(_handler.Publish(document, options), generationId);
        }
    }

    /// <summary>
    /// Atomically publishes an already-compiled snapshot under the next generation number. Rejecting an invalid snapshot
    /// happens before the handler is touched, so the previously active generation remains in place.
    /// </summary>
    public EntryPolicyPublishResult PublishSnapshot(CompiledPolicySnapshot snapshot, string? generationId = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (generationId is not null)
        {
            EntryPolicyGeneration.ValidateGenerationId(generationId);
        }

        lock (_publishGate)
        {
            return Complete(_handler.PublishSnapshot(snapshot), generationId);
        }
    }

    private EntryPolicyPublishResult Complete(PolicyPublishResult result, string? requestedGenerationId)
    {
        EntryPolicyGeneration? current = Volatile.Read(ref _current);
        if (!result.Succeeded || result.Snapshot is null)
        {
            return new EntryPolicyPublishResult
            {
                Succeeded = false,
                KeptLastGood = current is not null,
                ActiveGeneration = current,
                Diagnostics = result.Diagnostics,
            };
        }

        string generationId = requestedGenerationId ?? CreateAutomaticGenerationId(result.Generation, result.Snapshot.Fingerprint);
        EntryPolicyGeneration next = new(result.Generation, generationId, result.Snapshot);
        Volatile.Write(ref _current, next);
        return new EntryPolicyPublishResult
        {
            Succeeded = true,
            KeptLastGood = false,
            ActiveGeneration = next,
            Diagnostics = result.Diagnostics,
        };
    }

    private static string CreateAutomaticGenerationId(long generation, string fingerprint)
    {
        int prefixLength = Math.Min(16, fingerprint.Length);
        return "generation-"
            + generation.ToString(CultureInfo.InvariantCulture)
            + ":"
            + fingerprint.AsSpan(0, prefixLength).ToString();
    }
}