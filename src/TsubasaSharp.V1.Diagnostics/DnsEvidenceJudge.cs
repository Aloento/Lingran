using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.Diagnostics;

public enum DnsResolverRole
{
    TrustedEncrypted = 1,
    LocalLoopback = 2,
    SystemDefault = 3,

    /// <summary>A locally verified reference resolver (for example, a user-validated loopback listener).</summary>
    VerifiedLocalControl = 4,
}

public enum DnsObservationOutcome
{
    Answers = 1,
    NxDomain = 2,
    Timeout = 3,
    Error = 4,
}

/// <summary>One fixed test vector, selected ahead of time by the user-triggered diagnostic plan.</summary>
public sealed record DnsDiagnosticVector(string VectorId, string Question, string RecordType);

public sealed record DnsDiagnosticPlan
{
    public const int MaxVectorCount = 16;

    public required IReadOnlyList<DnsDiagnosticVector> Vectors { get; init; }
}

/// <summary>A raw observation for one plan vector. Answers and metadata are kept as reported for the caller's report.</summary>
public sealed record DnsEvidenceObservation
{
    public string VectorId { get; init; } = string.Empty;
    public DnsResolverRole ResolverRole { get; init; }
    public string ResolverRef { get; init; } = string.Empty;
    public DnsObservationOutcome Outcome { get; init; }
    public IReadOnlyList<string> Answers { get; init; } = [];
    public DateTimeOffset? ObservedAt { get; init; }
    public TimeSpan? Elapsed { get; init; }
    public string? Network { get; init; }
    public string? ResolverPool { get; init; }
}

public sealed record DnsDiagnosisRequest
{
    public required DnsDiagnosticPlan Plan { get; init; }
    public required IReadOnlyList<DnsEvidenceObservation> Observations { get; init; }
}

public enum DnsVectorFindingKind
{
    Consistent,
    Mismatch,
    Insufficient,
    ControlConflict,
    NoTrustedControl,
}

public sealed record DnsEvidenceComparison
{
    public required string ResolverRef { get; init; }
    public required DnsResolverRole ResolverRole { get; init; }
    public required bool MatchesTrusted { get; init; }
}

public sealed record DnsVectorFinding
{
    public required string VectorId { get; init; }
    public required DnsVectorFindingKind Kind { get; init; }
    public IReadOnlyList<DnsEvidenceComparison> Comparisons { get; init; } = [];
}

/// <summary>The evidence judgment plus the raw observations it was computed from, so reports keep their provenance.</summary>
public sealed record DnsDiagnosis
{
    public required EvidenceConclusion Conclusion { get; init; }
    public required IReadOnlyList<DnsVectorFinding> Vectors { get; init; }
    public required IReadOnlyList<DiagnosticLimitation> Limitations { get; init; }
    public IReadOnlyList<DnsEvidenceObservation> Observations { get; init; } = [];

    public int MismatchVectorCount => Vectors.Count(static vector => vector.Kind == DnsVectorFindingKind.Mismatch);
    public int ConsistentVectorCount => Vectors.Count(static vector => vector.Kind == DnsVectorFindingKind.Consistent);
    public int InconclusiveVectorCount => Vectors.Count - MismatchVectorCount - ConsistentVectorCount;
}

/// <summary>
/// Pure evidence judge for a fixed, finite DNS plan. It never sends a query or changes policy. A single
/// differing answer is recorded but is below the evidence threshold; only multiple differing vectors with
/// usable verified controls support the conclusion, and conflicts or missing controls stay indeterminate.
/// </summary>
public static class DnsEvidenceJudge
{
    private const string AnswersPrefix = "answers:";
    private const string NxDomainCanonicalValue = "nxdomain";

    private static readonly Regex Whitespace = new(@"\s+", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static DnsDiagnosis Judge(DnsDiagnosisRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var plan = request.Plan ?? throw new ArgumentException("A diagnostic plan is required.", nameof(request));
        var vectors = plan.Vectors ?? throw new ArgumentException("The plan needs a vector list.", nameof(request));
        if (vectors.Count == 0 || vectors.Count > DnsDiagnosticPlan.MaxVectorCount)
        {
            throw new ArgumentException($"The plan must contain between 1 and {DnsDiagnosticPlan.MaxVectorCount} vectors.", nameof(request));
        }

        var planById = new Dictionary<string, DnsDiagnosticVector>(StringComparer.Ordinal);
        foreach (var vector in vectors)
        {
            if (vector is null || string.IsNullOrWhiteSpace(vector.VectorId)
                || string.IsNullOrWhiteSpace(vector.Question) || string.IsNullOrWhiteSpace(vector.RecordType))
            {
                throw new ArgumentException("Every vector needs a non-empty id, question and record type.", nameof(request));
            }

            if (!planById.TryAdd(vector.VectorId, vector))
            {
                throw new ArgumentException($"Duplicate vector id: '{vector.VectorId}'.", nameof(request));
            }
        }

        var observations = request.Observations ?? throw new ArgumentException("Observation list is required.", nameof(request));
        foreach (var observation in observations)
        {
            if (observation is null)
            {
                throw new ArgumentException("Observations cannot be null.", nameof(request));
            }

            if (string.IsNullOrWhiteSpace(observation.VectorId) || !planById.ContainsKey(observation.VectorId))
            {
                throw new ArgumentException($"Observation refers to a vector outside the plan: '{observation.VectorId}'.", nameof(request));
            }

            if (string.IsNullOrWhiteSpace(observation.ResolverRef))
            {
                throw new ArgumentException("Every observation needs a non-empty resolver reference.", nameof(request));
            }

            if (!Enum.IsDefined(observation.ResolverRole) || !Enum.IsDefined(observation.Outcome))
            {
                throw new ArgumentException("Observation contains an undefined resolver role or outcome.", nameof(request));
            }
        }

        var findings = new DnsVectorFinding[vectors.Count];
        var incompleteObservations = false;
        var anyNoTrustedControl = false;
        var anyControlConflict = false;
        var mismatchCount = 0;
        var consistentCount = 0;

        for (var i = 0; i < vectors.Count; i++)
        {
            var vectorId = vectors[i].VectorId;
            var vectorObservations = observations.Where(observation => observation.VectorId == vectorId).ToArray();
            if (vectorObservations.Length == 0)
            {
                incompleteObservations = true;
                findings[i] = new DnsVectorFinding { VectorId = vectorId, Kind = DnsVectorFindingKind.Insufficient };
                continue;
            }

            var usableTrusted = new List<(DnsEvidenceObservation Observation, string Canonical)>();
            var usableCandidates = new List<(DnsEvidenceObservation Observation, string Canonical)>();
            foreach (var observation in vectorObservations)
            {
                var canonical = Canonicalize(observation);
                if (canonical is null)
                {
                    incompleteObservations = true;
                    continue;
                }

                if (IsControlRole(observation.ResolverRole))
                {
                    usableTrusted.Add((observation, canonical));
                }
                else
                {
                    usableCandidates.Add((observation, canonical));
                }
            }

            if (usableTrusted.Count == 0)
            {
                anyNoTrustedControl = true;
                findings[i] = new DnsVectorFinding { VectorId = vectorId, Kind = DnsVectorFindingKind.NoTrustedControl };
                continue;
            }

            var trustedDistinct = usableTrusted
                .Select(static entry => entry.Canonical)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            if (trustedDistinct.Length > 1)
            {
                anyControlConflict = true;
                findings[i] = new DnsVectorFinding { VectorId = vectorId, Kind = DnsVectorFindingKind.ControlConflict };
                continue;
            }

            if (usableCandidates.Count == 0)
            {
                findings[i] = new DnsVectorFinding { VectorId = vectorId, Kind = DnsVectorFindingKind.Insufficient };
                continue;
            }

            var comparisons = new DnsEvidenceComparison[usableCandidates.Count];
            var mismatch = false;
            for (var j = 0; j < usableCandidates.Count; j++)
            {
                var candidate = usableCandidates[j];
                var matches = string.Equals(candidate.Canonical, trustedDistinct[0], StringComparison.Ordinal);
                mismatch |= !matches;
                comparisons[j] = new DnsEvidenceComparison
                {
                    ResolverRef = candidate.Observation.ResolverRef,
                    ResolverRole = candidate.Observation.ResolverRole,
                    MatchesTrusted = matches,
                };
            }

            var kind = mismatch ? DnsVectorFindingKind.Mismatch : DnsVectorFindingKind.Consistent;
            if (mismatch)
            {
                mismatchCount++;
            }
            else
            {
                consistentCount++;
            }

            findings[i] = new DnsVectorFinding
            {
                VectorId = vectorId,
                Kind = kind,
                Comparisons = comparisons,
            };
        }

        EvidenceConclusion conclusion;
        if (anyControlConflict)
        {
            conclusion = EvidenceConclusion.Indeterminate;
        }
        else if (mismatchCount >= 2)
        {
            conclusion = EvidenceConclusion.Supported;
        }
        else if (mismatchCount == 0 && consistentCount >= 2 && consistentCount == vectors.Count)
        {
            conclusion = EvidenceConclusion.NotSupported;
        }
        else
        {
            conclusion = EvidenceConclusion.Indeterminate;
        }

        var limitations = new List<DiagnosticLimitation>
        {
            new("dns.limitation.fixed-vectors-only"),
        };
        if (incompleteObservations)
        {
            limitations.Add(new DiagnosticLimitation("dns.limitation.incomplete-observations"));
        }

        if (anyNoTrustedControl)
        {
            limitations.Add(new DiagnosticLimitation("dns.limitation.no-trusted-control"));
        }

        if (anyControlConflict)
        {
            limitations.Add(new DiagnosticLimitation("dns.limitation.control-conflict"));
        }

        if (mismatchCount == 1)
        {
            limitations.Add(new DiagnosticLimitation("dns.limitation.single-anomaly"));
        }

        if (conclusion == EvidenceConclusion.Indeterminate)
        {
            limitations.Add(new DiagnosticLimitation("dns.limitation.insufficient-coverage"));
        }

        return new DnsDiagnosis
        {
            Conclusion = conclusion,
            Vectors = findings,
            Limitations = limitations,
            Observations = observations.ToArray(),
        };
    }

    private static bool IsControlRole(DnsResolverRole role) =>
        role is DnsResolverRole.TrustedEncrypted or DnsResolverRole.VerifiedLocalControl;

    private static string? Canonicalize(DnsEvidenceObservation observation)
    {
        if (observation.Outcome == DnsObservationOutcome.NxDomain)
        {
            return NxDomainCanonicalValue;
        }

        if (observation.Outcome != DnsObservationOutcome.Answers || observation.Answers is null)
        {
            return null;
        }

        var normalized = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var answer in observation.Answers)
        {
            if (string.IsNullOrWhiteSpace(answer))
            {
                continue;
            }

            var compact = Whitespace.Replace(answer.Trim(), " ").TrimEnd('.');
            if (compact.Length == 0)
            {
                continue;
            }

            normalized.Add(compact.ToLowerInvariant());
        }

        return normalized.Count == 0 ? null : AnswersPrefix + string.Join('\u001f', normalized);
    }
}
