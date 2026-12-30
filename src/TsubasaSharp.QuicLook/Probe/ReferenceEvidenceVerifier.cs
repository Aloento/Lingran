using System.Text.Json;

namespace TsubasaSharp.QuicLook.Probe;

public sealed record ReferenceSampleProof(
    int Index,
    string File,
    int DatagramCount,
    int FirstDatagramLength,
    int FirstFlightPackets,
    int ClientHelloLength,
    int InitialCryptoBytes,
    int MissingCryptoBytes,
    string[] Ciphers,
    string[] ExtensionOrder,
    string[] TransportParameterOrder,
    string DecoyCa34Sha256,
    string UnknownTransportParameterId,
    string UnknownTransportParameterValueHex,
    string VersionInformationGreaseHex);

public sealed record ReferenceEvidenceReport(
    bool Passed,
    IReadOnlyList<string> Violations,
    IReadOnlyDictionary<string, string> VerifiedHashes,
    IReadOnlyList<ReferenceSampleProof> Samples,
    LookSetEvaluation? LookEvaluation);

/// <summary>Recomputes approved-hash pins, decodes all six fresh U2 captures and evaluates the approved H3/H4 oracle.</summary>
public static class ReferenceEvidenceVerifier
{
    private static readonly byte[] VersionOne = [0, 0, 0, 1];

    public static ReferenceEvidenceReport Verify(string reportsDirectory, string evidenceDirectory)
    {
        ArgumentException.ThrowIfNullOrEmpty(reportsDirectory);
        ArgumentException.ThrowIfNullOrEmpty(evidenceDirectory);
        var violations = new List<string>();
        var hashes = new Dictionary<string, string>(StringComparer.Ordinal);
        var samples = new List<DecodedFirstFlight>();
        var proofs = new List<ReferenceSampleProof>();

        string planPath = Path.Combine(reportsDirectory, ApprovedEvaluationPins.ApprovedPlanFileName);
        string amendmentPath = Path.Combine(reportsDirectory, ApprovedEvaluationPins.ApprovedAmendmentFileName);
        string metaPath = Path.Combine(reportsDirectory, ApprovedEvaluationPins.AmendmentMetaFileName);
        string summaryPath = Path.Combine(evidenceDirectory, ApprovedEvaluationPins.SummaryFileName);
        string combinedPath = Path.Combine(evidenceDirectory, ApprovedEvaluationPins.CombinedInvariantsFileName);

        VerifyPinnedFile(planPath, "approvedPlan", ApprovedEvaluationPins.ApprovedPlanSha256, ApprovedEvaluationPins.ApprovedPlanBytes, hashes, violations);
        VerifyPinnedFile(amendmentPath, "approvedAmendment", ApprovedEvaluationPins.ApprovedAmendmentSha256, ApprovedEvaluationPins.ApprovedAmendmentBytes, hashes, violations);
        VerifyPinnedFile(summaryPath, "summary", ApprovedEvaluationPins.SummarySha256, null, hashes, violations);
        VerifyPinnedFile(combinedPath, "combinedInvariants", ApprovedEvaluationPins.CombinedInvariantsSha256, null, hashes, violations);
        VerifyMeta(metaPath, violations);

        JsonDocument? summary = null;
        try
        {
            if (File.Exists(summaryPath)) summary = JsonDocument.Parse(File.ReadAllText(summaryPath));
        }
        catch (Exception ex) when (ex is JsonException or IOException)
        {
            violations.Add("summary.json could not be parsed: " + ex.Message);
        }
        if (summary is not null)
        {
            JsonElement root = summary.RootElement;
            if (!TryGetProperty(root, "serverAuthFailureMarkers", out JsonElement marker) || marker.GetInt32() != 0)
                violations.Add("summary serverAuthFailureMarkers is not 0");
            if (!TryGetProperty(root, "freshSamples", out JsonElement fresh) || fresh.ValueKind != JsonValueKind.Array || fresh.GetArrayLength() != ApprovedEvaluationPins.FreshSampleCount)
                violations.Add("summary freshSamples does not contain exactly 6 entries");
            for (int i = 0; i < ApprovedEvaluationPins.FreshSampleCount; i++)
            {
                string relative = ApprovedEvaluationPins.RawSampleFileName(i);
                string rawPath = Path.Combine(evidenceDirectory, relative.Replace('/', Path.DirectorySeparatorChar));
                if (!File.Exists(rawPath))
                {
                    violations.Add("missing raw sample " + relative);
                    continue;
                }
                DecodedFirstFlight flight;
                IReadOnlyList<CaptureDatagram> lines;
                try
                {
                    lines = CaptureFile.Load(rawPath);
                    flight = QuicInitialCaptureDecoder.Decode(lines);
                }
                catch (Exception ex) when (ex is InvalidDataException or IOException or JsonException)
                {
                    violations.Add(relative + " decode failed: " + ex.Message);
                    continue;
                }
                samples.Add(flight);
                if (summary is not null && TryGetProperty(root, "freshSamples", out JsonElement freshArray) &&
                    freshArray.ValueKind == JsonValueKind.Array && freshArray.GetArrayLength() == ApprovedEvaluationPins.FreshSampleCount)
                {
                    CompareSummaryEntry(i, freshArray[i], flight, violations);
                }
                DecodedClientHello hello = flight.ClientHello;
                if (hello.FindExtension(0xca34) is { } ca34 &&
                    !ApprovedEvaluationPins.Sha256Hex(ca34.Data).Equals(U2LookSpec.DecoyCa34Sha256Hex, StringComparison.Ordinal))
                    violations.Add(relative + " 0xca34 payload differs from the measured constant");
                DecodedTransportParameter? unknown = hello.TransportParameters.FirstOrDefault(t => !U2LookSpec.IsFixedTransportParameterId(t.Id));
                DecodedTransportParameter? versionInfo = hello.TransportParameters.FirstOrDefault(t => t.Id == U2LookSpec.VersionInformationTransportParameterId);
                proofs.Add(new ReferenceSampleProof(
                    i,
                    relative,
                    lines.Count,
                    flight.FirstDatagramLength,
                    flight.Packets.Length,
                    hello.TotalLength,
                    flight.CryptoBytes,
                    flight.MissingCryptoBytes,
                    hello.CipherSuites.Select(v => "0x" + v.ToString("x")).ToArray(),
                    hello.Extensions.Select(e => "0x" + e.Id.ToString("x")).ToArray(),
                    hello.TransportParameters.Select(t => "0x" + t.Id.ToString("x")).ToArray(),
                    hello.FindExtension(0xca34) is { } decoy ? ApprovedEvaluationPins.Sha256Hex(decoy.Data) : "",
                    unknown is null ? "" : "0x" + unknown.Id.ToString("x"),
                    unknown is null ? "" : Convert.ToHexString(unknown.Value).ToLowerInvariant(),
                    ExtractGreaseHex(versionInfo)));
            }
        }
        summary?.Dispose();

        VerifyCombinedInvariants(combinedPath, violations);
        LookSetEvaluation? look = null;
        if (samples.Count > 0)
        {
            look = LookInvariantOracle.EvaluateSet(samples, "localhost");
            foreach (string violation in look.H3Violations) violations.Add("H3: " + violation);
            foreach (string violation in look.H4Violations) violations.Add("H4: " + violation);
        }
        if (samples.Count != ApprovedEvaluationPins.FreshSampleCount)
            violations.Add("expected 6 decoded fresh samples, got " + samples.Count);

        bool passed = violations.Count == 0 && look is not null && look.Pass && samples.Count == ApprovedEvaluationPins.FreshSampleCount;
        return new ReferenceEvidenceReport(passed, violations, hashes, proofs, look);
    }

    private static void VerifyPinnedFile(string path, string label, string expectedSha256, int? expectedBytes, Dictionary<string, string> hashes, List<string> violations)
    {
        if (!File.Exists(path))
        {
            violations.Add(label + " file missing: " + path);
            return;
        }
        byte[] bytes = File.ReadAllBytes(path);
        string actual = ApprovedEvaluationPins.Sha256Hex(bytes);
        hashes[label] = actual;
        if (!actual.Equals(expectedSha256, StringComparison.Ordinal))
            violations.Add(label + " SHA-256 mismatch: expected " + expectedSha256 + ", got " + actual);
        if (expectedBytes is int length && bytes.Length != length)
            violations.Add(label + " byte length mismatch: expected " + length + ", got " + bytes.Length);
    }

    private static void VerifyMeta(string metaPath, List<string> violations)
    {
        if (!File.Exists(metaPath))
        {
            violations.Add("approval meta file missing: " + metaPath);
            return;
        }
        try
        {
            using JsonDocument meta = JsonDocument.Parse(File.ReadAllText(metaPath));
            JsonElement root = meta.RootElement;
            if (!TryGetProperty(root, "status", out JsonElement status) || status.GetString() != "APPROVED")
                violations.Add("approval meta status is not APPROVED");
            if (TryGetProperty(root, "final", out JsonElement final))
            {
                CheckMetaHash(final, "approvedPlan", ApprovedEvaluationPins.ApprovedPlanSha256, ApprovedEvaluationPins.ApprovedPlanBytes, violations);
                CheckMetaHash(final, "amendment", ApprovedEvaluationPins.ApprovedAmendmentSha256, ApprovedEvaluationPins.ApprovedAmendmentBytes, violations);
            }
            else
            {
                violations.Add("approval meta has no final block");
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException)
        {
            violations.Add("approval meta could not be parsed: " + ex.Message);
        }
    }

    private static void CheckMetaHash(JsonElement final, string property, string expectedSha, int expectedBytes, List<string> violations)
    {
        if (!TryGetProperty(final, property, out JsonElement entry))
        {
            violations.Add("approval meta final." + property + " missing");
            return;
        }
        if (!TryGetProperty(entry, "sha256", out JsonElement sha) || !string.Equals(sha.GetString(), expectedSha, StringComparison.Ordinal))
            violations.Add("approval meta final." + property + " sha256 differs from approved pin");
        if (!TryGetProperty(entry, "bytes", out JsonElement bytes) || bytes.GetInt32() != expectedBytes)
            violations.Add("approval meta final." + property + " bytes differs from approved pin");
    }

    private static void CompareSummaryEntry(int index, JsonElement entry, DecodedFirstFlight flight, List<string> violations)
    {
        string prefix = "summary freshSamples[" + index + "]: ";
        if (!TryGetProperty(entry, "complete", out JsonElement complete) || !complete.GetBoolean())
            violations.Add(prefix + "complete is not true");
        if (!TryGetProperty(entry, "missingCryptoBytes", out JsonElement missing) || missing.GetInt32() != 0)
            violations.Add(prefix + "missingCryptoBytes is not 0");
        CompareInt(entry, "firstDatagramLen", flight.FirstDatagramLength, prefix, violations);
        CompareInt(entry, "chTotalLen", flight.ClientHello.TotalLength, prefix, violations);
        CompareInt(entry, "initialCryptoBytes", flight.CryptoBytes, prefix, violations);
        if (TryGetProperty(entry, "ciphers", out JsonElement ciphers) && ciphers.ValueKind == JsonValueKind.Array)
        {
            string[] expected = flight.ClientHello.CipherSuites.Select(v => "0x" + v.ToString("x")).ToArray();
            string[] actual = ciphers.EnumerateArray().Select(e => e.GetString() ?? "").ToArray();
            if (!actual.SequenceEqual(expected, StringComparer.Ordinal))
                violations.Add(prefix + "ciphers differ from raw decode");
        }
        else violations.Add(prefix + "ciphers array missing");
        if (TryGetProperty(entry, "extOrder", out JsonElement extOrder) && extOrder.ValueKind == JsonValueKind.Array)
        {
            string[] actual = extOrder.EnumerateArray().Select(e => e.GetString() ?? "").ToArray();
            string[] expected = flight.ClientHello.Extensions.Select(e => "0x" + e.Id.ToString("x")).ToArray();
            if (!actual.SequenceEqual(expected, StringComparer.Ordinal))
                violations.Add(prefix + "extOrder differs from raw decode");
        }
        else violations.Add(prefix + "extOrder array missing");
    }

    private static void CompareInt(JsonElement entry, string name, int expected, string prefix, List<string> violations)
    {
        if (!TryGetProperty(entry, name, out JsonElement property) || property.GetInt32() != expected)
            violations.Add(prefix + name + " differs from raw decode (" + expected + ")");
    }

    private static void VerifyCombinedInvariants(string combinedPath, List<string> violations)
    {
        if (!File.Exists(combinedPath)) return;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(combinedPath));
            JsonElement root = doc.RootElement;
            if (!TryGetProperty(root, "freshValid", out JsonElement fresh) || fresh.GetInt32() != ApprovedEvaluationPins.FreshSampleCount)
                violations.Add("combined invariants freshValid is not 6");
            if (!TryGetProperty(root, "freshServerAuthFailureMarkers", out JsonElement markers) || markers.GetInt32() != 0)
                violations.Add("combined invariants freshServerAuthFailureMarkers is not 0");
            if (TryGetProperty(root, "unknownTpCountPerSample", out JsonElement counts) && counts.ValueKind == JsonValueKind.Array)
            {
                if (counts.EnumerateArray().Any(e => e.GetInt32() != 1))
                    violations.Add("combined invariants unknownTpCountPerSample contains a value other than 1");
            }
            if (TryGetProperty(root, "firstDatagramLens", out JsonElement lengths) && lengths.ValueKind == JsonValueKind.Array)
            {
                if (lengths.EnumerateArray().Any(e => e.GetInt32() != 1250))
                    violations.Add("combined invariants firstDatagramLens contains a value other than 1250");
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException)
        {
            violations.Add("combined invariants could not be parsed: " + ex.Message);
        }
    }

    private static string ExtractGreaseHex(DecodedTransportParameter? parameter)
    {
        if (parameter is null) return "";
        ReadOnlySpan<byte> value = parameter.Value;
        if (value.Length != 12) return "";
        if (value[0] != 0 || value[1] != 0 || value[2] != 0 || value[3] != 1) return "";
        ReadOnlySpan<byte> first = value.Slice(4, 4);
        ReadOnlySpan<byte> second = value.Slice(8, 4);
        if (first.SequenceEqual(VersionOne) && U2LookSpec.IsGreaseVersion(second)) return Convert.ToHexString(second).ToLowerInvariant();
        if (second.SequenceEqual(VersionOne) && U2LookSpec.IsGreaseVersion(first)) return Convert.ToHexString(first).ToLowerInvariant();
        return "";
    }

    private static bool TryGetProperty(JsonElement element, string name, out JsonElement value) =>
        element.TryGetProperty(name, out value);
}