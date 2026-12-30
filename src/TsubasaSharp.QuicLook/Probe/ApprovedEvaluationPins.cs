using System.Security.Cryptography;

namespace TsubasaSharp.QuicLook.Probe;

/// <summary>Frozen hashes from the approved anti-detect evaluation plan v1.1 and its valid U2 reference evidence.</summary>
public static class ApprovedEvaluationPins
{
    public const string ApprovedPlanFileName = "anti-detect-eval-plan-v1.1.md";
    public const string ApprovedPlanSha256 = "26da8ae976e5b94d116d4138b9452111cac09616f3860be193897e8deecf6101";
    public const int ApprovedPlanBytes = 19235;
    public const string ApprovedAmendmentFileName = "anti-detect-eval-plan-amendment-01.md";
    public const string ApprovedAmendmentSha256 = "af262d54fe2e9e3cd04ae2c89e4c451199237bbdc4ccf245cefcb5407f233543";
    public const int ApprovedAmendmentBytes = 14488;
    public const string AmendmentMetaFileName = "anti-detect-eval-plan-amendment-01.meta.json";
    public const string SummaryFileName = "summary.json";
    public const string SummarySha256 = "bdfc0cc51726ea1247359602157e262784c7a88abc6fe6166926fdd0973fa08c";
    public const string CombinedInvariantsFileName = "combined-invariants.json";
    public const string CombinedInvariantsSha256 = "303a90df25811a65d27afd9d7e7dc09fdce5f8835ccd86200ee3dd522a75acf0";
    public const int FreshSampleCount = 6;

    public static string RawSampleFileName(int index) => "raw/u2-" + index + ".jsonl";

    public static string Sha256HexOfFile(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        return Sha256Hex(bytes);
    }

    public static string Sha256Hex(ReadOnlySpan<byte> data)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(data, hash);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}