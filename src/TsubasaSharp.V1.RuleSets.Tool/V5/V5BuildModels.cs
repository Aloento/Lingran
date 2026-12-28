using TsubasaSharp.V1.RuleSets.Tool.Pipeline;

namespace TsubasaSharp.V1.RuleSets.Tool.V5;

/// <summary>
/// Exact identity of the only source snapshot accepted by the production v5 build command.
/// These are content hashes, not a trust opinion about the source publisher.
/// </summary>
internal sealed record SourceReleasePin(
    string ReleaseLabel,
    string Provider,
    string ReleaseUrl,
    string ManifestSha256,
    string ManifestGeneratedAt,
    string[] SetIds,
    int TotalRules,
    string LicenseSha256,
    string NoticeSha256,
    string ReleaseMetadataFileName,
    long ReleaseMetadataLength,
    string ReleaseMetadataSha256)
{
    public const string PinnedReleaseLabel = "v20261227";
    public const string PinnedProvider = "MirrorGroup/airlane-rulesets";
    public const string PinnedReleaseUrl = "https://github.com/MirrorGroup/airlane-rulesets/releases/tag/v20261227";
    public const string PinnedManifestSha256 = "d71edde080b3de37e237e55cbbd491fc9d6aacdc80569af6314394c0fb49779e";
    public const string PinnedManifestGeneratedAt = "2026-12-27T06:55:40.484Z";
    public const string PinnedLicenseSha256 = "f3a23f4aaa81b5dacee51088ed3fbe79d7b5d79087ccf650b17571054883b076";
    public const string PinnedNoticeSha256 = "2daccaa06fb9e34ba8f52af6bb3ac70cd02d52ef857388da80c39de50fd0a35b";
    // Provenance of the originally captured release API response, not a build input.
    // GitHub's release API includes mutable fields (for example download counts).
    public const string PinnedReleaseMetadataFile = "release-v20261227.json";
    public const long PinnedReleaseMetadataLength = 147933;
    public const string PinnedReleaseMetadataSha256 = "2c5381afb7a2a04431fa3af6ceff47675f337ac3dc4cb69a3a0329a3b70f3664";

    public static SourceReleasePin Production { get; } = new(
        PinnedReleaseLabel,
        PinnedProvider,
        PinnedReleaseUrl,
        PinnedManifestSha256,
        PinnedManifestGeneratedAt,
        [
            "airlane-cn",
            "airlane-ads",
            "airlane-gfw",
            "airlane-google",
            "airlane-microsoft",
            "airlane-apple",
            "airlane-ai",
            "airlane-streaming",
            "airlane-gaming",
            "airlane-social",
            "airlane-dev",
            "airlane-private",
            "airlane-iran",
            "airlane-iran-blocked",
            "airlane-russia",
            "airlane-ru-blocked",
        ],
        38,
        PinnedLicenseSha256,
        PinnedNoticeSha256,
        PinnedReleaseMetadataFile,
        PinnedReleaseMetadataLength,
        PinnedReleaseMetadataSha256);
}

internal sealed record V5SetBuildResult(
    RuleDocumentSetBuildResult Source,
    string OutputPath,
    byte[] OutputBytes,
    string OutputSha256);

internal sealed record V5BundleResult(
    SourceReleasePin Pin,
    string SourceDirectory,
    IReadOnlyList<V5SetBuildResult> Sets,
    byte[] LicenseBytes,
    byte[] NoticeBytes,
    byte[] ManifestBytes,
    string ManifestSha256);
