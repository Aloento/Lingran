namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class RuleFormatProfile
{
    public const string ManifestFormatName = "tsubasa.ruleset-document-manifest";
    public const int ManifestFormatVersion = 1;
    public const string ManifestStage = "rule-document-intermediate";
    public const string ManifestFileName = "manifest.json";
    public const string DocumentDirectoryName = "documents";

    /// <summary>
    /// The pinned source bundle contains only these source format versions.
    /// Other versions are rejected rather than guessed at.
    /// </summary>
    public static bool IsSupportedSourceFormatVersion(int version) => version is 1 or 3;
}
