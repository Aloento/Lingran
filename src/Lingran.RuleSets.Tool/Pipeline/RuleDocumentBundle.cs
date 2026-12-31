using Lingran.RuleSets.Documents;
using Lingran.RuleSets.Tool.Sources;

namespace Lingran.RuleSets.Tool.Pipeline;

internal sealed record RuleDocumentSetBuildResult(
    string Id,
    string SourceFileName,
    byte[] SourceBytes,
    string SourceSha256,
    SourceManifestSet SourceSet,
    RuleDocument Document,
    RuleDocumentStatistics Statistics,
    byte[] DocumentBytes,
    string DocumentSha256);

internal sealed record RuleDocumentBundleResult(
    string ReleaseLabel,
    string SourceDirectory,
    string SourceManifestSha256,
    SourceManifest SourceManifest,
    IReadOnlyList<RuleDocumentSetBuildResult> Sets,
    byte[] ManifestBytes,
    string ManifestSha256);
