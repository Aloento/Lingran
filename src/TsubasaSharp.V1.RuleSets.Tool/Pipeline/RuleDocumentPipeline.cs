using TsubasaSharp.V1.RuleSets.Documents;
using TsubasaSharp.V1.RuleSets.Tool.Sources;

namespace TsubasaSharp.V1.RuleSets.Tool.Pipeline;

/// <summary>
/// Reads the pinned JSON bundle, builds self-owned RuleDocument values in memory,
/// and writes canonical document files plus a generated manifest. No network access and
/// no external rule engine or binary are used.
/// </summary>
internal static class RuleDocumentPipeline
{
    public static RuleDocumentBundleResult Build(string sourceDirectory, string releaseLabel)
    {
        if (!ReleaseLabelSyntax.IsValid(releaseLabel))
        {
            throw new ArgumentException("Invalid release label.", nameof(releaseLabel));
        }

        var sourceDirectoryPath = ResolveDirectory(sourceDirectory, "source");
        if (!Directory.Exists(sourceDirectoryPath))
        {
            throw new RuleFormatException("source directory does not exist: " + sourceDirectoryPath);
        }

        var manifestPath = Path.Combine(sourceDirectoryPath, RuleFormatProfile.ManifestFileName);
        if (!File.Exists(manifestPath))
        {
            throw new RuleFormatException("source manifest not found: " + manifestPath);
        }

        var manifestBytes = File.ReadAllBytes(manifestPath);
        var manifestSha256 = Sha256Utility.HashHex(manifestBytes);
        var sourceManifest = SourceManifestReader.Parse(manifestBytes);
        var sets = new List<RuleDocumentSetBuildResult>(sourceManifest.Sets.Count);

        foreach (var sourceSet in sourceManifest.Sets)
        {
            var fileName = sourceSet.Id + ".json";
            var sourcePath = Path.Combine(sourceDirectoryPath, fileName);
            if (!File.Exists(sourcePath))
            {
                throw new RuleFormatException("source rule set file not found: " + fileName);
            }

            var sourceBytes = File.ReadAllBytes(sourcePath);
            var sourceSha256 = Sha256Utility.HashHex(sourceBytes);
            if (!string.Equals(sourceSha256, sourceSet.JsonSha256, StringComparison.Ordinal))
            {
                throw new RuleFormatException(
                    "source SHA-256 mismatch for " + sourceSet.Id + ": expected " + sourceSet.JsonSha256 + ", actual " + sourceSha256);
            }

            var parsed = SourceRuleSetParser.Parse(sourceBytes, sourceSet.Id, "source rule set " + sourceSet.Id);
            var statistics = RuleDocumentStatistics.Compute(parsed.Document, parsed.SingleValueFieldsNormalized);
            // The publisher's manifest entries counter is metadata, not an invariant of expanded JSON
            // entries. The pinned snapshot has four such differences (ads -1, streaming -2,
            // private -1). Preserve both counts instead of rejecting real pinned source or silently
            // rewriting its manifest counter.
            var documentBytes = RuleDocumentJson.Write(parsed.Document);
            var documentSha256 = Sha256Utility.HashHex(documentBytes);
            sets.Add(new RuleDocumentSetBuildResult(
                sourceSet.Id,
                fileName,
                sourceBytes,
                sourceSha256,
                sourceSet,
                parsed.Document,
                statistics,
                documentBytes,
                documentSha256));
        }

        var manifestOutputBytes = RuleDocumentManifestJson.Write(releaseLabel, manifestSha256, sourceManifest, sets);
        return new RuleDocumentBundleResult(
            releaseLabel,
            sourceDirectoryPath,
            manifestSha256,
            sourceManifest,
            sets,
            manifestOutputBytes,
            Sha256Utility.HashHex(manifestOutputBytes));
    }

    /// <summary>Writes all document files first, then replaces the manifest.</summary>
    public static void WriteOutput(RuleDocumentBundleResult bundle, string outputDirectory)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        var outputDirectoryPath = ResolveDirectory(outputDirectory, "output");
        EnsureDisjoint(bundle.SourceDirectory, outputDirectoryPath);

        var documentsDirectoryPath = Path.Combine(outputDirectoryPath, RuleFormatProfile.DocumentDirectoryName);
        Directory.CreateDirectory(documentsDirectoryPath);
        foreach (var set in bundle.Sets)
        {
            var destination = Path.Combine(documentsDirectoryPath, set.Id + ".json");
            WriteFileAtomically(destination, set.DocumentBytes);
        }

        // The generated manifest is always the last artifact replaced.
        WriteFileAtomically(Path.Combine(outputDirectoryPath, RuleFormatProfile.ManifestFileName), bundle.ManifestBytes);
    }

    private static string ResolveDirectory(string path, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Directory path must not be empty.", parameterName);
        }

        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException("Invalid directory path.", parameterName, exception);
        }
    }

    private static void EnsureDisjoint(string sourceDirectory, string outputDirectory)
    {
        if (IsSameOrWithin(sourceDirectory, outputDirectory) || IsSameOrWithin(outputDirectory, sourceDirectory))
        {
            throw new RuleFormatException("output directory must not overlap the source directory");
        }
    }

    private static bool IsSameOrWithin(string directory, string candidate)
    {
        var relative = Path.GetRelativePath(directory, candidate);
        if (relative == ".")
        {
            return true;
        }

        if (Path.IsPathRooted(relative))
        {
            return false;
        }

        return relative != ".." &&
               !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) &&
               !relative.StartsWith(".." + Path.AltDirectorySeparatorChar, StringComparison.Ordinal);
    }

    private static void WriteFileAtomically(string destinationPath, byte[] content)
    {
        var directory = Path.GetDirectoryName(destinationPath)!;
        var temporaryPath = Path.Combine(directory, "." + Path.GetFileName(destinationPath) + "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough))
            {
                stream.Write(content, 0, content.Length);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, destinationPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }
}
