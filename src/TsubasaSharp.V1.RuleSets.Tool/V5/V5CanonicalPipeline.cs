using TsubasaSharp.V1.RuleSets.Tool.Pipeline;

namespace TsubasaSharp.V1.RuleSets.Tool.V5;

/// <summary>
/// Controlled producer for the fixed source snapshot. All inputs are verified before
/// any output is created; source files are never executed, and no network client exists here.
/// </summary>
internal static class V5CanonicalPipeline
{
    public static V5BundleResult Build(string sourceDirectory, SourceReleasePin pin)
    {
        ArgumentNullException.ThrowIfNull(pin);
        ValidatePin(pin);
        var bundle = RuleDocumentPipeline.Build(sourceDirectory, pin.ReleaseLabel);
        if (!string.Equals(bundle.SourceManifestSha256, pin.ManifestSha256, StringComparison.Ordinal))
        {
            throw new RuleFormatException(
                "source manifest SHA-256 mismatch: expected " + pin.ManifestSha256 + ", actual " + bundle.SourceManifestSha256);
        }

        if (!string.Equals(bundle.SourceManifest.GeneratedAt, pin.ManifestGeneratedAt, StringComparison.Ordinal))
        {
            throw new RuleFormatException("source manifest generatedAt does not match the pinned snapshot");
        }

        if (bundle.Sets.Count != pin.SetIds.Length ||
            !bundle.Sets.Select(static set => set.Id).SequenceEqual(pin.SetIds, StringComparer.Ordinal))
        {
            throw new RuleFormatException("source manifest set list does not match the pinned 16-set snapshot");
        }

        var rules = 0;
        foreach (var set in bundle.Sets)
        {
            checked
            {
                rules += set.Statistics.Rules;
            }
        }

        if (rules != pin.TotalRules)
        {
            throw new RuleFormatException("source rule count mismatch: expected " + pin.TotalRules + ", parsed " + rules);
        }

        var licenseBytes = ReadRequiredLegalFile(bundle.SourceDirectory, "LICENSE", pin.LicenseSha256, "license");
        var noticeBytes = ReadRequiredLegalFile(bundle.SourceDirectory, "NOTICE.md", pin.NoticeSha256, "notice");
        var releaseMetadataBytes = ReadRequiredLegalFile(
            bundle.SourceDirectory,
            pin.ReleaseMetadataFileName,
            pin.ReleaseMetadataSha256,
            "release metadata");

        var sets = new List<V5SetBuildResult>(bundle.Sets.Count);
        foreach (var set in bundle.Sets)
        {
            var encoded = SrsV5Encoder.Encode(set.Document);
            var outputPath = set.Id + ".srs";
            sets.Add(new V5SetBuildResult(set, outputPath, encoded, Sha256Utility.HashHex(encoded)));
        }

        var provisional = new V5BundleResult(
            pin,
            bundle.SourceDirectory,
            sets,
            licenseBytes,
            noticeBytes,
            releaseMetadataBytes,
            [],
            string.Empty);
        var manifestBytes = V5ManifestJson.Write(provisional);
        return provisional with
        {
            ManifestBytes = manifestBytes,
            ManifestSha256 = Sha256Utility.HashHex(manifestBytes),
        };
    }

    public static void WriteOutput(V5BundleResult bundle, string outputDirectory)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        var outputDirectoryPath = ResolveDirectory(outputDirectory, "output");
        EnsureDisjoint(bundle.SourceDirectory, outputDirectoryPath);
        Directory.CreateDirectory(outputDirectoryPath);

        foreach (var set in bundle.Sets)
        {
            WriteFileAtomically(Path.Combine(outputDirectoryPath, set.OutputPath), set.OutputBytes);
        }

        WriteFileAtomically(Path.Combine(outputDirectoryPath, "LICENSE"), bundle.LicenseBytes);
        WriteFileAtomically(Path.Combine(outputDirectoryPath, "NOTICE.md"), bundle.NoticeBytes);

        // The generated manifest is always the last artifact published into the output directory.
        WriteFileAtomically(Path.Combine(outputDirectoryPath, RuleFormatProfile.ManifestFileName), bundle.ManifestBytes);
    }

    private static void ValidatePin(SourceReleasePin pin)
    {
        if (!ReleaseLabelSyntax.IsValid(pin.ReleaseLabel) || !Sha256Syntax.IsLowerHex(pin.ManifestSha256) ||
            !Sha256Syntax.IsLowerHex(pin.LicenseSha256) || !Sha256Syntax.IsLowerHex(pin.NoticeSha256) ||
            !Sha256Syntax.IsLowerHex(pin.ReleaseMetadataSha256))
        {
            throw new ArgumentException("Invalid release pin.", nameof(pin));
        }

        if (string.IsNullOrWhiteSpace(pin.ReleaseUrl) || !Uri.TryCreate(pin.ReleaseUrl, UriKind.Absolute, out var releaseUri) ||
            releaseUri.Scheme != Uri.UriSchemeHttps || pin.SetIds.Length == 0 || pin.TotalRules <= 0 ||
            string.IsNullOrWhiteSpace(pin.ReleaseMetadataFileName) || pin.ReleaseMetadataFileName.Contains('/') ||
            pin.ReleaseMetadataFileName.Contains('\\'))
        {
            throw new ArgumentException("Invalid release pin.", nameof(pin));
        }
    }

    private static byte[] ReadRequiredLegalFile(string sourceDirectory, string fileName, string expectedSha256, string description)
    {
        var path = Path.Combine(sourceDirectory, fileName);
        if (!File.Exists(path))
        {
            throw new RuleFormatException("required source " + description + " file not found: " + fileName);
        }

        var bytes = File.ReadAllBytes(path);
        var actual = Sha256Utility.HashHex(bytes);
        if (!string.Equals(actual, expectedSha256, StringComparison.Ordinal))
        {
            throw new RuleFormatException(
                "source " + description + " SHA-256 mismatch for " + fileName + ": expected " + expectedSha256 + ", actual " + actual);
        }

        return bytes;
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
